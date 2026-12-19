import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import guardExtension from "../index.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
type CommandHandler = (args: string, ctx: unknown) => Promise<void>;

function makeApi() {
  const handlers = new Map<string, Handler>();
  const commands = new Map<string, CommandHandler>();
  return {
    handlers,
    commands,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
    registerCommand(name: string, options: { handler: CommandHandler }) {
      commands.set(name, options.handler);
    },
  };
}

async function setup(t: { after(fn: () => void | Promise<void>): void }) {
  const root = await mkdtemp(join(tmpdir(), "guard-ticket-4-"));
  const agentDir = join(root, "agent");
  const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
  t.after(async () => {
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
  });
  const api = makeApi();
  guardExtension(api as never);
  return { api, cwd: root, agentDir };
}

function approvalContext(choice: "allow" | "deny" = "allow") {
  const calls: Array<{ message: string; options: string[] }> = [];
  return {
    calls,
    ctx: {
      ui: {
        async select(message: string, options: string[]) {
          calls.push({ message, options });
          return choice === "allow" ? "Allow once" : "Deny";
        },
      },
    },
  };
}

const bash = (command: string) => ({ toolName: "bash", input: { command } });

async function assertCommandOutcome(
  h: Handler,
  cwd: string,
  command: string,
  autoAllowed: boolean,
) {
  const approval = approvalContext(autoAllowed ? "allow" : "deny");
  const result = await h(bash(command), { cwd, ...approval.ctx });
  if (autoAllowed) {
    assert.equal(result, undefined, command);
    assert.equal(approval.calls.length, 0, command);
  } else {
    assert.deepEqual(result, { block: true, reason: "Denied" }, command);
    assert.equal(approval.calls.length, 1, command);
  }
}

test("compound calls show configured, read-only, and approval outcomes with one decision", async (t) => {
  const { api, cwd, agentDir } = await setup(t);
  await mkdir(agentDir, { recursive: true });
  await writeFile(join(agentDir, "guard.json"), JSON.stringify({
    allow: ["pwd", "npm test"],
    deny: ["git status"],
  }));
  await api.handlers.get("session_start")!({}, { cwd, ui: { notify() {} } });
  const h = api.handlers.get("tool_call")!;
  const approval = approvalContext();

  const result = await h(bash("pwd && git diff && npm test && echo review"), { cwd, ...approval.ctx });

  assert.equal(result, undefined);
  assert.equal(approval.calls.length, 1);
  const lines = approval.calls[0].message.split("\n");
  assert.deepEqual(lines.slice(-4), [
    "pwd [allow-listed]",
    "git diff [read-only]",
    "npm test [allow-listed]",
    "echo review [approval required]",
  ]);

  const denied = approvalContext();
  assert.deepEqual(
    await h(bash("git status && pwd"), { cwd, ...denied.ctx }),
    { block: true, reason: "Denied" },
  );
  assert.equal(denied.calls.length, 0, "deny beats both allow and read-only analysis");
});

test("mutating and deferred Git commands still require approval", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  for (const command of [
    "git add .",
    "git commit -m update",
    "git checkout main",
    "git reset --hard HEAD",
    "git clean -fd",
    "git update-index --refresh",
  ]) {
    await assertCommandOutcome(h, cwd, command, false);
  }
});

test("git branch auto-allows explicit local listing but not mutations or ambiguous operands", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git branch", true],
    ["git branch --list", true],
    ["git branch -l", true],
    ["git branch -v", true],
    ["git branch -vv", true],
    ["git branch --verbose", true],
    ["git branch --show-current", true],
    ["git branch --list 'feature/*'", true],
    ["git branch --list refs/heads/main", true],
    ["git branch --list --color=never", true],
    ["git branch --list --no-color", true],
    ["git branch --list --column=never", true],
    ["git branch --list --sort=refname", true],
    ["git branch --list --format=%(refname:short)", false],
    ["git branch --list --abbrev=12", true],
    ["git branch --list --no-abbrev", true],
    ["git branch --list --ignore-case", true],
    ["git branch --list --omit-empty", true],
    ["git branch --list --merged HEAD", false],
    ["git branch --list --merged", false],
    ["git branch --list --no-merged refs/heads/main", false],
    ["git branch --list --contains HEAD", false],
    ["git branch --list --no-contains", false],
    ["git branch --list --points-at HEAD", false],
    ["git branch --list --forked refs/heads/main", false],
    ["git --no-pager branch --list", true],
    ["git branch topic", false],
    ["git branch topic HEAD", false],
    ["git branch -f topic", false],
    ["git branch -d topic", false],
    ["git branch -D topic", false],
    ["git branch -m old new", false],
    ["git branch -M old new", false],
    ["git branch -c old new", false],
    ["git branch -C old new", false],
    ["git branch -u origin/main", false],
    ["git branch --set-upstream-to=origin/main", false],
    ["git branch --unset-upstream", false],
    ["git branch --edit-description", false],
    ["git branch --track topic", false],
    ["git branch --no-track topic", false],
    ["git branch --create-reflog topic", false],
    ["git branch --delete-merged topic", false],
    ["git branch --dry-run --delete-merged topic", false],
    ["git branch --list --recurse-submodules", false],
    ["git branch -r", false],
    ["git branch -a", false],
    ["git branch --remotes", false],
    ["git branch --all", false],
    ["git branch --list -r", false],
    ["git branch --list -a", false],
    ["git branch --list main", true],
    ["git branch main", false],
    ["git branch 'feature/*'", false],
    ["git branch --list $HOME", false],
    ["git branch --list $(printf main)", false],
    ["git branch --list --unknown", false],
    ["git branch --list --color=invalid", false],
    ["git branch --list --sort", false],
    ["git branch --list --format", false],
    ["git branch --list --abbrev=nope", false],
    ["git branch --list --merged main", false],
    ["git branch --list --contains HEAD~1", false],
    ["git branch --show-current extra", false],
    ["git branch --show-current --list", false],
    ["git branch --list --show-current", false],
    ["git branch > /tmp/branch-output", false],
    ["git -c branch.sort=-refname branch", false],
    ["git branc", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("git remote auto-allows only bare and verbose local listing", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git remote", true],
    ["git remote -v", true],
    ["git remote --verbose", true],
    ["git --no-pager remote", true],
    ["git --no-pager remote -v", true],
    ["git remote -vv", false],
    ["git remote --verbose --verbose", false],
    ["git remote show origin", false],
    ["git remote show -n origin", false],
    ["git remote get-url origin", false],
    ["git remote get-url --all origin", false],
    ["git remote prune origin", false],
    ["git remote prune -n origin", false],
    ["git remote update", false],
    ["git remote add origin https://example.test/repo.git", false],
    ["git remote rename origin upstream", false],
    ["git remote remove origin", false],
    ["git remote set-url origin https://example.test/repo.git", false],
    ["git remote set-head origin main", false],
    ["git remote set-branches origin main", false],
    ["git remote origin", false],
    ["git remote -v origin", false],
    ["git remote --unknown", false],
    ["git remote $HOME", false],
    ["git remote $(printf -v)", false],
    ["git remote > /tmp/remote-output", false],
    ["git -c remote.origin.url=... remote", false],
    ["git remot", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("git rev-parse auto-allows recognized object and repository queries only", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git rev-parse HEAD", true],
    ["git rev-parse refs/heads/main", true],
    ["git rev-parse refs/tags/v1.0.0", true],
    ["git rev-parse refs/remotes/origin/main", true],
    ["git rev-parse refs/heads/topic./main", true],
    ["git rev-parse refs/heads/topic.", false],
    ["git rev-parse f0378aa5a861dc58400fdb0588db40d24547d133", true],
    ["git rev-parse 0123456789abcdef0123456789abcdef01234567", true],
    ["git rev-parse --verify HEAD", true],
    ["git rev-parse --verify refs/heads/main", true],
    ["git rev-parse --verify --quiet HEAD", true],
    ["git rev-parse -q --verify HEAD", true],
    ["git rev-parse --verify --end-of-options HEAD", true],
    ["git rev-parse --verify --end-of-options refs/heads/main", true],
    ["git rev-parse --short HEAD", true],
    ["git rev-parse --short=12 HEAD", true],
    ["git rev-parse --short refs/heads/main", true],
    ["git rev-parse --abbrev-ref HEAD", true],
    ["git rev-parse --abbrev-ref=strict HEAD", true],
    ["git rev-parse --abbrev-ref=loose refs/heads/main", true],
    ["git rev-parse --symbolic-full-name HEAD", true],
    ["git rev-parse --symbolic-full-name refs/heads/main", true],
    ["git rev-parse --is-inside-git-dir", true],
    ["git rev-parse --is-inside-work-tree", true],
    ["git rev-parse --is-bare-repository", true],
    ["git rev-parse --is-shallow-repository", true],
    ["git rev-parse --show-object-format", true],
    ["git rev-parse --show-object-format=storage", true],
    ["git rev-parse --show-object-format=input", true],
    ["git rev-parse --show-object-format=output", true],
    ["git rev-parse --show-ref-format", true],
    ["git rev-parse --show-ref-storage-format", true],
    ["git rev-parse --show-object-storage-format", true],
    ["git rev-parse --local-env-vars", true],
    ["git rev-parse --all", true],
    ["git rev-parse --branches", true],
    ["git rev-parse --tags", true],
    ["git rev-parse --remotes", true],
    ["git --no-pager rev-parse --verify HEAD", true],
    ["git rev-parse", false],
    ["git rev-parse main", false],
    ["git rev-parse v1.0.0", false],
    ["git rev-parse heads/main", false],
    ["git rev-parse refs/heads/topic/.hidden", false],
    ["git rev-parse refs/heads/topic/./main", false],
    ["git rev-parse refs/heads/topic.lock/main", false],
    ["git rev-parse refs/heads/topic//main", false],
    ["git rev-parse refs/heads/topic/.", false],
    ["git rev-parse refs/heads/topic..main", false],
    ["git rev-parse refs/heads/topic@{upstream}", false],
    ["git rev-parse refs/heads/topic\\main", false],
    ["git rev-parse refs/heads/topic:main", false],
    ["git rev-parse refs/heads/topic^main", false],
    ["git rev-parse refs/heads/topic~main", false],
    ["git rev-parse refs/heads/topic main", false],
    ["git rev-parse --verify refs/heads/topic/.hidden", false],
    ["git rev-parse abc1234", false],
    ["git rev-parse HEAD^", false],
    ["git rev-parse HEAD~1", false],
    ["git rev-parse HEAD^0", false],
    ["git rev-parse 'HEAD^{commit}'", false],
    ["git rev-parse 'HEAD^{tree}'", false],
    ["git rev-parse 'HEAD^{object}'", false],
    ["git rev-parse 'HEAD^{}'", false],
    ["git rev-parse 'HEAD^{/fix bug}'", false],
    ["git rev-parse HEAD:src/index.ts", false],
    ["git rev-parse :src/index.ts", false],
    ["git rev-parse HEAD@{1}", false],
    ["git rev-parse '@{upstream}'", false],
    ["git rev-parse '@'", false],
    ["git rev-parse HEAD..refs/heads/main", false],
    ["git rev-parse HEAD...refs/heads/main", false],
    ["git rev-parse HEAD refs/heads/main", false],
    ["git rev-parse --verify HEAD refs/heads/main", false],
    ["git rev-parse --short=3 HEAD", false],
    ["git rev-parse --short=nope HEAD", false],
    ["git rev-parse --short HEAD refs/heads/main", false],
    ["git rev-parse --abbrev-ref=invalid HEAD", false],
    ["git rev-parse --show-object-format=invalid", false],
    ["git rev-parse --show-toplevel", false],
    ["git rev-parse --show-prefix", false],
    ["git rev-parse --show-cdup", false],
    ["git rev-parse --git-dir", false],
    ["git rev-parse --absolute-git-dir", false],
    ["git rev-parse --git-common-dir", false],
    ["git rev-parse --git-path objects", false],
    ["git rev-parse --resolve-git-dir /project", false],
    ["git rev-parse --shared-index-path", false],
    ["git rev-parse --path-format=absolute --git-dir", false],
    ["git rev-parse --sq HEAD", false],
    ["git rev-parse --sq-quote HEAD", false],
    ["git rev-parse --parseopt -- --help", false],
    ["git rev-parse --default HEAD", false],
    ["git rev-parse --prefix src HEAD", false],
    ["git rev-parse --revs-only HEAD", false],
    ["git rev-parse --no-revs HEAD", false],
    ["git rev-parse --flags HEAD", false],
    ["git rev-parse --no-flags HEAD", false],
    ["git rev-parse --not HEAD", false],
    ["git rev-parse --symbolic HEAD", false],
    ["git rev-parse --disambiguate=abcd", false],
    ["git rev-parse --branches='feature/*'", false],
    ["git rev-parse --glob='refs/heads/*'", false],
    ["git rev-parse --exclude='refs/heads/topic' --all", false],
    ["git rev-parse --since=2020-01-01", false],
    ["git rev-parse --until=2020-01-01", false],
    ["git rev-parse --help", false],
    ["git rev-parse --unknown", false],
    ["git rev-parse --ver HEAD", false],
    ["git rev-parse $HOME", false],
    ["git rev-parse $(printf HEAD)", false],
    ["git rev-parse '*.ts'", false],
    ["git rev-parse -- src/index.ts", false],
    ["git rev-parse > /tmp/rev-parse-output", false],
    ["git -c core.abbrev=12 rev-parse --short HEAD", false],
    ["git rev-pars HEAD", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("git show auto-allows recognized object inspection only", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git show", true],
    ["git show HEAD", true],
    ["git show --oneline --stat HEAD", true],
    ["git show --format=fuller --no-patch HEAD", true],
    ["git show --pretty=format:%H HEAD", true],
    ["git show --name-only HEAD", true],
    ["git show -p --color=never HEAD", true],
    ["git show HEAD:src/index.ts", true],
    ["git show HEAD:'src directory/index.ts'", true],
    ["git show HEAD -- src", true],
    ["git show HEAD HEAD~1", true],
    ["git show v1.0.0", false],
    ["git show refs/tags/v1.0.0", true],
    ["git show HEAD^", true],
    ["git --no-pager show --stat HEAD", true],
    ["git show --show-signature HEAD", false],
    ["git show --format=%GS HEAD", false],
    ["git show --cached", false],
    ["git show --all", false],
    ["git show --verify-signatures HEAD", false],
    ["git show --ext-diff -p HEAD", false],
    ["git show --textconv -p HEAD", false],
    ["git show --output=/tmp/show HEAD", false],
    ["git show --unknown HEAD", false],
    ["git show --one HEAD", false],
    ["git show $HOME", false],
    ["git show $(printf HEAD)", false],
    ["git show *.ts", false],
    ["git show HEAD src/index.ts", false],
    ["git show src", false],
    ["git show abc1234", false],
    ["git show main:src/index.ts", false],
    ["git show > /tmp/show-output", false],
    ["git -c core.pager=helper show HEAD", false],
    ["git sho", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("git log auto-allows recognized local history inspection", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git log", true],
    ["git log -5", true],
    ["git log -n 5", true],
    ["git log --max-count=5", true],
    ["git log --oneline --graph --decorate=short", true],
    ["git log --all --no-merges --first-parent", true],
    ["git log --format=%H", true],
    ["git log --pretty=format:%h", true],
    ["git log --date=iso-strict -10", true],
    ["git log --author='A U Thor' --grep='fix bug'", true],
    ["git log --stat -p HEAD~2..HEAD", true],
    ["git log --name-only HEAD -- src", true],
    ["git log -- src", true],
    ["git log --no-ext-diff --no-textconv -p HEAD", true],
    ["git log --follow -- src/index.ts", true],
    ["git log --reverse -- src", true],
    ["git --no-pager log --oneline -5", true],
    ["git log --show-signature HEAD", false],
    ["git log --format=%G? HEAD", false],
    ["git log --pretty=format:%GG HEAD", false],
    ["git log --cached", false],
    ["git log --verify-signatures HEAD", false],
    ["git log --output=/tmp/log", false],
    ["git log --ext-diff -p HEAD", false],
    ["git log --textconv -p HEAD", false],
    ["git log --stdin", false],
    ["git log -L 1,2:src/index.ts", false],
    ["git log src", false],
    ["git log HEAD src", false],
    ["git log abc1234", false],
    ["git log --follow", false],
    ["git log --follow HEAD", false],
    ["git log --follow -- src/index.ts extra", false],
    ["git log --unknown", false],
    ["git log --one", false],
    ["git log --max-count=nope", false],
    ["git log --date=invalid", false],
    ["git log $HOME", false],
    ["git log $(printf HEAD)", false],
    ["git log *.ts", false],
    ["git log > /tmp/log-output", false],
    ["git -c log.showSignature=true log", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("git diff auto-allows only recognized local inspection forms", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git diff", true],
    ["git diff --cached", true],
    ["git diff --staged HEAD", true],
    ["git diff HEAD", true],
    ["git diff HEAD~1 HEAD", true],
    ["git diff HEAD..HEAD~1", true],
    ["git diff --stat", true],
    ["git diff --numstat HEAD", true],
    ["git diff --name-only HEAD", true],
    ["git diff --name-status HEAD", true],
    ["git diff -p --full-index HEAD", true],
    ["git diff --color=never HEAD", true],
    ["git diff --unified=3 HEAD", true],
    ["git diff -U3 HEAD", true],
    ["git diff --find-renames=50% HEAD", true],
    ["git diff -M50% HEAD", true],
    ["git diff HEAD -- src", true],
    ["git diff HEAD -- 'src directory'", true],
    ["git diff -- src", true],
    ["git diff --no-ext-diff --no-textconv HEAD", true],
    ["git --no-pager diff --stat HEAD", true],
    ["git diff --output=/tmp/diff", false],
    ["git diff --output /tmp/diff", false],
    ["git diff --ext-diff", false],
    ["git diff --no-ext-diff --textconv HEAD", false],
    ["git diff --textconv HEAD", false],
    ["git diff --no-index /tmp/a /tmp/b", false],
    ["git diff -O/tmp/order HEAD", false],
    ["git diff -O /tmp/order HEAD", false],
    ["git diff --relative=/tmp HEAD", false],
    ["git diff --src-prefix=$(printf x) HEAD", false],
    ["git diff --unknown HEAD", false],
    ["git diff --stat HEAD src", false],
    ["git diff HEAD src", false],
    ["git diff src", false],
    ["git diff src --", false],
    ["git diff abc1234", false],
    ["git diff main..HEAD", false],
    ["git diff refs/heads/main..HEAD", true],
    ["git diff HEAD HEAD~1 refs/tags/v1", false],
    ["git diff --color never", false],
    ["git diff $HOME", false],
    ["git diff *.ts", false],
    ["git diff > /tmp/diff-output", false],
    ["git -c diff.external=helper diff", false],
    ["git dif", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("git status auto-allows recognized local inspection forms", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["git status", true],
    ["git status --short", true],
    ["git status -sb", true],
    ["git status --branch --porcelain=v2", true],
    ["git status --untracked-files=all", true],
    ["git status -uall", true],
    ["git status --ignored=matching", true],
    ["git status --color=never", true],
    ["git status --color", true],
    ["git status --color -- src", true],
    ["git status --show-stash --ahead-behind", true],
    ["git status -- src", true],
    ["git status -- 'src directory'", true],
    ["git --no-pager status --short", true],
    ["git -C /project status --short", true],
    ["git -C '/project directory' status", true],
    ["git status --short --untracked-files", true],
    ["git status --unknown", false],
    ["git status --porc", false],
    ["git status --porcelain=v3", false],
    ["git status --untracked-files=invalid", false],
    ["git status --ignored=invalid", false],
    ["git status --color=invalid", false],
    ["git status --color never", false],
    ["git status --pathspec-from-file=list.txt", false],
    ["git status --pathspec-file-nul -- src", false],
    ["git status --help", false],
    ["git status $HOME", false],
    ["git status $(printf -- --short)", false],
    ["git status *.ts", false],
    ["git status > /tmp/status-output", false],
    ["git -c color.ui=never status", false],
    ["git --paginate status", false],
    ["git -C $(printf /project) status", false],
    ["git stat", false],
    ["git status --short && git status --unknown", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("ls auto-allows recognized display forms but not ambiguous options or operands", async (t) => {
  const { api, cwd } = await setup(t);
  await mkdir(join(cwd, "src"));
  await mkdir(join(cwd, "src directory"));
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["ls", true],
    ["ls -la src", true],
    ["ls --all --long src", true],
    ["ls --color=always src", true],
    ["ls -l --time-style=long-iso src", true],
    ["ls --block-size 1K src", true],
    ["ls --ignore '*.tmp' src", true],
    ["ls -I '*.tmp' src", true],
    ["ls --hide='*.tmp' src", true],
    ["ls --quoting-style=shell src", true],
    ["ls --time=ctime src", true],
    ["ls --sort=size src", true],
    ["ls --format=long src", true],
    ["ls --indicator-style=slash src", true],
    ["ls --classify src", true],
    ["ls -F src", true],
    ["ls -1 src", true],
    ["ls -R src", true],
    ["ls -d .", true],
    ["ls -- src", true],
    ["ls -la --unknown src", false],
    ["ls --time-style src", false],
    ["ls --block-size", false],
    ["ls --ignore", false],
    ["ls -I", false],
    ["ls --hide", false],
    ["ls --quoting-style", false],
    ["ls --time", false],
    ["ls --sort", false],
    ["ls --format", false],
    ["ls --indicator-style", false],
    ["ls --time-style=bad src", false],
    ["ls --color=bad src", false],
    ["ls --quoting-style=bad src", false],
    ["ls --time=bad src", false],
    ["ls --sort=bad src", false],
    ["ls --format=bad src", false],
    ["ls --indicator-style=bad src", false],
    ["ls -w80 src", true],
    ["ls -w 80 src", true],
    ["ls -w", false],
    ["ls -w nope src", false],
    ["ls --width=80 src", true],
    ["ls --width 80 src", true],
    ["ls --width=nope src", false],
    ["ls -T 4 src", true],
    ["ls -T4 src", true],
    ["ls -T", false],
    ["ls -Tnope src", false],
    ["ls --tabsize=4 src", true],
    ["ls --tabsize=nope src", false],
    ["ls --color src", true],
    ["ls --hyperlink src", true],
    ["ls -G src", true],
    ["ls -H src", true],
    ["ls ~/src", false],
    ["ls -k src", true],
    ["ls -Z src", true],
    ["ls --context src", true],
    ["ls --author src", true],
    ["ls --dereference src", true],
    ["ls -L src", true],
    ["ls --hyperlink=always src", true],
    ["ls --hyperlink=bad src", false],
    ["ls $(printf src)", false],
    ["ls $HOME", false],
    ["ls *.ts", false],
    ["ls foo\\bar", false],
    ["ls 'src directory'", true],
    ['ls "src directory"', true],
    ["ls > /tmp/ls-output", false],
    ["FOO=bar ls", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("ls POSIXLY_CORRECT trailing operands require approval", async (t) => {
  const { api, cwd } = await setup(t);
  const project = join(cwd, "project");
  const outside = join(cwd, "outside");
  await mkdir(project);
  await mkdir(outside);
  await writeFile(join(project, "pattern"), "inside\n");
  await writeFile(join(outside, "needle.txt"), "outside-secret\n");
  const previousPosixlyCorrect = process.env.POSIXLY_CORRECT;
  t.after(() => {
    if (previousPosixlyCorrect === undefined) delete process.env.POSIXLY_CORRECT;
    else process.env.POSIXLY_CORRECT = previousPosixlyCorrect;
  });
  const h = api.handlers.get("tool_call")!;
  process.env.POSIXLY_CORRECT = "1";
  await assertCommandOutcome(h, project, "ls pattern --ignore ../outside", false);
  await assertCommandOutcome(h, project, "ls pattern -I ../outside", false);
  await assertCommandOutcome(h, project, "ls pattern ../outside", false);
  await assertCommandOutcome(h, project, "ls -la pattern", true);
  await assertCommandOutcome(h, project, "ls --ignore '*.tmp' pattern", true);
  await assertCommandOutcome(h, project, "ls pattern", true);
  delete process.env.POSIXLY_CORRECT;
  await assertCommandOutcome(h, project, "ls pattern --ignore ../outside", true);
});

test("ls outside, unresolved, secret, and symlink-escaping paths require approval", async (t) => {
  const { api, cwd } = await setup(t);
  const project = join(cwd, "project");
  const outside = join(cwd, "outside");
  await mkdir(project);
  await mkdir(outside);
  await writeFile(join(outside, "secret.txt"), "outside\n");
  await writeFile(join(project, ".env"), "SECRET=value\n");
  const h = api.handlers.get("tool_call")!;
  for (const command of ["ls ..", "ls ../outside", "ls ../outside/secret.txt", "ls /etc", "ls .env", "ls missing", "ls"]) {
    await assertCommandOutcome(h, project, command, false);
  }
  await rm(join(project, ".env"));
  await assertCommandOutcome(h, project, "ls", true);
  await assertCommandOutcome(h, project, "ls .", true);
  try {
    await symlink(outside, join(project, "escape"), process.platform === "win32" ? "junction" : "dir");
  } catch {
    t.skip("directory symlinks cannot be created here");
    return;
  }
  await assertCommandOutcome(h, project, "ls escape", false);
  await assertCommandOutcome(h, project, "ls", false);
});

test("pwd auto-allows only recognized operand-free forms", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["pwd", true],
    ["pwd -P", true],
    ["pwd -L", true],
    ["pwd -LP", true],
    ["pwd -X", false],
    ["pwd --physical", false],
    ["pwd /tmp", false],
    ["pwd $(printf -P)", false],
    ['pwd "unterminated', false],
    ["pwd > /tmp/pwd-output", false],
    ["FOO=bar pwd", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});
