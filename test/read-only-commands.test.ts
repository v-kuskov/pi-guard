import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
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
    await new Promise((resolve) => setTimeout(resolve, 25));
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

test("mutating, deferred Git, and search commands still require approval", async (t) => {
  const { api, cwd } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  for (const command of [
    "git add .",
    "git commit -m update",
    "git checkout main",
    "git reset --hard HEAD",
    "git clean -fd",
    "git update-index --refresh",
    "git branch --list",
    "git remote -v",
    "git rev-parse HEAD",
    "grep needle src/index.ts",
    "rg needle src",
    "find . -name '*.ts'",
    "fd needle",
  ]) {
    await assertCommandOutcome(h, cwd, command, false);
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
