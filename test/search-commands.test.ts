import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import guardExtension from "../index.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

function makeApi() {
  const handlers = new Map<string, Handler>();
  return {
    handlers,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
    registerCommand() {},
  };
}

async function setup(t: test.TestContext) {
  const root = await mkdtemp(join(tmpdir(), "guard-search-"));
  const cwd = join(root, "project");
  const agentDir = join(root, "agent");
  await mkdir(cwd);
  await mkdir(agentDir);
  const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
  t.after(async () => {
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
  });
  const api = makeApi();
  guardExtension(api as never);
  return { api, cwd, root };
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

test("search paths reject escaping symlinks and accept links that remain inside", async (t) => {
  const { api, cwd, root } = await setup(t);
  await mkdir(join(cwd, "src"));
  await mkdir(join(root, "outside"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\\n");
  await writeFile(join(root, "outside", "secret.txt"), "needle\\n");
  try {
    await symlink(join(cwd, "src"), join(cwd, "inside-link"), process.platform === "win32" ? "junction" : "dir");
    await symlink(join(root, "outside"), join(cwd, "outside-link"), process.platform === "win32" ? "junction" : "dir");
    await symlink(join(root, "outside", "secret.txt"), join(cwd, "file-link"));
  } catch {
    t.skip("symlinks cannot be created here");
    return;
  }
  const h = api.handlers.get("tool_call")!;
  await assertCommandOutcome(h, cwd, "grep needle inside-link/input.txt", true);
  await assertCommandOutcome(h, cwd, "grep needle outside-link/secret.txt", false);
  await assertCommandOutcome(h, cwd, "grep needle file-link", false);
});





test("fd auto-allows recognized scoped discovery and asks for execution or unsafe forms", async (t) => {
  const { api, cwd, root } = await setup(t);
  await mkdir(join(cwd, "src"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\n");
  await writeFile(join(cwd, ".env"), "SECRET=value\n");
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["fd needle src", true],
    ["fd -e txt needle src", true],
    ["fd --extension txt --type file needle src", true],
    ["fd -H -I -s needle src", true],
    ["fd --hidden --no-ignore --case-sensitive needle src", true],
    ["fd --max-depth 2 --exclude '*.tmp' needle src", true],
    ["fd", false],
    ["fd needle", false],
    ["fd needle .env", false],
    ["fd needle missing", false],
    ["fd needle '" + join(root, "outside") + "'", false],
    ["fd -x helper needle src", false],
    ["fd -X helper needle src", false],
    ["fd --exec helper needle src", false],
    ["fd --exec-batch helper needle src", false],
    ["fd -l needle src", false],
    ["fd --list-details needle src", false],
    ["fd -L needle src", false],
    ["fd --follow needle src", false],
    ["fd -C src needle", false],
    ["fd --base-directory src needle", false],
    ["fd --ignore-file ignore.txt needle src", false],
    ["fd --search-path src needle", false],
    ["fd --unknown needle src", false],
    ["fd needle src > output.txt", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("find auto-allows recognized read-only expressions and asks for actions or unsafe paths", async (t) => {
  const { api, cwd, root } = await setup(t);
  await mkdir(join(cwd, "src"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\n");
  await writeFile(join(cwd, ".env"), "SECRET=value\n");
  const outside = join(root, "outside.txt");
  await writeFile(outside, "needle\n");
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["find src -type f -print", true],
    ["find src -maxdepth 2 -name '*.txt'", true],
    ["find src -name input.txt -o -name other.txt", true],
    ["find src -type f ! -name '*.tmp' -print0", true],
    ["find src", true],
    ["find", false],
    ["find . -maxdepth 2 -name '*.txt'", false],
    ["find .env -type f", false],
    ["find missing -type f", false],
    ["find '" + join(root, "outside") + "' -type f", false],
    ["find src -delete", false],
    ["find src -exec helper {} ;", false],
    ["find src -ok helper {} ;", false],
    ["find src -execdir helper {} +", false],
    ["find src -fprint output.txt", false],
    ["find src -fprintf output.txt '%p'", false],
    ["find src -fls output.txt", false],
    ["find -L src -type f", false],
    ["find src -follow -type f", false],
    ["find src -files0-from list.txt", false],
    ["find src -newermm '" + outside + "' -type f", false],
    ["find src -newer '" + outside + "' -type f", false],
    ["find src -newermt '2020-01-01' -type f", true],
    ["find src -unknown", false],
    ["find src -D helper -print", false],
    ["find src -O3 -print", false],
    ["find src -type", false],
    ["find src -print > output.txt", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});

test("recursive searches accept a clean tree and default to the working directory", async (t) => {
  const { api, cwd } = await setup(t);
  await mkdir(join(cwd, "src"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\n");
  const h = api.handlers.get("tool_call")!;
  for (const command of [
    "grep -r needle src",
    "grep -r needle",
    "grep --recursive needle",
    "rg needle src",
    "rg needle",
    "rg --files",
    "find src -type f -print",
    "find . -maxdepth 2 -name '*.txt'",
    "find",
    "fd needle src",
    "fd needle",
    "fd",
  ]) {
    await assertCommandOutcome(h, cwd, command, true);
  }
});

test("recursive searches reject secret names and escaping links below the root", async (t) => {
  const { api, cwd, root } = await setup(t);
  await mkdir(join(cwd, "src"));
  await mkdir(join(root, "outside"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\n");
  await writeFile(join(cwd, "src", ".env"), "SECRET=value\n");
  await writeFile(join(root, "outside", "input.txt"), "needle\n");
  try {
    await symlink(join(root, "outside"), join(cwd, "src", "escape"), process.platform === "win32" ? "junction" : "dir");
  } catch {
    t.skip("symlinks cannot be created here");
    return;
  }
  const h = api.handlers.get("tool_call")!;
  for (const command of [
    "grep -r needle src",
    "grep -r needle",
    "rg needle src",
    "find src -type f",
    "fd needle src",
  ]) {
    await assertCommandOutcome(h, cwd, command, false);
  }
});

test("rg auto-allows recognized scoped searches and asks for execution or unsafe paths", async (t) => {
  const { api, cwd, root } = await setup(t);
  await mkdir(join(cwd, "src"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\n");
  await writeFile(join(cwd, ".env"), "SECRET=value\n");
  await writeFile(join(root, "outside.txt"), "needle\n");
  const previousConfig = process.env.RIPGREP_CONFIG_PATH;
  t.after(() => {
    if (previousConfig === undefined) delete process.env.RIPGREP_CONFIG_PATH;
    else process.env.RIPGREP_CONFIG_PATH = previousConfig;
  });
  delete process.env.RIPGREP_CONFIG_PATH;
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["rg needle src/input.txt", true],
    ["rg -n -i needle src/input.txt", true],
    ["rg -e needle src/input.txt", true],
    ["rg -E utf-8 needle src/input.txt", true],
    ["rg --line-number --fixed-strings needle src/input.txt", true],
    ["rg --files src", true],
    ["rg needle .env", false],
    ["rg needle missing.txt", false],
    ["rg needle '" + outsidePlaceholder + "'", false],
    ["rg needle", false],
    ["rg", false],
    ["rg -f patterns.txt src", false],
    ["rg --pre helper needle src", false],
    ["rg --hostname-bin helper needle src/input.txt", false],
    ["rg -L needle src", false],
    ["rg --follow needle src", false],
    ["rg --unknown needle src/input.txt", false],
    ["rg -E needle src/input.txt", false],
    ["rg -P needle src/input.txt", false],
    ["rg -z needle src/input.txt", false],
    ["rg -g needle src/input.txt", false],
    ["rg -d needle src/input.txt", false],
    ["rg -A needle src/input.txt", false],
    ["rg -O needle src/input.txt", false],
    ["rg -z needle src/input.txt", false],
    ["rg needle src/input.txt > output.txt", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command.replace(outsidePlaceholder, join(root, "outside.txt")), autoAllowed);
  }
  process.env.RIPGREP_CONFIG_PATH = join(root, "rg-config");
  await assertCommandOutcome(h, cwd, "rg needle src/input.txt", false);
  await assertCommandOutcome(h, cwd, "rg --no-config needle src/input.txt", true);
});
const outsidePlaceholder = "__OUTSIDE__";

test("grep configuration injection requires approval", async (t) => {
  const { api, cwd } = await setup(t);
  await writeFile(join(cwd, "input.txt"), "needle\n");
  const previousOptions = process.env.GREP_OPTIONS;
  t.after(() => {
    if (previousOptions === undefined) delete process.env.GREP_OPTIONS;
    else process.env.GREP_OPTIONS = previousOptions;
  });
  process.env.GREP_OPTIONS = "--recursive";
  await assertCommandOutcome(api.handlers.get("tool_call")!, cwd, "grep needle input.txt", false);
});

test("grep POSIXLY_CORRECT operand parsing requires approval for outside files", async (t) => {
  const { api, cwd, root } = await setup(t);
  await writeFile(join(cwd, "pattern"), "pattern inside\n");
  await writeFile(join(root, "outside.txt"), "pattern outside-secret\n");
  const previousPosixlyCorrect = process.env.POSIXLY_CORRECT;
  t.after(() => {
    if (previousPosixlyCorrect === undefined) delete process.env.POSIXLY_CORRECT;
    else process.env.POSIXLY_CORRECT = previousPosixlyCorrect;
  });
  const h = api.handlers.get("tool_call")!;
  for (const value of ["1", ""]) {
    process.env.POSIXLY_CORRECT = value;
    await assertCommandOutcome(h, cwd, "grep pattern -e ../outside.txt", false);
    await assertCommandOutcome(h, cwd, "grep pattern --regexp ../outside.txt", false);
    await assertCommandOutcome(h, cwd, "POSIXLY_CORRECT=1 grep pattern -e ../outside.txt", false);
    await assertCommandOutcome(h, cwd, "grep -e pattern pattern", true);
    await assertCommandOutcome(h, cwd, "grep -n -e pattern pattern", true);
    await assertCommandOutcome(h, cwd, "grep pattern pattern", true);
    await assertCommandOutcome(h, cwd, "grep -e pattern -- pattern", false);
  }
  // Without POSIXLY_CORRECT, GNU grep permutes -e and consumes ../outside.txt
  // as its value; pattern is the only file operand.
  delete process.env.POSIXLY_CORRECT;
  await assertCommandOutcome(h, cwd, "grep pattern -e ../outside.txt", true);
});

test("grep auto-allows recognized scoped file searches and asks for unsafe forms", async (t) => {
  const { api, cwd, root } = await setup(t);
  await mkdir(join(cwd, "src"));
  await writeFile(join(cwd, "src", "input.txt"), "needle\n");
  await writeFile(join(cwd, ".env"), "SECRET=value\n");
  const outside = join(root, "outside.txt");
  await writeFile(outside, "needle\n");
  const h = api.handlers.get("tool_call")!;
  const cases = [
    ["grep needle src/input.txt", true],
    ["grep -n -i needle src/input.txt", true],
    ["grep -e needle src/input.txt", true],
    ["grep --line-number --fixed-strings needle src/input.txt", true],
    ["grep needle .env", false],
    ["grep needle missing.txt", false],
    ["grep needle '" + outside + "'", false],
    ["grep needle", false],
    ["grep -f patterns.txt needle src/input.txt", false],
    ["grep -R needle src", false],
    ["grep --unknown needle src/input.txt", false],
    ["grep -V needle src/input.txt", false],
    ["grep -s needle src/input.txt", true],
    ["grep -d read needle src/input.txt", true],
    ["grep -d needle src/input.txt", false],
    ["grep needle src/input.txt > output.txt", false],
  ] as const;
  for (const [command, autoAllowed] of cases) {
    await assertCommandOutcome(h, cwd, command, autoAllowed);
  }
});
