import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import guardExtension from "../index.ts";
import { WRITE_BLOCK_MESSAGE, writeRefusal } from "../src/file-guard.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

function makeApi() {
  const handlers = new Map<string, Handler>();
  return {
    handlers,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
    commands: new Map<string, (args: string, ctx: unknown) => Promise<void>>(),
    registerCommand(name: string, options: { handler: (args: string, ctx: unknown) => Promise<void> }) {
      this.commands.set(name, options.handler);
    },
  };
}

async function setup(t: test.TestContext) {
  const root = await mkdtemp(join(tmpdir(), "guard-ticket-7-"));
  const project = join(root, "project");
  const agentDir = join(root, "agent");
  const outsideRoot = await mkdtemp(join(homedir(), ".pi-guard-ticket-7-"));
  const outside = join(outsideRoot, "outside");
  await mkdir(project, { recursive: true });
  await mkdir(agentDir, { recursive: true });
  await mkdir(outside, { recursive: true });
  const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
  t.after(async () => {
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
    await rm(outsideRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
  });
  const api = makeApi();
  guardExtension(api as never);
  await api.handlers.get("session_start")!({}, { cwd: project, ui: { notify() {} } });
  return { api, root, project, agentDir, outside };
}

const fileCall = (toolName: "write" | "edit", path: string) => ({
  toolCallId: path,
  toolName,
  input: { path, content: "{}", oldText: "old", newText: "new" },
});

test("project and user guard configuration writes are bare Denied", async (t) => {
  const { api, project, agentDir } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  for (const path of [join(project, ".pi", "guard.json"), join(agentDir, "guard.json")]) {
    for (const toolName of ["write", "edit"] as const) {
      assert.deepEqual(await h(fileCall(toolName, path), { cwd: project }), { block: true, reason: "Denied" }, path);
    }
  }
});

test("TEMP-form aliases cannot bypass guard configuration write/edit protection", async (t) => {
  const { api, root, project } = await setup(t);
  const previousTemp = process.env.TEMP;
  process.env.TEMP = root;
  t.after(() => {
    if (previousTemp === undefined) delete process.env.TEMP;
    else process.env.TEMP = previousTemp;
  });
  const h = api.handlers.get("tool_call")!;
  const sep = process.platform === "win32" ? "\\" : "/";
  const aliases = [
    `%TEMP%${sep}project${sep}.pi${sep}guard.json`,
    `%TEMP%${sep}agent${sep}guard.json`,
  ];
  for (const path of aliases) {
    for (const toolName of ["write", "edit"] as const) {
      assert.deepEqual(await h(fileCall(toolName, path), { cwd: project }), { block: true, reason: "Denied" }, path);
    }
  }
  const ordinary = `%TEMP%${sep}project${sep}ordinary.json`;
  assert.equal(await h(fileCall("write", ordinary), { cwd: project }), undefined);
});

test("temp symlink escapes and config symlink aliases are refused", async (t) => {
  const { project, agentDir, outside } = await setup(t);
  const tempLink = join(tmpdir(), "guard-ticket-7-" + Math.random().toString(16).slice(2));
  const projectConfigLink = join(project, "config-link.json");
  const userConfigLink = join(project, "user-config-link.json");
  t.after(() => rm(tempLink, { recursive: true, force: true }));
  try {
    await symlink(outside, tempLink, process.platform === "win32" ? "junction" : "dir");
    await mkdir(join(project, ".pi"), { recursive: true });
    await writeFile(join(project, ".pi", "guard.json"), "{}");
    await writeFile(join(agentDir, "guard.json"), "{}");
    await symlink(join(project, ".pi", "guard.json"), projectConfigLink);
    await symlink(join(agentDir, "guard.json"), userConfigLink);
  } catch {
    t.skip("symlinks cannot be created here");
    return;
  }
  assert.equal(await writeRefusal(join(tempLink, "escape.txt"), project), "outside-write");
  assert.equal(await writeRefusal(projectConfigLink, project), "guard-configuration");
  assert.equal(await writeRefusal(userConfigLink, project), "guard-configuration");
});

test("TEMP-form symlink escapes receive the same refusal as absolute paths", async (t) => {
  const { api, root, project, outside } = await setup(t);
  const previousTemp = process.env.TEMP;
  process.env.TEMP = root;
  t.after(() => {
    if (previousTemp === undefined) delete process.env.TEMP;
    else process.env.TEMP = previousTemp;
  });
  const escape = join(root, "escape");
  try {
    await symlink(outside, escape, process.platform === "win32" ? "junction" : "dir");
  } catch {
    t.skip("directory symlinks cannot be created here");
    return;
  }
  const h = api.handlers.get("tool_call")!;
  const sep = process.platform === "win32" ? "\\" : "/";
  const alias = `%TEMP%${sep}escape${sep}owned.txt`;
  const absolute = join(escape, "owned.txt");
  const expected = { block: true, reason: WRITE_BLOCK_MESSAGE };
  assert.deepEqual(await h(fileCall("write", absolute), { cwd: project }), expected);
  assert.deepEqual(await h(fileCall("write", alias), { cwd: project }), expected);
  assert.deepEqual(await h(fileCall("edit", alias), { cwd: project }), expected);
  assert.equal(await h(fileCall("write", `%TEMP%${sep}ordinary.txt`), { cwd: project }), undefined);
});

test("allow patterns cannot permit bash redirection to guard configuration", async (t) => {
  const { api, project, agentDir } = await setup(t);
  await mkdir(join(project, ".pi"), { recursive: true });
  await writeFile(join(project, ".pi", "guard.json"), JSON.stringify({ allow: ["*"] }));
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  const h = api.handlers.get("tool_call")!;
  let approvals = 0;
  const ctx = { cwd: project, ui: { select: async () => { approvals++; return "Allow once"; } } };
  const projectConfig = join(project, ".pi", "guard.json");
  const userConfig = join(agentDir, "guard.json");
  const source = join(project, "source.json");
  const commands = [
    "echo x > .pi/guard.json",
    "echo x>.pi/guard.json",
    "echo ok; > .pi/guard.json",
    "echo ok && > .pi/guard.json",
    "true || > .pi/guard.json",
    "echo ok & > .pi/guard.json",
    "echo ok\n> .pi/guard.json",
    "echo ok\r\n2>> \".pi/guard.json\"",
    "cat <<EOF\n> heredoc-body\nEOF\n> .pi/guard.json",
    "echo ok; > \".pi/guard.json\"",
    "(echo nested; > .pi/guard.json)",
    "echo $(> .pi/guard.json)",
    "if true; then > .pi/guard.json; fi",
    "echo {} > " + JSON.stringify(projectConfig),
    "echo {} >> " + JSON.stringify(userConfig),
    "tee " + JSON.stringify(projectConfig),
    "cp " + JSON.stringify(source) + " " + JSON.stringify(userConfig),
    "mv " + JSON.stringify(source) + " " + JSON.stringify(projectConfig),
    "rm " + JSON.stringify(userConfig),
    "rm -rf .pi",
    "cp guard.json .pi",
    "cp -t .pi /tmp/guard-source.json",
    "cp -t.pi /tmp/guard-source.json",
    "cp --target-directory .pi /tmp/guard-source.json",
    "cp --target-directory=.pi /tmp/guard-source.json",
    "mv .pi/guard.json /tmp/guard-backup.json",
    "move .pi/guard.json /tmp/guard-backup.json",
    "cp $source .pi/guard.json",
    "cp source.json > /tmp/cp.log .pi/guard.json",
    "cp source.json < /tmp/input .pi/guard.json",
    "mv .pi/guard.json $destination",
    "rm $forced .pi/guard.json",
    "tee $forced .pi/guard.json",
    "echo ok 2> .pi/guard.json",
    "echo ok &> .pi/guard.json",
    "echo ok &>> .pi/guard.json",
    "echo ok >| .pi/guard.json",
    "echo ok <> .pi/guard.json",
    "echo ok {fd}> .pi/guard.json",
    "echo ok >& .pi/guard.json",
    "echo ok &2> .pi/guard.json",
  ];
  if (process.platform === "win32") {
    commands.push(
      "echo x > " + projectConfig,
      'echo x > "' + projectConfig + '"',
      "echo x > .pi\\guard.json",
      'echo x > ".pi\\guard.json"',
      "rm " + userConfig,
      'rm "' + userConfig + '"',
      "cp " + source + " " + projectConfig,
      'cp "' + source + '" "' + projectConfig + '"',
    );
  }
  for (const command of commands) {
    const result = await h({ toolName: "bash", input: { command } }, ctx);
    assert.deepEqual(result, { block: true, reason: "Denied" }, command);
  }
  assert.equal(await h({ toolName: "bash", input: { command: "cat " + JSON.stringify(projectConfig) } }, ctx), undefined);
  assert.equal(await h({ toolName: "bash", input: { command: "echo {} > " + JSON.stringify(join(project, "ordinary.json")) } }, ctx), undefined);
  assert.equal(await h({ toolName: "bash", input: { command: "cp .pi/guard.json > /tmp/cp.log /tmp/backup.json" } }, ctx), undefined);
  assert.equal(await h({ toolName: "bash", input: { command: 'echo "unterminated; cp .pi/guard.json /tmp/backup.json > /tmp/cp.log' } }, ctx), undefined);
  assert.equal(
    await h({ toolName: "bash", input: { command: "cat <<.pi/guard.json\nbody\n.pi/guard.json" } }, ctx),
    undefined,
    "a heredoc delimiter is input, not a write target",
  );
  assert.equal(approvals, 0);
});

test("copying from guard configuration is allowed while copy and move modifications are denied", async (t) => {
  const { api, project } = await setup(t);
  await mkdir(join(project, ".pi"), { recursive: true });
  await writeFile(join(project, ".pi", "guard.json"), JSON.stringify({ allow: ["cp *", "copy *"] }));
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  const h = api.handlers.get("tool_call")!;
  let approvals = 0;
  const ctx = { cwd: project, ui: { select: async () => { approvals++; return "Allow once"; } } };
  const allowed = [
    "cp .pi/guard.json /tmp/guard-backup.json",
    "cp .pi/guard.json ordinary-backup.json",
    "cp -t /tmp .pi/guard.json",
    "cp --target-directory=/tmp .pi/guard.json",
    "copy .pi/guard.json /tmp/guard-backup.json",
    "cp source.json .",
    "cp source.json /tmp",
    "cp .pi/guard.json /tmp/guard-backup.json > /tmp/cp.log",
    "cp .pi/guard.json /tmp/guard-backup.json 2>&1",
    "cp .pi/guard.json $destination",
    "cp -t $destination .pi/guard.json",
    "cp -t $(printf /tmp) .pi/guard.json",
    "cp source.json .pi/guard.json $extra",
    "cp source.json ..",
  ];
  for (const command of allowed) {
    assert.equal(await h({ toolName: "bash", input: { command } }, ctx), undefined, command);
  }
  assert.equal(approvals, 0);
  assert.equal(
    await h({ toolName: "bash", input: { command: "cat < .pi/guard.json" } }, ctx),
    undefined,
    "input-only config redirection is not a modification",
  );
  assert.equal(approvals, 1, "the ordinary read still follows configured policy");

  const denied = [
    "cp source.json .pi/guard.json",
    "cp source.json .pi/guard.json > /tmp/cp.log",
    "cp source.json .pi/guard.json 2>&1",
    "cp source.json .pi",
    "cp -t .pi source.json",
    "cp --target-directory=.pi source.json",
    "cp -S .bak source.json .pi/guard.json",
    "cp --suffix .bak source.json .pi/guard.json",
    "copy source.json .pi/guard.json",
    "mv .pi/guard.json /tmp/guard-backup.json",
    "mv .pi /tmp/guard-backup",
    "mv source.json .pi/guard.json",
    "mv source.json .pi",
    "mv -t .pi source.json",
    "mv -t /tmp .pi/guard.json",
    "mv -T .pi/guard.json /tmp/guard-backup.json",
    "move .pi/guard.json /tmp/guard-backup.json",
    "move source.json .pi/guard.json",
    "cp source.json .pi/guard.json >& /tmp/cp.log",
    "cp source.json .pi/guard.json >| /tmp/cp.log",
    "mv .pi/guard.json $destination",
    "mv -t /tmp $source .pi/guard.json",
    "mv -t /tmp .pi/guard.json $source",
    "mv -t $(printf /tmp) .pi/guard.json",
  ];
  for (const command of denied) {
    assert.deepEqual(
      await h({ toolName: "bash", input: { command } }, ctx),
      { block: true, reason: "Denied" },
      command,
    );
  }
  assert.equal(approvals, 1, "denials never reach approval");
});

test("malformed shell input cannot bypass recognized static config writes", async (t) => {
  const { api, project } = await setup(t);
  await mkdir(join(project, ".pi"), { recursive: true });
  await writeFile(join(project, ".pi", "guard.json"), JSON.stringify({ allow: ["*"] }));
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  const h = api.handlers.get("tool_call")!;
  let approvals = 0;
  const ctx = { cwd: project, ui: { select: async () => { approvals++; return "Allow once"; } } };
  const commands = [
    'echo "unterminated; cp source.json .pi/guard.json',
    'echo "unterminated; mv source.json .pi/guard.json',
    'echo "unterminated; cp -t .pi source.json',
    'echo "unterminated; cp source.json .pi/guard.json > /tmp/cp.log',
    'echo "unterminated; cp source.json .pi/guard.json 2>&1',
    'echo "unterminated; rm .pi/guard.json',
    'echo "unterminated; tee .pi/guard.json',
    'echo "unterminated; echo x > .pi/guard.json',
    'echo "unterminated; >& .pi/guard.json',
    'echo "unterminated; >| .pi/guard.json',
    'echo "unterminated; &2> .pi/guard.json',
    'echo "unterminated; cp source.json .pi/guard.json >& /tmp/cp.log',
    'echo "unterminated; cp source.json .pi/guard.json >| /tmp/cp.log',
  ];
  for (const command of commands) {
    assert.deepEqual(
      await h({ toolName: "bash", input: { command } }, ctx),
      { block: true, reason: "Denied" },
      command,
    );
  }
  assert.equal(approvals, 0);
  assert.equal(
    await h({ toolName: "bash", input: { command: "echo ok 2>&1" } }, ctx),
    undefined,
    "descriptor duplication is not a config file write",
  );
  assert.equal(
    await h({ toolName: "bash", input: { command: "echo ok 2>& .pi/guard.json" } }, ctx),
    undefined,
    "a numbered non-fd target is an ambiguous redirect, not a file write",
  );
  assert.equal(
    await h({ toolName: "bash", input: { command: 'echo "unterminated; 2>&1' } }, ctx),
    undefined,
    "descriptor duplication is not a config file write",
  );
  assert.equal(
    await h({ toolName: "bash", input: { command: 'echo "unterminated; 2>& .pi/guard.json' } }, ctx),
    undefined,
    "a numbered non-fd target is an ambiguous redirect, not a file write",
  );
  assert.equal(approvals, 0);
});

test("outside write and edit refusals explain cwd and temp boundaries", async (t) => {
  const { api, project, outside } = await setup(t);
  const h = api.handlers.get("tool_call")!;
  for (const toolName of ["write", "edit"] as const) {
    const result = await h(fileCall(toolName, join(outside, "notes.txt")), { cwd: project });
    assert.deepEqual(result, { block: true, reason: WRITE_BLOCK_MESSAGE });
    assert.match((result as { reason: string }).reason, /working directory/);
    assert.match((result as { reason: string }).reason, /temp/);
  }
});
