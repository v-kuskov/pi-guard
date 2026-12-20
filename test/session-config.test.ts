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
  const root = await mkdtemp(join(tmpdir(), "guard-ticket-3-"));
  const project = join(root, "project");
  const agentDir = join(root, "agent");
  await mkdir(project, { recursive: true });
  await mkdir(agentDir, { recursive: true });
  const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
  t.after(async () => {
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
  });
  const api = makeApi();
  guardExtension(api as never);
  return { api, project, agentDir };
}

async function startSession(api: ReturnType<typeof makeApi>, project: string) {
  await api.handlers.get("session_start")!({}, {
    cwd: project,
    sessionManager: { getCwd: () => project },
    ui: { notify() {} },
  });
}

async function writeProjectConfig(project: string, source: string) {
  const dir = join(project, ".pi");
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, "guard.json"), source);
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

test("session start loads project allow rules for every raw split command", async (t) => {
  const { api, project } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({ allow: ["npm test", "echo *"] }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext();

  const result = await h(bash("npm test && echo ready"), { cwd: project, ...ctx });

  assert.equal(result, undefined);
  assert.equal(calls.length, 0);
});

test("project and user rules combine, and every deny beats every allow for the whole call", async (t) => {
  const { api, project, agentDir } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({ allow: ["npm *", "echo *"], deny: ["echo secret"] }));
  await writeFile(join(agentDir, "guard.json"), JSON.stringify({ allow: ["echo secret", "git status *"], deny: ["npm test"] }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;

  assert.equal(await h(bash("git status --short"), { cwd: project }), undefined);
  for (const command of ["echo harmless && echo secret", "npm test"]) {
    const { ctx, calls } = approvalContext();
    assert.deepEqual(await h(bash(command), { cwd: project, ...ctx }), { block: true, reason: "Denied" });
    assert.equal(calls.length, 0, "a configured denial never reaches the approval UI");
  }
});

test("an allow applies only to its matching raw command and can permit dynamic or unsupported syntax", async (t) => {
  const { api, project } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({ allow: ["echo safe", "eval *", "rm *"] }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  const allowed = approvalContext();
  assert.equal(await h(bash("echo safe"), { cwd: project, ...allowed.ctx }), undefined);
  assert.equal(allowed.calls.length, 0);
  assert.equal(await h(bash("eval 'dynamic()'"), { cwd: project }), undefined);
  assert.equal(await h(bash("rm -rf build"), { cwd: project }), undefined);

  const asked = approvalContext();
  assert.equal(await h(bash("echo safe && echo other"), { cwd: project, ...asked.ctx }), undefined);
  assert.equal(asked.calls.length, 1);
  assert.ok(asked.calls[0].message.includes("echo other [approval required]"));
  assert.doesNotMatch(asked.calls[0].message, /echo safe|allow-listed/);
});

test("whole-command wildcards are case-sensitive, literal, and trailing space-star includes the bare command", async (t) => {
  const { api, project } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({
    allow: ["git status *", "git * status *", "echo file-?", String.raw`tool C:\tmp\*`, "literal [x] *"],
  }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  for (const command of ["git status", "git status --short", "git -c color.ui=false status", "echo file-a", String.raw`tool C:\tmp\file`, "literal [x] value"]) {
    assert.equal(await h(bash(command), { cwd: project }), undefined, command);
  }
  for (const command of ["Git status", "echo file-12", "echo file-", String.raw`tool C:\tmpX\file`, "prefix git status"]) {
    const asked = approvalContext("deny");
    assert.deepEqual(await h(bash(command), { cwd: project, ...asked.ctx }), { block: true, reason: "Denied" }, command);
    assert.equal(asked.calls.length, 1, command);
  }
});

test("missing and empty configuration are valid, while a root-level guard.json is ignored", async (t) => {
  const { api, project } = await setup(t);
  await writeFile(join(project, "guard.json"), JSON.stringify({ deny: ["*"] }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  const asked = approvalContext();
  assert.equal(await h(bash("echo ordinary"), { cwd: project, ...asked.ctx }), undefined);
  assert.equal(asked.calls.length, 1);

  await writeProjectConfig(project, "{}");
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  const empty = approvalContext();
  assert.equal(await h(bash("echo ordinary"), { cwd: project, ...empty.ctx }), undefined);
  assert.equal(empty.calls.length, 1);
});

test("configured mode initializes each session and project mode overrides user mode", async (t) => {
  const { api, project, agentDir } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({ mode: "deny" }));
  await writeFile(join(agentDir, "guard.json"), JSON.stringify({ mode: "allow" }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  const denied = approvalContext("allow");
  assert.deepEqual(await h(bash("echo ordinary"), { cwd: project, ...denied.ctx }), { block: true, reason: "Denied" });
  assert.equal(denied.calls.length, 0);

  await api.commands.get("guard:allow")!("", { cwd: project, ui: { notify() {} } });
  assert.equal(await h(bash("echo ordinary"), { cwd: project }), undefined);
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  assert.equal(await h(bash("echo still allowed"), { cwd: project }), undefined, "reload preserves the selected mode");

  await startSession(api, project);
  const restarted = approvalContext("allow");
  assert.deepEqual(await h(bash("echo ordinary"), { cwd: project, ...restarted.ctx }), { block: true, reason: "Denied" });
  assert.equal(restarted.calls.length, 0, "a new session reapplies the configured mode");
});

test("user mode applies without a project override and omitted mode defaults to on", async (t) => {
  const { api, project, agentDir } = await setup(t);
  await writeFile(join(agentDir, "guard.json"), JSON.stringify({ mode: "off" }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  assert.equal(await h({ toolName: "read", input: { path: join(project, ".env") } }, { cwd: project }), undefined);

  await writeFile(join(agentDir, "guard.json"), "{}");
  await startSession(api, project);
  const asked = approvalContext();
  assert.equal(await h(bash("echo ordinary"), { cwd: project, ...asked.ctx }), undefined);
  assert.equal(asked.calls.length, 1);
});

test("unknown fields, wrong types, empty patterns, invalid modes, and malformed JSON block all bash", async (t) => {
  const invalidSources = [
    JSON.stringify({ allow: ["echo ok"], unknown: true }),
    JSON.stringify({ allow: "echo ok" }),
    JSON.stringify({ deny: [42] }),
    JSON.stringify({ allow: [""] }),
    JSON.stringify({ mode: "auto" }),
    JSON.stringify({ mode: true }),
    JSON.stringify([]),
    "{not json",
  ];
  for (const source of invalidSources) {
    const { api, project } = await setup(t);
    await writeProjectConfig(project, source);
    await startSession(api, project);
    const h = api.handlers.get("tool_call")!;
    const { ctx, calls } = approvalContext();
    assert.deepEqual(await h(bash("echo ok"), { cwd: project, ...ctx }), { block: true, reason: "Denied" }, source);
    assert.deepEqual(await h(bash("   "), { cwd: project, ...ctx }), { block: true, reason: "Denied" }, source);
    assert.equal(calls.length, 0, source);
  }
});

test("an unreadable existing user configuration blocks bash and a valid project file cannot override it", async (t) => {
  const { api, project, agentDir } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({ allow: ["*"] }));
  await mkdir(join(agentDir, "guard.json"), { recursive: true });
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext();
  assert.deepEqual(await h(bash("echo ok"), { cwd: project, ...ctx }), { block: true, reason: "Denied" });
  assert.equal(calls.length, 0);
});

test("configuration is a session snapshot and explicit reload applies fixes or edits", async (t) => {
  const { api, project } = await setup(t);
  await writeProjectConfig(project, JSON.stringify({ allow: ["echo before"] }));
  await startSession(api, project);
  const h = api.handlers.get("tool_call")!;
  assert.equal(await h(bash("echo before"), { cwd: project }), undefined);

  await writeProjectConfig(project, JSON.stringify({ allow: ["echo after"] }));
  const stale = approvalContext("deny");
  assert.deepEqual(await h(bash("echo after"), { cwd: project, ...stale.ctx }), { block: true, reason: "Denied" });
  assert.equal(stale.calls.length, 1, "editing a file does not reload it per bash call");

  const notices: string[] = [];
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify: (message: string) => notices.push(message) } });
  assert.equal(await h(bash("echo after"), { cwd: project }), undefined);
  assert.deepEqual(notices, ["Guard configuration reloaded"]);

  await writeProjectConfig(project, "{broken");
  assert.equal(await h(bash("echo after"), { cwd: project }), undefined, "an on-disk edit does not change the loaded snapshot");
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  const invalid = approvalContext();
  assert.deepEqual(await h(bash("echo after"), { cwd: project, ...invalid.ctx }), { block: true, reason: "Denied" });
  assert.equal(invalid.calls.length, 0);

  await writeProjectConfig(project, JSON.stringify({ allow: ["echo after"] }));
  assert.deepEqual(await h(bash("echo after"), { cwd: project }), { block: true, reason: "Denied" }, "a fix alone does not clear invalid state");
  await api.commands.get("guard:reload")!("", { cwd: project, ui: { notify() {} } });
  assert.equal(await h(bash("echo after"), { cwd: project }), undefined);
});
