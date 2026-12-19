import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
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
    on(name: string, handler: Handler) { handlers.set(name, handler); },
    registerCommand(name: string, options: { handler: CommandHandler }) {
      commands.set(name, options.handler);
    },
  };
}

async function setup(t: test.TestContext, config?: { allow?: string[]; deny?: string[] }) {
  const root = await mkdtemp(join(tmpdir(), "guard-ordinary-shell-"));
  const project = join(root, "project");
  const agentDir = join(root, "agent");
  await mkdir(join(project, ".pi"), { recursive: true });
  await mkdir(agentDir);
  if (config) await writeFile(join(project, ".pi", "guard.json"), JSON.stringify(config));
  const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
  t.after(async () => {
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
    await rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
  });
  const api = makeApi();
  guardExtension(api as never);
  await api.handlers.get("session_start")!({}, { cwd: project, ui: { notify() {} } });
  return { api, project, agentDir };
}

const bash = (command: string) => ({ toolName: "bash", input: { command } });

function approvalContext(choice: "allow" | "deny" = "deny") {
  const calls: string[] = [];
  return {
    calls,
    ctx: {
      ui: {
        async select(message: string) {
          calls.push(message);
          return choice === "allow" ? "Allow once" : "Deny";
        },
      },
    },
  };
}

test("refusals and completed calls create no guard audit log or audit event hook", async (t) => {
  const { api, project, agentDir } = await setup(t, { allow: ["echo allowed"], deny: ["echo forbidden"] });
  const h = api.handlers.get("tool_call")!;
  const approval = approvalContext();
  assert.deepEqual(
    await h(bash("echo forbidden"), { cwd: project, ...approval.ctx }),
    { block: true, reason: "Denied" },
  );
  assert.deepEqual(
    await h({ toolName: "read", input: { path: join(project, ".env") } }, { cwd: project }),
    { block: true, reason: "Denied" },
  );
  assert.equal(await h(bash("echo allowed"), { cwd: project }), undefined);
  assert.equal(api.handlers.has("tool_execution_end"), false);
  assert.deepEqual(await readdir(agentDir), []);
});

test("worktree writes and outside mkdir use ordinary deny, allow, then approval policy", async (t) => {
  const commands = ["git worktree add ../wt", "mkdir ../outside"];
  const unconfigured = await setup(t);
  const h = unconfigured.api.handlers.get("tool_call")!;
  for (const command of commands) {
    const approval = approvalContext();
    assert.deepEqual(
      await h(bash(command), { cwd: unconfigured.project, ...approval.ctx }),
      { block: true, reason: "Denied" },
      command,
    );
    assert.equal(approval.calls.length, 1, command + " requires one ordinary approval");
  }

  const allowed = await setup(t, { allow: ["git worktree *", "mkdir *"] });
  const allowedHandler = allowed.api.handlers.get("tool_call")!;
  for (const command of commands) {
    const approval = approvalContext();
    assert.equal(await allowedHandler(bash(command), { cwd: allowed.project, ...approval.ctx }), undefined, command);
    assert.equal(approval.calls.length, 0, command + " is allow-listed");
  }

  const denied = await setup(t, {
    allow: ["git worktree *", "mkdir *"],
    deny: ["git worktree add *", "mkdir ../outside"],
  });
  const deniedHandler = denied.api.handlers.get("tool_call")!;
  for (const command of commands) {
    const approval = approvalContext("allow");
    assert.deepEqual(
      await deniedHandler(bash(command), { cwd: denied.project, ...approval.ctx }),
      { block: true, reason: "Denied" },
      command,
    );
    assert.equal(approval.calls.length, 0, command + " is denied before approval");
  }
});
