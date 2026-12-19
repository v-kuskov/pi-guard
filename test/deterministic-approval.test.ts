import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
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
  const auditDir = await mkdtemp(join(tmpdir(), "guard-ticket-2-"));
  const previousAuditDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = auditDir;
  t.after(async () => {
    if (previousAuditDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAuditDir;
    await new Promise((resolve) => setTimeout(resolve, 25));
    await rm(auditDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
  });
  const api = makeApi();
  guardExtension(api as never);
  return api;
}

function approvalContext(choice: "allow" | "deny" | "cancel" = "allow") {
  const calls: Array<{ message: string; options: string[]; opts?: { timeout?: number } }> = [];
  return {
    calls,
    ctx: {
      cwd: "/project",
      modelRegistry: {
        findOfType() {
          throw new Error("the deterministic guard must not look up a classifier");
        },
        async classify() {
          throw new Error("the deterministic guard must not invoke a classifier");
        },
      },
      ui: {
        async select(message: string, options: string[], opts?: { timeout?: number }) {
          calls.push({ message, options, opts });
          return choice === "allow" ? "Allow once" : choice === "deny" ? "Deny" : undefined;
        },
      },
    },
  };
}

const bash = (command: string) => ({ toolName: "bash", input: { command } });

test("bash approval shows each trimmed raw command in order without splitting quoted separators", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext();
  const command = "  FOO=one printf '%s' 'a && b; c | d'  &&\n BAR=two echo \"x || y\" ; printf z | cat & echo done || echo fallback ";

  const result = await h(bash(command), ctx);

  assert.equal(result, undefined);
  assert.equal(calls.length, 1);
  const lines = calls[0].message.split("\n");
  assert.deepEqual(lines.slice(-6), [
    "FOO=one printf '%s' 'a && b; c | d' [approval required]",
    "BAR=two echo \"x || y\" [approval required]",
    "printf z [approval required]",
    "cat [approval required]",
    "echo done [approval required]",
    "echo fallback [approval required]",
  ]);
});

test("approval choices are Allow once and Deny with no automatic timeout", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext();
  await h(bash("npm test"), ctx);
  assert.deepEqual(calls[0].options, ["Allow once", "Deny"]);
  assert.equal(calls[0].opts, undefined);
  assert.equal("timeout" in (calls[0].opts ?? {}), false);
});

test("confirmation fallback receives raw commands and no automatic timeout", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const calls: Array<{ title: string; message: string; opts?: { timeout?: number } }> = [];
  const result = await h(
    bash("echo one && echo two"),
    {
      cwd: "/project",
      ui: {
        async confirm(title: string, message: string, opts?: { timeout?: number }) {
          calls.push({ title, message, opts });
          return true;
        },
      },
    },
  );
  assert.equal(result, undefined);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.includes("echo one [approval required]\necho two [approval required]"));
  assert.equal(calls[0].opts, undefined);
});

test("Deny and cancellation block the whole bash call with bare Denied", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  for (const choice of ["deny", "cancel"] as const) {
    const { ctx, calls } = approvalContext(choice);
    const result = await h(bash("echo one && echo two"), ctx);
    assert.deepEqual(result, { block: true, reason: "Denied" });
    assert.equal(calls.length, 1, "one decision controls the entire compound call");
  }
});

test("approval fails closed when UI is missing or throws", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  assert.deepEqual(await h(bash("npm test"), { cwd: "/project" }), { block: true, reason: "Denied" });
  assert.deepEqual(
    await h(bash("npm test"), { cwd: "/project", ui: { select: async () => { throw new Error("UI closed"); } } }),
    { block: true, reason: "Denied" },
  );
});

test("only on and off modes exist and the footer exposes only those states", async (t) => {
  const api = await setup(t);
  assert.equal(api.commands.has("guard:auto"), false);
  assert.equal(api.commands.has("guard:on"), true);
  assert.equal(api.commands.has("guard:off"), true);

  let component: { render(width: number): string[] } | undefined;
  let renders = 0;
  const ui = {
    notify() {},
    setFooter(factory: ((tui: unknown, theme: unknown, data: unknown) => unknown) | undefined) {
      component = factory?.(
        { requestRender: () => void renders++ },
        { fg: (color: string, text: string) => `<${color}>${text}</${color}>` },
        { getGitBranch: () => null, getExtensionStatuses: () => new Map(), onBranchChange: () => () => {} },
      ) as { render(width: number): string[] } | undefined;
    },
  };
  await api.handlers.get("session_start")!({}, {
    ui,
    sessionManager: { getCwd: () => "/project", getSessionName: () => undefined, getEntries: () => [] },
    model: { id: "test", contextWindow: 1000 },
    getContextUsage: () => ({ tokens: 1, contextWindow: 1000, percent: 1 }),
  });
  assert.match(component!.render(200)[1], /<success>Guard ON<\/success>/);
  await api.commands.get("guard:off")!("", { ui });
  assert.match(component!.render(200)[1], /<error>NO GUARD<\/error>/);
  await api.commands.get("guard:on")!("", { ui });
  assert.match(component!.render(200)[1], /<success>Guard ON<\/success>/);
  assert.doesNotMatch(component!.render(200).join("\n"), /AUTO|warning/);
  assert.equal(renders, 2);
});

test("off bypasses bash and file checks and a new session starts on", async (t) => {
  const api = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const commandContext = { ui: { notify() {} } };
  await api.commands.get("guard:off")!("", commandContext);
  assert.equal(await h(bash("npm test"), { cwd: "/project" }), undefined);
  assert.equal(await h({ toolName: "read", input: { path: "/project/.env" } }, { cwd: "/project" }), undefined);

  await api.handlers.get("session_start")!({}, { ui: { notify() {} } });
  assert.deepEqual(await h(bash("npm test"), { cwd: "/project" }), { block: true, reason: "Denied" });
});

test("non-bash tools and non-bash shells pass through without approval", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  for (const event of [
    { toolName: "glob", input: { pattern: "**/*" } },
    { toolName: "powershell", input: { command: "Remove-Item /" } },
    { toolName: "shell", input: { command: "rm -rf /" } },
  ]) {
    assert.equal(await h(event, { cwd: "/project" }), undefined);
  }
});

test("Allow once leaves the original bash input unchanged", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx } = approvalContext();
  const input = Object.freeze({ command: "  echo one &&\n echo two  " });
  const event = Object.freeze({ toolName: "bash", input });
  assert.equal(await h(event, ctx), undefined);
  assert.deepEqual(event, { toolName: "bash", input: { command: "  echo one &&\n echo two  " } });
});
