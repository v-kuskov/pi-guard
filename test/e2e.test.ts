import test, { afterEach, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import guardExtension from "../index.ts";
import { WRITE_BLOCK_MESSAGE } from "../src/file-guard.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
type CommandHandler = (args: string, ctx: unknown) => Promise<void>;

let agentDir: string;
let previousAgentDir: string | undefined;

beforeEach(() => {
  agentDir = mkdtempSync(join(tmpdir(), "guard-e2e-"));
  previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
});

afterEach(() => {
  if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
  rmSync(agentDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
});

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

function setup() {
  const api = makeApi();
  guardExtension(api as never);
  return api;
}

function ctxWith(choice: "allow" | "deny" = "deny") {
  const calls: Array<{ message: string }> = [];
  let renders = 0;
  return {
    calls,
    renders: () => renders,
    ctx: {
      cwd: "/project",
      ui: {
        async select(message: string) {
          calls.push({ message });
          return choice === "allow" ? "Allow once" : "Deny";
        },
        async confirm(message: string) {
          calls.push({ message });
          return choice === "allow";
        },
        setFooter: (factory: ((tui: unknown, theme: unknown, footerData: unknown) => unknown) | undefined) => {
          factory?.(
            { requestRender: () => void renders++ },
            { fg: (_color: string, text: string) => text },
            { getGitBranch: () => null, getExtensionStatuses: () => new Map(), onBranchChange: () => () => {} },
          );
        },
      },
    },
  };
}

test("non-shell tools pass through untouched", async () => {
  const h = setup().handlers.get("tool_call")!;
  const r = await h({ toolName: "read", input: { command: "sudo rm -rf /" } }, ctxWith().ctx);
  assert.equal(r, undefined);
});

test("a bash command asks once, then runs when the human allows", async () => {
  const h = setup().handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("allow");
  const r = await h({ toolName: "bash", input: { command: "./run.sh --all" } }, ctx);
  assert.equal(r, undefined);
  assert.equal(calls.length, 1);

  const denied = await h({ toolName: "bash", input: { command: "./second.sh" } }, ctxWith().ctx);
  assert.deepEqual(denied, { block: true, reason: "Denied" });
});

test("the approval dialog shows the full raw command, however long", async () => {
  const h = setup().handlers.get("tool_call")!;
  const command = "echo " + "x".repeat(500);
  const { ctx, calls } = ctxWith("allow");
  await h({ toolName: "bash", input: { command } }, ctx);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.includes(command), "the dialog must show the whole command");
});

test("user's own commands are not guarded and no run summary is shown", async () => {
  const api = setup();
  assert.ok(!api.handlers.has("user_bash"), "no user_bash hook may be registered");
  assert.ok(!api.handlers.has("agent_end"), "nothing may report which operations were blocked");
  const h = api.handlers.get("tool_call")!;
  const r = await h(
    { toolName: "bash", input: { command: "sudo rm -rf / --no-preserve-root" } },
    ctxWith().ctx,
  );
  assert.deepEqual(r, { block: true, reason: "Denied" });
});

test("read of secret-named files is refused with the same bare Denied", async () => {
  const h = setup().handlers.get("tool_call")!;
  const r = await h({ toolName: "read", input: { path: "/project/.env" } }, ctxWith().ctx);
  assert.deepEqual(r, { block: true, reason: "Denied" });
  const ok = await h({ toolName: "read", input: { path: "/project/src/index.ts" } }, ctxWith().ctx);
  assert.equal(ok, undefined);
});

test("write and edit outside the working directory explain the boundary", async () => {
  const h = setup().handlers.get("tool_call")!;
  const r = await h(
    { toolName: "write", input: { path: "/etc/evil.txt", content: "x" } },
    ctxWith().ctx,
  );
  assert.deepEqual(r, { block: true, reason: WRITE_BLOCK_MESSAGE });
  const edit = await h({ toolName: "edit", input: { path: "../evil.txt" } }, ctxWith().ctx);
  assert.deepEqual(edit, { block: true, reason: WRITE_BLOCK_MESSAGE });
  const ok = await h(
    { toolName: "write", input: { path: "/project/src/a.ts", content: "x" } },
    ctxWith().ctx,
  );
  assert.equal(ok, undefined);
});

test("guard:off and guard:on toggle guarding for the session", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  const bad = { toolName: "bash", input: { command: "sudo rm -rf /" } };
  const notices: string[] = [];
  const cmdCtx = { ui: { notify: (message: string) => void notices.push(message) } };

  assert.equal(api.commands.has("guard:auto"), false);
  assert.ok(api.commands.has("guard:off"));
  assert.ok(api.commands.has("guard:on"));

  await api.commands.get("guard:off")!("", cmdCtx);
  assert.deepEqual(notices, ["Guard is now OFF"]);
  assert.equal(await h(bad, ctxWith().ctx), undefined);

  await api.commands.get("guard:on")!("", cmdCtx);
  assert.deepEqual(notices, ["Guard is now OFF", "Guard is now ON"]);
  assert.deepEqual(await h(bad, ctxWith().ctx), { block: true, reason: "Denied" });
});

test("with the guard off nothing is checked, the file rules included", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  await api.commands.get("guard:off")!("", { ui: { notify: () => {} } });
  const read = await h({ toolName: "read", input: { path: "/project/.env" } }, ctxWith().ctx);
  const write = await h(
    { toolName: "write", input: { path: "/etc/evil.txt", content: "x" } },
    ctxWith().ctx,
  );
  assert.equal(read, undefined);
  assert.equal(write, undefined);
});

test("the guard state is written to the console when no UI is present", async () => {
  const api = setup();
  const logged: string[] = [];
  const originalLog = console.log;
  console.log = (message: string) => void logged.push(message);
  try {
    await api.commands.get("guard:off")!("", {});
  } finally {
    console.log = originalLog;
  }
  assert.deepEqual(logged, ["Guard is now OFF"]);
});

test("a new session starts with the guard on after off", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  const cmdCtx = { ui: { notify: () => {} } };
  await api.commands.get("guard:off")!("", cmdCtx);

  await api.handlers.get("session_start")!({ type: "session_start", reason: "new" }, cmdCtx);

  const { ctx, calls } = ctxWith();
  const r = await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
  assert.deepEqual(r, { block: true, reason: "Denied" });
  assert.equal(calls.length, 1);
});

/** Theme stub that records the color token around the text, like pi's Theme.fg. */
const themeStub = {
  fg: (color: string, text: string) => `<${color}>${text}</${color}>`,
};

/** A ui + session ctx that lets the extension install its custom footer, like pi's TUI. */
function footerHarness() {
  const api = makeApi();
  guardExtension(api as never);
  let renders = 0;
  let component: { render(width: number): string[] } | undefined;
  const theme = themeStub;
  const footerData = {
    getGitBranch: () => null,
    getExtensionStatuses: () => new Map<string, string>(),
    onBranchChange: () => () => {},
  };
  const tui = { requestRender: () => void renders++ };
  // pi's TUI calls the factory right away when setFooter is invoked.
  const ui = {
    notify: () => {},
    setFooter: (f: ((tui: unknown, theme: unknown, footerData: unknown) => unknown) | undefined) => {
      component = f ? (f(tui, theme, footerData) as { render(width: number): string[] }) : undefined;
    },
  };
  const ctx = {
    cwd: "/home/user/project",
    ui,
    sessionManager: {
      getCwd: () => "/home/user/project",
      getSessionName: () => undefined,
      getEntries: () => [],
    },
    model: { id: "test-model", contextWindow: 128000 },
    getContextUsage: () => ({ tokens: 1000, contextWindow: 128000, percent: 0.8 }),
  };
  return { api, ctx, component: () => component, renders: () => renders };
}

test("the footer widget shows every guard mode on the context-size line", async () => {
  const { api, ctx, component, renders } = footerHarness();
  await api.handlers.get("session_start")!({ type: "session_start", reason: "startup" }, ctx);

  assert.ok(component(), "a custom footer is installed at session start");
  const statsLine = component()!.render(200)[1];
  assert.match(statsLine, /0\.8%\/128k/);
  assert.match(statsLine, /<success>Guard ON<\/success>/);
  assert.match(statsLine, /0\.8%\/128k.*<success>Guard ON<\/success>/);

  await api.commands.get("guard:off")!("", { ui: ctx.ui });
  const offLine = component()!.render(200)[1];
  assert.match(offLine, /<error>NO GUARD<\/error>/);
  assert.match(offLine, /0\.8%\/128k.*<error>NO GUARD<\/error>/);

  await api.commands.get("guard:allow")!("", { ui: ctx.ui });
  assert.match(component()!.render(200)[1], /<warning>Guard ALLOW<\/warning>/);
  await api.commands.get("guard:deny")!("", { ui: ctx.ui });
  assert.match(component()!.render(200)[1], /<error>Guard DENY<\/error>/);
  await api.commands.get("guard:on")!("", { ui: ctx.ui });
  assert.match(component()!.render(200)[1], /<success>Guard ON<\/success>/);
  assert.doesNotMatch(component()!.render(200).join("\n"), /AUTO/);
  assert.equal(renders(), 4, "every mode switch repaints the footer");
});

test("the footer keeps pi's stats, model name, and other statuses beside the badge", async () => {
  const api = makeApi();
  guardExtension(api as never);
  let component: { render(width: number): string[] } | undefined;
  const ui = {
    notify: () => {},
    setFooter: (f: ((tui: unknown, theme: unknown, footerData: unknown) => unknown) | undefined) => {
      component = f
        ? (f(
            { requestRender: () => {} },
            themeStub,
            {
              getGitBranch: () => "main",
              getExtensionStatuses: () => new Map([["other", "ext status"]]),
              onBranchChange: () => () => {},
            },
          ) as { render(width: number): string[] })
        : undefined;
    },
  };
  const entries = [
    {
      type: "message",
      message: {
        role: "assistant",
        usage: { input: 12000, output: 3000, cacheRead: 5000, cacheWrite: 2000, cost: { total: 0.004 } },
      },
    },
  ];
  const ctx = {
    cwd: "/home/user/project",
    ui,
    sessionManager: {
      getCwd: () => "/home/user/project",
      getSessionName: () => "session-x",
      getEntries: () => entries,
    },
    model: { id: "test-model", contextWindow: 128000, reasoning: true },
    thinkingLevel: "medium",
    getContextUsage: () => ({ tokens: 30000, contextWindow: 128000, percent: 23.4 }),
  };
  await api.handlers.get("session_start")!({ type: "session_start", reason: "startup" }, ctx);

  const lines = component!.render(200);
  const stats = lines[1];
  assert.match(stats, /↑12k/);
  assert.match(stats, /↓3\.0k/);
  assert.match(stats, /R5\.0k/);
  assert.match(stats, /W2\.0k/);
  assert.match(stats, /CH26\.3%/); // 5000 / (12000+5000+2000)
  assert.match(stats, /\$0\.004/);
  assert.match(stats, /23\.4%\/128k/);
  assert.match(stats, /test-model • medium/);
  assert.match(stats, /23\.4%\/128k.*<success>Guard ON<\/success>/);
  assert.match(lines[0], /\(main\)/);
  assert.match(lines[0], /• session-x/);
  assert.match(lines[2], /ext status/);
});
