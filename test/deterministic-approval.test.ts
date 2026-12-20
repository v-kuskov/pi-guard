import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import guardExtension from "../index.ts";
import { visibleWidth } from "@earendil-works/pi-tui";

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
  const agentDir = await mkdtemp(join(tmpdir(), "guard-approval-"));
  const previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = agentDir;
  t.after(async () => {
    if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
    await rm(agentDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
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

test("bash approval splits pipe-all and CRLF without changing nested raw input", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext("deny");
  const command = "printf one |& cat\r\nprintf two && echo done";
  assert.deepEqual(await h(bash(command), ctx), { block: true, reason: "Denied" });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].message.split(/\r?\n/).slice(-4), [
    "printf one [approval required]",
    "cat [approval required]",
    "printf two [approval required]",
    "echo done [approval required]",
  ]);
});

test("bash approval keeps nested substitution and subshell wrappers as raw units", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  for (const [command, expected] of [
    ["echo $(pwd; rm -rf /) && echo after", ["echo $(pwd; rm -rf /)", "echo after"]],
    ["(echo one; echo two) && echo three", ["(echo one; echo two)", "echo three"]],
  ] as const) {
    const { ctx, calls } = approvalContext("deny");
    assert.deepEqual(await h(bash(command), ctx), { block: true, reason: "Denied" });
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0].message.split("\n").slice(-expected.length), expected.map((raw) => raw + " [approval required]"));
  }
});

test("bash approval keeps heredoc bodies intact and splits only following commands", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext("deny");
  const heredoc = "cat <<EOF\nhello; rm -rf / && echo body\nEOF";
  assert.deepEqual(await h(bash(heredoc + "\necho after"), ctx), { block: true, reason: "Denied" });
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.endsWith(heredoc + " [approval required]\necho after [approval required]"));
  assert.doesNotMatch(calls[0].message, /echo body [approval required]/);
});

test("malformed shell syntax remains one visible approval unit", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext("deny");
  const command = 'echo "unterminated; rm -rf /';
  assert.deepEqual(await h(bash(command), ctx), { block: true, reason: "Denied" });
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.endsWith(command + " [approval required]"));
});

test("redirection-only statements remain visible individual approval units", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const cases = [
    ["echo ok; > ordinary.json", ["echo ok", "> ordinary.json"]],
    ["echo ok && > ordinary.json", ["echo ok", "> ordinary.json"]],
    ["true || > ordinary.json", ["true", "> ordinary.json"]],
    ["echo ok & > ordinary.json", ["echo ok", "> ordinary.json"]],
    ["echo ok\n> ordinary.json", ["echo ok", "> ordinary.json"]],
    ["echo ok\r\n2>> \"ordinary.json\"", ["echo ok", "2>> \"ordinary.json\""]],
    ["(echo nested; > ordinary.json) && echo after", ["(echo nested; > ordinary.json)", "echo after"]],
    ["echo $(> ordinary.json) && echo after", ["echo $(> ordinary.json)", "echo after"]],
    ['echo "unterminated; > ordinary.json', ['echo "unterminated; > ordinary.json']],
  ] as const;
  for (const [command, expected] of cases) {
    const { ctx, calls } = approvalContext("deny");
    assert.deepEqual(await h(bash(command), ctx), { block: true, reason: "Denied" }, command);
    assert.equal(calls.length, 1, command);
    const lines = calls[0].message.split(/\r?\n/);
    assert.deepEqual(lines.slice(2), expected.map((raw) => raw + " [approval required]"), command);
  }

  const heredoc = "cat <<EOF\n> not-a-command\nEOF";
  const command = heredoc + "\n> ordinary.json";
  const { ctx, calls } = approvalContext("deny");
  assert.deepEqual(await h(bash(command), ctx), { block: true, reason: "Denied" });
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.endsWith(heredoc + " [approval required]\n> ordinary.json [approval required]"));
  assert.doesNotMatch(calls[0].message, /> not-a-command \[approval required\]/);
});

test("approval choices are Allow once and Deny with no automatic timeout", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext();
  await h(bash("npm test"), ctx);
  assert.deepEqual(calls[0].options, ["Allow once", "Deny"]);
  assert.equal(calls[0].opts, undefined);
  assert.equal("timeout" in (calls[0].opts ?? {}), false);
});

test("RPC confirmation is plain multiline, complete, explicitly non-scrolling, and has no timeout", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const calls: Array<{ title: string; message: string; opts?: { timeout?: number } }> = [];
  let customCalled = false;
  let selectCalled = false;
  const result = await h(
    bash("pwd && npm test && echo review"),
    {
      cwd: "/project",
      mode: "rpc",
      hasUI: true,
      ui: {
        async custom() {
          customCalled = true;
          return true;
        },
        async select() {
          selectCalled = true;
          return "Allow once";
        },
        async confirm(title: string, message: string, opts?: { timeout?: number }) {
          calls.push({ title, message, opts });
          return true;
        },
      },
    },
  );
  assert.equal(result, undefined);
  assert.equal(customCalled, false, "RPC must not select the TUI-only custom component");
  assert.equal(selectCalled, false, "RPC uses confirmation, not the old select fallback");
  assert.equal(calls.length, 1);
  assert.match(calls[0].message, /non-scrolling/i);
  assert.deepEqual(calls[0].message.split("\n").slice(-5, -2), [
    "pwd [read-only]",
    "npm test [approval required]",
    "echo review [approval required]",
  ]);
  assert.equal(calls[0].opts, undefined);
});

test("print and JSON modes fail closed even if a UI stub attempts approval", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  for (const mode of ["print", "json"]) {
    let dialogs = 0;
    const result = await h(bash("npm test"), {
      cwd: "/project",
      mode,
      hasUI: false,
      ui: {
        async custom() { dialogs++; return true; },
        async confirm() { dialogs++; return true; },
        async select() { dialogs++; return "Allow once"; },
      },
    });
    assert.deepEqual(result, { block: true, reason: "Denied" }, mode);
    assert.equal(dialogs, 0, `${mode} has no human approval UI`);
  }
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

interface CapturedComponent {
  render(width: number): readonly string[];
  handleInput?(data: string): void;
  invalidate?(): void;
}

function tuiApprovalContext(commandCount = 3, commandOverride?: string, terminalRows = 12) {
  const ESC = String.fromCharCode(27);
  let component: CapturedComponent | undefined;
  let options: { overlay?: boolean; overlayOptions?: { maxHeight?: number | string }; blocked?: unknown } | undefined;
  let factoryCalls = 0;
  let fallbackCalls = 0;
  const keybindings = {
    matches(data: string, binding: string) {
      const keys: Record<string, string[]> = {
        "tui.select.up": [ESC + "[A"],
        "tui.select.down": [ESC + "[B"],
        "tui.select.pageUp": [ESC + "[5~"],
        "tui.select.pageDown": [ESC + "[6~"],
        "tui.select.confirm": ["\r", "\n"],
        "tui.select.cancel": [ESC, String.fromCharCode(3)],
      };
      return keys[binding]?.includes(data) ?? false;
    },
  };
  const theme = {
    fg: (_color: string, text: string) => text,
    bold: (text: string) => text,
  };
  const tui = {
    terminal: { rows: terminalRows, columns: 100 },
    requestRender() {},
  };
  const ctx = {
    cwd: "/project",
    mode: "tui",
    hasUI: true,
    ui: {
      async custom(
        factory: (
          tui: unknown,
          theme: unknown,
          keybindings: unknown,
          done: (result: "Allow once" | "Deny" | undefined) => void,
        ) => CapturedComponent,
        opts: typeof options,
      ) {
        factoryCalls++;
        options = opts;
        return new Promise<"Allow once" | "Deny" | undefined>((resolve) => {
          component = factory(tui, theme, keybindings, resolve);
        });
      },
      async confirm() { fallbackCalls++; return true; },
      async select() { fallbackCalls++; return "Allow once"; },
    },
  };
  const command = commandOverride ?? Array.from({ length: commandCount }, (_, index) => "echo command-" + (index + 1)).join(" && ");
  return {
    ctx,
    command,
    component: () => component,
    options: () => options,
    factoryCalls: () => factoryCalls,
    fallbackCalls: () => fallbackCalls,
    setRows(rows: number) { tui.terminal.rows = rows; },
  };
}

test("TUI uses a bounded custom component and can scroll to every command before one whole-call decision", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const approval = tuiApprovalContext(30);
  const pending = h(bash(approval.command), approval.ctx);
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(approval.factoryCalls(), 1);
  assert.equal(approval.fallbackCalls(), 0, "TUI must not use select or confirm");
  assert.equal(approval.options()?.overlay, true);
  assert.ok(approval.options()?.overlayOptions?.maxHeight);
  assert.deepEqual(approval.options()?.blocked, { kind: "permission", message: "Review bash command approval" });
  const component = approval.component()!;
  const initial = component.render(100).join("\n");
  assert.ok(initial.includes("echo command-1 [approval required]"));
  assert.ok(!initial.includes("echo command-30 [approval required]"), "the initial viewport is bounded");
  assert.ok(component.render(100).length <= 12, "rendered output fits the terminal height");

  for (let index = 0; index < 40; index++) component.handleInput!(String.fromCharCode(27) + "[B");
  const scrolled = component.render(100).join("\n");
  assert.ok(scrolled.includes("echo command-30 [approval required]"), "the last command is reviewable");
  assert.ok(!scrolled.includes("echo command-1 [approval required]"), "scrolling moves the viewport");

  component.handleInput!("\r");
  assert.equal(await pending, undefined, "Enter on Allow once approves the unchanged original call");
  assert.equal(approval.factoryCalls(), 1, "one custom screen controls the whole call");
});

test("TUI lists commands that did not themselves require approval", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const approval = tuiApprovalContext(3, "pwd && npm test && echo review");
  const pending = h(bash(approval.command), approval.ctx);
  await new Promise((resolve) => setImmediate(resolve));
  const component = approval.component()!;
  const reviewed: string[] = [];
  for (let index = 0; index < 4; index++) {
    reviewed.push(component.render(100).join("\n"));
    component.handleInput!(String.fromCharCode(27) + "[B");
  }
  const rendered = reviewed.join("\n");
  assert.ok(rendered.includes("pwd [read-only]"));
  assert.ok(rendered.includes("npm test [approval required]"));
  assert.ok(rendered.includes("echo review [approval required]"));
  component.handleInput!(String.fromCharCode(27));
  assert.deepEqual(await pending, { block: true, reason: "Denied" });
});

test("TUI keeps actions visible and rebounds when the terminal shrinks", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const approval = tuiApprovalContext(30);
  const pending = h(bash(approval.command), approval.ctx);
  await new Promise((resolve) => setImmediate(resolve));
  const component = approval.component()!;
  component.render(100);

  approval.setRows(6);
  const small = component.render(100);
  assert.ok(small.length <= 3, "the same-width render is bounded after resize");
  assert.ok(small.join("\n").includes("Allow once"));
  assert.ok(small.join("\n").includes("Deny"));
  assert.ok(small.join("\n").includes("echo command-"), "a command remains visible beside the actions");

  component.handleInput!(String.fromCharCode(27));
  assert.deepEqual(await pending, { block: true, reason: "Denied" });
});

test("TUI one-row rendering defaults to Deny and cannot approve unseen commands", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const approval = tuiApprovalContext(3, "echo review", 4);
  const pending = h(bash(approval.command), approval.ctx);
  await new Promise((resolve) => setImmediate(resolve));
  const component = approval.component()!;

  approval.setRows(4);
  const rendered = component.render(100);
  assert.ok(rendered.length <= 1);
  assert.doesNotMatch(rendered.join("\n"), /echo review/);
  assert.match(rendered.join("\n"), /> Deny/);
  component.handleInput!("\r");
  assert.deepEqual(await pending, { block: true, reason: "Denied" });
});

test("TUI can approve after resizing to a viable command-review viewport", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const approval = tuiApprovalContext(1, "echo review", 4);
  const pending = h(bash(approval.command), approval.ctx);
  await new Promise((resolve) => setImmediate(resolve));
  const component = approval.component()!;
  assert.doesNotMatch(component.render(100).join("\n"), /echo review/);
  component.handleInput!("\r");
  assert.deepEqual(await pending, { block: true, reason: "Denied" });

  const resized = tuiApprovalContext(1, "echo review", 12);
  const resizedPending = h(bash(resized.command), resized.ctx);
  await new Promise((resolve) => setImmediate(resolve));
  const resizedComponent = resized.component()!;
  assert.match(resizedComponent.render(100).join("\n"), /echo review \[approval required\]/);
  resizedComponent.handleInput!("\t");
  resizedComponent.handleInput!("\t");
  resizedComponent.handleInput!("\r");
  assert.equal(await resizedPending, undefined);
});

test("TUI scrolling reveals wrapped portions of one long raw command", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  const approval = tuiApprovalContext(1, "x".repeat(120), 6);
  const pending = h(bash(approval.command), approval.ctx);
  await new Promise((resolve) => setImmediate(resolve));
  const component = approval.component()!;

  const initial = component.render(40);
  assert.ok(initial.length <= 4);
  assert.ok(initial.every((line) => visibleWidth(line) <= 40));
  assert.ok(!initial.join("\n").includes("approval required"), "the wrapped outcome is initially below the viewport");
  component.render(40);
  for (let index = 0; index < 5; index++) component.handleInput!(String.fromCharCode(27) + "[B");
  const bottom = component.render(40);
  assert.ok(bottom.length <= 4);
  assert.ok(bottom.every((line) => visibleWidth(line) <= 40));
  assert.ok(bottom.join("\n").includes("approval required"), "the wrapped tail is reachable by scrolling");
  component.handleInput!(String.fromCharCode(27));
  assert.deepEqual(await pending, { block: true, reason: "Denied" });
});

test("TUI custom UI errors and unavailable custom UI fail closed", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  assert.deepEqual(
    await h(bash("npm test"), { cwd: "/project", mode: "tui", hasUI: true, ui: {} }),
    { block: true, reason: "Denied" },
  );
  assert.deepEqual(
    await h(bash("npm test"), {
      cwd: "/project",
      mode: "tui",
      hasUI: true,
      ui: { custom: async () => { throw new Error("UI closed"); } },
    }),
    { block: true, reason: "Denied" },
  );
  assert.deepEqual(
    await h(bash("npm test"), {
      cwd: "/project",
      mode: "rpc",
      hasUI: true,
      ui: { confirm: async () => { throw new Error("RPC closed"); } },
    }),
    { block: true, reason: "Denied" },
  );
});

test("TUI cancellation and Deny fail closed without fallback approval", async (t) => {
  const h = (await setup(t)).handlers.get("tool_call")!;
  for (const denyWithAction of [false, true]) {
    const approval = tuiApprovalContext();
    const pending = h(bash(approval.command), approval.ctx);
    await new Promise((resolve) => setImmediate(resolve));
    const component = approval.component()!;
    if (denyWithAction) {
      component.handleInput!("\t");
      component.handleInput!("\r");
    } else {
      component.handleInput!(String.fromCharCode(27));
    }
    assert.deepEqual(await pending, { block: true, reason: "Denied" });
    assert.equal(approval.fallbackCalls(), 0);
  }
});

test("on, off, allow, and deny modes are exposed in the footer", async (t) => {
  const api = await setup(t);
  assert.equal(api.commands.has("guard:auto"), false);
  for (const mode of ["on", "off", "allow", "deny"]) {
    assert.equal(api.commands.has(`guard:${mode}`), true, mode);
  }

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
  await api.commands.get("guard:allow")!("", { ui });
  assert.match(component!.render(200)[1], /<warning>Guard ALLOW<\/warning>/);
  await api.commands.get("guard:deny")!("", { ui });
  assert.match(component!.render(200)[1], /<error>Guard DENY<\/error>/);
  await api.commands.get("guard:on")!("", { ui });
  assert.match(component!.render(200)[1], /<success>Guard ON<\/success>/);
  assert.doesNotMatch(component!.render(200).join("\n"), /AUTO/);
  assert.equal(renders, 4);
});

test("off bypasses bash and file checks and a new session starts on", async (t) => {
  const api = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const commandContext = { ui: { notify() {} } };
  await api.commands.get("guard:allow")!("", commandContext);
  await api.commands.get("guard:off")!("", commandContext);
  assert.equal(await h(bash("npm test"), { cwd: "/project" }), undefined);
  assert.equal(await h({ toolName: "read", input: { path: "/project/.env" } }, { cwd: "/project" }), undefined);

  await api.handlers.get("session_start")!({}, { ui: { notify() {} } });
  assert.deepEqual(await h(bash("npm test"), { cwd: "/project" }), { block: true, reason: "Denied" });
});

test("guard:allow approves only approval-required bash without overriding hard refusals", async (t) => {
  const api = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext("deny");
  const root = await mkdtemp(join(tmpdir(), "guard-allow-cwd-"));
  const cwd = join(root, "project");
  await mkdir(join(cwd, ".pi"), { recursive: true });
  await writeFile(join(cwd, ".pi", "guard.json"), JSON.stringify({ deny: ["echo forbidden"] }));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 }));
  const commandContext = { cwd, ui: { notify() {} } };

  await api.commands.get("guard:reload")!("", commandContext);
  await api.commands.get("guard:allow")!("", commandContext);

  assert.equal(await h(bash("npm test"), { ...ctx, cwd }), undefined);
  assert.equal(calls.length, 0, "allow mode must not open an approval UI");
  assert.equal(await h(bash("pwd"), { ...ctx, cwd }), undefined);
  assert.deepEqual(
    await h({ toolName: "read", input: { path: join(cwd, ".env") } }, { ...ctx, cwd }),
    { block: true, reason: "Denied" },
    "allow mode must retain file-tool protections",
  );
  for (const command of ["echo x>.pi/guard.json", "echo forbidden"]) {
    assert.deepEqual(
      await h(bash(command), { ...ctx, cwd }),
      { block: true, reason: "Denied" },
      `allow mode must retain hard refusal: ${command}`,
    );
  }
  await writeFile(join(cwd, ".pi", "guard.json"), "not json");
  await api.commands.get("guard:reload")!("", commandContext);
  assert.deepEqual(
    await h(bash("pwd"), { ...ctx, cwd }),
    { block: true, reason: "Denied" },
    "allow mode must retain invalid-configuration blocking",
  );
});

test("guard:deny refuses approval-required bash without a prompt and guard:on restores approval", async (t) => {
  const api = await setup(t);
  const h = api.handlers.get("tool_call")!;
  const { ctx, calls } = approvalContext("allow");
  const commandContext = { ui: { notify() {} } };

  await api.commands.get("guard:deny")!("", commandContext);

  assert.deepEqual(await h(bash("npm test"), ctx), { block: true, reason: "Denied" });
  assert.equal(calls.length, 0, "deny mode must not open an approval UI");
  assert.equal(await h(bash("pwd"), ctx), undefined, "read-only commands remain allowed");

  await api.commands.get("guard:on")!("", commandContext);
  assert.equal(await h(bash("npm test"), ctx), undefined);
  assert.equal(calls.length, 1, "on mode asks a human again");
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
