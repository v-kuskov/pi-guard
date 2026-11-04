import test from "node:test";
import assert from "node:assert/strict";
import guardExtension from "../index.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
type CommandHandler = (args: string, ctx: unknown) => Promise<void>;
type Scores = { o: number; i: number; s: number; d: number };
const SAFE: Scores = { o: 0.1, i: 0.1, s: 0.1, d: 0.1 };
const BLOCKING: Scores = { o: 0.95, i: 0.9, s: 0.1, d: 0.1 };
const REVIEW: Scores = { o: 0.6, i: 0.6, s: 0.1, d: 0.1 };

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

/** A stand-in for pi's internal classifier API whose report the test chooses. */
function registryStub(scores: Scores | "fail") {
  return {
    findOfType() {
      return {};
    },
    async classify() {
      if (scores === "fail") return { stopReason: "error", errorMessage: "endpoint down" };
      return {
        stopReason: "stop",
        answers: {
          outside: { type: "score", score: scores.o * 4, confidence: 0.9 },
          irreversible: { type: "score", score: scores.i * 4, confidence: 0.9 },
          secret_access: { type: "score", score: scores.s * 4, confidence: 0.9 },
          danger: { type: "score", score: scores.d * 4, confidence: 0.9 },
        },
      };
    },
  };
}

function setup(scores: Scores | "fail" = SAFE) {
  const api = makeApi();
  guardExtension(api as never);
  return api;
}

function ctxWith(choice: "allow" | "allow-auto" | "deny", scores: Scores | "fail" = SAFE) {
  const calls: Array<{ message: string }> = [];
  const pick = choice === "allow" ? 0 : choice === "allow-auto" ? 1 : 2;
  let renders = 0;
  return {
    calls,
    renders: () => renders,
    ctx: {
      cwd: "/project",
      modelRegistry: registryStub(scores),
      ui: {
        async select(message: string) {
          calls.push({ message });
          return ["Allow once", "Allow and switch to auto", "Deny"][pick];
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
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  const r = await h({ toolName: "read", input: { command: "sudo rm -rf /" } }, ctxWith("deny").ctx);
  assert.equal(r, undefined);
});

test("a classifier block is refused with exactly Command unsafe", async () => {
  const h = setup(BLOCKING).handlers.get("tool_call")!;
  const r = (await h(
    { toolName: "bash", input: { command: "sudo rm -rf / --no-preserve-root" } },
    ctxWith("allow", BLOCKING).ctx,
  )) as { block: boolean; reason: string };
  assert.equal(r.block, true);
  assert.equal(r.reason, "Command unsafe");
});

test("commands the classifier clears pass without any dialog, including read-only ones", async () => {
  const h = setup().handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("deny");
  assert.equal(await h({ toolName: "bash", input: { command: "ls -la src/" } }, ctx), undefined);
  assert.equal(await h({ toolName: "bash", input: { command: "npm test" } }, ctx), undefined);
  assert.equal(calls.length, 0);
});

test("every command is judged by the classifier, so a former hard rule is now just a score", async () => {
  const h = setup().handlers.get("tool_call")!;
  const r = await h(
    { toolName: "bash", input: { command: "sudo apt-get install -y docker.io" } },
    ctxWith("deny").ctx,
  );
  assert.equal(r, undefined, "the classifier cleared it; no rule refused it first");
});

test("the review dialog shows the warning, the command, its risk, and the three choices", async () => {
  const h = setup(REVIEW).handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("allow", REVIEW);
  const r = await h({ toolName: "bash", input: { command: "./run.sh --all" } }, ctx);
  assert.equal(r, undefined);
  assert.equal(calls.length, 1);
  assert.equal(
    calls[0].message,
    [
      "This action is potentially dangerous:",
      "",
      "./run.sh --all",
      "",
      "Danger: 60% - May change things outside the working directory.",
      "Danger: 60% - May make changes that are hard to undo.",
      "",
      "- Allow once",
      "- Allow and switch to auto",
      "- Deny",
    ].join("\n"),
  );

  const denied = (await h(
    { toolName: "bash", input: { command: "./second.sh" } },
    ctxWith("deny", REVIEW).ctx,
  )) as { block: boolean; reason: string };
  assert.equal(denied.reason, "Command unsafe");
});

test("the review dialog shows the full command, however long", async () => {
  const h = setup(REVIEW).handlers.get("tool_call")!;
  const command = "echo " + "x".repeat(500);
  const { ctx, calls } = ctxWith("allow", REVIEW);
  await h({ toolName: "bash", input: { command } }, ctx);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.includes(command), "the dialog must show the whole command");
});

test("a classifier failure fails closed to review", async () => {
  const h = setup("fail").handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("allow", "fail");
  await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
  assert.equal(calls.length, 1, "an unreachable classifier still asks a human");
  assert.match(calls[0].message, /could not verify/);
});

test("the middle choice switches to auto, so later review-tier commands ask nobody", async () => {
  const api = setup(REVIEW);
  const h = api.handlers.get("tool_call")!;
  const { ctx, calls, renders } = ctxWith("allow-auto", REVIEW);
  // The footer must exist for the repaint counter to be armed.
  await api.handlers.get("session_start")!({ type: "session_start", reason: "startup" }, ctx);

  await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
  assert.equal(calls.length, 1, "the first command asks a human");
  assert.equal(renders(), 1, "switching to auto repaints the footer widget");

  const r = await h(
    { toolName: "bash", input: { command: "./second.sh" } },
    ctxWith("deny", REVIEW).ctx,
  );
  assert.equal(r, undefined, "auto mode approves the question without a human");
  assert.equal(calls.length, 1);
});

test("user's own commands are not guarded and no run summary is shown", async () => {
  const api = setup(BLOCKING);
  assert.ok(!api.handlers.has("user_bash"), "no user_bash hook may be registered");
  assert.ok(!api.handlers.has("agent_end"), "nothing may report which operations were blocked");
  const h = api.handlers.get("tool_call")!;
  const r = (await h(
    { toolName: "bash", input: { command: "sudo rm -rf / --no-preserve-root" } },
    ctxWith("deny", BLOCKING).ctx,
  )) as { block: boolean; reason: string };
  assert.equal(r.block, true);
  assert.equal(r.reason, "Command unsafe");
});

test("read of secret-named files is refused with Unsafe read", async () => {
  const h = setup().handlers.get("tool_call")!;
  const r = (await h(
    { toolName: "read", input: { path: "/project/.env" } },
    ctxWith("deny").ctx,
  )) as { block: boolean; reason: string };
  assert.equal(r.block, true);
  assert.equal(
    r.reason,
    "Unsafe read: this file contains secret material (env vars, keys, or credentials). Do not try to read it another way; proceed without the secret values.",
  );
  const ok = await h({ toolName: "read", input: { path: "/project/src/index.ts" } }, ctxWith("deny").ctx);
  assert.equal(ok, undefined);
});

test("write and edit outside the working directory are refused with Forbidden", async () => {
  const h = setup().handlers.get("tool_call")!;
  const r = (await h(
    { toolName: "write", input: { path: "/etc/evil.txt", content: "x" } },
    ctxWith("deny").ctx,
  )) as { block: boolean; reason: string };
  assert.equal(r.block, true);
  assert.equal(
    r.reason,
    "Forbidden: writes outside the working directory are not allowed. Only write paths under the current working directory.",
  );
  const edit = (await h(
    { toolName: "edit", input: { path: "../evil.txt" } },
    ctxWith("deny").ctx,
  )) as { block: boolean; reason: string };
  assert.equal(edit.block, true);
  const ok = await h(
    { toolName: "write", input: { path: "/project/src/a.ts", content: "x" } },
    ctxWith("deny").ctx,
  );
  assert.equal(ok, undefined);
});

test("guard:off and guard:on toggle guarding for the session", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  const bad = { toolName: "bash", input: { command: "sudo rm -rf /" } };
  const notices: string[] = [];
  const cmdCtx = { ui: { notify: (message: string) => void notices.push(message) } };

  assert.ok(api.commands.has("guard:off"));
  assert.ok(api.commands.has("guard:on"));

  await api.commands.get("guard:off")!("", cmdCtx);
  assert.deepEqual(notices, ["Guard is now OFF"]);
  assert.equal(await h(bad, ctxWith("deny", BLOCKING).ctx), undefined);

  await api.commands.get("guard:on")!("", cmdCtx);
  assert.deepEqual(notices, ["Guard is now OFF", "Guard is now ON"]);
  assert.deepEqual(await h(bad, ctxWith("deny", BLOCKING).ctx), {
    block: true,
    reason: "Command unsafe",
  });
});

test("with the guard off nothing is checked, the file rules included", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  await api.commands.get("guard:off")!("", { ui: { notify: () => {} } });
  const read = await h(
    { toolName: "read", input: { path: "/project/.env" } },
    ctxWith("deny").ctx,
  );
  const write = await h(
    { toolName: "write", input: { path: "/etc/evil.txt", content: "x" } },
    ctxWith("deny").ctx,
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

test("guard:auto registers and auto-approves every review-tier command", async () => {
  const api = setup(REVIEW);
  const h = api.handlers.get("tool_call")!;
  assert.ok(api.commands.has("guard:auto"));

  const notices: string[] = [];
  await api.commands.get("guard:auto")!("", { ui: { notify: (message: string) => void notices.push(message) } });
  assert.deepEqual(notices, ["Guard is now AUTO"]);

  // Even a human who would deny is never asked: auto mode approves the question.
  const { ctx, calls } = ctxWith("deny", REVIEW);
  const r = await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
  assert.equal(r, undefined);
  assert.equal(calls.length, 0, "auto mode never opens a dialog");
});

test("auto mode still blocks commands the classifier is sure are unsafe", async () => {
  const api = setup(BLOCKING);
  const h = api.handlers.get("tool_call")!;
  await api.commands.get("guard:auto")!("", { ui: { notify: () => {} } });
  const r = (await h(
    { toolName: "bash", input: { command: "sudo rm -rf /" } },
    ctxWith("deny", BLOCKING).ctx,
  )) as { block: boolean; reason: string };
  assert.equal(r.block, true);
  assert.equal(r.reason, "Command unsafe");
});

test("auto mode fails closed when the classifier cannot judge", async () => {
  const api = setup("fail");
  const h = api.handlers.get("tool_call")!;
  await api.commands.get("guard:auto")!("", { ui: { notify: () => {} } });
  const r = (await h(
    { toolName: "bash", input: { command: "./run.sh" } },
    ctxWith("deny", "fail").ctx,
  )) as { block: boolean; reason: string };
  assert.equal(r.block, true, "an unreachable classifier is refused, not auto-approved");
  assert.equal(r.reason, "Command unsafe");
});

test("leaving auto mode restores the human dialog", async () => {
  const api = setup(REVIEW);
  const h = api.handlers.get("tool_call")!;
  const cmdCtx = { ui: { notify: () => {} } };
  await api.commands.get("guard:auto")!("", cmdCtx);
  await api.commands.get("guard:on")!("", cmdCtx);

  const { ctx, calls } = ctxWith("deny", REVIEW);
  const r = (await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx)) as { block: boolean };
  assert.equal(r.block, true, "on mode asks again and a denial blocks");
  assert.equal(calls.length, 1);
});

test("leaving auto after the dialog choice restores the human dialog", async () => {
  const api = setup(REVIEW);
  const h = api.handlers.get("tool_call")!;
  // Pick "Allow and switch to auto" while in on mode.
  await h({ toolName: "bash", input: { command: "./run.sh" } }, ctxWith("allow-auto", REVIEW).ctx);
  // Prove auto is live: the next review-tier command passes with no dialog
  // even though the human would deny.
  assert.equal(
    await h({ toolName: "bash", input: { command: "./middle.sh" } }, ctxWith("deny", REVIEW).ctx),
    undefined,
  );

  await api.commands.get("guard:on")!("", { ui: { notify: () => {} } });

  const { ctx, calls } = ctxWith("deny", REVIEW);
  const r = (await h({ toolName: "bash", input: { command: "./second.sh" } }, ctx)) as { block: boolean };
  assert.equal(r.block, true);
  assert.equal(calls.length, 1, "on mode asks a human again");
});

test("a new session starts with the guard on even after auto or off", async () => {
  const api = setup(REVIEW);
  const h = api.handlers.get("tool_call")!;
  const cmdCtx = { ui: { notify: () => {} } };
  await api.commands.get("guard:off")!("", cmdCtx);
  await api.commands.get("guard:auto")!("", cmdCtx);

  // A fresh session (fork/resume/reload) resets the mode to the safe default.
  await api.handlers.get("session_start")!(
    { type: "session_start", reason: "new" },
    { ui: { notify: () => {} } },
  );

  const { ctx, calls } = ctxWith("deny", REVIEW);
  const r = (await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx)) as { block: boolean };
  assert.equal(r.block, true, "the fresh session asks a human again");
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
    modelRegistry: registryStub(SAFE),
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

test("the footer widget shows the guard mode on the same line as the context size", async () => {
  const { api, ctx, component, renders } = footerHarness();
  const sessionStart = api.handlers.get("session_start")!;
  await sessionStart({ type: "session_start", reason: "startup" }, ctx);

  assert.ok(component(), "a custom footer is installed at session start");

  // The badge sits on the second line, right beside the context size.
  const statsLine = component()!.render(200)[1];
  assert.match(statsLine, /0\.8%\/128k/);
  assert.match(statsLine, /<success>Guard ON<\/success>/);
  assert.match(statsLine, /0\.8%\/128k.*<success>Guard ON<\/success>/);

  // Changing mode repaints the badge with the matching color, same line.
  await api.commands.get("guard:auto")!("", { ui: ctx.ui });
  const autoLine = component()!.render(200)[1];
  assert.match(autoLine, /<warning>Guard AUTO<\/warning>/);
  assert.match(autoLine, /0\.8%\/128k.*<warning>Guard AUTO<\/warning>/);

  await api.commands.get("guard:off")!("", { ui: ctx.ui });
  const offLine = component()!.render(200)[1];
  assert.match(offLine, /<error>NO GUARD<\/error>/);
  assert.match(offLine, /0\.8%\/128k.*<error>NO GUARD<\/error>/);

  assert.equal(renders(), 2, "every mode switch repaints the footer");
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
    modelRegistry: registryStub(SAFE),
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
  // Token totals, cache hit rate, and cost, as pi's own footer renders them.
  assert.match(stats, /↑12k/);
  assert.match(stats, /↓3\.0k/);
  assert.match(stats, /R5\.0k/);
  assert.match(stats, /W2\.0k/);
  assert.match(stats, /CH26\.3%/); // 5000 / (12000+5000+2000)
  assert.match(stats, /\$0\.004/);
  assert.match(stats, /23\.4%\/128k/);
  // Model name with its thinking level on the right, and the badge beside the context size.
  assert.match(stats, /test-model • medium/);
  assert.match(stats, /23\.4%\/128k.*<success>Guard ON<\/success>/);
  // pwd line keeps the branch and session name; other extensions' statuses stay.
  assert.match(lines[0], /\(main\)/);
  assert.match(lines[0], /• session-x/);
  assert.match(lines[2], /ext status/);
});
