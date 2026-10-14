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

function ctxWith(choice: "approve" | "approve-all" | "deny", scores: Scores | "fail" = SAFE) {
  const calls: Array<{ message: string }> = [];
  const pick = choice === "approve" ? 0 : choice === "approve-all" ? 1 : 2;
  return {
    calls,
    ctx: {
      cwd: "/project",
      modelRegistry: registryStub(scores),
      ui: {
        async select(message: string) {
          calls.push({ message });
          return ["approve once", "approve all review-tier commands this session", "deny"][pick];
        },
        async confirm(message: string) {
          calls.push({ message });
          return choice === "approve";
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
    ctxWith("approve", BLOCKING).ctx,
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

test("review tier asks a human and shows the command with its risk", async () => {
  const h = setup(REVIEW).handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("approve", REVIEW);
  const r = await h({ toolName: "bash", input: { command: "./run.sh --all" } }, ctx);
  assert.equal(r, undefined);
  assert.equal(calls.length, 1);
  assert.match(calls[0].message, /\.\/run\.sh --all/);
  assert.match(calls[0].message, /outside the working directory/);

  const denied = (await h(
    { toolName: "bash", input: { command: "./second.sh" } },
    ctxWith("deny", REVIEW).ctx,
  )) as { block: boolean; reason: string };
  assert.equal(denied.reason, "Command unsafe");
});

test("the review dialog shows the full command, however long", async () => {
  const h = setup(REVIEW).handlers.get("tool_call")!;
  const command = "echo " + "x".repeat(500);
  const { ctx, calls } = ctxWith("approve", REVIEW);
  await h({ toolName: "bash", input: { command } }, ctx);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].message.includes(command), "the dialog must show the whole command");
});

test("a classifier failure fails closed to review", async () => {
  const h = setup("fail").handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("approve", "fail");
  await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
  assert.equal(calls.length, 1, "an unreachable classifier still asks a human");
  assert.match(calls[0].message, /could not verify/);
});

test("approve-all covers later review-tier commands without dialogs", async () => {
  const h = setup(REVIEW).handlers.get("tool_call")!;
  const { ctx, calls } = ctxWith("approve-all", REVIEW);
  await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
  const r = await h(
    { toolName: "bash", input: { command: "./second.sh" } },
    ctxWith("deny", REVIEW).ctx,
  );
  assert.equal(r, undefined);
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
