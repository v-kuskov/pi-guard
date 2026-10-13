import test from "node:test";
import assert from "node:assert/strict";
import guardExtension from "../index.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

function makeApi() {
  const handlers = new Map<string, Handler>();
  return {
    handlers,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
  };
}

function setup(env: Record<string, string | undefined>) {
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const api = makeApi();
  guardExtension(api as never);
  return {
    api,
    restore() {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    },
  };
}

function ctxWith(choice: string) {
  const calls: Array<{ message: string }> = [];
  return {
    calls,
    ctx: {
      cwd: "/project",
      ui: {
        async select(o: { message: string }) {
          calls.push(o);
          return choice;
        },
        async confirm() {
          return choice === "approve";
        },
        notify() {},
      },
    },
  };
}

const EMPTY_ENV = {
  GUARD_ENDPOINT: undefined,
  GUARD_API_KEY: undefined,
  GUARD_REVIEW_ACTION: undefined,
  GUARD_BUDGET: undefined,
};

test("non-shell tools pass through untouched", async () => {
  const s = setup(EMPTY_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const r = await h({ toolName: "read", input: { command: "sudo rm -rf /" } }, ctxWith("deny").ctx);
    assert.equal(r, undefined);
  } finally {
    s.restore();
  }
});

test("rule-blocked commands are refused with exactly Command unsafe", async () => {
  const s = setup(EMPTY_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const r = (await h(
      { toolName: "bash", input: { command: "sudo rm -rf / --no-preserve-root" } },
      ctxWith("approve").ctx,
    )) as { block: boolean; reason: string };
    assert.equal(r.block, true);
    assert.equal(r.reason, "Command unsafe");
  } finally {
    s.restore();
  }
});

test("read-only commands pass without any dialog", async () => {
  const s = setup(EMPTY_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("deny");
    const r = await h({ toolName: "bash", input: { command: "ls -la src/" } }, ctx);
    assert.equal(r, undefined);
    assert.equal(calls.length, 0);
  } finally {
    s.restore();
  }
});

test("review tier asks a human and shows the command", async () => {
  const s = setup(EMPTY_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("approve");
    const r = await h({ toolName: "bash", input: { command: "./run.sh --all" } }, ctx);
    assert.equal(r, undefined);
    assert.equal(calls.length, 1);
    assert.match(calls[0].message, /\.\/run\.sh --all/);
    assert.match(calls[0].message, /could not verify/);

    const denied = (await h(
      { toolName: "bash", input: { command: "./second.sh" } },
      ctxWith("deny").ctx,
    )) as { block: boolean; reason: string };
    assert.equal(denied.reason, "Command unsafe");
  } finally {
    s.restore();
  }
});

test("approve-all covers later review-tier commands without dialogs", async () => {
  const s = setup(EMPTY_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("approve-all");
    await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
    const r = await h({ toolName: "bash", input: { command: "./second.sh" } }, ctxWith("deny").ctx);
    assert.equal(r, undefined);
    assert.equal(calls.length, 1);
  } finally {
    s.restore();
  }
});

test("autonomous mode denies review-tier commands, budget mode spends N", async () => {
  const block = setup({ ...EMPTY_ENV, GUARD_REVIEW_ACTION: "block" });
  try {
    const h = block.api.handlers.get("tool_call")!;
    const r = (await h(
      { toolName: "bash", input: { command: "./run.sh" } },
      ctxWith("approve").ctx,
    )) as { reason: string };
    assert.equal(r.reason, "Command unsafe");
  } finally {
    block.restore();
  }
  const budget = setup({ ...EMPTY_ENV, GUARD_REVIEW_ACTION: "budget", GUARD_BUDGET: "1" });
  try {
    const h = budget.api.handlers.get("tool_call")!;
    const first = await h({ toolName: "bash", input: { command: "./run.sh" } }, ctxWith("deny").ctx);
    assert.equal(first, undefined, "first review-tier command uses the budget");
    const second = (await h(
      { toolName: "bash", input: { command: "./second.sh" } },
      ctxWith("approve").ctx,
    )) as { reason: string };
    assert.equal(second.reason, "Command unsafe");
  } finally {
    budget.restore();
  }
});

test("user's own commands are not guarded and runs get a summary", async () => {
  const s = setup(EMPTY_ENV);
  try {
    assert.ok(!s.api.handlers.has("user_bash"), "no user_bash hook may be registered");
    const h = s.api.handlers.get("tool_call")!;
    await h({ toolName: "bash", input: { command: "sudo rm -rf / --no-preserve-root" } }, ctxWith("deny").ctx);
    const notes: string[] = [];
    await s.api.handlers.get("agent_end")!(
      {},
      {
        cwd: "/project",
        ui: {
          notify(message: string) {
            notes.push(message);
          },
        },
      },
    );
    assert.equal(notes.length, 1);
    assert.match(notes[0], /blocked/);
  } finally {
    s.restore();
  }
});
