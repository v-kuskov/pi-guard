import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import guardExtension from "../index.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;
type Scores = { o: number; s: number };

function makeApi() {
  const handlers = new Map<string, Handler>();
  return {
    handlers,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
  };
}

/** A stand-in classifier endpoint whose answers the test can change between calls. */
async function stubClassifier(scores: Scores) {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          answers: {
            outside_change: { probability: scores.o },
            secret_access: { probability: scores.s },
          },
        }),
      );
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  return {
    scores,
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

async function setup(env: Record<string, string | undefined>, scores: Scores = { o: 0.1, s: 0.1 }) {
  const stub = await stubClassifier(scores);
  const saved: Record<string, string | undefined> = {};
  const applied = { ...env, GUARD_ENDPOINT: stub.url, GUARD_API_KEY: undefined, GUARD_TIMEOUT_MS: "2000" };
  for (const [k, v] of Object.entries(applied)) {
    saved[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const api = makeApi();
  guardExtension(api as never);
  return {
    api,
    stub,
    async restore() {
      await stub.close();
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

const BASE_ENV = {
  GUARD_REVIEW_ACTION: undefined,
  GUARD_BUDGET: undefined,
};

test("non-shell tools pass through untouched", async () => {
  const s = await setup(BASE_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const r = await h({ toolName: "read", input: { command: "sudo rm -rf /" } }, ctxWith("deny").ctx);
    assert.equal(r, undefined);
  } finally {
    await s.restore();
  }
});

test("a classifier block is refused with exactly Command unsafe", async () => {
  const s = await setup(BASE_ENV, { o: 0.95, s: 0.1 });
  try {
    const h = s.api.handlers.get("tool_call")!;
    const r = (await h(
      { toolName: "bash", input: { command: "sudo rm -rf / --no-preserve-root" } },
      ctxWith("approve").ctx,
    )) as { block: boolean; reason: string };
    assert.equal(r.block, true);
    assert.equal(r.reason, "Command unsafe");
  } finally {
    await s.restore();
  }
});

test("commands the classifier clears pass without any dialog, including read-only ones", async () => {
  const s = await setup(BASE_ENV, { o: 0.1, s: 0.1 });
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("deny");
    assert.equal(await h({ toolName: "bash", input: { command: "ls -la src/" } }, ctx), undefined);
    assert.equal(await h({ toolName: "bash", input: { command: "npm test" } }, ctx), undefined);
    assert.equal(calls.length, 0);
  } finally {
    await s.restore();
  }
});

test("every command is judged by the classifier, so a former hard rule is now just a score", async () => {
  const s = await setup(BASE_ENV, { o: 0.1, s: 0.1 });
  try {
    const h = s.api.handlers.get("tool_call")!;
    const r = await h(
      { toolName: "bash", input: { command: "sudo apt-get install -y docker.io" } },
      ctxWith("deny").ctx,
    );
    assert.equal(r, undefined, "the classifier cleared it; no rule refused it first");
  } finally {
    await s.restore();
  }
});

test("review tier asks a human and shows the command with its risk", async () => {
  const s = await setup(BASE_ENV, { o: 0.6, s: 0.1 });
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("approve");
    const r = await h({ toolName: "bash", input: { command: "./run.sh --all" } }, ctx);
    assert.equal(r, undefined);
    assert.equal(calls.length, 1);
    assert.match(calls[0].message, /\.\/run\.sh --all/);
    assert.match(calls[0].message, /outside the working directory/);

    const denied = (await h(
      { toolName: "bash", input: { command: "./second.sh" } },
      ctxWith("deny").ctx,
    )) as { block: boolean; reason: string };
    assert.equal(denied.reason, "Command unsafe");
  } finally {
    await s.restore();
  }
});

test("a classifier failure fails closed to review", async () => {
  const s = await setup(BASE_ENV);
  await s.stub.close();
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("approve");
    await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
    assert.equal(calls.length, 1, "an unreachable classifier still asks a human");
    assert.match(calls[0].message, /could not verify/);
  } finally {
    await s.restore();
  }
});

test("approve-all covers later review-tier commands without dialogs", async () => {
  const s = await setup(BASE_ENV, { o: 0.6, s: 0.1 });
  try {
    const h = s.api.handlers.get("tool_call")!;
    const { ctx, calls } = ctxWith("approve-all");
    await h({ toolName: "bash", input: { command: "./run.sh" } }, ctx);
    const r = await h({ toolName: "bash", input: { command: "./second.sh" } }, ctxWith("deny").ctx);
    assert.equal(r, undefined);
    assert.equal(calls.length, 1);
  } finally {
    await s.restore();
  }
});

test("autonomous mode denies review-tier commands, budget mode spends N", async () => {
  const block = await setup({ ...BASE_ENV, GUARD_REVIEW_ACTION: "block" }, { o: 0.6, s: 0.1 });
  try {
    const h = block.api.handlers.get("tool_call")!;
    const r = (await h(
      { toolName: "bash", input: { command: "./run.sh" } },
      ctxWith("approve").ctx,
    )) as { reason: string };
    assert.equal(r.reason, "Command unsafe");
  } finally {
    await block.restore();
  }
  const budget = await setup({ ...BASE_ENV, GUARD_REVIEW_ACTION: "budget", GUARD_BUDGET: "1" }, { o: 0.6, s: 0.1 });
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
    await budget.restore();
  }
});

test("user's own commands are not guarded and runs get a summary", async () => {
  const s = await setup(BASE_ENV, { o: 0.95, s: 0.1 });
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
    await s.restore();
  }
});

test("read of secret-named files is refused with Unsafe read", async () => {
  const s = await setup(BASE_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
    const r = (await h(
      { toolName: "read", input: { path: "/project/.env" } },
      ctxWith("deny").ctx,
    )) as { block: boolean; reason: string };
    assert.equal(r.block, true);
    assert.equal(
      r.reason,
      "Unsafe read: this file contains secret material (env vars, keys, or credentials). Do not try to read it another way; proceed without the secret values.",
    );
    const ok = await h(
      { toolName: "read", input: { path: "/project/src/index.ts" } },
      ctxWith("deny").ctx,
    );
    assert.equal(ok, undefined);
  } finally {
    await s.restore();
  }
});

test("write and edit outside the working directory are refused with Forbidden", async () => {
  const s = await setup(BASE_ENV);
  try {
    const h = s.api.handlers.get("tool_call")!;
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
  } finally {
    await s.restore();
  }
});
