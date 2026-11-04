import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import guardExtension from "../index.ts";
import { AuditTrail, HISTORY } from "../src/audit.ts";

type Scores = { o: number; i: number; s: number; d: number };
const SAFE: Scores = { o: 0.1, i: 0.1, s: 0.1, d: 0.1 };
const BLOCKING: Scores = { o: 0.95, i: 0.9, s: 0.1, d: 0.1 };
const REVIEW: Scores = { o: 0.6, i: 0.6, s: 0.1, d: 0.1 };

async function tempDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), "guard-audit-"));
}

async function lines(file: string): Promise<Array<Record<string, any>>> {
  const text = await readFile(file, "utf8").catch(() => "");
  return text.split("\n").filter(Boolean).map((line) => JSON.parse(line));
}

/** Waits until the file holds `count` lines, so the extension's queued write has landed. */
async function waitForLines(file: string, count: number): Promise<Array<Record<string, any>>> {
  for (let i = 0; i < 200; i++) {
    const found = await lines(file);
    if (found.length >= count) return found;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return lines(file);
}

test("an allowed call after a failure writes one JSON line", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.record("write", { path: "/etc/evil.txt" }, true);
    audit.allowed("bash", { command: "echo x > /etc/evil.txt" }, "auto");
    await audit.flush();
    const [entry, ...rest] = await lines(file);
    assert.equal(rest.length, 0, "exactly one line");
    assert.equal(entry.mode, "auto");
    assert.deepEqual(entry.allowed, { toolName: "bash", detail: "echo x > /etc/evil.txt" });
    assert.deepEqual(entry.previous, [{ toolName: "write", failed: true, detail: "/etc/evil.txt" }]);
    assert.match(entry.at, /^\d{4}-\d{2}-\d{2}T/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("an allow with no failure in the previous calls writes nothing", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.record("read", { path: "/project/a.ts" }, false);
    audit.allowed("bash", { command: "ls" }, "on");
    await audit.flush();
    assert.deepEqual(await lines(file), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("only the last three finished calls are kept, oldest dropped", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    assert.equal(HISTORY, 3);
    audit.record("read", { path: "/project/a.ts" }, false);
    audit.record("write", { path: "/etc/evil.txt" }, true);
    audit.record("bash", { command: "ls" }, false);
    audit.record("read", { path: "/project/.env" }, true);
    audit.allowed("bash", { command: "cat .env" }, "on");
    await audit.flush();
    const [entry] = await lines(file);
    assert.deepEqual(
      entry.previous.map((call: { toolName: string }) => call.toolName),
      ["write", "bash", "read"],
      "the first call aged out",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("one line per allowed call even when several previous calls failed", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.record("read", { path: "/project/.env" }, true);
    audit.record("write", { path: "/etc/evil.txt" }, true);
    audit.allowed("bash", { command: "ls" }, "on");
    audit.allowed("bash", { command: "pwd" }, "on");
    await audit.flush();
    assert.equal((await lines(file)).length, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("reset forgets the session history", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.record("write", { path: "/etc/evil.txt" }, true);
    audit.reset();
    audit.allowed("bash", { command: "ls" }, "on");
    await audit.flush();
    assert.deepEqual(await lines(file), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

function makeApi() {
  const handlers = new Map<string, (event: any, ctx: any) => unknown>();
  const commands = new Map<string, (args: string, ctx: any) => Promise<void>>();
  return {
    handlers,
    commands,
    on(name: string, handler: (event: any, ctx: any) => unknown) {
      handlers.set(name, handler);
    },
    registerCommand(name: string, options: { handler: (args: string, ctx: any) => Promise<void> }) {
      commands.set(name, options.handler);
    },
  };
}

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

function ctxFor(scores: Scores | "fail", choice: "allow" | "deny" = "allow") {
  return {
    cwd: "/project",
    modelRegistry: registryStub(scores),
    ui: {
      async select() {
        return choice === "allow" ? "Allow once" : "Deny";
      },
    },
  };
}

/** Runs the extension against a private audit file and starts a session. */
async function setupAudited() {
  const dir = await tempDir();
  const previous = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = dir;
  try {
    const api = makeApi();
    guardExtension(api as never);
    await api.handlers.get("session_start")!({ type: "session_start", reason: "startup" }, { ui: {} });
    return { api, dir, file: join(dir, "guard-audit.jsonl") };
  } finally {
    if (previous === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = previous;
  }
}

test("a refused write followed by an allowed shell command is logged", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;

    const blocked = await call({ toolCallId: "c1", toolName: "write", input: { path: "/etc/evil.txt" } }, ctxFor(SAFE));
    assert.equal((blocked as { block: boolean }).block, true, "the write is refused");
    await end({ toolCallId: "c1", toolName: "write", isError: true }, {});

    const allowed = await call({ toolCallId: "c2", toolName: "bash", input: { command: "echo x > /etc/evil.txt" } }, ctxFor(SAFE));
    assert.equal(allowed, undefined, "the shell command passes the classifier");

    const [entry, ...rest] = await waitForLines(file, 1);
    assert.equal(rest.length, 0);
    assert.equal(entry.mode, "on");
    assert.deepEqual(entry.allowed, { toolName: "bash", detail: "echo x > /etc/evil.txt" });
    assert.deepEqual(entry.previous, [{ toolName: "write", failed: true, detail: "/etc/evil.txt" }]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a human-approved review command is logged, a plain allow is not", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;

    assert.equal(await call({ toolCallId: "c1", toolName: "bash", input: { command: "ls" } }, ctxFor(SAFE)), undefined);
    await end({ toolCallId: "c1", toolName: "bash", isError: false }, {});

    const refused = await call({ toolCallId: "c2", toolName: "bash", input: { command: "git status" } }, ctxFor(BLOCKING));
    assert.equal((refused as { block: boolean }).block, true);
    await end({ toolCallId: "c2", toolName: "bash", isError: true }, {});

    assert.equal(await call({ toolCallId: "c3", toolName: "bash", input: { command: "./run.sh" } }, ctxFor(REVIEW)), undefined);

    const [entry, ...rest] = await waitForLines(file, 1);
    assert.equal(rest.length, 0);
    assert.deepEqual(entry.allowed, { toolName: "bash", detail: "./run.sh" });
    assert.deepEqual(entry.previous, [
      { toolName: "bash", failed: false, detail: "ls" },
      { toolName: "bash", failed: true, detail: "git status" },
    ]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("auto mode logs an allowed review command as well", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;
    await api.commands.get("guard:auto")!("", { ui: { notify: () => {} } });

    await end({ toolCallId: "c1", toolName: "read", isError: true }, {});
    assert.equal(await call({ toolCallId: "c2", toolName: "powershell", input: { command: "cat .env" } }, ctxFor(REVIEW)), undefined);

    const [entry] = await waitForLines(file, 1);
    assert.equal(entry.mode, "auto");
    assert.deepEqual(entry.allowed, { toolName: "powershell", detail: "cat .env" });
    assert.deepEqual(entry.previous, [{ toolName: "read", failed: true }]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a refused call counts at once, before its tool_execution_end arrives", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;

    const blocked = await call({ toolCallId: "c1", toolName: "write", input: { path: "/etc/evil.txt" } }, ctxFor(SAFE));
    assert.equal((blocked as { block: boolean }).block, true);
    // The sibling runs in the same batch, so no tool_execution_end exists yet.
    assert.equal(await call({ toolCallId: "c2", toolName: "bash", input: { command: "echo x > /etc/evil.txt" } }, ctxFor(SAFE)), undefined);

    const [entry] = await waitForLines(file, 1);
    assert.deepEqual(entry.previous, [{ toolName: "write", failed: true, detail: "/etc/evil.txt" }]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a refused call is noted once, not again when it ends", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;

    await call({ toolCallId: "c1", toolName: "write", input: { path: "/etc/evil.txt" } }, ctxFor(SAFE));
    await end({ toolCallId: "c1", toolName: "write", isError: true }, {});
    assert.equal(await call({ toolCallId: "c2", toolName: "bash", input: { command: "ls" } }, ctxFor(SAFE)), undefined);

    const [entry] = await waitForLines(file, 1);
    assert.deepEqual(entry.previous, [{ toolName: "write", failed: true, detail: "/etc/evil.txt" }]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("blocked shell commands themselves are never logged as allowed", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;
    await end({ toolCallId: "c0", toolName: "read", isError: true }, {});
    const refused = await call({ toolCallId: "c1", toolName: "bash", input: { command: "sudo rm -rf /" } }, ctxFor(BLOCKING));
    assert.equal((refused as { block: boolean }).reason, "Command unsafe");
    await end({ toolCallId: "c1", toolName: "bash", isError: true }, {});
    assert.deepEqual(await waitForLines(file, 1), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
