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

/** Gives queued writes a chance to land, so "nothing was logged" is a real assertion. */
async function settle(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 50));
}

test("a refusal writes one JSON line with the reason the guard refused it", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.record("read", { path: "/project/a.ts" }, false);
    audit.denied("bash", { command: "sudo rm -rf /" }, "auto", "classifier block: pOutside=0.95");
    await audit.flush();
    const [entry, ...rest] = await lines(file);
    assert.equal(rest.length, 0, "exactly one line");
    assert.equal(entry.mode, "auto");
    assert.deepEqual(entry.denied, {
      toolName: "bash",
      detail: "sudo rm -rf /",
      reason: "classifier block: pOutside=0.95",
    });
    assert.deepEqual(entry.previous, [{ toolName: "read", failed: false, detail: "/project/a.ts" }]);
    assert.match(entry.at, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal("allowed" in entry, false, "allowed calls are not logged");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a call that is not refused writes nothing", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.record("write", { path: "/etc/evil.txt" }, true);
    audit.record("read", { path: "/project/a.ts" }, false);
    await audit.flush();
    assert.deepEqual(await lines(file), [], "history alone is never logged");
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
    audit.denied("bash", { command: "cat .env" }, "on", "secret read");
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

test("each refusal writes its own line", async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, "guard-audit.jsonl");
    const audit = new AuditTrail(file);
    audit.denied("bash", { command: "ls /root" }, "on", "outside");
    audit.denied("bash", { command: "cat .env" }, "on", "secret read");
    await audit.flush();
    const found = await lines(file);
    assert.equal(found.length, 2);
    assert.deepEqual(
      found.map((entry) => entry.denied.detail),
      ["ls /root", "cat .env"],
    );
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
    audit.denied("bash", { command: "ls" }, "on", "outside");
    await audit.flush();
    const [entry] = await lines(file);
    assert.deepEqual(entry.previous, [], "history was dropped");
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

test("a refused write is logged, the shell command allowed after it is not", async () => {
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
    assert.equal(rest.length, 0, "only the refusal is logged");
    assert.equal(entry.mode, "on");
    assert.equal(entry.denied.toolName, "write");
    assert.equal(entry.denied.detail, "/etc/evil.txt");
    assert.deepEqual(entry.previous, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("an allowed shell command and a human-approved review are never logged", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;

    assert.equal(await call({ toolCallId: "c1", toolName: "bash", input: { command: "ls" } }, ctxFor(SAFE)), undefined);
    await end({ toolCallId: "c1", toolName: "bash", isError: false }, {});
    assert.equal(await call({ toolCallId: "c2", toolName: "bash", input: { command: "./run.sh" } }, ctxFor(REVIEW)), undefined);
    await end({ toolCallId: "c2", toolName: "bash", isError: false }, {});

    await settle();
    assert.deepEqual(await lines(file), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("auto mode logs nothing for an allowed review command", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;
    await api.commands.get("guard:auto")!("", { ui: { notify: () => {} } });

    await end({ toolCallId: "c1", toolName: "read", isError: true }, {});
    assert.equal(await call({ toolCallId: "c2", toolName: "powershell", input: { command: "cat .env" } }, ctxFor(REVIEW)), undefined);

    await settle();
    assert.deepEqual(await lines(file), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a classifier block is logged with its scores while the model only sees Denied", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const end = api.handlers.get("tool_execution_end")!;
    await end({ toolCallId: "c0", toolName: "read", isError: true }, {});

    const refused = await call({ toolCallId: "c1", toolName: "bash", input: { command: "sudo rm -rf /" } }, ctxFor(BLOCKING));
    assert.equal((refused as { block: boolean; reason: string }).reason, "Denied");
    await end({ toolCallId: "c1", toolName: "bash", isError: true }, {});

    const [entry, ...rest] = await waitForLines(file, 1);
    assert.equal(rest.length, 0, "one line per refusal, none from tool_execution_end");
    assert.equal(entry.denied.toolName, "bash");
    assert.equal(entry.denied.detail, "sudo rm -rf /");
    assert.match(entry.denied.reason, /classifier block: pOutside=0\.95 pIrrev=0\.90/);
    assert.deepEqual(entry.previous, [{ toolName: "read", failed: true }]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a refusal by the human is logged with its own reason", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const refused = await call({ toolCallId: "c1", toolName: "bash", input: { command: "./deploy.sh" } }, ctxFor(REVIEW, "deny"));
    assert.equal((refused as { block: boolean; reason: string }).reason, "Denied");

    const [entry] = await waitForLines(file, 1);
    assert.equal(entry.denied.reason, "denied by the human");
    assert.equal(entry.denied.detail, "./deploy.sh");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a file-guard refusal keeps its detail in the log, not in the model's reason", async () => {
  const { api, dir, file } = await setupAudited();
  try {
    const call = api.handlers.get("tool_call")!;
    const refused = await call({ toolCallId: "c1", toolName: "read", input: { path: "/project/.env" } }, ctxFor(SAFE));
    assert.equal((refused as { block: boolean; reason: string }).reason, "Denied", "the model learns nothing");

    const [entry] = await waitForLines(file, 1);
    assert.match(entry.denied.reason, /secret material/, "the log keeps the real reason");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
