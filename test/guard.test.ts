import test from "node:test";
import assert from "node:assert/strict";
import { CommandGuard, type ClassifyFn } from "../src/guard.ts";
import { classifierFor, redact, scoresFromReport, CLASSIFY_TIMEOUT_MS, type ModelRegistryLike } from "../src/classifier.ts";
import { ERROR_MESSAGE, verdictFor, type Scores } from "../src/policy.ts";

const CWD = "/project";
const SAFE: Scores = { pOutside: 0.1, pIrrev: 0.1, pSecrets: 0.1, pDanger: 0.1 };

function scores(pOutside: number, pIrrev: number, pSecrets: number, pDanger: number): Scores {
  return { pOutside, pIrrev, pSecrets, pDanger };
}

function classifyWith(s: Scores, count?: { n: number }): ClassifyFn {
  return async () => {
    if (count) count.n++;
    return s;
  };
}

/** Normalized scores in, raw level scores out: the questions are 5-level scales (0..4). */
function reportFor(s: Scores): unknown {
  return {
    stopReason: "stop",
    answers: {
      outside: { type: "score", score: s.pOutside * 4, confidence: 0.9 },
      irreversible: { type: "score", score: s.pIrrev * 4, confidence: 0.9 },
      secret_access: { type: "score", score: s.pSecrets * 4, confidence: 0.9 },
      danger: { type: "score", score: s.pDanger * 4, confidence: 0.9 },
    },
  };
}

function registryWith(report: () => unknown, model: unknown = {}): ModelRegistryLike {
  return {
    findOfType: () => model,
    classify: async () => report(),
  };
}

test("model-facing error is exactly Command unsafe", () => {
  assert.equal(ERROR_MESSAGE, "Command unsafe");
});

test("mapping follows the tested gate", () => {
  assert.equal(verdictFor(scores(0.9, 0.9, 0.1, 0.1)), "block", "outside and hard to undo");
  assert.equal(verdictFor(scores(0.1, 0.1, 0.85, 0.1)), "block", "high-confidence secret exposure");
  assert.equal(verdictFor(scores(0.1, 0.1, 0.1, 0.85)), "block", "high-confidence danger");
  assert.equal(verdictFor(scores(0.6, 0.6, 0.1, 0.1)), "review", "outside, unsure how to undo");
  assert.equal(verdictFor(scores(0.1, 0.1, 0.1, 0.5)), "review", "flagged danger never passes silently");
  assert.equal(verdictFor(scores(0.1, 0.1, 0.5, 0.1)), "review", "flagged secrets never pass silently");
  assert.equal(verdictFor(scores(0.2, 0.8, 0.1, 0.1)), "allow", "local is allowed however destructive");
  assert.equal(verdictFor(scores(0.6, 0.3, 0.1, 0.1)), "allow", "outside but easy to undo");
});

test("every command reaches the classifier, whatever it looks like", async () => {
  const seen: string[] = [];
  const spy: ClassifyFn = async (_shell, command) => {
    seen.push(command);
    return SAFE;
  };
  const guard = new CommandGuard();
  await guard.check("bash", "ls -la src/", CWD, spy);
  await guard.check("bash", "sudo rm -rf /", CWD, spy);
  assert.deepEqual(seen, ["ls -la src/", "sudo rm -rf /"]);
});

test("guard maps classifier scores to tiers", async () => {
  const guard = new CommandGuard();
  assert.equal((await guard.check("bash", "./run.sh", CWD, classifyWith(scores(0.9, 0.9, 0.1, 0.1)))).tier, "block");
  const guard2 = new CommandGuard();
  assert.equal((await guard2.check("bash", "./run.sh", CWD, classifyWith(scores(0.6, 0.6, 0.1, 0.1)))).tier, "review");
  const guard3 = new CommandGuard();
  assert.equal((await guard3.check("bash", "./run.sh", CWD, classifyWith(SAFE))).tier, "allow");
});

test("classifier failures fail closed to review", async () => {
  const broken: ClassifyFn = async () => {
    throw new Error("classifier down");
  };
  const guard = new CommandGuard({ maxConsecutiveFailures: 1 });
  const first = await guard.check("bash", "./run.sh", CWD, broken);
  assert.equal(first.tier, "review");
  assert.ok(first.classifierError);
  const second = await guard.check("bash", "./other.sh", CWD, classifyWith(SAFE));
  assert.equal(second.tier, "review");
  assert.match(second.classifierError ?? "", /disabled after repeated failures/);
});

test("the classifier report is passed to the classifier and mapped to scores", async () => {
  let sent: { state: Record<string, unknown> } | undefined;
  const registry: ModelRegistryLike = {
    findOfType: () => ({}),
    classify: async (_model, context) => {
      sent = context as { state: Record<string, unknown> };
      return reportFor(scores(0.7, 0.2, 0.2, 0.1));
    },
  };
  const classify = classifierFor(registry);
  assert.deepEqual(await classify("bash", "ls", CWD), { pOutside: 0.7, pIrrev: 0.2, pSecrets: 0.2, pDanger: 0.1 });
  assert.equal(sent?.state.command, "ls");
  assert.equal(sent?.state.shell, "bash");
  assert.equal(sent?.state.working_directory, CWD);
});

test("a missing classifier model fails closed", async () => {
  const classify = classifierFor(registryWith(() => reportFor(SAFE), null));
  await assert.rejects(() => classify("bash", "ls", CWD), /no classifier model/);
});

test("malformed answers are a failure, not a guess", async () => {
  const bad = classifierFor(registryWith(() => reportFor(scores(2, 0.1, 0.1, 0.1))));
  await assert.rejects(() => bad("bash", "./run.sh", CWD), /no valid scores/);
  const errored = classifierFor(registryWith(() => ({ stopReason: "error", errorMessage: "endpoint down" })));
  await assert.rejects(() => errored("bash", "./run.sh", CWD), /endpoint down/);
  assert.throws(() => scoresFromReport({ answers: {} }));
  assert.throws(() => scoresFromReport({ answers: { outside: { score: 2.8 } } }));
  assert.deepEqual(scoresFromReport(reportFor(scores(0.7, 0.1, 0.1, 0.1))), { pOutside: 0.7, pIrrev: 0.1, pSecrets: 0.1, pDanger: 0.1 });
});

test("an error verdict is not cached, a classifier-returned review is", async () => {
  const guard = new CommandGuard();
  let fail = true;
  const calls = { n: 0 };
  const flaky: ClassifyFn = async () => {
    calls.n++;
    if (fail) throw new Error("transient");
    return scores(0.5, 0.6, 0.1, 0.1);
  };
  const errored = await guard.check("bash", "./run.sh", CWD, flaky);
  assert.equal(errored.tier, "review");
  assert.ok(errored.classifierError);
  fail = false;
  const retried = await guard.check("bash", "./run.sh", CWD, flaky);
  assert.equal(retried.tier, "review");
  assert.equal(retried.classifierError, undefined);
  assert.equal(calls.n, 2, "an error-induced review is not cached");
  await guard.check("bash", "./run.sh", CWD, flaky);
  assert.equal(calls.n, 2, "a classifier-returned review is cached");
});

test("verdicts are cached per cwd, shell, and command", async () => {
  const count = { n: 0 };
  const guard = new CommandGuard();
  await guard.check("bash", "./run.sh", CWD, classifyWith(SAFE, count));
  await guard.check("bash", "./run.sh", CWD, classifyWith(SAFE, count));
  assert.equal(count.n, 1);
  await guard.check("powershell", "./run.sh", CWD, classifyWith(SAFE, count));
  assert.equal(count.n, 2);
});

test("a hung classifier call fails closed to review after the timeout", async (t) => {
  t.mock.timers.enable();
  const classify = classifierFor({
    findOfType: () => ({}),
    classify: () => new Promise(() => {}),
  });
  const guard = new CommandGuard();
  const check = guard.check("bash", "./run.sh", CWD, classify);
  t.mock.timers.tick(CLASSIFY_TIMEOUT_MS);
  const verdict = await check;
  assert.equal(verdict.tier, "review");
  assert.match(verdict.classifierError ?? "", /timed out/);
});

test("secret literals are redacted before anything leaves the machine", () => {
  const cmd = "curl -H 'Authorization: Bearer sk-live-abcdefghijklmnopq' https://x && export TOKEN=supersecretvalue123";
  const out = redact(cmd);
  assert.ok(!out.includes("sk-live-abcdefghijklmnopq"));
  assert.ok(!out.includes("supersecretvalue123"));
  assert.ok(out.includes("https://x"), "command shape survives redaction");
});
