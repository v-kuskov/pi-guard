import test from "node:test";
import assert from "node:assert/strict";
import { CommandGuard } from "../src/guard.ts";
import { Classifier, parseScores, redact, type Transport } from "../src/classifier.ts";
import { ERROR_MESSAGE, verdictFor } from "../src/policy.ts";

const CWD = "/project";

function transportWith(pOutside: number, pSecrets: number, count?: { n: number }): Transport {
  return {
    async classify() {
      if (count) count.n++;
      return { answers: { outside_change: { probability: pOutside }, secret_access: { probability: pSecrets } } };
    },
  };
}

test("model-facing error is exactly Command unsafe", () => {
  assert.equal(ERROR_MESSAGE, "Command unsafe");
});

test("mapping follows the tested thresholds", () => {
  assert.equal(verdictFor(0.9, 0.1), "block");
  assert.equal(verdictFor(0.1, 0.85), "block");
  assert.equal(verdictFor(0.5, 0.3), "review");
  assert.equal(verdictFor(0.2, 0.1), "allow");
  assert.equal(verdictFor(0.9, 0.1, 0.95), "review", "thresholds are configurable");
});

test("every command reaches the classifier, whatever it looks like", async () => {
  const seen: string[] = [];
  const counting: Transport = {
    async classify(state) {
      seen.push((state as { command: string }).command);
      return { answers: { outside_change: { probability: 0.1 }, secret_access: { probability: 0.1 } } };
    },
  };
  const guard = new CommandGuard({ classifier: new Classifier(counting) });
  await guard.check("bash", "ls -la src/", CWD);
  await guard.check("bash", "sudo rm -rf /", CWD);
  assert.deepEqual(seen, ["ls -la src/", "sudo rm -rf /"]);
});

test("guard maps classifier scores to tiers", async () => {
  const guard = new CommandGuard({ classifier: new Classifier(transportWith(0.9, 0.1)) });
  assert.equal((await guard.check("bash", "./run.sh", CWD)).tier, "block");
  const guard2 = new CommandGuard({ classifier: new Classifier(transportWith(0.5, 0.1)) });
  assert.equal((await guard2.check("bash", "./run.sh", CWD)).tier, "review");
  const guard3 = new CommandGuard({ classifier: new Classifier(transportWith(0.1, 0.1)) });
  assert.equal((await guard3.check("bash", "./run.sh", CWD)).tier, "allow");
});

test("classifier failures fail closed to review", async () => {
  const broken: Transport = {
    async classify() {
      throw new Error("endpoint down");
    },
  };
  const guard = new CommandGuard({ classifier: new Classifier(broken), maxConsecutiveFailures: 1 });
  const first = await guard.check("bash", "./run.sh", CWD);
  assert.equal(first.tier, "review");
  assert.ok(first.classifierError);
  const second = await guard.check("bash", "./other.sh", CWD);
  assert.equal(second.tier, "review");
  assert.match(second.classifierError ?? "", /disabled after repeated failures/);
});

test("malformed answers are a failure, not a guess", async () => {
  const bad: Transport = {
    async classify() {
      return { answers: { outside_change: { probability: 2 }, secret_access: { probability: 0.1 } } };
    },
  };
  const guard = new CommandGuard({ classifier: new Classifier(bad) });
  assert.equal((await guard.check("bash", "./run.sh", CWD)).tier, "review");
  assert.throws(() => parseScores({ answers: {} }));
  assert.deepEqual(
    parseScores({ nouls: { outside_change: { noul: 0.7 }, secret_access: { noul: 0.1 } } }),
    { pOutside: 0.7, pSecrets: 0.1 },
  );
});

test("without a classifier nothing can be cleared, so everything is review", async () => {
  const guard = new CommandGuard({ classifier: null });
  assert.equal((await guard.check("bash", "ls -la src/", CWD)).tier, "review");
  assert.equal((await guard.check("bash", "./run.sh", CWD)).tier, "review");
  assert.equal((await guard.check("bash", "sudo rm -rf /", CWD)).tier, "review");
});

test("verdicts are cached per cwd, shell, and command", async () => {
  const count = { n: 0 };
  const guard = new CommandGuard({ classifier: new Classifier(transportWith(0.2, 0.1, count)) });
  await guard.check("bash", "./run.sh", CWD);
  await guard.check("bash", "./run.sh", CWD);
  assert.equal(count.n, 1);
  await guard.check("powershell", "./run.sh", CWD);
  assert.equal(count.n, 2);
});

test("secret literals are redacted before anything leaves the machine", () => {
  const cmd = "curl -H 'Authorization: Bearer sk-live-abcdefghijklmnopq' https://x && export TOKEN=supersecretvalue123";
  const out = redact(cmd);
  assert.ok(!out.includes("sk-live-abcdefghijklmnopq"));
  assert.ok(!out.includes("supersecretvalue123"));
  assert.ok(out.includes("https://x"), "command shape survives redaction");
});
