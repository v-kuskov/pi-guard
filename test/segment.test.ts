import test from "node:test";
import assert from "node:assert/strict";
import { segments, words } from "../src/segment.ts";

test("bash splits on separators but not inside quotes", () => {
  const segs = segments("ls; rm -rf /", "bash");
  assert.deepEqual(segs.map((s) => s.text), ["ls", "rm -rf /"]);
  const quoted = segments(`echo "a; b" ; ls`, "bash");
  assert.deepEqual(quoted.map((s) => s.text), [`echo "a; b"`, "ls"]);
  const chained = segments("git status && git log --oneline -5 | wc -l", "bash");
  assert.equal(chained.length, 3);
});

test("bash recurses into command substitution and backticks", () => {
  const subs = segments("echo $(date +%s)", "bash");
  assert.ok(subs.some((s) => s.text === "date +%s"));
  const ticks = segments("echo `date`", "bash");
  assert.ok(ticks.some((s) => s.text === "date"));
});

test("bash inner scripts are judged too", () => {
  const inner = segments(`bash -c "npm install"`, "bash");
  assert.ok(inner.some((s) => s.text === "npm install"));
  const dynamic = segments(`bash -c "$CMD"`, "bash");
  assert.ok(dynamic.some((s) => s.opaque), "dynamic inner script must be opaque");
});

test("bash redirect targets are captured", () => {
  const segs = segments(`grep -r x . > "out dir/f.txt"`, "bash");
  assert.equal(segs.length, 1);
  assert.deepEqual(segs[0].redirects, ["out dir/f.txt"]);
  const dup = segments("run >&2", "bash");
  assert.deepEqual(dup[0].redirects, [], "fd duplication is not a file write");
});

test("heredoc bodies and comments are not commands", () => {
  const here = segments("cat <<EOF\nrm -rf /\nEOF", "bash");
  assert.deepEqual(here.map((s) => s.text), ["cat <<EOF"]);
  const comment = segments("ls # rm -rf /", "bash");
  assert.deepEqual(comment.map((s) => s.text), ["ls"]);
});

test("powershell splits statements, pipes, and script blocks", () => {
  const segs = segments("Get-ChildItem; Remove-Item build", "powershell");
  assert.deepEqual(segs.map((s) => s.text), ["Get-ChildItem", "Remove-Item build"]);
  const blocked = segments(
    "Get-Process | Where-Object { $_.CPU -gt 1 } | Stop-Process",
    "powershell",
  );
  assert.ok(blocked.some((s) => s.text === "$_.CPU -gt 1"), "script block contents are judged");
  assert.ok(blocked.some((s) => s.text.startsWith("Stop-Process")));
  const conditional = segments(
    "if (Test-Path build) { Remove-Item build -Recurse -Force }; npm run build",
    "powershell",
  );
  assert.ok(conditional.some((s) => s.text === "Remove-Item build -Recurse -Force"));
});

test("powershell hashtable literals are data, subexpressions are not", () => {
  const table = segments(`Invoke-RestMethod -Headers @{Authorization="x"} https://x`, "powershell");
  assert.equal(table.length, 1);
  const sub = segments("Write-Output (Get-Date)", "powershell");
  assert.ok(sub.some((s) => s.text === "Get-Date"));
});

test("powershell iex and encoded payloads are flagged", () => {
  const iex = segments(`iex "Get-Date"`, "powershell");
  assert.ok(iex.some((s) => s.text === "Get-Date"));
  const enc = segments("powershell -EncodedCommand SQBFAFgA", "powershell");
  assert.ok(enc.every((s) => s.opaque), "encoded command is opaque");
});

test("words keeps quoted spans whole", () => {
  assert.deepEqual(words(`a 'b c' d`), ["a", "b c", "d"]);
});
