import test from "node:test";
import assert from "node:assert/strict";
import { classifyPath } from "../src/scope.ts";

const CWD = "/project";

test("relative paths without escapes stay inside", () => {
  assert.equal(classifyPath("src/a", CWD), "inside");
  assert.equal(classifyPath("build/out.txt", CWD), "inside");
  assert.equal(classifyPath("./x", CWD), "inside");
  assert.equal(classifyPath("a/../b", CWD), "inside");
  assert.equal(classifyPath("*", CWD), "inside");
});

test("escapes and absolute paths are outside", () => {
  assert.equal(classifyPath("../x", CWD), "outside");
  assert.equal(classifyPath("/etc/passwd", CWD), "outside");
  assert.equal(classifyPath("C:/Windows", CWD), "outside");
  assert.equal(classifyPath("\\\\server\\share", CWD), "outside");
  assert.equal(classifyPath("/", CWD), "outside");
});

test("registry and other-user homes are outside", () => {
  assert.equal(classifyPath("HKLM:/SOFTWARE", CWD), "outside");
  assert.equal(classifyPath("HKEY_LOCAL_MACHINE\\SOFTWARE", CWD), "outside");
  assert.equal(classifyPath("~otheruser/x", CWD), "outside");
});

test("home-relative paths resolve against the real home", () => {
  const prev = process.env.HOME;
  const prevWin = process.env.USERPROFILE;
  process.env.HOME = "/home/u";
  process.env.USERPROFILE = "";
  try {
    assert.equal(classifyPath("~/.ssh/id_rsa", CWD), "outside");
    assert.equal(classifyPath("~/.ssh/id_rsa", "/home/u/project"), "outside");
    assert.equal(classifyPath("~/project/x", "/home/u/project"), "inside");
    assert.equal(classifyPath("$env:USERPROFILE\\.ssh\\id_rsa", CWD), "outside");
  } finally {
    if (prev === undefined) delete process.env.HOME;
    else process.env.HOME = prev;
    if (prevWin === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = prevWin;
  }
});

test("unresolvable expansions are unknown, not guessed", () => {
  assert.equal(classifyPath("$PROFILE", CWD), "unknown");
  assert.equal(classifyPath("%APPDATA%\\x", CWD), "unknown");
  assert.equal(classifyPath("$env:CUSTOMROOT\\x", CWD), "unknown");
  assert.equal(classifyPath("C:foo", CWD), "unknown");
  assert.equal(classifyPath("", CWD), "unknown");
});
