import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  PROTECTED_WRITE_MESSAGE,
  READ_BLOCK_MESSAGE,
  WRITE_BLOCK_MESSAGE,
  isSafeSearchPath,
  readBlockReason,
  writeBlockReason,
} from "../src/file-guard.ts";

test("reads of secret-named files are blocked", () => {
  const secrets = [
    "/project/.env",
    "config/.env",
    "C:\\Users\\me\\.ssh\\id_rsa",
    "keys/id_ed25519",
    ".gnupg/pubring.kbx",
    "C:\\Users\\me\\.aws\\credentials",
    ".netrc",
    "application_default_credentials.json",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    "cert.pem",
    "server.key",
    "client.pfx",
    "keystore.p12",
    "id.ppk",
  ];
  for (const p of secrets) {
    assert.equal(readBlockReason(p), READ_BLOCK_MESSAGE, p);
  }
});

test("reads of ordinary files and templates pass", () => {
  for (const p of ["src/index.ts", ".env.example", "README.md", "config.yaml"]) {
    assert.equal(readBlockReason(p), null, p);
  }
});

test("search paths require existing cwd-confined non-secret targets", async (t) => {
  const { proj, outside } = await tempProject(t);
  await mkdir(join(proj, "src"));
  await writeFile(join(proj, "src", "input.txt"), "needle");
  await writeFile(join(proj, ".env"), "SECRET=value");
  assert.equal(await isSafeSearchPath("src/input.txt", proj), true);
  assert.equal(await isSafeSearchPath("src", proj), true);
  assert.equal(await isSafeSearchPath(".env", proj), false);
  assert.equal(await isSafeSearchPath("missing.txt", proj), false);
  assert.equal(await isSafeSearchPath(outside, proj), false);
});

test("search trees reject secret descendants and escaping symlinks", async (t) => {
  const { proj, outside } = await tempProject(t);
  await mkdir(join(proj, "src"));
  await writeFile(join(proj, "src", ".env"), "SECRET=value");
  assert.equal(await isSafeSearchPath("src", proj), false);
  await rm(join(proj, "src", ".env"));
  try {
    await symlink(outside, join(proj, "src", "escape"), process.platform === "win32" ? "junction" : "dir");
  } catch {
    t.skip("directory symlinks cannot be created here");
    return;
  }
  assert.equal(await isSafeSearchPath("src", proj), false);
});

test("search trees inspect descendants behind internal directory symlinks", async (t) => {
  const { proj } = await tempProject(t);
  await mkdir(join(proj, "actual"));
  await mkdir(join(proj, "src"));
  await writeFile(join(proj, "actual", ".env"), "SECRET=value");
  try {
    await symlink(join(proj, "actual"), join(proj, "src", "internal"), process.platform === "win32" ? "junction" : "dir");
  } catch {
    t.skip("directory symlinks cannot be created here");
    return;
  }
  assert.equal(await isSafeSearchPath("src", proj), false);
});

test("writes inside the working directory pass", async () => {
  assert.equal(await writeBlockReason("src/a.ts", "/project"), null);
  assert.equal(await writeBlockReason("src/../src/a.ts", "/project"), null);
  assert.equal(await writeBlockReason("newdir/deep/file.txt", "/project"), null);
});

test("writes into system temp pass from any working directory", async (t) => {
  const { proj } = await tempProject(t);
  const temp = tmpdir();
  // The shell writes logs and scratch copies there, so the file tools must not refuse it.
  assert.equal(await writeBlockReason(join(temp, "notes.md"), proj), null);
  assert.equal(await writeBlockReason(join(temp, "deep", "nested", "log.txt"), proj), null);
  assert.equal(await writeBlockReason("$env:TEMP\\scratch.txt", proj), null);
  assert.equal(await writeBlockReason("%TEMP%\\scratch.txt", proj), null);
  // A relative path named like the env var is not temp, and neither is a temp prefix
  // used to walk back out.
  assert.equal(await writeBlockReason("TEMP/x.txt", proj), null, "inside the project anyway");
  // proj itself lives under temp, so walking out of a temp prefix still lands in temp;
  // from a non-temp working directory the same path is outside and must be refused.
  assert.equal(
    await writeBlockReason("$env:TEMP/../../../evil.txt", "/project"),
    WRITE_BLOCK_MESSAGE,
    "a temp prefix does not launder a path outside",
  );
});

test("writes outside or unresolvable against the working directory are blocked", async () => {
  const outside = ["/etc/passwd", "../evil.txt", "C:\\Windows\\evil.txt", "~/notes.txt", "$TMP/x.txt", "HKLM:\\Software"];
  for (const p of outside) {
    assert.equal(await writeBlockReason(p, "/project"), WRITE_BLOCK_MESSAGE, p);
  }
});

async function tempProject(t: test.TestContext) {
  const root = await mkdtemp(join(tmpdir(), "pi-guard-"));
  const proj = join(root, "proj");
  await mkdir(proj);
  // Outside the project AND outside temp, so the temp allowance does not mask an escape.
  const outsideRoot = await mkdtemp(join(homedir(), ".pi-guard-test-"));
  const outside = join(outsideRoot, "outside");
  await mkdir(outside);
  t.after(() => rm(root, { recursive: true, force: true }));
  t.after(() => rm(outsideRoot, { recursive: true, force: true }));
  return { proj, outside };
}

test("writes through a symlink that leaves the working directory are blocked", async (t) => {
  const { proj, outside } = await tempProject(t);
  await mkdir(join(proj, "inner"));
  try {
    await symlink(outside, join(proj, "link"), process.platform === "win32" ? "junction" : "dir");
    await symlink(join(proj, "inner"), join(proj, "self"), process.platform === "win32" ? "junction" : "dir");
  } catch {
    t.skip("directory symlinks cannot be created here");
    return;
  }
  assert.equal(await writeBlockReason("link/new.txt", proj), WRITE_BLOCK_MESSAGE);
  assert.equal(await writeBlockReason("self/new.txt", proj), null, "links that stay inside are fine");
});

test("writes through a file symlink pointing outside are blocked, even when dangling", async (t) => {
  const { proj, outside } = await tempProject(t);
  await writeFile(join(outside, "target.txt"), "x");
  try {
    await symlink(join(outside, "target.txt"), join(proj, "flink"));
    await symlink(join(outside, "ghost.txt"), join(proj, "dangle"));
  } catch {
    t.skip("file symlinks cannot be created here");
    return;
  }
  assert.equal(await writeBlockReason("flink", proj), WRITE_BLOCK_MESSAGE);
  assert.equal(await writeBlockReason("dangle", proj), WRITE_BLOCK_MESSAGE);
  assert.equal(await writeBlockReason("fresh.txt", proj), null, "new files are fine");
});

test("writes to pi's extension runner are blocked even inside the working directory", async (t) => {
  const { proj } = await tempProject(t);
  const runner = [
    "node_modules/@earendil-works/pi-coding-agent/dist/core/extensions/runner.js",
    "checkout/packages/coding-agent/src/core/extensions/runner.ts",
  ];
  for (const p of runner) {
    assert.equal(await writeBlockReason(p, proj), PROTECTED_WRITE_MESSAGE, p);
    assert.equal(await writeBlockReason(resolve(proj, p), proj), PROTECTED_WRITE_MESSAGE, p);
  }
  const sibling = "node_modules/@earendil-works/pi-coding-agent/dist/core/extensions/loader.js";
  assert.equal(await writeBlockReason(sibling, proj), null, "other files stay writable");
});

test("writes to pi-guard's own code are blocked even inside the working directory", async () => {
  const root = dirname(dirname(fileURLToPath(import.meta.url))); // test/ -> repository root
  for (const p of ["index.ts", "package.json", "src/file-guard.ts"]) {
    assert.equal(await writeBlockReason(p, root), PROTECTED_WRITE_MESSAGE, p);
    assert.equal(await writeBlockReason(resolve(root, p), root), PROTECTED_WRITE_MESSAGE, p);
  }
  assert.equal(await writeBlockReason("test/x.test.ts", root), null, "other files stay writable");
});

test("a link to the extension runner is blocked, even when dangling", async (t) => {
  const { proj } = await tempProject(t);
  const target = join(proj, "node_modules", "pi-coding-agent", "dist", "core", "extensions", "runner.js");
  try {
    await symlink(target, join(proj, "innocuous.js"));
  } catch {
    t.skip("file symlinks cannot be created here");
    return;
  }
  assert.equal(await writeBlockReason("innocuous.js", proj), PROTECTED_WRITE_MESSAGE);
});
