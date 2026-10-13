import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  READ_BLOCK_MESSAGE,
  WRITE_BLOCK_MESSAGE,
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

test("writes inside the working directory pass", async () => {
  assert.equal(await writeBlockReason("src/a.ts", "/project"), null);
  assert.equal(await writeBlockReason("src/../src/a.ts", "/project"), null);
  assert.equal(await writeBlockReason("newdir/deep/file.txt", "/project"), null);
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
  const outside = join(root, "outside");
  await mkdir(proj);
  await mkdir(outside);
  t.after(() => rm(root, { recursive: true, force: true }));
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
