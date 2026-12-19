// Deterministic guards for pi's file tools: secret-named reads, writes outside the working
// directory, and writes to the enforcement code (pi's extension runner and pi-guard itself).
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { readdir, readlink, realpath, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { classifyPath } from "./scope.ts";
import { guardConfigPaths } from "./session-config.ts";

export const READ_BLOCK_MESSAGE =
  "Unsafe read: this file contains secret material (env vars, keys, or credentials). " +
  "Do not try to read it another way; proceed without the secret values.";
export const WRITE_BLOCK_MESSAGE =
  "Forbidden: writes outside the working directory are not allowed. " +
  "Only write paths under the current working directory or recognized system/user temp directories.";
export const PROTECTED_WRITE_MESSAGE =
  "Forbidden: this file is part of the enforcement code (pi-guard itself or pi's extension runner) " +
  "and cannot be modified by the model. Work on other files, or ask the user to run /guard:off.";

// Secret-material file names: key files, credential stores, dotfiles like .env/.netrc.
const SECRET_PATH_RE = [
  /(^|[/\\])\.ssh([/\\]|$)/,
  /(^|[/\\])id_(rsa|dsa|ecdsa|ed25519)/,
  /\.gnupg/i,
  /\.aws[/\\]credentials/i,
  /(^|[/\\])\.env$/,
  /(^|[/\\])\.netrc$/i,
  /application_default_credentials\.json/i,
  /\.(npmrc|pypirc|pgpass)$/i,
];

/** Whether a path name unambiguously names secret material (key files, credential stores). */
function isSecretPath(arg: string): boolean {
  return SECRET_PATH_RE.some((re) => re.test(arg));
}

// Key and certificate-store formats; the path regexes above leave these to SECRET_EXTENSION_RE.
const SECRET_EXTENSION_RE = /\.(pem|key|pfx|p12|ppk)$/i;

export function isSecretFile(path: string): boolean {
  return isSecretPath(path) || SECRET_EXTENSION_RE.test(path);
}

/** Block reason for reading `path`, or null when the file name carries no secret signal. */
export function readBlockReason(path: string): string | null {
  return isSecretFile(path) ? READ_BLOCK_MESSAGE : null;
}

/** Whether `child` sits at or under `root`, case-insensitively on Windows. */
export function isWithin(child: string, root: string): boolean {
  const c = process.platform === "win32" ? child.toLowerCase() : child;
  const r = process.platform === "win32" ? root.toLowerCase() : root;
  return c === r || c.startsWith(r + sep);
}

// System temp is disposable scratch space, not part of the user's data: the agent may
// read and write it like the project's own scratch files. Every source is read at call
// time, because TEMP/TMPDIR are process-scoped and tests set them.
const TEMP_ENV = ["TEMP", "TMP", "TMPDIR"] as const;

// Spellings that name a temp directory without resolving to a real path ($env:TEMP/x,
// %TEMP%\x, /tmp/x). A relative path never matches, so this cannot be fooled by
// `$env:TEMP/../../../etc` - that resolves lexically first and lands outside.
const TEMP_FORM_RE =
  /^(?:\$env:(?:TEMP|TMP|TMPDIR)|\$\{env:(?:TEMP|TMP|TMPDIR)\}|%TEMP%|%TMP%|%TMPDIR%|\/tmp|\/var\/tmp)(?=[\\/]|$)/i;

/** The temp directories this machine reports, resolved to absolute paths. */
export function tempRoots(): string[] {
  const raw: string[] = [tmpdir()];
  for (const key of TEMP_ENV) {
    const value = process.env[key];
    if (typeof value === "string" && value.trim()) raw.push(value);
  }
  return raw.map((p) => resolve(p.trim()));
}

function expandTempForm(path: string): string {
  const clean = path.trim().replace(/^["']|["']$/g, "");
  return clean.replace(
    /^(?:\$env:(TEMP|TMP|TMPDIR)|\$\{env:(TEMP|TMP|TMPDIR)\}|%(TEMP|TMP|TMPDIR)%)(?=[\\/]|$)/i,
    (_match, dollar, braced, percent) => process.env[dollar ?? braced ?? percent] ?? _match,
  );
}

/**
 * Whether `path` lands in system temp: either it resolves under a temp root, or it is
 * spelled with a temp form ($env:TEMP, %TEMP%, /tmp) that the classifier cannot resolve.
 */
export function isTempPath(path: string): boolean {
  const clean = path.trim().replace(/^["']|["']$/g, "");
  if (!clean) return false;
  if (TEMP_FORM_RE.test(clean)) return true;
  // A relative path means nothing without its base: the caller resolves it against its
  // own cwd and asks again, so it is never treated as temp here.
  if (!isAbsolute(clean)) return false;
  const target = resolve(clean);
  return tempRoots().some((root) => isWithin(target, root));
}

// pi's extension runner: the file that dispatches tool calls and enforces this guard's blocks.
const PROTECTED_RUNNER_RE = /(^|[/\\])core[/\\]extensions[/\\]runner\.(js|mjs|cjs|ts)$/i;

// pi-guard's own code, wherever pi loaded it from: entry, sources, and the manifest that names the entry.
const OWN_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const OWN_CODE = [join(OWN_ROOT, "index.ts"), join(OWN_ROOT, "package.json"), join(OWN_ROOT, "src")];

/** Whether `p` is enforcement code: the extension runner, or pi-guard's own code (absolute form). */
function isProtectedPath(p: string): boolean {
  return PROTECTED_RUNNER_RE.test(p) || OWN_CODE.some((root) => isWithin(p, root));
}

// Real path of `abs`: follows symlinks through existing parts (including a dangling final
// link), else rejoins the missing tail onto the nearest existing ancestor — missing path
// parts cannot be symlinks, so the tail is safe to attach as-is. Null when nothing resolves.
async function resolveReal(abs: string): Promise<string | null> {
  const direct = await realpath(abs).catch(() => null);
  if (direct) return direct;
  const link = await readlink(abs).catch(() => null);
  if (link) {
    const target = resolve(dirname(abs), link);
    return (await realpath(target).catch(() => null)) ?? target;
  }
  const tail: string[] = [basename(abs)];
  let dir = dirname(abs);
  for (;;) {
    const realDir = await realpath(dir).catch(() => null);
    if (realDir) return join(realDir, ...tail);
    const parent = dirname(dir);
    if (parent === dir) return null;
    tail.unshift(basename(dir));
    dir = parent;
  }
}

// classifyPath is lexical and symlink-blind: a link inside cwd pointing elsewhere reads as "inside".
async function escapesViaSymlink(target: string, cwd: string): Promise<boolean> {
  const cwdReal = await realpath(cwd).catch(() => null);
  if (!cwdReal) return false;
  const resolved = await resolveReal(resolve(cwd, target));
  return resolved !== null && !isWithin(resolved, cwdReal);
}

/** Whether an automatic search can resolve `path` without leaving `cwd` or naming secrets. */
export async function isSafeSearchPath(path: string, cwd: string): Promise<boolean> {
  if (!path || isSecretFile(path)) return false;
  const base = resolve(cwd);
  const cwdReal = await realpath(base).catch(() => null);
  if (cwdReal === null) return false;
  const target = resolve(base, path);
  if (!isWithin(target, base)) return false;
  const resolved = await realpath(target).catch(() => null);
  return resolved !== null && isWithin(resolved, cwdReal) &&
    !isSecretFile(resolved) && (await isSafeSearchTree(resolved, cwdReal, new Set()));
}

async function isSafeSearchTree(path: string, cwdReal: string, visited: Set<string>): Promise<boolean> {
  const info = await stat(path).catch(() => null);
  if (info === null || (!info.isDirectory() && !info.isFile())) return false;
  if (!info.isDirectory()) return true;
  const key = process.platform === "win32" ? path.toLowerCase() : path;
  if (visited.has(key)) return true;
  visited.add(key);
  const entries = await readdir(path, { withFileTypes: true }).catch(() => null);
  if (entries === null) return false;
  for (const entry of entries) {
    const child = join(path, entry.name);
    if (isSecretFile(child)) return false;
    const resolved = await realpath(child).catch(() => null);
    if (resolved === null || !isWithin(resolved, cwdReal) || isSecretFile(resolved)) return false;
    if (!(await isSafeSearchTree(resolved, cwdReal, visited))) return false;
  }
  return true;
}

/** Block reason for writing `path`, or null when the write stays under `cwd` and outside the enforcement code. */
export async function writeBlockReason(path: string, cwd: string): Promise<string | null> {
  const clean = path.trim().replace(/^["']|["']$/g, "");
  const target = resolve(cwd, expandTempForm(clean));
  const configPaths = Object.values(guardConfigPaths(cwd));
  if (configPaths.some((configPath) => isWithin(target, configPath))) return "guard configuration";
  // The enforcement code stays intact even when it lives under the working directory.
  if (isProtectedPath(clean) || isProtectedPath(target)) return PROTECTED_WRITE_MESSAGE;
  // A link under the working directory can still aim at enforcement code.
  const real = await resolveReal(target);
  if (real !== null && configPaths.some((configPath) => isWithin(real, configPath))) return "guard configuration";
  if (real !== null && isProtectedPath(real)) return PROTECTED_WRITE_MESSAGE;
  // A temp spelling the classifier cannot resolve ($env:TEMP\x, %TEMP%\x) is allowed
  // outright, unless the rest of the path walks back out of it.
  const tempForm = clean.match(TEMP_FORM_RE);
  if (tempForm && !/(^|[\\/])\.\.([\\/]|$)/.test(clean.slice(tempForm[0].length))) return null;
  // System temp is disposable scratch, allowed from anywhere (the shell may already have
  // written there, so refusing it here only teaches the model to route around the tool).
  // A link can still move a temp-looking path somewhere else, so the real path decides.
  if (isTempPath(target)) return real === null || isTempPath(real) ? null : WRITE_BLOCK_MESSAGE;
  if (classifyPath(path, cwd) !== "inside") return WRITE_BLOCK_MESSAGE;
  return (await escapesViaSymlink(path, cwd)) ? WRITE_BLOCK_MESSAGE : null;
}
