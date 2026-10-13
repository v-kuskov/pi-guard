// Deterministic guards for pi's file tools: secret-named reads and writes outside the working directory.
import { basename, dirname, join, resolve, sep } from "node:path";
import { readlink, realpath } from "node:fs/promises";
import { classifyPath } from "./scope.ts";

export const READ_BLOCK_MESSAGE =
  "Unsafe read: this file contains secret material (env vars, keys, or credentials). " +
  "Do not try to read it another way; proceed without the secret values.";
export const WRITE_BLOCK_MESSAGE =
  "Forbidden: writes outside the working directory are not allowed. " +
  "Only write paths under the current working directory.";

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

function within(child: string, root: string): boolean {
  const c = process.platform === "win32" ? child.toLowerCase() : child;
  const r = process.platform === "win32" ? root.toLowerCase() : root;
  return c === r || c.startsWith(r + sep);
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
  return resolved !== null && !within(resolved, cwdReal);
}

/** Block reason for writing `path`, or null when the write stays under `cwd`. */
export async function writeBlockReason(path: string, cwd: string): Promise<string | null> {
  if (classifyPath(path, cwd) !== "inside") return WRITE_BLOCK_MESSAGE;
  return (await escapesViaSymlink(path, cwd)) ? WRITE_BLOCK_MESSAGE : null;
}
