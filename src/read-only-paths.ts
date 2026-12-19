/** Filesystem scope checks for automatically approved read-only Bash commands. */
import { readdir, realpath, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { isSecretFile, isWithin } from "./file-guard.ts";

/** Whether an automatic search can resolve path without leaving cwd or naming secrets. */
export async function isScopedSearchPath(path: string, cwd: string): Promise<boolean> {
  if (!path || isSecretFile(path)) return false;
  const base = resolve(cwd);
  const cwdReal = await realpath(base).catch(() => null);
  if (cwdReal === null) return false;
  const target = resolve(base, path);
  if (!isWithin(target, base)) return false;
  const resolved = await realpath(target).catch(() => null);
  return resolved !== null && isWithin(resolved, cwdReal) &&
    !isSecretFile(resolved) && (await isScopedSearchTree(resolved, cwdReal, new Set()));
}

async function isScopedSearchTree(path: string, cwdReal: string, visited: Set<string>): Promise<boolean> {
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
    if (!(await isScopedSearchTree(resolved, cwdReal, visited))) return false;
  }
  return true;
}
