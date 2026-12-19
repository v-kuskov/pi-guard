// Deterministic shell rules: commands refused on sight, before the classifier is asked.
//
// Each rule here is a question of ownership, not of danger. The model may not place
// worktrees or create directories outside the working directory, because the agent
// runtime owns both. A refusal therefore explains the sanctioned route instead of the
// bare "Denied" the classifier path uses: the route is a different mechanism, so naming
// it teaches no evasion, while leaving it unnamed pushes the model to retry the same
// command with a different path.
import { basename, isAbsolute, resolve } from "node:path";
import { isTempPath, isWithin } from "./file-guard.ts";

export const WORKTREE_BLOCK_MESSAGE =
  "Blocked: pi owns worktree creation. Do not run git worktree add, move, lock, or repair. " +
  'For an isolated copy of the repo, pass isolation: "worktree" to the Agent tool; ' +
  "pi creates the worktree and reports the branch. " +
  "If you need a worktree for another purpose, stop and report what you need and why.";

export const OUTSIDE_DIR_BLOCK_MESSAGE =
  "Blocked: this creates a directory outside the working directory. " +
  "Create directories inside the project, or under the system temp directory for scratch work. " +
  "If the task needs a directory elsewhere, stop and report the path and the reason.";

export interface ShellRule {
  /** Reason written to the audit log. The model sees `message` instead. */
  name: string;
  message: string;
}

const WORKTREE_RULE: ShellRule = { name: "worktree command", message: WORKTREE_BLOCK_MESSAGE };
const OUTSIDE_DIR_RULE: ShellRule = { name: "directory outside the working directory", message: OUTSIDE_DIR_BLOCK_MESSAGE };

/** Statements of a command line, split on the separators every shell here honors. */
function statements(command: string): string[] {
  return command
    .split(/[;&|\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Words of one statement, with surrounding quotes removed. */
function tokenize(statement: string): string[] {
  const words: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(statement)) !== null) words.push(m[1] ?? m[2] ?? m[3]!);
  return words;
}

// git as the first word of a pipeline stage, bare or with the Windows extension.
const GIT_RE = /(^|[\\/])git(\.exe)?$/i;

// Subcommands that write: they add a worktree, relocate one, or take its lock.
const WORKTREE_WRITE = new Set(["add", "move", "repair", "lock", "unlock"]);

/** Whether the words name `git … worktree <write-subcommand>`, tolerating `git -C dir`. */
function isWorktreeWrite(words: string[]): boolean {
  const gitAt = words.findIndex((w) => GIT_RE.test(w));
  if (gitAt < 0) return false;
  const at = words.findIndex((w, i) => i > gitAt && w.toLowerCase() === "worktree");
  if (at < 0) return false;
  const sub = words.slice(at + 1).find((w) => !w.startsWith("-"));
  return sub !== undefined && WORKTREE_WRITE.has(sub.toLowerCase());
}

// Wrappers that carry a command as one quoted argument, so the words above stay glued
// together: `bash -c "git worktree add …"`, `Start-Process git -ArgumentList "worktree add …"`.
const LAUNCHER_RE = /^(?:bash|sh|zsh|dash|powershell|pwsh|cmd|cmd\.exe|start-process|invoke-expression|iex|call|eval)$/i;
const WORKTREE_INLINE_RE = /\bgit(?:\.exe)?\b[^;&|\n]*\bworktree\b\s+(add|move|repair|lock|unlock)\b/i;

/** Whether a launcher statement hides a worktree write inside a quoted argument. */
function isWrappedWorktreeWrite(words: string[], statement: string): boolean {
  return words.length > 0 && LAUNCHER_RE.test(basename(words[0]!)) && WORKTREE_INLINE_RE.test(statement);
}

// Commands that move the working directory for the statements after them, so a relative
// path is resolved against where the shell actually stands.
const CD_COMMANDS = new Set(["cd", "chdir", "set-location", "sl", "push-location", "pushd"]);

/** The directory the statements after a `cd` run in, or `base` when it cannot be read. */
function afterCd(words: string[], base: string): string {
  const target = words.slice(1).find((w) => !w.startsWith("-"));
  if (target === undefined || target === "~") return base;
  const clean = target.replace(/^["']|["']$/g, "");
  return isAbsolute(clean) ? resolve(clean) : resolve(base, clean);
}

const MKDIR = new Set(["mkdir", "md", "mkdir.exe", "md.exe"]);
const NEW_ITEM = new Set(["new-item", "ni"]);
const NEW_ITEM_SWITCHES = new Set(["-force", "-confirm", "-verbose", "-whatif", "-debug"]);
const NEW_ITEM_VALUE_FLAGS = new Set(["-path", "-name"]);
const NEW_ITEM_SKIP_FLAGS = new Set(["-itemtype", "-type"]);

/** The directory a `mkdir` or `New-Item -ItemType Directory` call creates, or null. */
function createdDir(words: string[]): string | null {
  const cmd = basename(words[0]!).toLowerCase();
  if (MKDIR.has(cmd)) {
    const target = words.slice(1).find((w) => !w.startsWith("-"));
    return target ?? null;
  }
  if (!NEW_ITEM.has(cmd)) return null;
  const lower = words.map((w) => w.toLowerCase());
  const typeAt = lower.findIndex((w) => NEW_ITEM_SKIP_FLAGS.has(w));
  const isDirectory = typeAt >= 0 && /^(directory|dir)$/i.test(words[typeAt + 1] ?? "");
  if (!isDirectory) return null;
  let target: string | null = null;
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    const l = w.toLowerCase();
    if (NEW_ITEM_SKIP_FLAGS.has(l) || NEW_ITEM_SWITCHES.has(l)) {
      if (NEW_ITEM_SKIP_FLAGS.has(l)) i++;
      continue;
    }
    if (NEW_ITEM_VALUE_FLAGS.has(l)) {
      target = words[i + 1] ?? target;
      i++;
      continue;
    }
    if (w.startsWith("-")) {
      i++;
      continue;
    }
    target = w;
  }
  return target;
}

/** Whether creating `target` escapes both the working directory and the temp scratch space. */
function escapes(target: string, base: string): boolean {
  const clean = target.trim().replace(/^["']|["']$/g, "");
  if (!clean) return false;
  if (isTempPath(clean)) return false;
  const abs = isAbsolute(clean) ? resolve(clean) : resolve(base, clean);
  if (isWithin(abs, base)) return false;
  return !isTempPath(abs);
}

/**
 * The rule a shell command breaks, or null to hand the command to the classifier.
 *
 * Checked in statement order, because `cd` changes the base every later path resolves
 * against. A rule refuses the whole call: the shell runs its statements as one command,
 * so there is no way to run the harmless half.
 */
export function shellRuleFor(command: string, cwd: string): ShellRule | null {
  let base = cwd;
  for (const statement of statements(command)) {
    const words = tokenize(statement);
    if (words.length === 0) continue;
    if (CD_COMMANDS.has(basename(words[0]!).toLowerCase())) {
      base = afterCd(words, base);
      continue;
    }
    if (isWorktreeWrite(words) || isWrappedWorktreeWrite(words, statement)) return WORKTREE_RULE;
    const dir = createdDir(words);
    if (dir !== null && escapes(dir, base)) return OUTSIDE_DIR_RULE;
  }
  return null;
}
