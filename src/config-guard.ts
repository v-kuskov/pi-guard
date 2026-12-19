/** Best-effort recognition of direct bash modifications to guard configuration. */
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { RedirOperator, type CallExpr, type Redirect } from "sh-syntax";
import { isWithin } from "./file-guard.ts";
import { guardConfigPaths } from "./session-config.ts";
import type { RawCommandSplit } from "./raw-commands.ts";

function staticWord(word: { start: number; end: number }, input: string): string | undefined {
  const words = shellWords(input.slice(word.start, word.end));
  return words.length === 1 ? words[0] : undefined;
}

function resolvedPath(path: string, cwd: string): string | undefined {
  const clean = path.trim();
  if (!clean || /[$%\`]/.test(clean)) return undefined;
  return isAbsolute(clean) ? resolve(clean) : resolve(cwd, clean);
}

function isConfigPath(path: string, cwd: string, includeParents = false): boolean {
  const target = resolvedPath(path, cwd);
  if (!target) return false;
  return Object.values(guardConfigPaths(cwd)).some((configPath) =>
    isWithin(target, configPath) || (includeParents && isWithin(configPath, target)),
  );
}

/** A copy/move destination can overwrite the file itself or a sibling in its parent. */
function isConfigDestination(path: string, cwd: string): boolean {
  const target = resolvedPath(path, cwd);
  if (!target) return false;
  return Object.values(guardConfigPaths(cwd)).some((configPath) =>
    isWithin(target, configPath) || target === dirname(configPath),
  );
}

const WRITE_REDIRECTIONS = new Set<number>([
  RedirOperator.RdrOut,
  RedirOperator.AppOut,
  RedirOperator.RdrInOut,
  RedirOperator.RdrClob,
  RedirOperator.AppClob,
  RedirOperator.RdrAll,
  RedirOperator.RdrAllClob,
  RedirOperator.AppAll,
  RedirOperator.AppAllClob,
]);

function redirectModifiesConfig(redirection: Redirect, cwd: string, input: string): boolean {
  const target = redirection.word ? staticWord(redirection.word, input) : undefined;
  if (target === undefined) return false;
  if (redirection.op === RedirOperator.DplOut) {
    // >&file writes a file only without an explicit source fd and a non-fd target.
    return redirection.n === null && !/^\d+$/.test(target) && isConfigPath(target, cwd);
  }
  return WRITE_REDIRECTIONS.has(redirection.op) && isConfigPath(target, cwd);
}

type CommandWord = string | undefined;

function commandModifiesConfig(values: CommandWord[], cwd: string): boolean {
  if (values.length === 0 || values[0] === undefined) return false;
  const commandName = basename(values[0]).toLowerCase().replace(/\.exe$/, "");
  const args = values.slice(1);
  // Keep unresolved words in their original positions: dropping them changes
  // cp/mv source and destination roles. Dynamic paths remain unrecognized.
  const operands = args.filter((arg) => arg === undefined || !arg.startsWith("-"));
  if (commandName === "tee") {
    return operands.some((path) => path !== undefined && isConfigPath(path, cwd));
  }
  if (["cp", "copy", "mv", "move"].includes(commandName)) {
    const copyMove = copyMoveOperands(args);
    const { targetDirectory, hasTargetDirectory } = copyMove;
    if (hasTargetDirectory && targetDirectory !== undefined && isConfigDestination(targetDirectory, cwd)) return true;
    const moving = commandName === "mv" || commandName === "move";
    const sources = hasTargetDirectory ? copyMove.operands : copyMove.operands.slice(0, -1);
    const destinations = hasTargetDirectory ? [] : copyMove.operands.slice(-1);
    // Copying from config is a read; moving its source or parent removes it.
    if (moving && sources.some((path) => path !== undefined && isConfigPath(path, cwd, true))) return true;
    return destinations.some((path) => path !== undefined && isConfigDestination(path, cwd));
  }
  if (commandName === "rm" || commandName === "del" || commandName === "erase") {
    return operands.some((path) => path !== undefined && isConfigPath(path, cwd, true));
  }
  return false;
}

function callModifiesConfig(call: CallExpr, cwd: string, input: string): boolean {
  const args = call.args.map((word) => staticWord(word, input));
  return commandModifiesConfig(args, cwd);
}

/** Walk parser nodes so nested wrappers/substitutions cannot hide recognized writes. */
function astModifiesConfig(node: unknown, cwd: string, input: string): boolean {
  if (Array.isArray(node)) return node.some((child) => astModifiesConfig(child, cwd, input));
  if (node === null || typeof node !== "object") return false;
  const record = node as Record<string, unknown>;
  if (record.type === "Redirect" && redirectModifiesConfig(node as Redirect, cwd, input)) return true;
  if (record.type === "CallExpr" && callModifiesConfig(node as CallExpr, cwd, input)) return true;
  return Object.values(record).some((child) => astModifiesConfig(child, cwd, input));
}

/** Recognize direct static writes; dynamic and indirect modification remains out of scope. */
export function modifiesGuardConfig(split: RawCommandSplit, cwd: string): boolean {
  if (!split.malformed && split.file) return astModifiesConfig(split.file.stmts, cwd, split.input);
  // Recovery is deliberately conservative and only used for malformed input.
  return recoverySegments(split.input).some((raw) => recoveredModifiesConfig(raw, cwd));
}

interface CopyMoveOperands {
  operands: CommandWord[];
  targetDirectory: CommandWord;
  hasTargetDirectory: boolean;
}

/** Static cp/mv operands, excluding options and their values. */
function copyMoveOperands(args: CommandWord[]): CopyMoveOperands {
  const operands: CommandWord[] = [];
  let targetDirectory: CommandWord;
  let hasTargetDirectory = false;
  let options = true;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index]!;
    if (arg === undefined || !options || arg === "-" || !arg.startsWith("-")) {
      operands.push(arg);
      continue;
    }
    if (arg === "--") {
      options = false;
      continue;
    }
    if (arg === "-t" || arg === "--target-directory") {
      hasTargetDirectory = true;
      targetDirectory = args[++index];
      continue;
    }
    if (arg.startsWith("--target-directory=")) {
      hasTargetDirectory = true;
      targetDirectory = arg.slice("--target-directory=".length);
      continue;
    }
    if (arg === "-S" || arg === "--suffix") {
      index++;
      continue;
    }
    if (arg.startsWith("--")) continue;
    const short = arg.slice(1);
    for (let offset = 0; offset < short.length; offset++) {
      const option = short[offset];
      if (option !== "t" && option !== "S") continue;
      const attached = short.slice(offset + 1);
      if (attached) {
        if (option === "t") {
          hasTargetDirectory = true;
          targetDirectory = attached;
        }
      } else {
        const value = args[++index];
        if (option === "t") {
          hasTargetDirectory = true;
          targetDirectory = value;
        }
      }
      break;
    }
  }
  return { operands, targetDirectory, hasTargetDirectory };
}

/** Conservative operator recovery for config recognition after parser failure. */
function recoverySegments(command: string): string[] {
  return command
    .split(/&&|\|\||[;\r\n]|(?<!>)\|(?!\|)|(?<!>)&(?![<>]|\d)/)
    .map((segment) => segment.trim())
    .filter(Boolean);
}

function recoveredModifiesConfig(command: string, cwd: string): boolean {
  return recoveryRedirectionTargets(command).some((path) => isConfigPath(path, cwd)) ||
    commandModifiesConfig(shellWords(recoveryWithoutRedirections(command)), cwd);
}

// Recovery is intentionally conservative because malformed input has no AST.
// Match write operators longest-first, including >| and unnumbered >&file.
// A numbered >& word is descriptor duplication/ambiguous syntax, not a file.
const RECOVERED_REDIRECTION =
  /(^|\s|[^\s;&|])(\d*(?:>>?|<>|>&|>\|)|&>>?|&\d+>>?)\s*("[^"]*"|'[^']*'|[^\s;&|]+)/g;

function recoveryWithoutRedirections(command: string): string {
  return command.replace(RECOVERED_REDIRECTION, "$1");
}

function recoveryRedirectionTargets(command: string): string[] {
  const targets: string[] = [];
  for (const match of command.matchAll(RECOVERED_REDIRECTION)) {
    const operator = match[2]!;
    const target = shellWords(match[3]!)[0] ?? match[3]!;
    // With an explicit source fd, Bash treats a non-numeric >& target as an
    // ambiguous redirect rather than creating that file.
    if (/^\d+>&$/.test(operator) && !/^\d+$/.test(target)) continue;
    targets.push(target);
  }
  return targets;
}

/** Small shell-word reader for static source slices and malformed-input recovery. */
function shellWords(command: string): string[] {
  const result: string[] = [];
  let value = "";
  let quote = "";
  let quoted = false;
  let escaped = false;
  const push = () => {
    if (value || quoted) result.push(value);
    value = "";
    quoted = false;
  };
  for (let index = 0; index < command.length; index++) {
    const char = command[index]!;
    if (escaped) {
      value += char;
      escaped = false;
      continue;
    }
    if (char === "\\" && quote !== "'" && /[\s"'\\;&|<>`$]/.test(command[index + 1] ?? "")) {
      escaped = true;
      quoted = true;
      continue;
    }
    if (quote) {
      if (char === quote) quote = "";
      else value += char;
      quoted = true;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      quoted = true;
      continue;
    }
    if (/\s/.test(char)) push();
    else value += char;
  }
  push();
  return result;
}
