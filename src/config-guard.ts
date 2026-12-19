/** Best-effort recognition of direct bash modifications to guard configuration. */
import { basename, isAbsolute, resolve } from "node:path";
import { isWithin } from "./file-guard.ts";
import { guardConfigPaths } from "./session-config.ts";
import { splitRawCommandInput } from "./raw-commands.ts";

interface Word {
  value: string;
  quoted: boolean;
}

/** Small shell-word reader for static paths; expansions remain deliberately unrecognized. */
function words(command: string): Word[] {
  const result: Word[] = [];
  let value = "";
  let quote = "";
  let quoted = false;
  let escaped = false;
  const push = () => {
    if (value || quoted) result.push({ value, quoted });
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

function isConfigPath(path: string, cwd: string, includeParents = false): boolean {
  const clean = path.trim();
  if (!clean || /[$%\`]/.test(clean)) return false;
  const target = isAbsolute(clean) ? resolve(clean) : resolve(cwd, clean);
  return Object.values(guardConfigPaths(cwd)).some((configPath) =>
    isWithin(target, configPath) || (includeParents && isWithin(configPath, target)),
  );
}

function redirectionTargets(command: string): string[] {
  const targets: string[] = [];
  const redirection = /(?:^|\s|[^\s;&|])(?:\d*>>?|&>>?|\d+>&\d*)\s*("[^"]*"|'[^']*'|[^\s;&|]+)/g;
  for (const match of command.matchAll(redirection)) targets.push(match[1]!);
  return targets.map((target) => words(target)[0]?.value ?? target);
}

/** Recognize direct static writes; dynamic and indirect modification remains out of scope. */
export async function modifiesGuardConfig(command: string, cwd: string): Promise<boolean> {
  const split = await splitRawCommandInput(command);
  // A parser failure must not hide a recognizable static config write behind
  // a configured allow. Recovery is deliberately conservative and only used
  // for malformed input; valid dynamic forms retain their accepted limitation.
  const rawCommands = split.malformed ? recoverySegments(command) : split.commands;
  for (const raw of rawCommands) {
    if (redirectionTargets(raw).some((path) => isConfigPath(path, cwd))) return true;
    const tokens = words(raw);
    if (tokens.length === 0) continue;
    const commandName = basename(tokens[0]!.value).toLowerCase().replace(/\.exe$/, "");
    const args = tokens.slice(1).map((token) => token.value);
    const operands = args.filter((arg) => !arg.startsWith("-"));
    if (commandName === "tee" && operands.some((path) => isConfigPath(path, cwd))) return true;
    if (["cp", "copy", "mv", "move"].includes(commandName)) {
      const targetDirectory = copyMoveTargetDirectory(args);
      if (targetDirectory !== undefined && isConfigPath(targetDirectory, cwd, true)) return true;
      // Every static source and destination can name or contain guard config.
      // This deliberately remains best-effort for dynamic/indirect shell forms.
      if (operands.some((path) => isConfigPath(path, cwd, true))) return true;
    }
    if ((commandName === "rm" || commandName === "del" || commandName === "erase") &&
        operands.some((path) => isConfigPath(path, cwd, true))) return true;
  }
  return false;
}

/** Conservative operator recovery for config recognition after parser failure. */
function recoverySegments(command: string): string[] {
  return command
    .split(/&&|\|\||[;|\r\n&]/)
    .map((segment) => segment.trim())
    .filter(Boolean);
}

/** Recognized cp/mv target-directory option, including attached and long forms. */
function copyMoveTargetDirectory(args: string[]): string | undefined {
  for (let index = 0; index < args.length; index++) {
    const arg = args[index]!;
    if (arg === "-t" || arg === "--target-directory") return args[index + 1];
    if (arg.startsWith("-t") && arg.length > 2 && !arg.startsWith("--")) return arg.slice(2);
    if (arg.startsWith("--target-directory=")) return arg.slice("--target-directory=".length);
  }
  return undefined;
}
