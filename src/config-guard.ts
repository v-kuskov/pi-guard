/** Best-effort recognition of direct bash modifications to guard configuration. */
import { basename, isAbsolute, resolve } from "node:path";
import { isWithin } from "./file-guard.ts";
import { guardConfigPaths } from "./session-config.ts";
import { splitRawCommands } from "./raw-commands.ts";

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
export function modifiesGuardConfig(command: string, cwd: string): boolean {
  for (const raw of splitRawCommands(command)) {
    if (redirectionTargets(raw).some((path) => isConfigPath(path, cwd))) return true;
    const tokens = words(raw);
    if (tokens.length === 0) continue;
    const commandName = basename(tokens[0]!.value).toLowerCase().replace(/\.exe$/, "");
    const args = tokens.slice(1).map((token) => token.value);
    const operands = args.filter((arg) => !arg.startsWith("-"));
    if (commandName === "tee" && operands.some((path) => isConfigPath(path, cwd))) return true;
    if ((commandName === "cp" || commandName === "copy" || commandName === "mv" || commandName === "move") &&
        operands.length >= 2 && isConfigPath(operands[operands.length - 1]!, cwd, true)) return true;
    if ((commandName === "rm" || commandName === "del" || commandName === "erase") &&
        operands.some((path) => isConfigPath(path, cwd, true))) return true;
  }
  return false;
}
