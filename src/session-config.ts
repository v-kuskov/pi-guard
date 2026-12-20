/** Session-scoped project/user guard configuration and whole-command glob policy. */
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import type { GuardMode } from "./footer.ts";

export interface GuardConfig {
  allow: string[];
  deny: string[];
  mode?: GuardMode;
}

export interface LoadedGuardConfig extends GuardConfig {
  invalid: boolean;
}

const GUARD_MODES: readonly GuardMode[] = ["on", "off", "allow", "deny"];
const EMPTY_CONFIG: GuardConfig = { allow: [], deny: [] };

/** The only two configuration locations; a root-level guard.json is deliberately absent. */
export function guardConfigPaths(cwd: string): { project: string; user: string } {
  const agentDir = process.env.PI_CODING_AGENT_DIR ?? join(homedir(), ".pi", "agent");
  return {
    project: join(cwd, ".pi", "guard.json"),
    user: join(agentDir, "guard.json"),
  };
}

function validPatterns(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((pattern) => typeof pattern === "string" && pattern.length > 0);
}

function parseConfig(source: string): GuardConfig {
  const value: unknown = JSON.parse(source);
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("guard configuration must be an object");
  }
  const record = value as Record<string, unknown>;
  if (Object.keys(record).some((key) => key !== "allow" && key !== "deny" && key !== "mode")) {
    throw new Error("guard configuration contains unknown fields");
  }
  if (record.allow !== undefined && !validPatterns(record.allow)) {
    throw new Error("allow must be an array of non-empty strings");
  }
  if (record.deny !== undefined && !validPatterns(record.deny)) {
    throw new Error("deny must be an array of non-empty strings");
  }
  if (record.mode !== undefined && !GUARD_MODES.includes(record.mode as GuardMode)) {
    throw new Error('mode must be one of "on", "off", "allow", or "deny"');
  }
  return { allow: record.allow ?? [], deny: record.deny ?? [], mode: record.mode as GuardMode | undefined };
}

async function readConfig(path: string): Promise<GuardConfig> {
  let source: string;
  try {
    source = await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return EMPTY_CONFIG;
    throw error;
  }
  return parseConfig(source);
}

/** Load one stable snapshot. Any existing invalid/unreadable file invalidates the whole policy. */
export async function loadGuardConfig(cwd: string): Promise<LoadedGuardConfig> {
  const paths = guardConfigPaths(cwd);
  try {
    const [project, user] = await Promise.all([readConfig(paths.project), readConfig(paths.user)]);
    return {
      allow: [...project.allow, ...user.allow],
      deny: [...project.deny, ...user.deny],
      mode: project.mode ?? user.mode ?? "on",
      invalid: false,
    };
  } catch {
    return { allow: [], deny: [], mode: "on", invalid: true };
  }
}

/** OpenCode-style whole-command wildcards; every other character, including backslash, is literal. */
function matchesCommandPattern(command: string, pattern: string): boolean {
  if (pattern.endsWith(" *") && matchesGlob(command, pattern.slice(0, -2))) return true;
  return matchesGlob(command, pattern);
}

function matchesGlob(command: string, pattern: string): boolean {
  const characters = Array.from(command);
  const glob = Array.from(pattern);
  let commandAt = 0;
  let patternAt = 0;
  let starAt = -1;
  let starCommandAt = 0;

  while (commandAt < characters.length) {
    if (patternAt < glob.length && (glob[patternAt] === "?" || glob[patternAt] === characters[commandAt])) {
      commandAt++;
      patternAt++;
    } else if (patternAt < glob.length && glob[patternAt] === "*") {
      starAt = patternAt++;
      starCommandAt = commandAt;
    } else if (starAt >= 0) {
      patternAt = starAt + 1;
      commandAt = ++starCommandAt;
    } else {
      return false;
    }
  }
  while (patternAt < glob.length && glob[patternAt] === "*") patternAt++;
  return patternAt === glob.length;
}

/** Deny always wins across both files; allow is evaluated independently for each raw command. */
export function commandPolicyDecision(command: string, config: GuardConfig): "deny" | "allow" | "ask" {
  if (config.deny.some((pattern) => matchesCommandPattern(command, pattern))) return "deny";
  if (config.allow.some((pattern) => matchesCommandPattern(command, pattern))) return "allow";
  return "ask";
}
