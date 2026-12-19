import { LangVariant, parse, type CallExpr, type Word } from "sh-syntax";
import { isSafeSearchPath } from "./file-guard.ts";
import { commandPolicyDecision, type GuardConfig } from "./session-config.ts";

export type CommandOutcome = "deny" | "allow" | "read-only" | "ask";

export interface CommandAnalysis {
  raw: string;
  outcome: CommandOutcome;
}

/** Configured deny and allow decisions take precedence over built-in analysis. */
export async function analyzeCommands(
  rawCommands: readonly string[],
  config: GuardConfig,
  cwd = process.cwd(),
): Promise<CommandAnalysis[]> {
  const analyses: CommandAnalysis[] = [];
  for (const raw of rawCommands) {
    const policy = commandPolicyDecision(raw, config);
    const outcome = policy === "ask" && (await isReadOnlyCommand(raw, cwd)) ? "read-only" : policy;
    analyses.push({ raw, outcome });
  }
  return analyses;
}

async function isReadOnlyCommand(raw: string, cwd: string): Promise<boolean> {
  let file;
  try {
    file = await parse(raw, { variant: LangVariant.LangBash, recoverErrors: 0 });
  } catch {
    return false;
  }
  if (file.stmts.length !== 1) return false;
  const stmt = file.stmts[0];
  if (
    stmt.cmd?.type !== "CallExpr" ||
    stmt.negated ||
    stmt.background ||
    stmt.coprocess ||
    stmt.disown ||
    stmt.redirs.length > 0
  ) {
    return false;
  }
  const call = stmt.cmd;
  if (call.assigns.length > 0) return false;
  const args = staticArguments(call);
  if (!args || args.length === 0 || !args[0].literal) return false;
  if (args[0].value === "pwd") {
    return args.slice(1).every((arg) => arg.literal && arg.safeLiteral && /^-[LP]+$/.test(arg.value));
  }
  if (args[0].value === "ls") return isRecognizedLs(args.slice(1), cwd);
  if (args[0].value === "git") return isSafeGit(args.slice(1));
  if (args[0].value === "grep") return isSafeGrep(args.slice(1), cwd);
  if (args[0].value === "rg") return isSafeRg(args.slice(1), cwd);
  if (args[0].value === "find") return isSafeFind(args.slice(1), cwd);
  if (args[0].value === "fd") return isSafeFd(args.slice(1), cwd);
  return false;
}

interface StaticWord {
  value: string;
  /** True when the word was not assembled from adjacent shell words. */
  literal: boolean;
  /** False for unquoted globs, tilde expansion, and backslash escapes. */
  safeLiteral: boolean;
}

function staticArguments(call: CallExpr): StaticWord[] | undefined {
  const args: StaticWord[] = [];
  for (const word of call.args) {
    const value = staticWord(word);
    if (!value) return undefined;
    args.push(value);
  }
  return args;
}

function staticWord(word: Word): StaticWord | undefined {
  let value = "";
  let safeLiteral = true;
  for (const part of word.parts) {
    if (part.type === "Lit") {
      if (/[*?\[\\]/.test(part.value) || (value.length === 0 && part.value.startsWith("~"))) {
        safeLiteral = false;
      }
      value += part.value;
    } else if (part.type === "SglQuoted") {
      value += part.value;
    } else if (part.type === "DblQuoted" && part.parts.every((nested) => nested.type === "Lit")) {
      value += part.parts.map((nested) => nested.value).join("");
    } else {
      return undefined;
    }
  }
  return { value, literal: word.parts.length === 1, safeLiteral };
}

type OptionKind = "flag" | "required" | "optional";
interface Option {
  kind: OptionKind;
  values?: readonly string[];
  pattern?: RegExp;
  validate?: (value: string) => boolean;
}
type OptionTable = Readonly<Record<string, Option>>;

const flag = (): Option => ({ kind: "flag" });
const required = (values?: readonly string[], pattern?: RegExp, validate?: (value: string) => boolean): Option =>
  ({ kind: "required", values, pattern, validate });
const optional = (values?: readonly string[], pattern?: RegExp, validate?: (value: string) => boolean): Option =>
  ({ kind: "optional", values, pattern, validate });

function withShortFlags(flags: string, options: OptionTable): OptionTable {
  const shorts = Object.fromEntries(Array.from(flags, (name) => [`-${name}`, flag()]));
  return { ...shorts, ...options };
}

function omitOptions(options: OptionTable, ...names: string[]): OptionTable {
  return Object.fromEntries(Object.entries(options).filter(([name]) => !names.includes(name)));
}

interface ParsedOptions {
  operands: StaticWord[];
  paths: StaticWord[];
  values: Map<string, string | true>;
  separated: boolean;
  stoppedAtOperand: boolean;
}

/** Exact long options and clustered short options; optional values must be attached. */
function parseOptions(
  args: StaticWord[],
  options: OptionTable,
  numericShortLimit = false,
  stopAtFirstOperand = false,
): ParsedOptions | undefined {
  const parsed: ParsedOptions = {
    operands: [],
    paths: [],
    values: new Map(),
    separated: false,
    stoppedAtOperand: false,
  };
  for (let index = 0; index < args.length; index++) {
    const word = args[index];
    if (!word.safeLiteral) return undefined;
    const arg = word.value;
    if (parsed.separated || parsed.stoppedAtOperand) {
      parsed.paths.push(word);
      continue;
    }
    if (arg === "--") {
      parsed.separated = true;
      continue;
    }
    if (!arg.startsWith("-") || arg === "-") {
      parsed.operands.push(word);
      if (stopAtFirstOperand) parsed.stoppedAtOperand = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const equalAt = arg.indexOf("=");
      const name = equalAt < 0 ? arg : arg.slice(0, equalAt);
      const attached = equalAt < 0 ? undefined : arg.slice(equalAt + 1);
      const option = options[name];
      if (!option || (option.kind === "flag" && attached !== undefined)) return undefined;
      if (option.kind === "flag") {
        parsed.values.set(name, true);
        continue;
      }
      let value: string | true = attached ?? true;
      if (attached === undefined && option.kind === "required") {
        const next = args[++index];
        if (!next?.safeLiteral || !next.value) return undefined;
        value = next.value;
      }
      if (value !== true && !validOptionValue(option, value)) return undefined;
      parsed.values.set(name, value);
      continue;
    }
    const short = arg.slice(1);
    if (numericShortLimit && /^[0-9]+$/.test(short)) continue;
    for (let offset = 0; offset < short.length; offset++) {
      const name = `-${short[offset]}`;
      const option = options[name];
      if (!option) return undefined;
      if (option.kind === "flag") {
        parsed.values.set(name, true);
        continue;
      }
      const attached = short.slice(offset + 1);
      let value: string | true = attached || true;
      if (!attached && option.kind === "required") {
        const next = args[++index];
        if (!next?.safeLiteral || !next.value) return undefined;
        value = next.value;
      }
      if (value !== true && !validOptionValue(option, value)) return undefined;
      parsed.values.set(name, value);
      break;
    }
  }
  return parsed;
}

function validOptionValue(option: Option, value: string): boolean {
  return (!option.values || option.values.includes(value)) &&
    (!option.pattern || option.pattern.test(value)) &&
    (!option.validate || option.validate(value));
}

const numeric = /^[0-9]+$/;
const similarity = /^(?:[0-9]+%?)?$/;
const GREP_OPTIONS: OptionTable = withShortFlags("EFGHIPabchilLnoqrsvwxzTUZu", {
  "-e": required(),
  "-m": required(undefined, numeric),
  "-d": required(["read", "skip"]),
  "-D": required(["read", "skip"]),
  "-B": required(undefined, numeric),
  "-A": required(undefined, numeric),
  "-C": required(undefined, numeric),
  "--extended-regexp": flag(),
  "--fixed-strings": flag(),
  "--basic-regexp": flag(),
  "--perl-regexp": flag(),
  "--regexp": required(),
  "--ignore-case": flag(),
  "--word-regexp": flag(),
  "--line-regexp": flag(),
  "--null-data": flag(),
  "--no-messages": flag(),
  "--invert-match": flag(),
  "--max-count": required(undefined, numeric),
  "--byte-offset": flag(),
  "--line-number": flag(),
  "--line-buffered": flag(),
  "--with-filename": flag(),
  "--no-filename": flag(),
  "--only-matching": flag(),
  "--quiet": flag(),
  "--silent": flag(),
  "--text": flag(),
  "--binary-files": required(["binary", "text", "without-match"]),
  "--directories": required(["read", "skip"]),
  "--devices": required(["read", "skip"]),
  "--recursive": flag(),
  "--include": required(),
  "--exclude": required(),
  "--exclude-dir": required(),
  "--files-without-match": flag(),
  "--files-with-matches": flag(),
  "--count": flag(),
  "--initial-tab": flag(),
  "--null": flag(),
  "--before-context": required(undefined, numeric),
  "--after-context": required(undefined, numeric),
  "--context": required(undefined, numeric),
  "--color": optional(["always", "never", "auto"]),
  "--colour": optional(["always", "never", "auto"]),
  "--binary": flag(),
  "--unix-byte-offsets": flag(),
});

const RG_OPTIONS: OptionTable = withShortFlags("abcFiIlnNopqsvwxSU", {
  "-e": required(),
  "-E": required(),
  "-g": required(),
  "-m": required(undefined, numeric),
  "-t": required(),
  "-T": required(),
  "-j": required(undefined, numeric),
  "-r": required(),
  "-d": required(undefined, numeric),
  "-A": required(undefined, numeric),
  "-B": required(undefined, numeric),
  "-C": required(undefined, numeric),
  "-M": required(undefined, numeric),
  "--regexp": required(),
  "--glob": required(),
  "--iglob": required(),
  "--type": required(),
  "--type-not": required(),
  "--max-count": required(undefined, numeric),
  "--max-depth": required(undefined, numeric),
  "--after-context": required(undefined, numeric),
  "--before-context": required(undefined, numeric),
  "--context": required(undefined, numeric),
  "--max-columns": required(undefined, numeric),
  "--threads": required(undefined, numeric),
  "--replace": required(),
  "--text": flag(),
  "--no-text": flag(),
  "--fixed-strings": flag(),
  "--no-fixed-strings": flag(),
  "--ignore-case": flag(),
  "--case-sensitive": flag(),
  "--smart-case": flag(),
  "--line-number": flag(),
  "--no-line-number": flag(),
  "--column": flag(),
  "--no-column": flag(),
  "--with-filename": flag(),
  "--no-filename": flag(),
  "--heading": flag(),
  "--no-heading": flag(),
  "--count": flag(),
  "--count-matches": flag(),
  "--files-with-matches": flag(),
  "--files-without-match": flag(),
  "--files": flag(),
  "--only-matching": flag(),
  "--quiet": flag(),
  "--invert-match": flag(),
  "--word-regexp": flag(),
  "--line-regexp": flag(),
  "--multiline": flag(),
  "--no-multiline": flag(),
  "--hidden": flag(),
  "--no-hidden": flag(),
  "--no-ignore": flag(),
  "--no-ignore-vcs": flag(),
  "--no-ignore-parent": flag(),
  "--no-ignore-global": flag(),
  "--no-ignore-dot": flag(),
  "--no-ignore-exclude": flag(),
  "--color": required(["always", "never", "auto", "ansi"]),
  "--colors": required(),
  "--no-config": flag(),
  "--null": flag(),
  "--passthru": flag(),
  "--max-columns-preview": flag(),
  "--sort": required(["none", "path", "modified", "accessed", "created"]),
  "--sortr": required(["none", "path", "modified", "accessed", "created"]),
});

const FD_OPTIONS: OptionTable = withShortFlags("HIisgFap01q", {
  "-d": required(undefined, numeric),
  "-E": required(),
  "-t": required(),
  "-e": required(),
  "-S": required(),
  "-c": required(["auto", "always", "never"]),
  "-j": required(undefined, numeric),
  "--hidden": flag(),
  "--no-ignore": flag(),
  "--case-sensitive": flag(),
  "--ignore-case": flag(),
  "--glob": flag(),
  "--fixed-strings": flag(),
  "--absolute-path": flag(),
  "--no-ignore-vcs": flag(),
  "--no-require-git": flag(),
  "--no-ignore-parent": flag(),
  "--unrestricted": flag(),
  "--regex": flag(),
  "--and": required(),
  "--relative-path": flag(),
  "--no-follow": flag(),
  "--full-path": flag(),
  "--print0": flag(),
  "--max-depth": required(undefined, numeric),
  "--min-depth": required(undefined, numeric),
  "--exact-depth": required(undefined, numeric),
  "--exclude": required(),
  "--prune": flag(),
  "--type": required(),
  "--extension": required(),
  "--size": required(),
  "--changed-within": required(),
  "--change-newer-than": required(),
  "--newer": required(),
  "--changed-after": required(),
  "--changed-before": required(),
  "--change-older-than": required(),
  "--older": required(),
  "--format": required(),
  "--color": required(["auto", "always", "never"]),
  "--hyperlink": optional(["auto", "always", "never"]),
  "--ignore-contain": required(),
  "--threads": required(undefined, numeric),
  "--max-results": required(undefined, numeric),
  "--quiet": flag(),
  "--has-results": flag(),
  "--show-errors": flag(),
  "--path-separator": required(),
  "--strip-cwd-prefix": optional(["auto", "always", "never"]),
  "--one-file-system": flag(),
});

const LS_OPTIONS: OptionTable = withShortFlags("aAbBcCdDfFgGhHiIkKlLmnNoOpqQrRsStTuUvxX1Z", {
  "-I": required(),
  "-T": required(undefined, numeric),
  "-w": required(undefined, numeric),
  "--all": flag(),
  "--almost-all": flag(),
  "--author": flag(),
  "--escape": flag(),
  "--block-size": required(),
  "--ignore-backups": flag(),
  "--classify": optional(["always", "auto", "never"]),
  "--color": optional(["always", "auto", "never"]),
  "--context": flag(),
  "--directory": flag(),
  "--dired": flag(),
  "--dereference": flag(),
  "--dereference-command-line": flag(),
  "--dereference-command-line-symlink-to-dir": flag(),
  "--file-type": flag(),
  "--format": required(["across", "commas", "horizontal", "long", "single-column", "verbose", "vertical"]),
  "--full-time": flag(),
  "--group-directories-first": flag(),
  "--no-group-directories-first": flag(),
  "--hide": required(),
  "--hyperlink": optional(["always", "auto", "never"]),
  "--human-readable": flag(),
  "--si": flag(),
  "--ignore": required(),
  "--indicator-style": required(["none", "slash", "file-type", "classify"]),
  "--inode": flag(),
  "--long": flag(),
  "--numeric-uid-gid": flag(),
  "--no-group": flag(),
  "--literal": flag(),
  "--quote-name": flag(),
  "--quoting-style": required(["literal", "shell", "shell-always", "shell-escape", "shell-escape-always", "c", "escape"]),
  "--reverse": flag(),
  "--recursive": flag(),
  "--size": flag(),
  "--sort": required(["none", "time", "size", "extension", "width"]),
  "--time": required(["atime", "access", "use", "ctime", "status", "birth", "creation"]),
  "--time-style": required(undefined, undefined, (value) =>
    ["long-iso", "full-iso", "iso", "locale"].includes(value) || /^\+.+/.test(value)),
  "--tabsize": required(undefined, numeric),
  "--width": required(undefined, numeric),
  "--zero": flag(),
  "--help": flag(),
  "--version": flag(),
});

const GIT_STATUS_OPTIONS: OptionTable = withShortFlags("sbzv", {
  "-M": optional(undefined, similarity),
  "-u": optional(["no", "normal", "all"]),
  "--short": flag(),
  "--branch": flag(),
  "--verbose": flag(),
  "--show-stash": flag(),
  "--no-show-stash": flag(),
  "--ahead-behind": flag(),
  "--no-ahead-behind": flag(),
  "--porcelain": optional(["v1", "v2"]),
  "--long": flag(),
  "--null": flag(),
  "--untracked-files": optional(["no", "normal", "all"]),
  "--ignored": optional(["traditional", "matching", "no"]),
  "--ignore-submodules": optional(["none", "untracked", "dirty", "all"]),
  "--column": optional(undefined, /^(always|auto|never)(,(column|dense|nodense)){0,2}$/),
  "--color": optional(["always", "auto", "never"]),
  "--no-color": flag(),
  "--no-renames": flag(),
  "--renames": flag(),
  "--find-renames": optional(undefined, similarity),
});

const GIT_DIFF_OPTIONS: OptionTable = withShortFlags("puabRBz", {
  "-U": required(undefined, numeric),
  "-M": optional(undefined, similarity),
  "-C": optional(undefined, similarity),
  "-S": required(),
  "-G": required(),
  "--cached": flag(),
  "--staged": flag(),
  "--merge-base": flag(),
  "--patch": flag(),
  "--raw": flag(),
  "--patch-with-raw": flag(),
  "--patch-with-stat": flag(),
  "--stat": optional(undefined, /^[0-9]*(?:,[0-9]*){0,2}$/),
  "--numstat": flag(),
  "--shortstat": flag(),
  "--summary": flag(),
  "--name-only": flag(),
  "--name-status": flag(),
  "--full-index": flag(),
  "--binary": flag(),
  "--text": flag(),
  "--find-copies-harder": flag(),
  "--pickaxe-all": flag(),
  "--pickaxe-regex": flag(),
  "--check": flag(),
  "--exit-code": flag(),
  "--quiet": flag(),
  "--no-ext-diff": flag(),
  "--no-textconv": flag(),
  "--no-color": flag(),
  "--no-renames": flag(),
  "--renames": flag(),
  "--ignore-space-at-eol": flag(),
  "--ignore-space-change": flag(),
  "--ignore-all-space": flag(),
  "--ignore-blank-lines": flag(),
  "--ita-invisible-in-index": flag(),
  "--ita-visible-in-index": flag(),
  "--color": optional(["always", "auto", "never"]),
  "--color-moved": optional(["no", "false", "true", "plain", "blocks", "zebra", "dimmed-zebra"]),
  "--color-moved-ws": optional(["no", "false", "true", "plain", "blocks", "zebra", "dimmed-zebra"]),
  "--diff-algorithm": required(["myers", "minimal", "patience", "histogram"]),
  "--unified": required(undefined, numeric),
  "--inter-hunk-context": required(undefined, numeric),
  "--abbrev": optional(undefined, numeric),
  "--find-renames": optional(undefined, similarity),
  "--find-copies": optional(undefined, similarity),
  "--diff-filter": required(undefined, /^[A-Z*a-z]+$/),
  "--ignore-submodules": optional(["none", "untracked", "dirty", "all"]),
  "--anchored": required(),
  "--src-prefix": required(),
  "--dst-prefix": required(),
  "--no-prefix": flag(),
  "--line-prefix": required(),
  "--output-indicator-new": required(),
  "--output-indicator-old": required(),
  "--output-indicator-context": required(),
  "--word-diff": optional(["plain", "color", "porcelain", "none"]),
  "--word-diff-regex": required(),
  "--ws-error-highlight": required(undefined, /^(all|new|old|context)(,(all|new|old|context))*$/),
});

const noSignatureFormat = (value: string) => !/%G[?GSKFPT]/.test(value);
const GIT_LOG_OPTIONS: OptionTable = {
  ...omitOptions(GIT_DIFF_OPTIONS, "--cached", "--staged", "--merge-base"),
  ...withShortFlags("gEcFmPqs", {
    "-c": flag(),
    "-m": flag(),
    "-n": required(undefined, numeric),
    "--all": flag(),
    "--branches": optional(),
    "--tags": optional(),
    "--remotes": optional(),
    "--glob": optional(),
    "--exclude": required(),
    "--no-merges": flag(),
    "--merges": flag(),
    "--first-parent": flag(),
    "--full-history": flag(),
    "--simplify-merges": flag(),
    "--simplify-by-decoration": flag(),
    "--ancestry-path": flag(),
    "--reverse": flag(),
    "--graph": flag(),
    "--oneline": flag(),
    "--abbrev-commit": flag(),
    "--decorate": optional(["short", "full", "auto", "no"]),
    "--decorate-refs": required(),
    "--decorate-refs-exclude": required(),
    "--source": flag(),
    "--mailmap": flag(),
    "--use-mailmap": flag(),
    "--no-use-mailmap": flag(),
    "--no-notes": flag(),
    "--standard-notes": flag(),
    "--no-standard-notes": flag(),
    "--show-notes": optional(),
    "--notes": required(),
    "--follow": flag(),
    "--no-follow": flag(),
    "--walk-reflogs": flag(),
    "--reflog": flag(),
    "--cherry-mark": flag(),
    "--cherry-pick": flag(),
    "--left-right": flag(),
    "--right-only": flag(),
    "--symmetric": flag(),
    "--not": flag(),
    "--no-walk": optional(["sorted", "unsorted"]),
    "--do-walk": flag(),
    "--cc": flag(),
    "--dense-combined": flag(),
    "--combined-all-paths": flag(),
    "--no-patch": flag(),
    "--format": optional(undefined, undefined, noSignatureFormat),
    "--pretty": optional(undefined, undefined, noSignatureFormat),
    "--date": required(undefined, /^(default|relative|local|iso|iso8601|iso-strict|rfc|rfc2822|short|raw|unix|human|format:.+|format-local:.+)$/),
    "--max-count": required(undefined, numeric),
    "--skip": required(undefined, numeric),
    "--since": required(),
    "--after": required(),
    "--until": required(),
    "--before": required(),
    "--author": required(),
    "--committer": required(),
    "--grep": required(),
    "--all-match": flag(),
    "--invert-grep": flag(),
    "--basic-regexp": flag(),
    "--extended-regexp": flag(),
    "--fixed-strings": flag(),
    "--perl-regexp": flag(),
    "--remove-empty": flag(),
    "--sparse": flag(),
    "--no-show-signature": flag(),
  }),
};

const GIT_SHOW_OPTIONS: OptionTable = omitOptions(
  GIT_LOG_OPTIONS,
  "--all", "--branches", "--tags", "--remotes", "--glob", "--exclude",
  "--follow", "--no-follow", "--walk-reflogs", "-g", "--reflog",
  "--cherry-mark", "--cherry-pick", "--left-right", "--right-only", "--symmetric", "--not",
  "--no-walk", "--do-walk",
);

const GIT_BRANCH_OPTIONS: OptionTable = withShortFlags("vli", {
  "--verbose": flag(),
  "--list": flag(),
  "--show-current": flag(),
  "--color": optional(["always", "auto", "never"]),
  "--no-color": flag(),
  "--ignore-case": flag(),
  "--omit-empty": flag(),
  "--column": optional(undefined, /^(always|auto|never)(,(column|dense|nodense)){0,2}$/),
  "--no-column": flag(),
  "--sort": required(),
  "--abbrev": optional(undefined, numeric),
  "--no-abbrev": flag(),
  "--format": required(),
});

function isSafeGitBranch(args: StaticWord[]): boolean {
  if (args.length === 1 && args[0].literal && args[0].value === "--show-current") return true;
  const parsed = parseOptions(args, GIT_BRANCH_OPTIONS);
  if (!parsed || parsed.values.has("--show-current")) return false;
  const patterns = [...parsed.operands, ...parsed.paths];
  return patterns.length === 0 || parsed.values.has("--list") || parsed.values.has("-l");
}

function isSafeGitRemote(args: StaticWord[]): boolean {
  return args.length === 0 || (args.length === 1 && args[0].literal &&
    (args[0].value === "-v" || args[0].value === "--verbose"));
}

const GIT_REV_PARSE_STATE_OPTIONS = new Set([
  "--is-inside-git-dir",
  "--is-inside-work-tree",
  "--is-bare-repository",
  "--is-shallow-repository",
  "--local-env-vars",
  "--show-ref-format",
  "--show-ref-storage-format",
  "--show-object-storage-format",
]);
const GIT_REV_PARSE_REF_OPTIONS = new Set(["--all", "--branches", "--tags", "--remotes"]);

function isDirectGitRevParseRevision(value: string): boolean {
  if (/^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(value) || value === "HEAD") return true;
  if (!isSingleGitRevision(value) || /[~^:]/.test(value)) return false;
  return !value.endsWith(".") && value.split("/").every((component) =>
    !!component && component !== "." && component !== ".." &&
    !component.startsWith(".") && !component.endsWith(".lock"),
  );
}

function isSafeGitRevParse(args: StaticWord[]): boolean {
  if (args.length === 0 || args.some((arg) => !arg.safeLiteral)) return false;
  if (args.length === 1 && GIT_REV_PARSE_STATE_OPTIONS.has(args[0].value)) return args[0].literal;
  if (/^--show-object-format(?:=(?:storage|input|output|compat))?$/.test(args[0]?.value) && args.length === 1) {
    return args[0].literal;
  }
  if (args.every((arg) => arg.literal && GIT_REV_PARSE_REF_OPTIONS.has(arg.value))) return true;

  let index = 0;
  let mode: "object" | "abbrev-ref" | "symbolic-full-name" | undefined;
  let quiet = false;
  let revisions = 0;
  let endOfOptions = false;
  for (; index < args.length; index++) {
    const arg = args[index];
    if (!arg.literal) return false;
    const value = arg.value;
    if (endOfOptions) {
      if (mode === undefined || !isDirectGitRevParseRevision(value)) return false;
      revisions++;
      continue;
    }
    if (value === "--end-of-options") {
      if (mode === undefined || endOfOptions) return false;
      endOfOptions = true;
      continue;
    }
    if (value === "--verify") {
      if (mode !== undefined && mode !== "object") return false;
      mode = "object";
      continue;
    }
    if (value === "--quiet" || value === "-q") {
      if (mode !== undefined && mode !== "object") return false;
      quiet = true;
      continue;
    }
    const short = value.match(/^--short(?:=([0-9]+))?$/);
    if (short) {
      if ((mode !== undefined && mode !== "object") || (short[1] !== undefined && Number(short[1]) < 4)) return false;
      mode = "object";
      continue;
    }
    const abbrevRef = value.match(/^--abbrev-ref(?:=(strict|loose))?$/);
    if (abbrevRef) {
      if (mode !== undefined) return false;
      mode = "abbrev-ref";
      continue;
    }
    if (value === "--symbolic-full-name") {
      if (mode !== undefined) return false;
      mode = "symbolic-full-name";
      continue;
    }
    if (!isDirectGitRevParseRevision(value)) return false;
    revisions++;
  }
  return revisions === 1 && (mode !== undefined || args.length === 1) && (!quiet || mode === "object");
}

function isSafeGit(args: StaticWord[]): boolean {
  if (args.some((arg) => !arg.safeLiteral)) return false;
  let index = 0;
  if (args[index]?.value === "--no-pager" && args[index].literal) index++;
  if (args[index]?.value === "-C" && args[index].literal) {
    if (!args[index + 1]?.value) return false;
    index += 2;
  }
  const subcommand = args[index];
  if (!subcommand?.literal) return false;
  const rest = args.slice(index + 1);
  if (subcommand.value === "status") {
    const parsed = parseOptions(rest, GIT_STATUS_OPTIONS);
    return !!parsed && parsed.operands.length === 0;
  }
  if (subcommand.value === "diff") {
    const parsed = parseOptions(rest, GIT_DIFF_OPTIONS);
    return !!parsed && parsed.operands.length <= 2 && parsed.operands.every((arg) => isExplicitGitRevision(arg.value));
  }
  if (subcommand.value === "log") {
    const parsed = parseOptions(rest, GIT_LOG_OPTIONS, true);
    if (!parsed || !parsed.operands.every((arg) => isExplicitGitRevision(arg.value))) return false;
    if (parsed.values.has("--follow")) {
      return parsed.separated && parsed.paths.length === 1 && parsed.operands.length === 0;
    }
    return true;
  }
  if (subcommand.value === "show") {
    const parsed = parseOptions(rest, GIT_SHOW_OPTIONS, true);
    return !!parsed && parsed.operands.every((arg) => isSafeGitShowObject(arg.value));
  }
  if (subcommand.value === "branch") return isSafeGitBranch(rest);
  if (subcommand.value === "remote") return isSafeGitRemote(rest);
  if (subcommand.value === "rev-parse") return isSafeGitRevParse(rest);
  return false;
}

const currentDirectory = { value: ".", literal: true, safeLiteral: true };

async function validateScopedSearchPaths(paths: StaticWord[], cwd: string): Promise<boolean> {
  for (const path of paths) {
    if (path.value === "-" || !(await isSafeSearchPath(path.value, cwd))) return false;
  }
  return true;
}

async function isRecognizedLs(args: StaticWord[], cwd: string): Promise<boolean> {
  const parsed = parseOptions(args, LS_OPTIONS, false, process.env.POSIXLY_CORRECT !== undefined);
  if (!parsed || (parsed.stoppedAtOperand && parsed.paths.length > 0)) return false;
  // Once POSIX getopt stops at an operand, later option-like words are paths too.
  const paths = [...parsed.operands, ...parsed.paths];
  return validateScopedSearchPaths(paths.length > 0 ? paths : [currentDirectory], cwd);
}

async function isSafeGrep(args: StaticWord[], cwd: string): Promise<boolean> {
  // GNU getopt stops at the first operand whenever POSIXLY_CORRECT is present,
  // including an empty value. Treat the remaining words as paths, not options.
  const posixlyCorrect = process.env.POSIXLY_CORRECT !== undefined;
  const parsed = parseOptions(args, GREP_OPTIONS, true, posixlyCorrect);
  if (!parsed || parsed.separated || parsed.operands.length < 1 || process.env.GREP_OPTIONS) return false;
  const patternOptions = ["-e", "--regexp"].filter((name) => parsed.values.has(name)).length;
  const operands = parsed.stoppedAtOperand ? [...parsed.operands, ...parsed.paths] : parsed.operands;
  const paths = patternOptions > 0 ? operands : operands.slice(1);
  if (paths.some((path) => path.value === "-")) return false;
  const recursive = parsed.values.has("-r") || parsed.values.has("--recursive");
  const searchPaths = paths.length > 0 ? paths : recursive ? [{ value: ".", literal: true, safeLiteral: true }] : [];
  if (searchPaths.length === 0) return false;
  for (const path of searchPaths) {
    if (!(await isSafeSearchPath(path.value, cwd))) return false;
  }
  return true;
}

async function isSafeRg(args: StaticWord[], cwd: string): Promise<boolean> {
  const parsed = parseOptions(args, RG_OPTIONS);
  if (!parsed || parsed.separated) return false;
  if (process.env.RIPGREP_CONFIG_PATH && !parsed.values.has("--no-config")) return false;
  const hasPattern = parsed.values.has("-e") || parsed.values.has("--regexp");
  const filesOnly = parsed.values.has("--files");
  if (!hasPattern && !filesOnly && parsed.operands.length === 0) return false;
  const paths = hasPattern || filesOnly ? parsed.operands : parsed.operands.slice(1);
  if (paths.some((path) => path.value === "-")) return false;
  const searchPaths = paths.length > 0 ? paths : [{ value: ".", literal: true, safeLiteral: true }];
  for (const path of searchPaths) {
    if (!(await isSafeSearchPath(path.value, cwd))) return false;
  }
  return true;
}

async function isSafeFd(args: StaticWord[], cwd: string): Promise<boolean> {
  const parsed = parseOptions(args, FD_OPTIONS);
  if (!parsed || parsed.separated) return false;
  const paths = parsed.operands.slice(1);
  const searchPaths = paths.length > 0 ? paths : [{ value: ".", literal: true, safeLiteral: true }];
  for (const path of searchPaths) {
    if (!(await isSafeSearchPath(path.value, cwd))) return false;
  }
  return true;
}

const FIND_FLAGS = new Set([
  "-daystart", "-depth", "-mount", "-noleaf", "-xdev", "-ignore_readdir_race",
  "-noignore_readdir_race", "-nowarn", "-empty", "-false", "-nouser", "-nogroup",
  "-readable", "-writable", "-executable", "-true", "-print", "-print0", "-ls",
  "-prune", "-quit", "-a", "-and", "-o", "-or", "-not", "!", "(", ")", ",",
]);
const FIND_VALUES = new Set([
  "-maxdepth", "-mindepth", "-amin", "-atime", "-cmin", "-ctime", "-mmin", "-mtime",
  "-gid", "-group", "-inum", "-links", "-uid", "-user", "-used", "-size",
  "-name", "-iname", "-lname", "-ilname", "-path", "-ipath", "-wholename",
  "-iwholename", "-regex", "-iregex", "-regextype", "-type", "-xtype", "-perm",
  "-context", "-fstype", "-printf",
]);
const FIND_PATH_VALUES = new Set(["-anewer", "-cnewer", "-newer"]);

async function isSafeFind(args: StaticWord[], cwd: string): Promise<boolean> {
  if (args.some((arg) => !arg.safeLiteral)) return false;
  let index = 0;
  while (["-H", "-L", "-P"].includes(args[index]?.value)) {
    if (args[index].value !== "-P") return false;
    index++;
  }
  const paths: StaticWord[] = [];
  while (index < args.length && !args[index].value.startsWith("-") && !["!", "("].includes(args[index].value)) {
    paths.push(args[index++]);
  }
  if (paths.length === 0) paths.push({ value: ".", literal: true, safeLiteral: true });
  for (let rest = index; rest < args.length; rest++) {
    const arg = args[rest].value;
    if (FIND_FLAGS.has(arg)) continue;
    const newerFile = /^-newer[aBcm][aBcm]$/.test(arg);
    const newerTimestamp = /^-newer[aBcm]t$/.test(arg);
    if (FIND_VALUES.has(arg) || FIND_PATH_VALUES.has(arg) || newerFile || newerTimestamp) {
      const value = args[++rest];
      if (!value?.safeLiteral || !value.value) return false;
      if ((FIND_PATH_VALUES.has(arg) || newerFile) && !(await isSafeSearchPath(value.value, cwd))) return false;
      continue;
    }
    return false;
  }
  for (const path of paths) {
    if (!(await isSafeSearchPath(path.value, cwd))) return false;
  }
  return true;
}

function isSingleGitRevision(value: string): boolean {
  if (/^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(value)) return true;
  if (/^HEAD(?:(?:~[0-9]+)|(?:\^[0-9]*))*$/.test(value)) return true;
  if (!/^refs\/(heads|tags|remotes)\/[A-Za-z0-9][A-Za-z0-9._\/-]*$/.test(value)) return false;
  return !value.includes("..") && !value.includes("//") && !value.includes("@{") &&
    !value.endsWith("/") && !value.endsWith(".") && !value.endsWith(".lock");
}

function isExplicitGitRevision(value: string): boolean {
  const range = value.match(/^(.+)\.\.\.?(.+)$/);
  return range
    ? isSingleGitRevision(range[1]) && isSingleGitRevision(range[2])
    : isSingleGitRevision(value);
}

function isSafeGitShowObject(value: string): boolean {
  const colonAt = value.indexOf(":");
  if (colonAt < 0) return isSingleGitRevision(value);
  const object = value.slice(0, colonAt);
  const path = value.slice(colonAt + 1);
  return isSingleGitRevision(object) && !!path && !path.startsWith("/") && !path.split("/").includes("..");
}
