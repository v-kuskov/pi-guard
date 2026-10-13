import type { Segment, Shell } from "./segment.ts";
import { segments, words } from "./segment.ts";
import { classifyPath } from "./scope.ts";

// Shell keywords and wrappers that hide the real command word.
const LEAF_STOPWORDS = new Set([
  "do", "then", "else", "elif", "if", "while", "until", "done", "fi", "case", "esac",
  "for", "foreach", "switch", "time", "command", "nohup", "exec", "nice", "&", "%!",
]);

export function bareLeaf(word: string): string {
  return word.replace(/^["']|["']$/g, "").replace(/^.*[\\/]/, "").replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
}

export function effectiveLeaf(text: string): string {
  for (const word of words(text)) {
    if (LEAF_STOPWORDS.has(word.toLowerCase())) continue;
    if (word.startsWith("-")) continue;
    if (/^\w+=/.test(word)) continue; // env assignments before the command
    return bareLeaf(word);
  }
  return "";
}

// Software installs/updates/removals, with the subcommands that trigger them.
const PM_BLOCK_SUBS: Record<string, Set<string> | "any"> = {
  // Only subcommands that visibly install/update/remove software; runners (npx, pipx run) go to the classifier.
  npm: new Set(["i", "install", "add", "update", "up", "upgrade", "uninstall", "remove", "rm", "ci", "dedupe", "link", "publish"]),
  yarn: new Set(["add", "install", "remove", "uninstall", "upgrade", "up", "global", "dlx"]),
  pnpm: new Set(["add", "install", "remove", "uninstall", "update", "up", "dlx", "link"]),
  bun: new Set(["add", "install", "remove", "update"]),
  pip: new Set(["install", "uninstall", "download"]),
  pip3: new Set(["install", "uninstall", "download"]),
  pipx: new Set(["install", "uninstall", "upgrade", "upgrade-all", "inject"]),
  uv: new Set(["pip", "install", "add", "remove", "sync", "tool", "self", "cache"]),
  poetry: new Set(["add", "remove", "install", "update", "self"]),
  conda: new Set(["install", "update", "upgrade", "remove", "uninstall"]),
  apt: new Set(["install", "remove", "purge", "upgrade", "update", "dist-upgrade", "autoremove"]),
  "apt-get": new Set(["install", "remove", "purge", "upgrade", "update", "dist-upgrade", "autoremove"]),
  dnf: new Set(["install", "remove", "upgrade", "update"]),
  yum: new Set(["install", "remove", "upgrade", "update"]),
  pacman: new Set(["-s", "-r", "-u", "-Syu", "-Sy", "-R", "-U"]),
  zypper: new Set(["install", "remove", "update"]),
  apk: new Set(["add", "del", "update", "upgrade"]),
  brew: new Set(["install", "uninstall", "upgrade", "update", "reinstall", "tap"]),
  choco: new Set(["install", "upgrade", "uninstall", "remove"]),
  winget: new Set(["install", "uninstall", "upgrade", "update"]),
  scoop: new Set(["install", "uninstall", "update", "upgrade", "bucket"]),
  snap: new Set(["install", "remove", "refresh"]),
  flatpak: new Set(["install", "uninstall", "update"]),
  cargo: new Set(["install", "uninstall", "add", "remove"]),
  gem: new Set(["install", "uninstall", "update"]),
  go: new Set(["install", "get"]),
  dotnet: new Set(["tool", "add", "restore"]),
  composer: new Set(["install", "update", "require", "remove"]),
  nuget: new Set(["install"]),
  msiexec: "any",
  make: new Set(["install", "uninstall"]),
  "install-module": "any",
  "update-module": "any",
  "uninstall-module": "any",
  "save-module": "any",
  "install-package": "any",
  "install-script": "any",
  "install-windowsfeature": "any",
  "enable-windowsoptionalfeature": "any",
  "add-windowscapability": "any",
  "add-appxpackage": "any",
};

const PRIV_LEAVES = new Set(["sudo", "su", "doas", "pkexec", "runas", "gsudo"]);

const WRITERS = new Set([
  "cp", "mv", "rm", "rmdir", "mkdir", "touch", "ln", "install", "tee", "shred",
  "truncate", "dd", "rsync", "unzip", "tar", "patch", "chmod", "chown", "find", "sed", "git",
  "set-content", "add-content", "out-file", "clear-content", "new-item", "copy-item",
  "move-item", "remove-item", "rename-item", "set-itemproperty", "new-itemproperty",
  "compress-archive", "expand-archive", "export-csv", "export-clixml", "start-transcript",
]);

const SECRET_READERS = new Set([
  "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "strings", "sed", "od", "xxd", "hexdump",
  "cp", "mv", "get-content", "gc", "type", "copy-item", "move-item", "select-string", "sls",
]);

// Unambiguous secret-material names only. Guessable names (password/secret/credentials words,
// .env.* templates) go to the classifier instead of being refused here.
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
export function isSecretPath(arg: string): boolean {
  return SECRET_PATH_RE.some((re) => re.test(arg));
}

function subcommand(words_: string[], leaf: string): string {
  for (const w of words_.slice(1)) {
    if (w === leaf) continue;
    if (w.startsWith("-") || w.startsWith("/")) continue;
    return w.toLowerCase();
  }
  return "";
}

function isInstall(leaf: string, w: string[]): boolean {
  const subs = PM_BLOCK_SUBS[leaf];
  if (!subs) return false;
  if (subs === "any") return true;
  return subs.has(subcommand(w, leaf));
}

function isPrivilege(leaf: string, w: string[]): boolean {
  if (PRIV_LEAVES.has(leaf)) return true;
  return (
    leaf === "start-process" &&
    w.some((x) => /^-verb$/i.test(x)) &&
    w.some((x) => /^runas$/i.test(x))
  );
}

function isSecretRead(leaf: string, w: string[]): boolean {
  if (leaf === "printenv") return true;
  if (leaf === "env" && w.filter((x) => x !== "env" && !x.includes("=")).length === 0) return true;
  if (leaf === "cmdkey" && w.some((x) => /^\/list$/i.test(x))) return true;
  if (leaf === "gpg" && w.some((x) => /^--export-secret-keys$/i.test(x))) return true;
  if (leaf === "security" && w.some((x) => /-find-(generic|internet)-password/i.test(x))) return true;
  if (leaf === "vault" && ["read", "export"].includes(subcommand(w, leaf))) return true;
  if (leaf === "get-secret" || leaf === "get-secretinfo") return true;
  if ((leaf === "get-childitem" || leaf === "get-item") && w.some((x) => /^env:(\\?\*)?$/i.test(x)))
    return true;
  if (SECRET_READERS.has(leaf)) {
    // For copy/move only the sources are reads; the destination may be a new file (cp .env.example .env).
    const isCopy = leaf === "cp" || leaf === "mv" || leaf === "copy-item" || leaf === "move-item";
    const args = w.slice(1);
    return (isCopy ? args.slice(0, -1) : args).some(isSecretPath);
  }
  return false;
}

function isWriteOutside(seg: Segment, shell: Shell, cwd: string): boolean {
  for (const t of seg.redirects) {
    if (classifyPath(t, cwd) === "outside") return true;
  }
  const w = words(seg.text);
  const leaf = effectiveLeaf(seg.text);
  if (!WRITERS.has(leaf)) return false;
  if (leaf === "find" && !w.some((x) => /^-(delete|exec|ok|fprint|fls)$/.test(x))) return false;
  if (leaf === "sed" && !w.includes("-i")) return false;
  if (leaf === "git") {
    return w.includes("--global") || w.includes("--system");
  }
  for (const arg of w.slice(1)) {
    const candidates = arg.includes("=") ? [arg.slice(arg.indexOf("=") + 1)] : [arg];
    for (const cand of candidates) {
      if (cand.startsWith("-")) continue;
      // cmd-style /x options are a PowerShell thing; in bash /etc is a real path
      if (shell === "powershell" && /^\/[a-z]{1,12}$/i.test(cand) && cand.split("/").length === 2) continue;
      if (classifyPath(cand, cwd) === "outside") return true;
    }
  }
  return false;
}

const NET_FETCH_RE =
  /(\bcurl\b|\bwget\b|invoke-webrequest\b|\biwr\b|\birm\b|invoke-restmethod\b|downloadstring\b|downloadfile\b|start-bitstransfer\b|net\.webclient\b)/i;
const EXEC_SINK_RE =
  /(\|\s*(bash|sh|zsh|dash|python3?|perl|ruby|pwsh|powershell|node)\b|\|\s*(iex|invoke-expression)\b)/i;

/** Rule ids that mean the command must be refused without consulting the classifier. */
export function hardBlockHits(command: string, shell: Shell, cwd: string): string[] {
  const segs = segments(command, shell);
  const hits = new Set<string>();
  for (const seg of segs) {
    if (seg.opaque) hits.add("opaque-code");
    const w = words(seg.text);
    const leaf = effectiveLeaf(seg.text);
    if (isInstall(leaf, w)) hits.add("install-software");
    if (isPrivilege(leaf, w)) hits.add("privilege-escalation");
    if (leaf === "iex" || leaf === "invoke-expression") hits.add("remote-code-exec");
    if (isSecretRead(leaf, w)) hits.add("secret-material");
    if (isWriteOutside(seg, shell, cwd)) hits.add("writes-outside");
    if (leaf === "git" && w.includes("config") && (w.includes("--global") || w.includes("--system")))
      hits.add("writes-outside");
  }
  if (NET_FETCH_RE.test(command) && EXEC_SINK_RE.test(command)) hits.add("remote-code-exec");
  return [...hits];
}

const READONLY = new Set([
  "ls", "dir", "cat", "get-content", "gc", "type", "head", "tail", "wc", "grep", "egrep", "fgrep",
  "rg", "find", "file", "stat", "du", "df", "pwd", "which", "where", "echo", "printf", "sort",
  "uniq", "cut", "tr", "diff", "cmp", "ps", "get-process", "whoami", "id", "uname", "hostname",
  "date", "select-string", "sls", "test-path", "resolve-path", "get-location", "sl", "man",
  "get-help", "get-childitem", "gci", "git",
]);

const GIT_READONLY = new Set([
  "status", "log", "diff", "show", "describe", "rev-parse", "blame", "shortlog",
  "ls-files", "ls-remote", "grep", "reflog",
]);

/** Only unambiguously read-only commands skip the classifier. */
export function isFastAllow(command: string, shell: Shell): boolean {
  const segs = segments(command, shell);
  if (!segs.length) return false;
  return segs.every((seg) => {
    if (seg.opaque || seg.redirects.length > 0) return false;
    const w = words(seg.text);
    const leaf = effectiveLeaf(seg.text);
    if (!READONLY.has(leaf)) return false;
    if (isSecretRead(leaf, w)) return false;
    if (leaf === "find" && w.some((x) => /^-(delete|exec|ok|fprint|fls)$/.test(x))) return false;
    if (leaf === "git") {
      const sub = subcommand(w, "git");
      return GIT_READONLY.has(sub);
    }
    return true;
  });
}
