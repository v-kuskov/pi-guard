/** Quote-aware command splitter for bash and PowerShell. */

export type Shell = "bash" | "powershell";

export interface Segment {
  text: string;
  redirects: string[];
  opaque: boolean;
}

export function segments(command: string, shell: Shell): Segment[] {
  return shell === "powershell" ? scanPs(command) : scanBash(command);
}

/** Split on whitespace, keeping quoted spans whole and stripping the quotes. */
export function words(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/[^\s"']+|"[^"]*"|'[^']*'/g)) {
    out.push(m[0].replace(/^["']|["']$/g, ""));
  }
  return out;
}

const OPAQUE_RE =
  /\bbase64(\.exe)?\s+(-d\b|--decode\b)|certutil(\.exe)?\s+-decode\b|frombase64string\b|-encodedcommand\b|(?:^|\s)-enc\b/i;

// Index of the delimiter matching input[open], or -1.
function matchDelim(input: string, open: number, close: string): number {
  const opener = input[open];
  let depth = 0;
  for (let i = open; i < input.length; i++) {
    const c = input[i];
    if (c === "'" || c === '"') {
      const q = c;
      i++;
      while (i < input.length && input[i] !== q) {
        if (input[i] === "\\") i++;
        i++;
      }
      continue;
    }
    if (c === opener) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function bashInner(text: string): string[] {
  const w = words(text);
  const leaf = (w[0] ?? "").toLowerCase();
  if (["bash", "sh", "zsh", "dash", "ksh"].includes(leaf)) {
    const i = w.indexOf("-c");
    if (i >= 0 && w[i + 1] !== undefined) return [w.slice(i + 1).join(" ")];
  }
  if (leaf === "eval" && w.length > 1) return [w.slice(1).join(" ")];
  return [];
}

function psInner(text: string): string[] {
  const w = words(text);
  const leaf = (w[0] ?? "").replace(/^.*[\\/]/, "").replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
  if (leaf === "powershell" || leaf === "pwsh") {
    const ci = w.findIndex((x) => /^-(command|c)$/i.test(x));
    if (ci >= 0 && w[ci + 1] !== undefined) return [w.slice(ci + 1).join(" ")];
    const ei = w.findIndex((x) => /^-(encodedcommand|enc|e)$/i.test(x));
    if (ei >= 0) return [];
  }
  if (leaf === "invoke-expression" || leaf === "iex") {
    return w.length > 1 ? [w.slice(1).join(" ")] : [];
  }
  return [];
}

function scanBash(command: string): Segment[] {
  const out: Segment[] = [];
  let piece = "";
  let redirects: string[] = [];
  let opaque = false;

  const push = () => {
    const text = piece.trim();
    piece = "";
    const rd = redirects;
    redirects = [];
    if (!text) return;
    let op = opaque || OPAQUE_RE.test(text);
    opaque = false;
    for (const inner of bashInner(text)) {
      if (/[$`]/.test(inner)) op = true;
      else out.push(...scanBash(inner));
    }
    out.push({ text, redirects: rd, opaque: op });
  };

  let i = 0;
  while (i < command.length) {
    const c = command[i];
    if (c === "'") {
      const end = command.indexOf("'", i + 1);
      const stop = end < 0 ? command.length : end + 1;
      piece += command.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === '"') {
      piece += c;
      i++;
      while (i < command.length) {
        const d = command[i];
        if (d === "\\") {
          piece += command.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (d === '"') {
          piece += d;
          i++;
          break;
        }
        if (d === "$" && command[i + 1] === "(") {
          const end = matchDelim(command, i + 1, ")");
          const stop = end < 0 ? command.length : end + 1;
          out.push(...scanBash(command.slice(i + 2, end < 0 ? command.length : end)));
          piece += command.slice(i, stop);
          i = stop;
          continue;
        }
        piece += d;
        i++;
      }
      continue;
    }
    if (c === "#") {
      const atTokenStart = piece.trim() === "" || /\s$/.test(piece);
      if (atTokenStart) {
        while (i < command.length && command[i] !== "\n") i++;
        continue;
      }
      piece += c;
      i++;
      continue;
    }
    if (c === "\\" && i + 1 < command.length) {
      if (command[i + 1] === "\n") {
        i += 2;
        continue;
      }
      piece += command.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (c === "`") {
      const end = command.indexOf("`", i + 1);
      const inner = command.slice(i + 1, end < 0 ? command.length : end);
      out.push(...scanBash(inner));
      piece += "`" + inner + "`";
      i = end < 0 ? command.length : end + 1;
      continue;
    }
    if (c === "$" && command[i + 1] === "{") {
      // ${...} is parameter expansion — data, not commands
      const end = matchDelim(command, i + 1, "}");
      const stop = end < 0 ? command.length : end + 1;
      piece += command.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === "$" && command[i + 1] === "(") {
      const end = matchDelim(command, i + 1, ")");
      const stop = end < 0 ? command.length : end + 1;
      out.push(...scanBash(command.slice(i + 2, end < 0 ? command.length : end)));
      piece += command.slice(i, stop);
      i = stop;
      continue;
    }
    if ((c === "(" || c === "{") && matchDelim(command, i, c === "(" ? ")" : "}") >= 0) {
      // subshells and command groups run commands too
      const end = matchDelim(command, i, c === "(" ? ")" : "}");
      out.push(...scanBash(command.slice(i + 1, end)));
      piece += command.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    if (c === "<" && command[i + 1] === "<") {
      // Heredoc body is data; skip it so its lines are never judged as commands.
      let j = i + 2;
      if (command[j] === "-") j++;
      const m = /^\s*['"]?([\w./-]+)/.exec(command.slice(j));
      const delim = m ? m[1] : null;
      if (delim) {
        const lineEnd = command.indexOf("\n", i);
        const bodyStart = lineEnd < 0 ? command.length : lineEnd;
        const re = new RegExp("^" + delim.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*$", "m");
        const mm = re.exec(command.slice(bodyStart));
        const endIdx = mm ? bodyStart + mm.index + mm[0].length : command.length;
        piece += command.slice(i, lineEnd < 0 ? command.length : lineEnd);
        i = endIdx;
        continue;
      }
      piece += command.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (c === "<") {
      let j = i + 1;
      while (j < command.length && /\s/.test(command[j])) j++;
      while (j < command.length && !/[\s;&|<>]/.test(command[j])) j++;
      piece += command.slice(i, j);
      i = j;
      continue;
    }
    if (c === ">" || (c === "&" && command[i + 1] === ">")) {
      let j = c === "&" ? i + 2 : i + 1;
      if (command[j] === ">") j++;
      if (command[j] === "|") j++;
      if (command[j] === "&") {
        j++;
        const fd = /^\d+/.exec(command.slice(j));
        if (fd) {
          piece += command.slice(i, j + fd[0].length);
          i = j + fd[0].length;
          continue;
        }
        if (command[j] === "-") {
          piece += command.slice(i, j + 1);
          i = j + 1;
          continue;
        }
      }
      let start = j;
      while (start < command.length && /\s/.test(command[start])) start++;
      let end: number;
      if (command[start] === "'" || command[start] === '"') {
        const q = command[start];
        const close = command.indexOf(q, start + 1);
        end = close < 0 ? command.length : close + 1;
      } else {
        end = start;
        while (end < command.length && !/[\s;&|<>()]/.test(command[end])) end++;
      }
      const target = command.slice(start, end).replace(/^["']|["']$/g, "");
      if (target) redirects.push(target);
      piece += command.slice(i, end);
      i = end;
      continue;
    }
    if (c === ";" || c === "\n" || c === "\r") {
      push();
      i++;
      continue;
    }
    if (c === "&" || c === "|") {
      if (command[i + 1] === c && c !== "&") {
        push();
        i += 2;
        continue;
      }
      if (c === "&" && command[i + 1] === "&") {
        push();
        i += 2;
        continue;
      }
      push();
      i++;
      continue;
    }
    piece += c;
    i++;
  }
  push();
  return out;
}

function scanPs(command: string): Segment[] {
  const out: Segment[] = [];
  let piece = "";
  let redirects: string[] = [];
  let opaque = false;

  const push = () => {
    const text = piece.trim();
    piece = "";
    const rd = redirects;
    redirects = [];
    if (!text) return;
    let op = opaque || OPAQUE_RE.test(text);
    opaque = false;
    for (const inner of psInner(text)) {
      if (/[$`]/.test(inner)) op = true;
      else out.push(...scanPs(inner));
    }
    out.push({ text, redirects: rd, opaque: op });
  };

  let i = 0;
  while (i < command.length) {
    const c = command[i];
    if (c === "'") {
      const end = command.indexOf("'", i + 1);
      const stop = end < 0 ? command.length : end + 1;
      piece += command.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === '"') {
      piece += c;
      i++;
      while (i < command.length) {
        const d = command[i];
        if (d === "`") {
          piece += command.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (d === '"') {
          piece += d;
          i++;
          break;
        }
        if (d === "$" && command[i + 1] === "(") {
          const end = matchDelim(command, i + 1, ")");
          const stop = end < 0 ? command.length : end + 1;
          out.push(...scanPs(command.slice(i + 2, end < 0 ? command.length : end)));
          piece += command.slice(i, stop);
          i = stop;
          continue;
        }
        piece += d;
        i++;
      }
      continue;
    }
    if (c === "#") {
      const atTokenStart = piece.trim() === "" || /\s$/.test(piece);
      if (atTokenStart) {
        while (i < command.length && command[i] !== "\n") i++;
        continue;
      }
      piece += c;
      i++;
      continue;
    }
    if (c === "`") {
      piece += command.slice(i, Math.min(i + 2, command.length));
      i += 2;
      continue;
    }
    if (c === "@" && (command[i + 1] === "{" || command[i + 1] === "(")) {
      const close = command[i + 1] === "{" ? "}" : ")";
      const end = matchDelim(command, i + 1, close);
      const stop = end < 0 ? command.length : end + 1;
      if (command[i + 1] === "(") {
        out.push(...scanPs(command.slice(i + 2, end < 0 ? command.length : end)));
      }
      // @{...} is a hashtable literal — data, not commands.
      piece += command.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === "$" && command[i + 1] === "(") {
      const end = matchDelim(command, i + 1, ")");
      const stop = end < 0 ? command.length : end + 1;
      out.push(...scanPs(command.slice(i + 2, end < 0 ? command.length : end)));
      piece += command.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === "{" && matchDelim(command, i, "}") >= 0) {
      const end = matchDelim(command, i, "}");
      out.push(...scanPs(command.slice(i + 1, end)));
      piece += command.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    if (c === "(" && matchDelim(command, i, ")") >= 0) {
      // parenthesized expressions execute commands
      const end = matchDelim(command, i, ")");
      out.push(...scanPs(command.slice(i + 1, end)));
      piece += command.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    if (c === ">") {
      let j = i + 1;
      if (command[j] === ">") j++;
      if (command[j] === "&") {
        j++;
        const fd = /^\d+/.exec(command.slice(j));
        if (fd) {
          piece += command.slice(i, j + fd[0].length);
          i = j + fd[0].length;
          continue;
        }
      }
      let start = j;
      while (start < command.length && /\s/.test(command[start])) start++;
      let end: number;
      if (command[start] === "'" || command[start] === '"') {
        const q = command[start];
        const close = command.indexOf(q, start + 1);
        end = close < 0 ? command.length : close + 1;
      } else {
        end = start;
        while (end < command.length && !/[\s;|&><]/.test(command[end])) end++;
      }
      const target = command.slice(start, end).replace(/^["']|["']$/g, "");
      if (target) redirects.push(target);
      piece += command.slice(i, end);
      i = end;
      continue;
    }
    if (c === ";" || c === "\n" || c === "\r") {
      push();
      i++;
      continue;
    }
    if ((c === "|" && command[i + 1] === "|") || (c === "&" && command[i + 1] === "&")) {
      push();
      i += 2;
      continue;
    }
    if (c === "|") {
      push();
      i++;
      continue;
    }
    piece += c;
    i++;
  }
  push();
  return out;
}
