export type PathScope = "inside" | "outside" | "unknown";

const HOME_FORM =
  /^(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|\$\{env:USERPROFILE\})(?=\/|$)/i;

function resolvePath(p: string): string {
  const parts: string[] = [];
  for (const part of p.split("/")) {
    if (part === "" || part === ".") {
      if (parts.length === 0 && p.startsWith("/")) parts.push("");
      continue;
    }
    if (part === "..") {
      if (parts.length > 1 || (parts.length === 1 && parts[0] !== "")) parts.pop();
      continue;
    }
    parts.push(part);
  }
  if (p.startsWith("/") && parts[0] !== "") parts.unshift("");
  return parts.join("/") || "/";
}

/** Where a path lands relative to the working directory: inside, outside, or unknowable. */
export function classifyPath(p: string, cwd: string): PathScope {
  const raw = p.trim().replace(/^["']|["']$/g, "");
  if (!raw) return "unknown";
  if (/^(HK\w+:|HKEY_|registry::)/i.test(raw)) return "outside";
  if (raw.startsWith("//")) return "outside"; // UNC or protocol-like

  let s = raw.replace(/\\/g, "/");
  if (HOME_FORM.test(s)) {
    const home = (process.env.USERPROFILE || process.env.HOME || "").replace(/\\/g, "/");
    if (!home) return "unknown";
    s = s.replace(HOME_FORM, home.replace(/\//g, "\u0001")).replace(/\u0001/g, "/");
  } else if (s.startsWith("~")) {
    return "outside"; // some other user's home
  }
  if (/[$%`]|:\w/.test(s)) return "unknown"; // unresolved expansion or drive-relative

  const isAbs = s.startsWith("/") || /^[a-zA-Z]:\//.test(s);
  const base = resolvePath(cwd.replace(/\\/g, "/").replace(/\/+$/, "") || "/");
  const resolved = resolvePath(isAbs ? s : base + "/" + s);
  const baseCmp = process.platform === "win32" ? base.toLowerCase() : base;
  const resCmp = process.platform === "win32" ? resolved.toLowerCase() : resolved;
  return resCmp === baseCmp || resCmp.startsWith(baseCmp + "/") ? "inside" : "outside";
}
