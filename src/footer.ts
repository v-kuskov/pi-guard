import { isAbsolute, relative, resolve, sep } from "node:path";
import { truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";

/**
 * Guard modes, shown as a colored widget on the footer's stats line.
 *
 * The pi footer renders the context size on its second line. The only way an
 * extension can put anything on that same line is to replace the whole footer
 * with a custom component (ctx.ui.setFooter). This module reproduces pi's
 * default footer rendering and inserts a colored guard-mode badge right after
 * the context percentage, using pi's own theme tokens so the colors match the
 * active UI theme (success/error from the pi color palette).
 */

export type GuardMode = "on" | "off" | "allow" | "deny";

/** The part of pi's Theme the footer uses. */
export interface FooterTheme {
  fg(color: string, text: string): string;
}

export interface FooterUsage {
  input?: number;
  output?: number;
  cacheRead?: number;
  cacheWrite?: number;
  cost?: { total?: number };
}

export interface FooterSessionEntry {
  type: string;
  message?: { role?: string; usage?: FooterUsage };
  usage?: FooterUsage;
}

export interface FooterSessionManager {
  getCwd(): string;
  getSessionName(): string | undefined;
  getEntries(): readonly FooterSessionEntry[];
}

export interface FooterContext {
  sessionManager?: FooterSessionManager;
  model?: { id?: string; contextWindow?: number; reasoning?: boolean };
  thinkingLevel?: string;
  getContextUsage?(): { tokens: number | null; contextWindow: number; percent: number | null } | undefined;
}

/** Data pi hands the custom footer factory beyond what is on the context. */
export interface FooterData {
  getGitBranch(): string | null;
  getExtensionStatuses(): ReadonlyMap<string, string>;
  onBranchChange?(callback: () => void): () => void;
}

function formatTokens(count: number): string {
  if (count < 1000) return String(count);
  if (count < 10_000) return `${(count / 1000).toFixed(1)}k`;
  if (count < 1_000_000) return `${Math.round(count / 1000)}k`;
  if (count < 10_000_000) return `${(count / 1_000_000).toFixed(1)}M`;
  return `${Math.round(count / 1_000_000)}M`;
}

function formatCwdForFooter(cwd: string, home: string | undefined): string {
  if (!home) return cwd;
  const resolvedCwd = resolve(cwd);
  const resolvedHome = resolve(home);
  const relativeToHome = relative(resolvedHome, resolvedCwd);
  const isInsideHome =
    relativeToHome === "" ||
    (relativeToHome !== ".." && !relativeToHome.startsWith(`..${sep}`) && !isAbsolute(relativeToHome));
  if (!isInsideHome) return cwd;
  return relativeToHome === "" ? "~" : `~${sep}${relativeToHome}`;
}

function sanitizeStatusText(text: string): string {
  return text.replace(/[\r\n\t]/g, " ").replace(/ +/g, " ").trim();
}

interface Totals {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  cost: number;
}

/** Cumulative token/cost totals over the whole session, mirroring pi's footer. */
function sessionTotals(ctx: FooterContext): { totals: Totals; latestCacheHitRate: number | undefined } {
  const totals: Totals = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cost: 0 };
  let latestCacheHitRate: number | undefined;
  const add = (u: FooterUsage) => {
    totals.input += u.input ?? 0;
    totals.output += u.output ?? 0;
    totals.cacheRead += u.cacheRead ?? 0;
    totals.cacheWrite += u.cacheWrite ?? 0;
    totals.cost += u.cost?.total ?? 0;
  };
  for (const entry of ctx.sessionManager?.getEntries() ?? []) {
    if (entry.type === "usage" && entry.usage) {
      add(entry.usage);
    } else if (entry.type === "message" && entry.message?.role === "assistant" && entry.message.usage) {
      add(entry.message.usage);
      const input = entry.message.usage.input ?? 0;
      const cacheRead = entry.message.usage.cacheRead ?? 0;
      const cacheWrite = entry.message.usage.cacheWrite ?? 0;
      const latestPromptTokens = input + cacheRead + cacheWrite;
      latestCacheHitRate = latestPromptTokens > 0 ? (cacheRead / latestPromptTokens) * 100 : undefined;
    } else if (entry.type === "message" && entry.message?.role === "toolResult" && entry.message.usage) {
      add(entry.message.usage);
    } else if ((entry.type === "branch_summary" || entry.type === "compaction") && entry.usage) {
      add(entry.usage);
    }
  }
  return { totals, latestCacheHitRate };
}

/**
 * The colored guard-mode badge. The colors are pi's semantic theme tokens:
 * success (green, safety) and error (red, danger).
 */
export function guardBadge(mode: GuardMode, theme: FooterTheme): string {
  switch (mode) {
    case "off":
      return theme.fg("error", "NO GUARD");
    case "on":
      return theme.fg("success", "Guard ON");
    case "allow":
      return theme.fg("warning", "Guard ALLOW");
    case "deny":
      return theme.fg("error", "Guard DENY");
  }
}

/**
 * Port of pi's default footer render, with the guard-mode badge inserted on
 * the same line as the context size. Returns the rendered footer lines.
 */
export function renderFooter(
  width: number,
  ctx: FooterContext,
  theme: FooterTheme,
  footerData: FooterData,
  getMode: () => GuardMode,
): string[] {
  const { totals, latestCacheHitRate } = sessionTotals(ctx);

  const contextUsage = ctx.getContextUsage?.();
  const contextWindow = contextUsage?.contextWindow ?? ctx.model?.contextWindow ?? 0;
  const contextPercentValue = contextUsage?.percent ?? 0;
  const contextPercent = contextUsage?.percent == null ? "?" : contextPercentValue.toFixed(1);

  let pwd = formatCwdForFooter(
    ctx.sessionManager?.getCwd() ?? process.cwd(),
    process.env.HOME || process.env.USERPROFILE,
  );
  const branch = footerData.getGitBranch();
  if (branch) pwd = `${pwd} (${branch})`;
  const sessionName = ctx.sessionManager?.getSessionName();
  if (sessionName) pwd = `${pwd} • ${sessionName}`;

  // Stats: token totals, cache hit rate, cost, then the context size.
  const statsParts: string[] = [];
  if (totals.input) statsParts.push(`↑${formatTokens(totals.input)}`);
  if (totals.output) statsParts.push(`↓${formatTokens(totals.output)}`);
  if (totals.cacheRead) statsParts.push(`R${formatTokens(totals.cacheRead)}`);
  if (totals.cacheWrite) statsParts.push(`W${formatTokens(totals.cacheWrite)}`);
  if ((totals.cacheRead > 0 || totals.cacheWrite > 0) && latestCacheHitRate !== undefined) {
    statsParts.push(`CH${latestCacheHitRate.toFixed(1)}%`);
  }
  if (totals.cost) statsParts.push(`$${totals.cost.toFixed(3)}`);

  const contextDisplay =
    contextPercent === "?"
      ? `?/${formatTokens(contextWindow)}`
      : `${contextPercent}%/${formatTokens(contextWindow)}`;
  let contextStr: string;
  if (contextPercentValue > 90) contextStr = theme.fg("error", contextDisplay);
  else if (contextPercentValue > 70) contextStr = theme.fg("warning", contextDisplay);
  else contextStr = contextDisplay;
  statsParts.push(contextStr);

  // The guard-mode widget, on the same line as the context size.
  statsParts.push(guardBadge(getMode(), theme));

  const modelName = ctx.model?.id || "no-model";
  let rightSide = modelName;
  if (ctx.model?.reasoning) {
    const thinkingLevel = ctx.thinkingLevel || "off";
    rightSide = thinkingLevel === "off" ? `${modelName} • thinking off` : `${modelName} • ${thinkingLevel}`;
  }

  let statsLeft = statsParts.join(" ");
  let statsLeftWidth = visibleWidth(statsLeft);
  if (statsLeftWidth > width) {
    statsLeft = truncateToWidth(statsLeft, width, "...");
    statsLeftWidth = visibleWidth(statsLeft);
  }

  // Right-align the model name with at least two spaces between the groups.
  const minPadding = 2;
  const rightSideWidth = visibleWidth(rightSide);
  const totalNeeded = statsLeftWidth + minPadding + rightSideWidth;
  let statsLine: string;
  if (totalNeeded <= width) {
    const padding = " ".repeat(width - statsLeftWidth - rightSideWidth);
    statsLine = statsLeft + padding + rightSide;
  } else {
    const availableForRight = width - statsLeftWidth - minPadding;
    if (availableForRight > 0) {
      const truncatedRight = truncateToWidth(rightSide, availableForRight, "");
      const truncatedRightWidth = visibleWidth(truncatedRight);
      const padding = " ".repeat(Math.max(0, width - statsLeftWidth - truncatedRightWidth));
      statsLine = statsLeft + padding + truncatedRight;
    } else {
      statsLine = statsLeft;
    }
  }

  // Dim the left and right groups separately so the colored context % and the
  // guard badge (both already carry their own color reset) stay visible.
  const dimStatsLeft = theme.fg("dim", statsLeft);
  const remainder = statsLine.slice(statsLeft.length);
  const dimRemainder = theme.fg("dim", remainder);
  const pwdLine = truncateToWidth(theme.fg("dim", pwd), width, theme.fg("dim", "..."));
  const lines = [pwdLine, dimStatsLeft + dimRemainder];

  // Other extensions' statuses, as pi's built-in footer would show them.
  const extensionStatuses = footerData.getExtensionStatuses();
  if (extensionStatuses.size > 0) {
    const sortedStatuses = Array.from(extensionStatuses.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([, text]) => sanitizeStatusText(text));
    const statusLine = sortedStatuses.join(" ");
    lines.push(truncateToWidth(statusLine, width, theme.fg("dim", "...")));
  }

  return lines;
}
