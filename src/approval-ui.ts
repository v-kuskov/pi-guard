import type { CommandAnalysis } from "./command-analysis.ts";
import { matchesKey, truncateToWidth, wrapTextWithAnsi } from "@earendil-works/pi-tui";

export const ALLOW_ONCE = "Allow once";
export const DENY_CHOICE = "Deny";
export const APPROVAL_BLOCKED_MESSAGE = "Review bash command approval";

const HEADER = "This action is potentially dangerous:";
const OUTCOME_LABELS = {
  deny: "denied",
  allow: "allow-listed",
  "read-only": "read-only",
  ask: "approval required",
} as const;

export type ApprovalChoice = typeof ALLOW_ONCE | typeof DENY_CHOICE | undefined;

export interface ApprovalTheme {
  fg(color: string, text: string): string;
  bold(text: string): string;
}

export interface ApprovalTui {
  terminal: { rows: number };
  requestRender(): void;
}

export interface ApprovalKeybindings {
  matches(data: string, binding: string): boolean;
}

export interface ApprovalComponent {
  render(width: number): string[];
  handleInput(data: string): void;
  invalidate(): void;
}

export function commandLines(analyses: readonly CommandAnalysis[]): string[] {
  return analyses.map((analysis) => `${analysis.raw} [${OUTCOME_LABELS[analysis.outcome]}]`);
}

export function approvalMessage(analyses: readonly CommandAnalysis[]): string {
  return [HEADER, "", ...commandLines(analyses)].join("\n");
}

/**
 * A terminal-height-bounded command viewport plus a separate whole-call action.
 * Scrolling never changes the selected action or executes part of the call.
 */
export function createApprovalComponent(
  analyses: readonly CommandAnalysis[],
  tui: ApprovalTui,
  theme: ApprovalTheme,
  keybindings: ApprovalKeybindings,
  done: (choice: ApprovalChoice) => void,
): ApprovalComponent {
  const commands = commandLines(analyses);
  let selectedAction = 1;
  let reviewable = false;
  let scrollTop = 0;
  let viewportHeight = 1;
  let documentHeight = commands.length;
  let cachedWidth: number | undefined;
  let cachedTerminalRows: number | undefined;
  let cachedLines: string[] | undefined;
  let finished = false;

  const finish = (choice: ApprovalChoice) => {
    if (finished) return;
    finished = true;
    done(choice);
  };

  const clampScroll = () => {
    scrollTop = Math.max(0, Math.min(scrollTop, Math.max(0, documentHeight - viewportHeight)));
  };

  const changed = () => {
    cachedWidth = undefined;
    cachedTerminalRows = undefined;
    cachedLines = undefined;
    tui.requestRender();
  };

  const moveScroll = (amount: number) => {
    scrollTop += amount;
    clampScroll();
    changed();
  };

  return {
    render(width: number): string[] {
      const safeWidth = Math.max(1, Math.floor(width));
      // ui.custom uses a one-row overlay margin and a 90% max height.
      const terminalRows = Math.max(1, Math.floor(tui.terminal.rows * 0.9) - 2);
      if (cachedLines && cachedWidth === safeWidth && cachedTerminalRows === terminalRows) return cachedLines;
      const compact = terminalRows < 8;
      const fixedHeight = compact ? Math.min(2, Math.max(0, terminalRows - 1)) : Math.min(6, terminalRows - 1);
      viewportHeight = Math.min(compact ? 1 : 10, Math.max(1, terminalRows - fixedHeight));
      const commandRows = commands.flatMap((command) => wrapTextWithAnsi(command, safeWidth));
      documentHeight = commandRows.length;
      clampScroll();
      const visible = commandRows.slice(scrollTop, scrollTop + viewportHeight);
      const nextReviewable = terminalRows >= 2 && visible.length > 0;
      if (reviewable && !nextReviewable) selectedAction = 1;
      if (!reviewable && nextReviewable && selectedAction === 1) selectedAction = 0;
      reviewable = nextReviewable;

      const header = theme.fg("accent", theme.bold(HEADER));
      const firstCommand = commandRows.length === 0 ? 0 : scrollTop + 1;
      const lastCommand = Math.min(documentHeight, scrollTop + visible.length);
      const status = documentHeight > viewportHeight
        ? theme.fg("muted", `Command rows ${firstCommand}-${lastCommand} of ${documentHeight}`)
        : theme.fg("muted", `${commands.length} command${commands.length === 1 ? "" : "s"}`);
      const actions = [ALLOW_ONCE, DENY_CHOICE].map((label, index) => {
        const text = `${index === selectedAction ? "> " : "  "}${label}`;
        return index === selectedAction ? theme.fg("accent", text) : text;
      }).join("   ");
      const help = theme.fg("muted", "Up/Down scroll  Tab/Left/Right choose  Enter confirm  Esc deny");
      const fixed = [header, "", status, "", actions, help];

      cachedWidth = safeWidth;
      cachedTerminalRows = terminalRows;
      cachedLines = compact
        ? terminalRows === 1
          ? [actions]
          : [actions, ...visible].slice(0, terminalRows)
        : [...fixed.slice(0, 2), ...visible, ...fixed.slice(2)].slice(0, terminalRows);
      cachedLines = cachedLines.map((line) => truncateToWidth(line, safeWidth));
      return cachedLines;
    },

    handleInput(data: string): void {
      if (finished) return;
      if (keybindings.matches(data, "tui.select.cancel") || matchesKey(data, "escape")) {
        finish(DENY_CHOICE);
        return;
      }
      if (keybindings.matches(data, "tui.select.confirm")) {
        finish(reviewable && selectedAction === 0 ? ALLOW_ONCE : DENY_CHOICE);
        return;
      }
      if (matchesKey(data, "tab") || matchesKey(data, "right") || matchesKey(data, "left")) {
        if (!reviewable) {
          selectedAction = 1;
          changed();
          return;
        }
        selectedAction = selectedAction === 0 ? 1 : 0;
        changed();
        return;
      }
      if (keybindings.matches(data, "tui.select.up")) {
        moveScroll(-1);
      } else if (keybindings.matches(data, "tui.select.down")) {
        moveScroll(1);
      } else if (keybindings.matches(data, "tui.select.pageUp")) {
        moveScroll(-viewportHeight);
      } else if (keybindings.matches(data, "tui.select.pageDown")) {
        moveScroll(viewportHeight);
      }
    },

    invalidate(): void {
      cachedWidth = undefined;
      cachedTerminalRows = undefined;
      cachedLines = undefined;
    },
  };
}
