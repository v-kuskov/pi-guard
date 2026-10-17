import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { CommandGuard, type Shell, type Verdict } from "./src/guard.ts";
import { classifierFor, type ModelRegistryLike } from "./src/classifier.ts";
import { AXES, ERROR_MESSAGE, REVIEW_THRESHOLD } from "./src/policy.ts";
import { readBlockReason, writeBlockReason } from "./src/file-guard.ts";
import { renderFooter, type FooterContext, type FooterData, type FooterTheme, type GuardMode } from "./src/footer.ts";

const SHELL_TOOLS = ["bash", "powershell", "shell"];

const APPROVE = "approve once";
const APPROVE_ALL = "approve all review-tier commands this session";
const DENY = "deny";

const DIALOG_TIMEOUT_MS = 120_000;

/** A component pi's footer renders. */
interface FooterComponent {
  render(width: number): string[];
  invalidate?(): void;
  dispose?(): void;
}

/** The slice of pi's UI surface the guard uses. */
interface Ui {
  select?: (title: string, options: string[], opts?: { timeout?: number }) => Promise<string | undefined>;
  confirm?: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>;
  notify?: (message: string, type?: "info" | "warning" | "error") => void;
  setFooter?: (
    factory: ((tui: unknown, theme: FooterTheme, footerData: FooterData) => FooterComponent) | undefined,
  ) => void;
}

interface ToolCallCtx {
  cwd?: string;
  workingDirectory?: string;
  signal?: AbortSignal;
  modelRegistry: ModelRegistryLike;
  ui?: Ui;
}

interface CommandCtx {
  ui?: Ui;
}

interface Api {
  on(
    name: "tool_call",
    handler: (
      event: { toolName: string; input: Record<string, unknown> },
      ctx: ToolCallCtx,
    ) => Promise<{ block: true; reason: string } | undefined>,
  ): void;
  on(name: "session_start", handler: (event: unknown, ctx: CommandCtx & FooterContext) => void | Promise<void>): void;
  registerCommand(
    name: string,
    options: {
      description?: string;
      handler: (args: string, ctx: CommandCtx) => Promise<void>;
    },
  ): void;
}

function shellFor(toolName: string): Shell {
  return /power|pwsh/i.test(toolName) ? "powershell" : "bash";
}

function riskLines(v: Verdict): string[] {
  const pct = (p: number) => `${Math.round(p * 100)}% likely`;
  const lines: string[] = [];
  if (v.classifierError) lines.push("The classifier could not verify this command.");
  for (const { field, risk } of AXES) {
    const score = v[field];
    if (score !== undefined && score >= REVIEW_THRESHOLD) {
      lines.push(`${risk} (${pct(score)}).`);
    }
  }
  if (!lines.length) lines.push("The classifier was unsure about this command.");
  return lines;
}

export default function guardExtension(pi: ExtensionAPI): void {
  const guard = new CommandGuard();

  /** Current guard mode. "on" asks a human; "auto" approves every review-tier command; "off" checks nothing. */
  let guardMode: GuardMode = "on";
  /** One-shot "approve all review-tier commands this session" chosen in a review dialog ("on" mode only). */
  let approveAllReview = false;
  const deny = () => ({ block: true as const, reason: ERROR_MESSAGE });

  const api = pi as unknown as Api;

  // --- Footer widget: shows the guard mode on the same line as the context size ---

  /** Lets a mode change repaint the footer immediately. */
  let requestRender: (() => void) | undefined;

  const installFooter = (ctx: FooterContext & { ui?: Ui }) => {
    const setFooter = ctx.ui?.setFooter;
    if (!setFooter) return; // no TUI footer to replace (rpc/print mode)
    const footerCtx = ctx;
    requestRender = undefined;
    setFooter((tui, theme, footerData) => {
      const tuiLike = tui as { requestRender?: () => void };
      requestRender = () => tuiLike.requestRender?.();
      const unsubscribe = footerData.onBranchChange?.(() => tuiLike.requestRender?.());
      return {
        render: (width: number) => renderFooter(width, footerCtx, theme, footerData, () => guardMode),
        invalidate() {},
        dispose() {
          unsubscribe?.();
        },
      };
    });
  };

  // --- Mode commands ---

  const reportState = (ctx: CommandCtx, message: string) => {
    if (ctx.ui?.notify) ctx.ui.notify(message, "info");
    else console.log(message);
  };

  const setMode = (mode: GuardMode) => {
    guardMode = mode;
    // An explicit mode switch makes the mode authoritative again: a leftover
    // session-wide approval from a dialog must not outlive it.
    approveAllReview = false;
  };

  const registerMode = (name: string, mode: GuardMode, message: string) => {
    api.registerCommand(`guard:${name}`, {
      description: `Set the guard to ${name} for this session`,
      handler: async (_args, ctx) => {
        setMode(mode);
        // The footer reads the live mode on every render; a mode change only
        // needs a repaint, not a reinstall of the whole footer.
        requestRender?.();
        reportState(ctx, message);
      },
    });
  };
  registerMode("on", "on", "Guard is now ON");
  registerMode("auto", "auto", "Guard is now AUTO");
  registerMode("off", "off", "Guard is now OFF");

  api.on("session_start", async (_event, ctx) => {
    // Every session starts with the guard on: the mode lives only in the
    // running session and must not leak into a forked, resumed, or reloaded
    // one. This also makes the widget show the true starting mode.
    setMode("on");
    // Install the widget up front so the current mode is visible from the start.
    installFooter(ctx);
  });

  api.on("tool_call", async (event, ctx) => {
    if (guardMode === "off") return undefined;
    const cwd = ctx.cwd ?? ctx.workingDirectory ?? process.cwd();
    const filePath = event.input?.path;
    const hasPath = typeof filePath === "string" && filePath.trim().length > 0;
    if (event.toolName === "read" && hasPath) {
      const reason = readBlockReason(filePath as string);
      if (reason) {
        return { block: true as const, reason };
      }
    }
    if ((event.toolName === "write" || event.toolName === "edit") && hasPath) {
      const reason = await writeBlockReason(filePath as string, cwd);
      if (reason) {
        return { block: true as const, reason };
      }
    }
    if (!SHELL_TOOLS.includes(event.toolName)) return undefined;
    const command = event.input?.command;
    if (typeof command !== "string" || !command.trim()) return undefined;

    const verdict = await guard.check(
      shellFor(event.toolName),
      command,
      cwd,
      classifierFor(ctx.modelRegistry, ctx.signal),
    );
    if (verdict.tier === "allow") return undefined;
    if (verdict.tier === "block") return deny();
    if (guardMode === "auto") {
      // Auto mode approves every question the classifier actually judged.
      // When the classifier could not judge at all (outage, timeout, malformed
      // answer) it fails closed like everywhere else: on autopilot there is no
      // human to ask, so the command is refused rather than run unvetted.
      if (verdict.classifierError) return deny();
      return undefined;
    }

    const decision = await askHuman(ctx, command, verdict);
    if (decision === "approve") return undefined;
    if (decision === "approve-all") {
      approveAllReview = true;
      return undefined;
    }
    return deny();
  });

  async function askHuman(
    ctx: ToolCallCtx,
    command: string,
    verdict: Verdict,
  ): Promise<"approve" | "approve-all" | "deny"> {
    if (approveAllReview) return "approve";
    const ui = ctx.ui;
    const message = [
      "pi-guard: this command needs a human decision.",
      command,
      ...riskLines(verdict),
    ].join("\n");
    try {
      if (ui?.select) {
        const choice = await ui.select(message, [APPROVE, APPROVE_ALL, DENY], {
          timeout: DIALOG_TIMEOUT_MS,
        });
        return choice === APPROVE ? "approve" : choice === APPROVE_ALL ? "approve-all" : "deny";
      }
      if (ui?.confirm) {
        const ok = await ui.confirm("pi-guard", message, { timeout: DIALOG_TIMEOUT_MS });
        return ok ? "approve" : "deny";
      }
    } catch {
      return "deny";
    }
    return "deny";
  }
}
