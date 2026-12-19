import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { CommandGuard, type Shell, type Verdict } from "./src/guard.ts";
import { classifierFor, type ModelRegistryLike } from "./src/classifier.ts";
import { AXES, DENIED_MESSAGE, REVIEW_THRESHOLD } from "./src/policy.ts";
import { readBlockReason, writeBlockReason } from "./src/file-guard.ts";
import { shellRuleFor, type ShellRule } from "./src/shell-rules.ts";
import { renderFooter, type FooterContext, type FooterData, type FooterTheme, type GuardMode } from "./src/footer.ts";
import { AuditTrail } from "./src/audit.ts";

const SHELL_TOOLS = ["bash", "powershell", "shell"];

const DIALOG_HEADER = "This action is potentially dangerous:";
const ALLOW_ONCE = "Allow once";
const ALLOW_AUTO = "Allow and switch to auto";
const DENY_CHOICE = "Deny";
const DIALOG_CHOICES = [ALLOW_ONCE, ALLOW_AUTO, DENY_CHOICE];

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
      event: { toolCallId: string; toolName: string; input: Record<string, unknown> },
      ctx: ToolCallCtx,
    ) => Promise<{ block: true; reason: string } | undefined>,
  ): void;
  on(
    name: "tool_execution_end",
    handler: (event: { toolCallId: string; toolName: string; isError: boolean }) => void,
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

function dangerLines(v: Verdict): string[] {
  const lines: string[] = [];
  if (v.classifierError) lines.push("Danger: unknown (the classifier could not verify this command).");
  const flagged = AXES.map(({ field, risk }) => ({ risk, score: v[field] }))
    .filter((axis): axis is { risk: string; score: number } => typeof axis.score === "number" && axis.score >= REVIEW_THRESHOLD)
    .sort((a, b) => b.score - a.score);
  for (const { risk, score } of flagged) lines.push(`Danger: ${Math.round(score * 100)}% - ${risk}.`);
  if (!lines.length) lines.push("Danger: unknown (the classifier was unsure about this command).");
  return lines;
}

export default function guardExtension(pi: ExtensionAPI): void {
  const guard = new CommandGuard();
  const audit = new AuditTrail();
  // Inputs of calls that are still running, so a finished call can be described in the audit.
  const pendingInputs = new Map<string, unknown>();

  /** Current guard mode. "on" asks a human; "auto" approves every review-tier command; "off" checks nothing. */
  let guardMode: GuardMode = "on";

  /** Compact score line for the audit log: the model never sees it. */
  const scoreText = (v: Verdict) =>
    AXES.map(({ field }) => `${field}=${typeof v[field] === "number" ? (v[field] as number).toFixed(2) : "?"}`).join(" ");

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
    audit.reset();
    pendingInputs.clear();
    // Install the widget up front so the current mode is visible from the start.
    installFooter(ctx);
  });

  api.on("tool_execution_end", (event) => {
    audit.record(event.toolName, pendingInputs.get(event.toolCallId), event.isError);
    pendingInputs.delete(event.toolCallId);
  });

  /**
   * Central refusal path: logs the real reason and returns the block result. The model
   * only ever sees DENIED_MESSAGE; `reason` is for the audit log.
   */
  function block(event: { toolCallId: string; toolName: string; input: unknown }, reason: string) {
    audit.denied(event.toolName, event.input, guardMode, reason);
    return { block: true as const, reason: DENIED_MESSAGE };
  }

  /**
   * Refusal for a deterministic rule. The model is told why, and what to do instead,
   * because these rules name a capability the runtime owns rather than a level of
   * danger: the sanctioned route is a different mechanism, so it cannot be rephrased
   * into the refused one. The classifier path keeps the bare DENIED_MESSAGE.
   */
  function refuse(event: { toolCallId: string; toolName: string; input: unknown }, rule: ShellRule) {
    audit.denied(event.toolName, event.input, guardMode, rule.name);
    return { block: true as const, reason: rule.message };
  }

  /** Notes an allowed shell call and lets it run. Allowed calls are not audited. */
  const allowShell = (): undefined => undefined;

  api.on("tool_call", async (event, ctx) => {
    if (guardMode === "off") return undefined;
    pendingInputs.set(event.toolCallId, event.input);
    const cwd = ctx.cwd ?? ctx.workingDirectory ?? process.cwd();
    const filePath = event.input?.path;
    const hasPath = typeof filePath === "string" && filePath.trim().length > 0;
    if (event.toolName === "read" && hasPath) {
      const reason = readBlockReason(filePath as string);
      if (reason) {
        return block(event, reason);
      }
    }
    if ((event.toolName === "write" || event.toolName === "edit") && hasPath) {
      const reason = await writeBlockReason(filePath as string, cwd);
      if (reason) {
        return block(event, reason);
      }
    }
    if (!SHELL_TOOLS.includes(event.toolName)) return undefined;
    const command = event.input?.command;
    if (typeof command !== "string" || !command.trim()) return undefined;

    // Deterministic rules come first: the classifier scores danger, and a worktree the
    // model places itself is not dangerous, it is out of its remit.
    const rule = shellRuleFor(command, cwd);
    if (rule) return refuse(event, rule);

    const verdict = await guard.check(
      shellFor(event.toolName),
      command,
      cwd,
      classifierFor(ctx.modelRegistry, ctx.signal),
    );
    if (verdict.tier === "allow") return allowShell();
    if (verdict.tier === "block") return block(event, `classifier block: ${scoreText(verdict)}`);
    if (guardMode === "auto") {
      // Auto mode approves every question the classifier actually judged.
      // When the classifier could not judge at all (outage, timeout, malformed
      // answer) it fails closed like everywhere else: on autopilot there is no
      // human to ask, so the command is refused rather than run unvetted.
      if (verdict.classifierError) return block(event, "classifier unavailable");
      return allowShell();
    }

    const decision = await askHuman(ctx, command, verdict);
    if (decision === "allow") return allowShell();
    if (decision === "allow-auto") {
      setMode("auto");
      requestRender?.();
      return allowShell();
    }
    return block(event, "denied by the human");
  });

  async function askHuman(
    ctx: ToolCallCtx,
    command: string,
    verdict: Verdict,
  ): Promise<"allow" | "allow-auto" | "deny"> {
    const ui = ctx.ui;
    const message = [
      DIALOG_HEADER,
      "",
      command,
      "",
      ...dangerLines(verdict),
    ].join("\n");
    try {
      if (ui?.select) {
        const choice = await ui.select(message, DIALOG_CHOICES, {
          timeout: DIALOG_TIMEOUT_MS,
        });
        return choice === ALLOW_ONCE ? "allow" : choice === ALLOW_AUTO ? "allow-auto" : "deny";
      }
      if (ui?.confirm) {
        const ok = await ui.confirm("pi-guard", message, { timeout: DIALOG_TIMEOUT_MS });
        return ok ? "allow" : "deny";
      }
    } catch {
      return "deny";
    }
    return "deny";
  }
}
