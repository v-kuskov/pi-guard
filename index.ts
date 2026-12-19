import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { DENIED_MESSAGE } from "./src/policy.ts";
import { WRITE_BLOCK_MESSAGE, readBlockReason, writeBlockReason } from "./src/file-guard.ts";
import { splitRawCommands } from "./src/raw-commands.ts";
import { shellRuleFor, type ShellRule } from "./src/shell-rules.ts";
import { renderFooter, type FooterContext, type FooterData, type FooterTheme, type GuardMode } from "./src/footer.ts";
import { AuditTrail } from "./src/audit.ts";
import { loadGuardConfig, type LoadedGuardConfig } from "./src/session-config.ts";
import { analyzeCommands, type CommandAnalysis } from "./src/command-analysis.ts";
import { modifiesGuardConfig } from "./src/config-guard.ts";
import {
  ALLOW_ONCE,
  APPROVAL_BLOCKED_MESSAGE,
  approvalMessage,
  createApprovalComponent,
  type ApprovalComponent,
  type ApprovalKeybindings,
  type ApprovalTheme,
  type ApprovalTui,
} from "./src/approval-ui.ts";

const DENY_CHOICE = "Deny";
const DIALOG_CHOICES = [ALLOW_ONCE, DENY_CHOICE];
const RPC_NON_SCROLLING_NOTICE = "RPC confirmation is non-scrolling; review the complete command list above.";

/** A component pi's footer renders. */
interface FooterComponent {
  render(width: number): string[];
  invalidate?(): void;
  dispose?(): void;
}

/** The slice of pi's UI surface the guard uses. */
interface Ui {
  custom?: (
    factory: (
      tui: ApprovalTui,
      theme: ApprovalTheme,
      keybindings: ApprovalKeybindings,
      done: (choice: "Allow once" | "Deny" | undefined) => void,
    ) => ApprovalComponent,
    options?: {
      overlay?: boolean;
      overlayOptions?: { width?: number | string; maxHeight?: number | string; margin?: number };
      blocked?: { kind: "permission"; message: string };
    },
  ) => Promise<"Allow once" | "Deny" | undefined>;
  select?: (title: string, options: string[]) => Promise<string | undefined>;
  confirm?: (title: string, message: string) => Promise<boolean>;
  notify?: (message: string, type?: "info" | "warning" | "error") => void;
  setFooter?: (
    factory: ((tui: unknown, theme: FooterTheme, footerData: FooterData) => FooterComponent) | undefined,
  ) => void;
}

interface SessionContext {
  mode?: "tui" | "rpc" | "json" | "print";
  hasUI?: boolean;
  cwd?: string;
  workingDirectory?: string;
  sessionManager?: { getCwd(): string };
  ui?: Ui;
}

interface ToolCallCtx extends SessionContext {}

interface CommandCtx extends SessionContext {}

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

export default function guardExtension(pi: ExtensionAPI): void {
  const audit = new AuditTrail();
  // Inputs of calls that are still running, so a finished call can be described in the audit.
  const pendingInputs = new Map<string, unknown>();

  /** Current guard mode. "on" asks a human; "off" checks nothing. */
  let guardMode: GuardMode = "on";
  let sessionCwd = process.cwd();
  let config: LoadedGuardConfig = { allow: [], deny: [], invalid: false };

  const api = pi as unknown as Api;

  const contextCwd = (ctx: SessionContext) =>
    ctx.cwd ?? ctx.workingDirectory ?? ctx.sessionManager?.getCwd() ?? sessionCwd;

  const reloadConfig = async (ctx: SessionContext) => {
    sessionCwd = contextCwd(ctx);
    config = await loadGuardConfig(sessionCwd);
    return config;
  };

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
  registerMode("off", "off", "Guard is now OFF");

  api.registerCommand("guard:reload", {
    description: "Reload project and user guard configuration",
    handler: async (_args, ctx) => {
      const loaded = await reloadConfig(ctx);
      reportState(
        ctx,
        loaded.invalid
          ? "Guard configuration is invalid; all bash is blocked until it is fixed and reloaded"
          : "Guard configuration reloaded",
      );
    },
  });

  api.on("session_start", async (_event, ctx) => {
    // Every session starts with the guard on: the mode lives only in the
    // running session and must not leak into a forked, resumed, or reloaded
    // one. This also makes the widget show the true starting mode.
    setMode("on");
    await reloadConfig(ctx);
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

  /** Existing ownership refusals remain until their dedicated removal ticket. */
  function refuse(event: { toolCallId: string; toolName: string; input: unknown }, rule: ShellRule) {
    audit.denied(event.toolName, event.input, guardMode, rule.name);
    return { block: true as const, reason: rule.message };
  }

  api.on("tool_call", async (event, ctx) => {
    if (guardMode === "off") return undefined;
    pendingInputs.set(event.toolCallId, event.input);
    const cwd = contextCwd(ctx);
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
        if (reason === WRITE_BLOCK_MESSAGE) {
          audit.denied(event.toolName, event.input, guardMode, reason);
          return { block: true as const, reason };
        }
        return block(event, reason);
      }
    }
    if (event.toolName !== "bash") return undefined;
    if (config.invalid) return block(event, "invalid guard configuration");
    const command = event.input?.command;
    if (typeof command !== "string" || !command.trim()) return undefined;
    if (modifiesGuardConfig(command, cwd)) return block(event, "guard configuration modification");

    // Existing ownership refusals remain until their dedicated removal ticket.
    const rule = shellRuleFor(command, cwd);
    if (rule) return refuse(event, rule);

    const commands = splitRawCommands(command);
    const analyses = await analyzeCommands(commands, config, cwd);
    if (analyses.some((analysis) => analysis.outcome === "deny")) {
      return block(event, "denied by guard configuration");
    }
    if (analyses.every((analysis) => analysis.outcome !== "ask")) return undefined;

    const approved = await askHuman(ctx, analyses);
    return approved ? undefined : block(event, "denied by the human");
  });

  async function askHuman(ctx: ToolCallCtx, analyses: CommandAnalysis[]): Promise<boolean> {
    const message = approvalMessage(analyses);
    try {
      if (ctx.mode === "print" || ctx.mode === "json" || ctx.hasUI === false) return false;
      if (ctx.mode === "rpc") {
        if (!ctx.ui?.confirm) return false;
        return await ctx.ui.confirm("pi-guard", `${message}\n\n${RPC_NON_SCROLLING_NOTICE}`);
      }
      if (ctx.mode === "tui") {
        if (!ctx.ui?.custom) return false;
        const choice = await ctx.ui.custom(
          (tui, theme, keybindings, done) => createApprovalComponent(analyses, tui, theme, keybindings, done),
          {
            overlay: true,
            overlayOptions: { width: "90%", maxHeight: "90%", margin: 1 },
            blocked: { kind: "permission", message: APPROVAL_BLOCKED_MESSAGE },
          },
        );
        return choice === ALLOW_ONCE;
      }
      if (ctx.ui?.select) {
        const choice = await ctx.ui.select(message, DIALOG_CHOICES);
        return choice === ALLOW_ONCE;
      }
      if (ctx.ui?.confirm) {
        return await ctx.ui.confirm("pi-guard", message);
      }
    } catch {
      return false;
    }
    return false;
  }
}
