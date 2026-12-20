import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { WRITE_BLOCK_MESSAGE, readRefusal, writeRefusal } from "./src/file-guard.ts";
import { splitRawCommandInput } from "./src/raw-commands.ts";
import { renderFooter, type FooterContext, type FooterData, type FooterTheme, type GuardMode } from "./src/footer.ts";
import { loadGuardConfig, type LoadedGuardConfig } from "./src/session-config.ts";
import { analyzeCommands, type CommandAnalysis } from "./src/command-analysis.ts";
import { modifiesGuardConfig } from "./src/config-guard.ts";
import { ALLOW_ONCE, DENY_CHOICE, approvalMessage } from "./src/approval-ui.ts";

const DENIED_MESSAGE = "Denied";
const DIALOG_CHOICES = [ALLOW_ONCE, DENY_CHOICE];
const RPC_NON_SCROLLING_NOTICE = "RPC confirmation is non-scrolling; review all approval-required commands above.";

/** A component pi's footer renders. */
interface FooterComponent {
  render(width: number): string[];
  invalidate?(): void;
  dispose?(): void;
}

/** The slice of pi's UI surface the guard uses. */
interface Ui {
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
  /** Current guard mode. "allow"/"deny" decide only actions requiring approval. */
  let guardMode: GuardMode = "on";
  let sessionCwd = process.cwd();
  let config: LoadedGuardConfig = { allow: [], deny: [], mode: "on", invalid: false };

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
  registerMode("allow", "allow", "Guard is now ALLOW");
  registerMode("deny", "deny", "Guard is now DENY");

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
    // Configuration selects the initial mode for each new, resumed, or forked
    // session. Later commands and config reloads do not change that snapshot.
    const loaded = await reloadConfig(ctx);
    setMode(loaded.invalid ? "on" : loaded.mode ?? "on");
    // Install the widget up front so the current mode is visible from the start.
    installFooter(ctx);
  });

  function block() {
    return { block: true as const, reason: DENIED_MESSAGE };
  }

  api.on("tool_call", async (event, ctx) => {
    if (guardMode === "off") return undefined;
    const cwd = contextCwd(ctx);
    const filePath = event.input?.path;
    const hasPath = typeof filePath === "string" && filePath.trim().length > 0;
    if (event.toolName === "read" && hasPath) {
      const refusal = readRefusal(filePath as string);
      if (refusal) return block();
    }
    if ((event.toolName === "write" || event.toolName === "edit") && hasPath) {
      const refusal = await writeRefusal(filePath as string, cwd);
      if (refusal) {
        return refusal === "outside-write"
          ? { block: true as const, reason: WRITE_BLOCK_MESSAGE }
          : block();
      }
    }
    if (event.toolName !== "bash") return undefined;
    if (config.invalid) return block();
    const command = event.input?.command;
    if (typeof command !== "string" || !command.trim()) return undefined;
    const split = await splitRawCommandInput(command);
    if (modifiesGuardConfig(split, cwd)) return block();

    const analyses = await analyzeCommands(split.commands, config, cwd);
    if (analyses.some((analysis) => analysis.outcome === "deny")) {
      return block();
    }
    if (analyses.every((analysis) => analysis.outcome !== "ask")) return undefined;
    if (guardMode === "allow") return undefined;
    if (guardMode === "deny") return block();

    const approved = await askHuman(ctx, analyses);
    return approved ? undefined : block();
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
        if (!ctx.ui?.select) return false;
        const choice = await ctx.ui.select(message, DIALOG_CHOICES);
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
