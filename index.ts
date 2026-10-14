import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { CommandGuard, type Shell, type Verdict } from "./src/guard.ts";
import { classifierFor, type ModelRegistryLike } from "./src/classifier.ts";
import { AXES, ERROR_MESSAGE, REVIEW_THRESHOLD } from "./src/policy.ts";
import { readBlockReason, writeBlockReason } from "./src/file-guard.ts";

const SHELL_TOOLS = ["bash", "powershell", "shell"];

const APPROVE = "approve once";
const APPROVE_ALL = "approve all review-tier commands this session";
const DENY = "deny";

const DIALOG_TIMEOUT_MS = 120_000;

/** The slice of pi's UI surface the guard uses. */
interface Ui {
  select?: (title: string, options: string[], opts?: { timeout?: number }) => Promise<string | undefined>;
  confirm?: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>;
  notify?: (message: string, type?: "info" | "warning" | "error") => void;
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

  let approveAllReview = false;
  let guardEnabled = true;
  const deny = () => ({ block: true as const, reason: ERROR_MESSAGE });

  const api = pi as unknown as Api;

  const reportState = (ctx: CommandCtx) => {
    const message = guardEnabled ? "Guard is now ON" : "Guard is now OFF";
    if (ctx.ui?.notify) ctx.ui.notify(message, "info");
    else console.log(message);
  };

  const registerToggle = (name: string, enabled: boolean) => {
    api.registerCommand(`guard:${name}`, {
      description: `Turn the guard ${name} for this session`,
      handler: async (_args, ctx) => {
        guardEnabled = enabled;
        reportState(ctx);
      },
    });
  };
  registerToggle("off", false);
  registerToggle("on", true);

  api.on("tool_call", async (event, ctx) => {
    if (!guardEnabled) return undefined;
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
