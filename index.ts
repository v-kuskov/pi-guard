import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { CommandGuard, type Verdict } from "./src/guard.ts";
import { Classifier, httpTransport } from "./src/classifier.ts";
import { ERROR_MESSAGE, type Tier } from "./src/policy.ts";
import { readBlockReason, writeBlockReason } from "./src/file-guard.ts";
import type { Shell } from "./src/segment.ts";

const SHELL_TOOLS = ["bash", "powershell", "shell"];

interface ToolCallCtx {
  cwd?: string;
  workingDirectory?: string;
  ui?: {
    select?: (o: { message: string; choices: Array<{ label: string; value: string }> }) => Promise<string | undefined>;
    confirm?: (o: { message: string; default?: boolean }) => Promise<boolean | undefined>;
    notify?: (message: string, level?: string) => void;
  };
}

interface Api {
  on(
    name: "tool_call",
    handler: (
      event: { toolName: string; input: Record<string, unknown> },
      ctx: ToolCallCtx,
    ) => Promise<{ block: true; reason: string } | undefined>,
  ): void;
  on(name: "agent_end", handler: (event: unknown, ctx: ToolCallCtx) => Promise<Record<string, never>>): void;
}

interface Config {
  endpoint: string;
  apiKey: string;
  model: string;
  reviewAction: "confirm" | "block" | "budget";
  reviewBudget: number;
  timeoutMs: number;
  blockThreshold: number;
  reviewThreshold: number;
}

function readConfig(env: Record<string, string | undefined>): Config {
  const num = (s: string | undefined, dflt: number) => {
    const n = Number(s);
    return Number.isFinite(n) ? n : dflt;
  };
  const action = env.GUARD_REVIEW_ACTION;
  return {
    endpoint: env.GUARD_ENDPOINT ?? "",
    apiKey: env.GUARD_API_KEY ?? "",
    model: env.GUARD_MODEL ?? "~typesafe/jev-latest",
    reviewAction:
      action === undefined ? "confirm" : action === "confirm" || action === "budget" ? action : "block",
    reviewBudget: Math.max(0, Math.floor(num(env.GUARD_BUDGET, 0))),
    timeoutMs: num(env.GUARD_TIMEOUT_MS, 120000),
    blockThreshold: num(env.GUARD_BLOCK_THRESHOLD, 0.8),
    reviewThreshold: num(env.GUARD_REVIEW_THRESHOLD, 0.45),
  };
}

function shellFor(toolName: string): Shell {
  return /power|pwsh/i.test(toolName) ? "powershell" : "bash";
}

function middleTruncate(s: string, max = 400): string {
  if (s.length <= max) return s;
  const half = Math.floor((max - 10) / 2);
  return s.slice(0, half) + " … " + s.slice(-half);
}

function riskLines(v: Verdict, reviewThreshold: number): string[] {
  const lines: string[] = [];
  if (v.classifierError) lines.push("The classifier could not verify this command.");
  const pct = (p: number) => `${Math.round(p * 100)}% likely`;
  if (v.pOutside !== undefined && v.pOutside >= reviewThreshold) {
    lines.push(`May change things outside the working directory (${pct(v.pOutside)}).`);
  }
  if (v.pSecrets !== undefined && v.pSecrets >= reviewThreshold) {
    lines.push(`May read or expose secret material (${pct(v.pSecrets)}).`);
  }
  if (!lines.length) lines.push("The classifier was unsure about this command.");
  return lines;
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T | undefined> {
  return Promise.race([p, new Promise<undefined>((r) => setTimeout(() => r(undefined), ms))]);
}

export default function guardExtension(pi: ExtensionAPI): void {
  const config = readConfig(process.env);
  const classifier = config.endpoint
    ? new Classifier(httpTransport(config), config.timeoutMs)
    : null;
  const guard = new CommandGuard({
    classifier,
    blockThreshold: config.blockThreshold,
    reviewThreshold: config.reviewThreshold,
  });

  let approveAllReview = false;
  let budgetUsed = 0;
  const audit: Array<{ command: string; tier: Tier; via?: string }> = [];
  const deny = () => ({ block: true as const, reason: ERROR_MESSAGE });

  const api = pi as unknown as Api;

  api.on("tool_call", async (event, ctx) => {
    const cwd = ctx.cwd ?? ctx.workingDirectory ?? process.cwd();
    const filePath = event.input?.path;
    const hasPath = typeof filePath === "string" && filePath.trim().length > 0;
    if (event.toolName === "read" && hasPath) {
      const reason = readBlockReason(filePath as string);
      if (reason) {
        audit.push({ command: `read ${filePath}`, tier: "block" });
        return { block: true as const, reason };
      }
    }
    if ((event.toolName === "write" || event.toolName === "edit") && hasPath) {
      const reason = await writeBlockReason(filePath as string, cwd);
      if (reason) {
        audit.push({ command: `${event.toolName} ${filePath}`, tier: "block" });
        return { block: true as const, reason };
      }
    }
    if (!SHELL_TOOLS.includes(event.toolName)) return undefined;
    const command = event.input?.command;
    if (typeof command !== "string" || !command.trim()) return undefined;

    const verdict = await guard.check(shellFor(event.toolName), command, cwd);
    if (verdict.tier === "allow") return undefined;
    if (verdict.tier === "block") {
      audit.push({ command, tier: "block" });
      return deny();
    }

    // review tier
    if (config.reviewAction === "block") {
      audit.push({ command, tier: "review", via: "denied (autonomous)" });
      return deny();
    }
    if (config.reviewAction === "budget") {
      if (budgetUsed < config.reviewBudget) {
        budgetUsed++;
        audit.push({ command, tier: "review", via: "budget" });
        return undefined;
      }
      audit.push({ command, tier: "review", via: "denied (budget spent)" });
      return deny();
    }
    const decision = await askHuman(ctx, command, verdict, config);
    if (decision === "approve") {
      audit.push({ command, tier: "review", via: "approved" });
      return undefined;
    }
    if (decision === "approve-all") {
      approveAllReview = true;
      audit.push({ command, tier: "review", via: "approved (session)" });
      return undefined;
    }
    audit.push({ command, tier: "review", via: "denied" });
    return deny();
  });

  api.on("agent_end", async (_event, ctx) => {
    const interesting = audit.filter((r) => r.tier !== "allow");
    if (interesting.length && ctx.ui?.notify) {
      const summary = interesting
        .map((r) => `${r.tier === "block" ? "blocked" : "held"}${r.via ? ` (${r.via})` : ""}: ${r.command}`)
        .join("\n");
      ctx.ui.notify(`pi-guard run summary\n${middleTruncate(summary, 2000)}`, "info");
    }
    return {};
  });

  async function askHuman(
    ctx: ToolCallCtx,
    command: string,
    verdict: Verdict,
    cfg: Config,
  ): Promise<"approve" | "approve-all" | "deny"> {
    if (approveAllReview) return "approve";
    const ui = ctx.ui;
    const message = [
      "pi-guard: this command needs a human decision.",
      middleTruncate(command),
      ...riskLines(verdict, cfg.reviewThreshold),
    ].join("\n");
    try {
      if (ui?.select) {
        const choice = await withTimeout(
          ui.select({
            message,
            choices: [
              { label: "a — approve once", value: "approve" },
              { label: "A — approve all review-tier commands this session", value: "approve-all" },
              { label: "d — deny", value: "deny" },
            ],
          }),
          cfg.timeoutMs,
        );
        return choice === "approve" || choice === "approve-all" ? choice : "deny";
      }
      if (ui?.confirm) {
        const ok = await withTimeout(ui.confirm({ message, default: false }), cfg.timeoutMs);
        return ok ? "approve" : "deny";
      }
    } catch {
      return "deny";
    }
    return "deny";
  }
}
