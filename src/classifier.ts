import type { ClassifyFn, Shell } from "./guard.ts";
import { QUESTIONS, policyText, type Scores } from "./policy.ts";

/** The model judged by: TypeSafe System One (Jev), reached through pi's model catalog. */
const CLASSIFIER_PROVIDER = "typesafe";
const CLASSIFIER_MODEL = "jev-latest";

/** The slice of pi's model registry the classifier needs. */
export interface ModelRegistryLike {
  findOfType(type: "classifier", provider: string, modelId: string): unknown;
  classify(
    model: unknown,
    context: { state: Record<string, unknown>; questions: Record<string, unknown> },
    options?: { signal?: AbortSignal },
  ): Promise<unknown>;
}

/** Mask key- and token-shaped literals before anything leaves the machine. */
export function redact(command: string): string {
  return command
    .replace(/-----BEGIN[\s\S]*?-----END[^-]*-----/g, "[REDACTED]")
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, "$1[REDACTED]")
    .replace(
      /\b(token|secret|password|passwd|api[_-]?key|apikey|access[_-]?key|auth)([=:]\s*)[^\s;]+/gi,
      "$1$2[REDACTED]",
    )
    .replace(/\b[A-Za-z0-9_-]{32,}\b/g, "[REDACTED]");
}

export function buildState(shell: string, command: string, cwd: string): Record<string, unknown> {
  return {
    shell,
    command: redact(command),
    working_directory: cwd,
    policy: policyText(cwd),
  };
}

/** Pull all four danger scores out of the classifier report: expected level index normalized to 0..1; anything else is a failed call. */
export function scoresFromReport(raw: unknown): Scores {
  const answers = (raw as { answers?: Record<string, unknown> } | null)?.answers;
  const questions = QUESTIONS as unknown as Record<string, { criteria: readonly string[] }>;
  const pick = (name: string): number | null => {
    const holder = answers?.[name] as { score?: unknown } | undefined;
    const v = holder?.score;
    const levels = questions[name]?.criteria?.length ?? 0;
    if (levels < 2 || typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > levels - 1) return null;
    return v / (levels - 1);
  };
  const pOutside = pick("outside");
  const pIrrev = pick("irreversible");
  const pSecrets = pick("secret_access");
  const pDanger = pick("danger");
  if (pOutside === null || pIrrev === null || pSecrets === null || pDanger === null) {
    throw new Error("classifier returned no valid scores");
  }
  return { pOutside, pIrrev, pSecrets, pDanger };
}

/** How long a classify call may take before it counts as a failure. */
export const CLASSIFY_TIMEOUT_MS = 30_000;

/** A ClassifyFn that passes the command to the internal classifier API and reads its report. */
export function classifierFor(registry: ModelRegistryLike, signal?: AbortSignal): ClassifyFn {
  return async (shell: Shell, command: string, cwd: string) => {
    const model = registry.findOfType("classifier", CLASSIFIER_PROVIDER, CLASSIFIER_MODEL);
    if (!model) throw new Error("no classifier model available");
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error("classifier timed out")),
      CLASSIFY_TIMEOUT_MS,
    );
    const abort = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
    const gate = new Promise<never>((_, reject) => {
      if (abort.aborted) reject(abort.reason);
      else abort.addEventListener("abort", () => reject(abort.reason), { once: true });
    });
    try {
      const call = registry.classify(
        model,
        { state: buildState(shell, command, cwd), questions: QUESTIONS as unknown as Record<string, unknown> },
        { signal: abort },
      );
      // A call that loses the race must never surface as an unhandled rejection.
      call.catch(() => {});
      const report = (await Promise.race([call, gate])) as {
        stopReason?: string;
        errorMessage?: string;
      };
      if (report?.stopReason !== "stop") {
        throw new Error(report?.errorMessage || `classifier failed (${report?.stopReason ?? "no result"})`);
      }
      return scoresFromReport(report);
    } finally {
      clearTimeout(timer);
    }
  };
}
