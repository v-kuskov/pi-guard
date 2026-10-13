import { verdictFor, type Tier } from "./policy.ts";

export type Shell = "bash" | "powershell";

/** Scores the classifier report for one command: normalized danger (0..1) per question. */
export type ClassifyFn = (
  shell: Shell,
  command: string,
  cwd: string,
) => Promise<{ pOutside: number; pSecrets: number }>;

export interface Verdict {
  tier: Tier;
  pOutside?: number;
  pSecrets?: number;
  classifierError?: string;
}

export interface GuardOptions {
  maxConsecutiveFailures?: number;
}

/** Every command is judged by the classifier; every unknown end state is review. */
export class CommandGuard {
  private opts: GuardOptions;
  private cache = new Map<string, Verdict>();
  private consecutiveFailures = 0;

  constructor(opts: GuardOptions = {}) {
    this.opts = opts;
  }

  async check(shell: Shell, command: string, cwd: string, classify: ClassifyFn): Promise<Verdict> {
    const key = `${cwd}\u0000${shell}\u0000${command}`;
    const cached = this.cache.get(key);
    if (cached) return cached;
    const verdict = await this.uncached(shell, command, cwd, classify);
    // Only verdicts from a real classifier answer are cached; an error-induced
    // review (including a timeout) would otherwise pin the command after the
    // classifier recovers.
    if (!verdict.classifierError) this.cache.set(key, verdict);
    return verdict;
  }

  private async uncached(shell: Shell, command: string, cwd: string, classify: ClassifyFn): Promise<Verdict> {
    const maxFailures = this.opts.maxConsecutiveFailures ?? 5;
    if (this.consecutiveFailures >= maxFailures) {
      return { tier: "review", classifierError: "classifier disabled after repeated failures" };
    }
    try {
      const { pOutside, pSecrets } = await classify(shell, command, cwd);
      this.consecutiveFailures = 0;
      return { tier: verdictFor(pOutside, pSecrets), pOutside, pSecrets };
    } catch (err) {
      this.consecutiveFailures++;
      return {
        tier: "review",
        classifierError: err instanceof Error ? err.message : "classifier failure",
      };
    }
  }
}
