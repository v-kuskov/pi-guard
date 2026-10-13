import type { Shell } from "./segment.ts";
import { verdictFor, type Tier } from "./policy.ts";
import type { Classifier } from "./classifier.ts";

export interface Verdict {
  tier: Tier;
  pOutside?: number;
  pSecrets?: number;
  classifierError?: string;
}

export interface GuardOptions {
  classifier: Classifier | null;
  blockThreshold?: number;
  reviewThreshold?: number;
  maxConsecutiveFailures?: number;
}

/** Every command is judged by the classifier; every unknown end state is review. */
export class CommandGuard {
  private opts: GuardOptions;
  private cache = new Map<string, Verdict>();
  private consecutiveFailures = 0;

  constructor(opts: GuardOptions) {
    this.opts = opts;
  }

  async check(shell: Shell, command: string, cwd: string): Promise<Verdict> {
    const key = `${cwd}\u0000${shell}\u0000${command}`;
    const cached = this.cache.get(key);
    if (cached) return cached;
    const verdict = await this.uncached(shell, command, cwd);
    this.cache.set(key, verdict);
    return verdict;
  }

  private async uncached(shell: Shell, command: string, cwd: string): Promise<Verdict> {
    const { classifier } = this.opts;
    const maxFailures = this.opts.maxConsecutiveFailures ?? 5;
    if (!classifier || this.consecutiveFailures >= maxFailures) {
      return {
        tier: "review",
        classifierError: classifier ? "classifier disabled after repeated failures" : "no classifier configured",
      };
    }
    try {
      const { pOutside, pSecrets } = await classifier.scores(shell, command, cwd);
      this.consecutiveFailures = 0;
      return {
        tier: verdictFor(pOutside, pSecrets, this.opts.blockThreshold, this.opts.reviewThreshold),
        pOutside,
        pSecrets,
      };
    } catch (err) {
      this.consecutiveFailures++;
      return {
        tier: "review",
        classifierError: err instanceof Error ? err.message : "classifier failure",
      };
    }
  }
}
