import { QUESTIONS, policyText } from "./policy.ts";

export interface Transport {
  classify(state: Record<string, unknown>, questions: Record<string, unknown>): Promise<unknown>;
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

function pickProbability(raw: unknown, name: string): number | null {
  const rec = raw as Record<string, any> | null;
  if (!rec || typeof rec !== "object") return null;
  for (const holder of [rec.answers?.[name], rec.nouls?.[name], rec[name]]) {
    if (typeof holder === "number") return holder;
    if (holder && typeof holder === "object") {
      for (const key of ["probability", "noul", "value"]) {
        if (typeof holder[key] === "number") return holder[key];
      }
    }
  }
  return null;
}

/** Normalize known answer shapes; anything else is a failed call. */
export function parseScores(raw: unknown): { pOutside: number; pSecrets: number } {
  const pOutside = pickProbability(raw, "outside_change");
  const pSecrets = pickProbability(raw, "secret_access");
  for (const v of [pOutside, pSecrets]) {
    if (v === null || !Number.isFinite(v) || v < 0 || v > 1) {
      throw new Error("classifier returned no valid probabilities");
    }
  }
  return { pOutside: pOutside as number, pSecrets: pSecrets as number };
}

export function httpTransport(opts: {
  endpoint: string;
  apiKey: string;
  model: string;
}): Transport {
  return {
    async classify(state, questions) {
      const res = await fetch(opts.endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(opts.apiKey ? { authorization: `Bearer ${opts.apiKey}` } : {}),
        },
        body: JSON.stringify({ model: opts.model, state, questions }),
      });
      if (!res.ok) throw new Error(`classifier http ${res.status}`);
      return res.json();
    },
  };
}

export class Classifier {
  private transport: Transport;
  private timeoutMs: number;

  constructor(transport: Transport, timeoutMs = 30000) {
    this.transport = transport;
    this.timeoutMs = timeoutMs;
  }

  async scores(shell: string, command: string, cwd: string): Promise<{ pOutside: number; pSecrets: number }> {
    const state = buildState(shell, command, cwd);
    const call = this.transport.classify(state, QUESTIONS as unknown as Record<string, unknown>);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("classifier timeout")), this.timeoutMs);
    });
    try {
      return parseScores(await Promise.race([call, timeout]));
    } finally {
      clearTimeout(timer);
    }
  }
}
