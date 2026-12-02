// Appends one JSON line for every command the guard refuses.
//
// Allowed calls are not logged at all: a log of everything the agent was permitted
// to do says nothing about the guard, and the allowed-after-a-failure heuristic
// that used to stand in for a verdict could not tell a refusal from an ordinary
// tool error. A line here is exactly one decision, with the reason kept for
// analysis while the model only ever sees "Denied".
import { appendFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/** How many finished calls are kept as context for one refusal. */
export const HISTORY = 3;

const DETAIL_LIMIT = 200;

/** One finished tool call, as far as the audit cares about it. */
export interface CallRecord {
  toolName: string;
  failed: boolean;
  detail?: string;
}

/** The audit file: a JSONL log under pi's agent directory. */
export function auditFilePath(): string {
  const dir = process.env.PI_CODING_AGENT_DIR ?? join(homedir(), ".pi", "agent");
  return join(dir, "guard-audit.jsonl");
}

function detailOf(input: unknown): string | undefined {
  const args = input as Record<string, unknown> | undefined;
  const text = args?.command ?? args?.path;
  if (typeof text !== "string") return undefined;
  return text.length > DETAIL_LIMIT ? `${text.slice(0, DETAIL_LIMIT)}…` : text;
}

/** Keeps the last few finished calls and logs every refusal. */
export class AuditTrail {
  private readonly file: string;
  private recent: CallRecord[] = [];
  private tail: Promise<unknown> = Promise.resolve();

  constructor(file: string = auditFilePath()) {
    this.file = file;
  }

  /** Forget the history, so a new session starts with no previous calls. */
  reset(): void {
    this.recent = [];
  }

  /** Note one finalized call. Only used as context for a later refusal; nothing is written. */
  record(toolName: string, input: unknown, failed: boolean): void {
    this.recent.push({ toolName, failed, detail: detailOf(input) });
    if (this.recent.length > HISTORY) this.recent.shift();
  }

  /** Log a refused call, with the reason the guard refused it. */
  denied(toolName: string, input: unknown, mode: string, reason: string): void {
    const entry = {
      at: new Date().toISOString(),
      mode,
      denied: { toolName, detail: detailOf(input), reason },
      previous: [...this.recent],
    };
    const line = `${JSON.stringify(entry)}\n`;
    // Writes are chained so lines land in call order; a failed write must never disturb the guard.
    this.tail = this.tail
      .then(async () => {
        await mkdir(dirname(this.file), { recursive: true });
        await appendFile(this.file, line);
      })
      .catch(() => {});
  }

  /** Waits for the queued writes to land. */
  async flush(): Promise<void> {
    await this.tail;
  }
}
