import type { CommandAnalysis } from "./command-analysis.ts";

export const ALLOW_ONCE = "Allow once";
export const DENY_CHOICE = "Deny";

const HEADER = "This action is potentially dangerous:";

export function approvalMessage(analyses: readonly CommandAnalysis[]): string {
  const commands = analyses
    .filter((analysis) => analysis.outcome === "ask")
    .map((analysis) => `${analysis.raw} [approval required]`);
  return [HEADER, "", ...commands].join("\n");
}
