/** Split bash source into trimmed raw commands without reconstructing their text. */
import { BinCmdOperator, LangVariant, parse, type Command, type File, type Stmt } from "sh-syntax";

export interface RawCommandSplit {
  /** Original input, retained so semantic consumers inspect the same source. */
  input: string;
  commands: string[];
  /** True when the Bash parser rejected the input instead of recovering it. */
  malformed: boolean;
  /** Parsed syntax for consumers that must not lose statement/redirection metadata. */
  file: File | undefined;
}

export async function splitRawCommandInput(input: string): Promise<RawCommandSplit> {
  let file;
  try {
    file = await parse(input, { variant: LangVariant.LangBash, recoverErrors: 0 });
  } catch {
    // Unsupported or malformed syntax stays visible as one approval unit.
    return { input, commands: input.trim() ? [input.trim()] : [], malformed: true, file: undefined };
  }

  const commands: string[] = [];
  const push = (start: number, end: number) => {
    const command = input.slice(start, end).trim();
    if (command) commands.push(command);
  };
  const splitCommand = (command: Command, start: number, end: number) => {
    if (command.type === "BinaryCmd") {
      splitStatement(command.x, start, command.opPos.offset);
      splitStatement(command.y, command.opPos.offset + operatorLength(command.op), end);
      return;
    }
    push(start, end);
  };
  const splitStatement = (stmt: Stmt | null, start: number, end: number) => {
    if (!stmt) return;
    const trailing = stmt.semicolon.offset > 0 ? stmt.semicolon.offset : stmt.background ? stmt.end - 1 : end;
    // Redirection-only statements have no cmd but still execute and must remain visible.
    if (!stmt.cmd) {
      if (stmt.redirs.length > 0) push(start, Math.min(end, trailing));
      return;
    }
    splitCommand(stmt.cmd, start, Math.min(end, trailing));
  };
  for (const stmt of file.stmts) splitStatement(stmt, stmt.start, stmt.end);
  return {
    input,
    commands: commands.length > 0 ? commands : input.trim() ? [input.trim()] : [],
    malformed: false,
    file,
  };
}

function operatorLength(operator: number): number {
  return operator === BinCmdOperator.PipeAll ||
    operator === BinCmdOperator.AndStmt ||
    operator === BinCmdOperator.OrStmt ? 2 : 1;
}
