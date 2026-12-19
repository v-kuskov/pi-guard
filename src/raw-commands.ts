/** Split bash source into trimmed raw commands without reconstructing their text. */
import { BinCmdOperator, LangVariant, parse, type Command, type Stmt } from "sh-syntax";

export interface RawCommandSplit {
  commands: string[];
  /** True when the Bash parser rejected the input instead of recovering it. */
  malformed: boolean;
}

export async function splitRawCommandInput(input: string): Promise<RawCommandSplit> {
  let file;
  try {
    file = await parse(input, { variant: LangVariant.LangBash, recoverErrors: 0 });
  } catch {
    // Unsupported or malformed syntax stays visible as one approval unit.
    return { commands: input.trim() ? [input.trim()] : [], malformed: true };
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
    if (!stmt?.cmd) return;
    const trailing = stmt.semicolon.offset > 0 ? stmt.semicolon.offset : stmt.background ? stmt.end - 1 : end;
    splitCommand(stmt.cmd, start, Math.min(end, trailing));
  };
  for (const stmt of file.stmts) splitStatement(stmt, stmt.start, stmt.end);
  return {
    commands: commands.length > 0 ? commands : input.trim() ? [input.trim()] : [],
    malformed: false,
  };
}

export async function splitRawCommands(input: string): Promise<string[]> {
  return (await splitRawCommandInput(input)).commands;
}

function operatorLength(operator: number): number {
  return operator === BinCmdOperator.PipeAll ||
    operator === BinCmdOperator.AndStmt ||
    operator === BinCmdOperator.OrStmt ? 2 : 1;
}
