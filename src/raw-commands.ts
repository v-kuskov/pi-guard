/** Split bash source into trimmed raw commands without reconstructing their text. */
const BACKSLASH_CODE = 92;
const LINE_FEED_CODE = 10;
const CARRIAGE_RETURN_CODE = 13;

export function splitRawCommands(input: string): string[] {
  const commands: string[] = [];
  let start = 0;
  let quote: string | undefined;
  let escaped = false;

  const pushCommand = (end: number) => {
    const command = input.slice(start, end).trim();
    if (command) commands.push(command);
  };

  for (let i = 0; i < input.length; i++) {
    const char = input[i];
    const code = input.charCodeAt(i);
    if (escaped) {
      escaped = false;
      continue;
    }
    if (code === BACKSLASH_CODE && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (char === quote) quote = undefined;
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }

    const pair = input.slice(i, i + 2);
    if (pair === "&&" || pair === "||") {
      pushCommand(i);
      i++;
      start = i + 1;
      continue;
    }
    if (
      char === ";" ||
      char === "|" ||
      char === "&" ||
      code === LINE_FEED_CODE ||
      code === CARRIAGE_RETURN_CODE
    ) {
      pushCommand(i);
      if (code === CARRIAGE_RETURN_CODE && input.charCodeAt(i + 1) === LINE_FEED_CODE) i++;
      start = i + 1;
    }
  }
  pushCommand(input.length);

  // A non-empty malformed/operator-only input still requires a human decision.
  return commands.length > 0 ? commands : [input.trim()];
}
