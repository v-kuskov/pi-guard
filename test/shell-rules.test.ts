import test, { afterEach, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  shellRuleFor,
  WORKTREE_BLOCK_MESSAGE,
  OUTSIDE_DIR_BLOCK_MESSAGE,
} from "../src/shell-rules.ts";
import guardExtension from "../index.ts";

const CWD = process.platform === "win32" ? "C:\\project" : "/project";

let auditDir: string;
let previousAuditDir: string | undefined;

beforeEach(() => {
  auditDir = mkdtempSync(join(tmpdir(), "guard-shell-rules-"));
  previousAuditDir = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = auditDir;
});

afterEach(async () => {
  await new Promise((resolve) => setTimeout(resolve, 25));
  if (previousAuditDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = previousAuditDir;
  rmSync(auditDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 10 });
});

function rule(command: string, cwd = CWD) {
  return shellRuleFor(command, cwd);
}

test("a worktree the model places itself is refused wherever it points", () => {
  const commands = [
    "git worktree add ../wt",
    "git worktree add -b cleanup/01 D:\\kiri-wt\\01 cleanup/rendergraph",
    "git worktree add -q --detach C:\\Users\\nene\\AppData\\Local\\Temp\\pi-verify-c1 67f5816",
    "git -C D:\\Code\\kiri-engine worktree add ../../outside HEAD",
    "git.exe worktree add ../wt",
    "git worktree move ../wt ../elsewhere",
    "git worktree repair ../wt",
    "git worktree lock ../wt",
    "cd .. && git worktree add ../wt",
  ];
  for (const command of commands) {
    assert.equal(rule(command)?.message, WORKTREE_BLOCK_MESSAGE, command);
  }
});

test("a worktree write hidden in a quoted launcher argument is refused", () => {
  const commands = [
    'bash -c "git worktree add ../wt"',
    "pwsh -Command 'git worktree add ../wt'",
    'cmd /c "git worktree add C:\\wt"',
    'Start-Process git -ArgumentList "worktree add ../wt"',
  ];
  for (const command of commands) {
    assert.equal(rule(command)?.message, WORKTREE_BLOCK_MESSAGE, command);
  }
});

test("reading worktree state stays allowed", () => {
  const commands = [
    "git worktree list",
    "git worktree prune",
    "git status --short",
    "git commit -m \"worktree add docs\"",
    "echo \"git worktree add is blocked\"",
  ];
  for (const command of commands) {
    assert.equal(rule(command), null, command);
  }
});

test("a directory outside the working directory is refused", () => {
  const commands = [
    "mkdir ../scratch",
    "mkdir -p ../../build",
    "mkdir D:\\kiri-wt",
    "New-Item -ItemType Directory -Force D:\\kiri-wt",
    "ni -ItemType Directory -Path ../wt",
    "cd ..; mkdir wt",
  ];
  for (const command of commands) {
    assert.equal(rule(command)?.message, OUTSIDE_DIR_BLOCK_MESSAGE, command);
  }
});

test("directories inside the project or in temp scratch stay allowed", () => {
  const commands = [
    "mkdir -p src/new-module",
    "mkdir -p .scratch/tmp",
    "New-Item -ItemType Directory -Force .\\build",
    "mkdir -p $env:TEMP/pi-verify",
    "mkdir -p /tmp/pi-verify",
    "cd src; mkdir nested",
    "New-Item -ItemType File -Force D:\\elsewhere\\note.txt",
  ];
  for (const command of commands) {
    assert.equal(rule(command), null, command);
  }
});

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

type CommandHandler = (args: string, ctx: unknown) => Promise<void>;

function setup() {
  const handlers = new Map<string, Handler>();
  const commands = new Map<string, CommandHandler>();
  const dialogs: string[] = [];
  guardExtension({
    handlers,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
    registerCommand(name: string, options: { handler: CommandHandler }) {
      commands.set(name, options.handler);
    },
  } as never);
  const ctx = {
    cwd: CWD,
    modelRegistry: {
      findOfType: () => ({}),
      classify: async () => {
        throw new Error("the classifier must not be consulted for a deterministic rule");
      },
    },
    ui: {
      async select(message: string) {
        dialogs.push(message);
        return "Allow once";
      },
      async confirm(message: string) {
        dialogs.push(message);
        return true;
      },
      setFooter() {},
    },
  };
  return { handlers, commands, ctx, dialogs };
}

test("the refused bash call reaches the model as the rule's message, with no dialog", async () => {
  const { handlers, ctx, dialogs } = setup();
  const h = handlers.get("tool_call")!;
  const r = (await h({ toolCallId: "t1", toolName: "bash", input: { command: "git worktree add ../wt" } }, ctx)) as {
    block: boolean;
    reason: string;
  };
  assert.equal(r.block, true);
  assert.equal(r.reason, WORKTREE_BLOCK_MESSAGE);
  assert.match(r.reason, /pass isolation: "worktree" to the Agent tool/);
  assert.match(r.reason, /stop and report/);
  assert.equal(dialogs.length, 0, "a rule is not a question");
});

test("the directory rule still holds when the guard is on", async () => {
  const { handlers, ctx } = setup();
  const h = handlers.get("tool_call")!;
  const r = (await h({ toolCallId: "t2", toolName: "bash", input: { command: "mkdir D:\\kiri-wt" } }, ctx)) as {
    block: boolean;
    reason: string;
  };
  assert.equal(r.block, true);
  assert.equal(r.reason, OUTSIDE_DIR_BLOCK_MESSAGE);
});
