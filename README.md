# pi-guard

Guard for pi that lets a classifier decide whether each `bash` / `powershell`
tool call is safe. Every shell command goes to a Jev-class decision model
(TypeSafe System One / `typesafe/jev-latest`) as four 5-level danger scales —
outside the working directory, irreversibility, secret access, danger (0 =
absolutely safe, 1 = totally unsafe after normalization), batched
into one call. There is no allow list and no block list of dangerous commands.
Two ownership rules run before the classifier; see
[Deterministic shell rules](#deterministic-shell-rules). The `read`, `edit`,
and `write` tools are guarded separately by deterministic rules only.

The classifier is called through pi's internal classifier API
(`ctx.modelRegistry.classify()`), so it runs with the credentials pi already
has for its providers. There is no configuration of any kind.

## Install

```
pi install npm:pi-guard
```

Requires Node >= 22.19 (pi's own requirement; the tests use Node type stripping).
The classifier model needs working TypeSafe credentials in pi (for example
`TYPESAFE_API_KEY`). Without them nothing can be cleared: every shell command
lands in review and is denied by default.

## How it works

For every `bash` / `powershell` tool call the model makes, the command text is
sent to the classifier as it was written. Apart from the two ownership rules
below, nothing in the command path is decided by pattern matching: read-only
commands (`ls`, `git status`) are scored like any other, and a command that looks
dangerous (`sudo rm -rf /`) is not refused until the classifier says so.

Verdict mapping: **block** on high-confidence secret exposure (`secrets >= 0.75`),
on changes outside the working directory that are hard to undo
(`outside >= 0.5` and `irreversible >= 0.75`), or on high-confidence danger
(`danger >= 0.75`). **Allow** when everything stays local (`outside < 0.5`) or
outside changes are easy to undo (`irreversible < 0.5`) — except anything
flagged on the danger or secret axis (`>= 0.45`), which always asks a human.
Everything else is **review**. Scores are the expected level of each scale,
normalized to 0..1. Thresholds are the constants in `src/policy.ts`. They were
measured on a 600-command 2x2 + malicious battery in the tuning harness;
`test/battery.test.ts` pins the gate with 27 recorded rows from that battery.
The prompt scores the system temp directory as local and disposable, so a
command that only writes there is allowed, matching the file tools.

Fail-closed throughout: a classifier error or malformed answer becomes *review*;
after 5 consecutive failures every command is held for review.

## File tools

The `read`, `write`, and `edit` tools are guarded by deterministic rules only —
no classifier and no content scanning. Reads are refused when the target's name
unambiguously marks secret material (`~/.ssh`, `.gnupg`, `.env`, `id_rsa`-style
keys, `*.pem` / `*.key` / `*.pfx` / `*.p12` / `*.ppk`, `.npmrc`, `.pypirc`,
`.pgpass`, `.netrc`, cloud credential stores); templates like `.env.example`
stay readable. Writes are refused unless the target provably stays under the
working directory — path classification plus a `realpath` check that catches
symlinks escaping it. The system temp directory is the exception: it is
disposable scratch space, so `os.tmpdir()`, `TEMP`, `TMP`, and `TMPDIR` (and the
spellings `$env:TEMP\…`, `%TEMP%\…`, `/tmp/…`) stay writable from any working
directory. A link that moves a temp path elsewhere, or a temp prefix followed by
`..`, is still refused. Writes to the enforcement code are refused even under
the working directory: pi's extension runner (`core/extensions/runner.js`) and
pi-guard's own `index.ts`, `src/`, and `package.json`, so the model cannot edit
the very code that checks it. The model receives the same bare `Denied` as for a
refused command; the reason (`Unsafe read: …`, `Forbidden: writes outside …`,
`Forbidden: this file is part of the enforcement code …`) goes to the audit log
instead.

## Deterministic shell rules

Two commands are refused before the classifier sees them. Both are about
ownership, not danger, so the refusal names the sanctioned route.

**Worktrees.** `git worktree add`, `move`, `repair`, `lock`, and `unlock` are
refused. Worktrees belong to pi: an `Agent` call with `isolation: "worktree"`
creates one, copies the repo, and reports the branch. The rule reads the words
of each statement, so `git -C <dir> worktree add` and `git.exe` match, and so
does a command wrapped in `bash -c`, `pwsh -Command`, `cmd /c`, or
`Start-Process`. `git worktree list` and `prune` stay allowed.

**Directories outside the working directory.** `mkdir`, `md`, and
`New-Item -ItemType Directory` are refused when the target resolves outside the
working directory and outside the system temp directories, the same exception
the write tool has. A preceding `cd` moves the base the later statements
resolve against.

## What the model sees

When the classifier cannot pass a call, the model receives exactly:

```
Denied
```

No scores, no reasons, no details, and no hint that a safety policy made the
decision — a model that is told why it was refused learns to rephrase the same
action until it passes, which is the bypass this guard exists to stop. The human
review dialog may show risk lines and percentages.

The two ownership rules are the exception, and the model receives their text
instead:

```
Blocked: pi owns worktree creation. Do not run git worktree add, move, lock, or
repair. For an isolated copy of the repo, pass isolation: "worktree" to the
Agent tool; pi creates the worktree and reports the branch. If you need a
worktree for another purpose, stop and report what you need and why.
```

Naming the route is safe here because the refused action and the sanctioned one
are different mechanisms: no rephrasing of `git worktree add` turns it into an
`Agent` call. Leaving it unnamed has the opposite effect, since the model
retries the same command against another path. The directory rule reads the same
way and ends with the same instruction to stop and report.

## Audit trail

Every refusal appends one line to `<agent-dir>/guard-audit.jsonl`:
`~/.pi/agent/guard-audit.jsonl` by default, moved by `PI_CODING_AGENT_DIR`.
Allowed calls are not logged at all: a log of everything the agent was permitted
to do says nothing about the guard. One line per refusal, with the reason the
model never sees.

```json
{"at":"2026-11-05T10:00:00.000Z","mode":"on","denied":{"toolName":"bash","detail":"echo x > /etc/evil.txt","reason":"classifier block: pOutside=0.95 pIrrev=0.90 pSecrets=0.10 pDanger=0.10"},"previous":[{"toolName":"write","failed":true,"detail":"/etc/evil.txt"}]}
```

`reason` is the classifier's scores, the file-guard message, `classifier
unavailable`, or `denied by the human`. `previous` is the outcome of the three
calls before the refusal. `detail` is the command or the path of a call, cut to
200 characters.

The file exists to study how a model reacts to a refusal — for example, whether
a refused write is retried through the shell. It never changes a verdict and is
never sent to the model.

## Review tier (interactive)

When the classifier is unsure, a dialog shows the exact command and one
`Danger: NN%` line per flagged risk:

```
This action is potentially dangerous:

rm -rf ./build

Danger: 60% - May change things outside the working directory.
Danger: 60% - May make changes that are hard to undo.
```

The three choices are labels of the picker, not part of that text:

- **Allow once** runs this command only; the next one asks again.
- **Allow and switch to auto** runs the command and switches the session to
  auto mode, the same state as `/guard:auto`: later review-tier commands pass
  without a dialog. `/guard:on` brings the dialog back.
- **Deny** also happens on Esc, after the 120s dialog timeout, or when no UI is
  available.

The user's own `!` commands are never guarded. Nothing reports which commands
were blocked or held.

## Modes

Three modes, switched per session with a command:

- `/guard:on` — the default. Every review-tier command asks a human; blocks are
  refused.
- `/guard:auto` — every question is approved automatically. Review-tier
  commands pass without a dialog, but commands the classifier is sure are
  unsafe are still blocked and the read/write/edit rules still apply. If the
  classifier cannot judge at all (outage, timeout, malformed answer), auto mode
  fails closed like everywhere else: with no human to ask, the command is
  refused rather than run unvetted.
- `/guard:off` — nothing is checked at all: shell commands are not classified,
  the ownership rules are skipped, and the read/write/edit rules are not applied.

Every switch is confirmed on the console with `Guard is now ON`, `Guard is now
AUTO`, or `Guard is now OFF`. Choosing **Allow and switch to auto** in a review
dialog is the same switch, so the widget follows it at once. The state lives
only in the running session and
is never saved: a forked, resumed, or reloaded session starts with the guard on
again.

### Mode widget

In the interactive UI the current mode is shown as a colored widget on the
footer's status line, right next to the context size (the footer is replaced
with one that reproduces pi's own stats and inserts the badge):

- `Guard ON` in green (`success` theme token) — safe
- `Guard AUTO` in yellow (`warning` theme token) — on autopilot
- `NO GUARD` in red (`error` theme token) — dangerous

The colors come from the active pi theme, so they match whatever theme is in
use. The widget updates immediately when a mode command is run.

## Limitations and privacy

- The command text is sent to the classifier through pi's own provider
  credentials; obvious secret-looking literals (keys, tokens, passwords) are
  redacted first.
- What a running program does after it starts is invisible to the guard; only
  the command line is judged. That is why `review` is a real tier, not a formality.
- The ownership rules read the command text, so a path assembled at runtime
  (`$p = "..\\wt"; git worktree add $p`) is not seen as one. The classifier
  stays as the backstop for those.
- A subagent started with `isolated: true`, or one whose `extensions:` leaves
  pi-guard out, loads no guard at all. Its shell is unguarded.
- Shadowing (a `rm` you wrote earlier in `./build/` on `PATH`) cannot be seen.
- The guard protects the system from the model, not from the user.
- The audit trail records only what the guard saw: the refused call's text, the
  reason, and the outcome of the three calls before it.
