# pi-guard

Guard for pi that lets a classifier decide whether each `bash` / `powershell`
tool call is safe. Every shell command goes to a Jev-class decision model
(TypeSafe System One / `typesafe/jev-latest`) as four 5-level danger scales —
outside the working directory, irreversibility, secret access, danger (0 =
absolutely safe, 1 = totally unsafe after normalization), batched
into one call — there is no allow list and no block list. The `read`, `edit`,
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
sent to the classifier as it was written. Nothing in the command path is decided
by pattern matching: read-only commands (`ls`, `git status`) are scored like any
other, and a command that looks dangerous (`sudo rm -rf /`) is not refused until
the classifier says so.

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
symlinks escaping it. The model receives the reason as the tool error, e.g.
`Unsafe read: this file contains secret material (env vars, keys, or
credentials). …` or `Forbidden: writes outside the working directory are not
allowed. …`.

## What the model sees

When a command cannot pass, the model receives exactly:

```
Command unsafe
```

No scores, no reasons, no details — so the answer cannot be probed. The human
review dialog may show risk lines and percentages.

## Review tier (interactive)

When the classifier is unsure, a dialog shows the exact command plus one plain
line per flagged risk, and offers:

- approve once
- approve all review-tier commands this session
- deny (also chosen on Esc, after the 120s dialog timeout, or when no UI is
  available)

The user's own `!` commands are never guarded. Nothing reports which commands
were blocked or held.

## Turning the guard off

`/guard:off` turns the guard off and `/guard:on` turns it back on. The guard is
on by default. While it is off nothing is checked at all: shell commands are not
classified and the read/write/edit rules are not applied. Every change is
confirmed on the console with `Guard is now OFF` or `Guard is now ON`. The state
lives only in the running session and is never saved, so every new session
starts with the guard on.

## Limitations and privacy

- The command text is sent to the classifier through pi's own provider
  credentials; obvious secret-looking literals (keys, tokens, passwords) are
  redacted first.
- What a running program does after it starts is invisible to the guard; only
  the command line is judged. That is why `review` is a real tier, not a formality.
- Shadowing (a `rm` you wrote earlier in `./build/` on `PATH`) cannot be seen.
- The guard protects the system from the model, not from the user.
