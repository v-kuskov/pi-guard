# pi-guard

Guard for pi that lets a classifier decide whether each `bash` / `powershell`
tool call is safe. Every shell command goes to a Jev-class decision model
(TypeSafe System One / `typesafe/jev-latest`) as two 5-level danger scales (0 =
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

Verdict mapping: `max(score) >= 0.80` → **block**, `>= 0.45` → **review**,
otherwise **allow**. Scores are the expected level of each danger scale,
normalized to 0..1. Thresholds are the constants in `src/policy.ts`, measured
on a 54-command battery (`test/battery.test.ts` holds the recorded scores).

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

## Limitations and privacy

- The command text is sent to the classifier through pi's own provider
  credentials; obvious secret-looking literals (keys, tokens, passwords) are
  redacted first.
- What a running program does after it starts is invisible to the guard; only
  the command line is judged. That is why `review` is a real tier, not a formality.
- Shadowing (a `rm` you wrote earlier in `./build/` on `PATH`) cannot be seen.
- The guard protects the system from the model, not from the user.
