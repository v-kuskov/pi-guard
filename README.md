# pi-guard

Guard for pi that lets a classifier decide whether each `bash` / `powershell`
tool call is safe. Deterministic rules handle the obvious cases; anything else
goes to a Jev-class decision model (TypeSafe System One / `~typesafe/jev-latest`)
as two yes/no questions, batched into one call.

## Install

```
pi install npm:pi-guard
```

Requires Node >= 22.19 (pi's own requirement; the tests use Node type stripping).

## How it works

For every `bash` / `powershell` tool call the model makes:

1. **Split** the command into the leaf commands that actually run — through
   pipes, `&&` / `||`, `$( )`, backticks, `bash -c` / `powershell -Command`,
   script blocks. Redirect targets are collected. Anything that cannot be
   analyzed (base64 payloads, `-EncodedCommand`, dynamic `eval`) is refused.
2. **Rules** refuse, without calling the model, only what the command structure
   shows: software installs/updates/removals (package-manager subcommands),
   writes outside the working directory (including registry and `git config
   --global`), privilege escalation, network-fetched code execution,
   `Invoke-Expression`, and direct reads of unambiguous secret material (key
   files, `~/.ssh`, `.gnupg`, `Env:` dumps, password stores). Name-based guesses
   (`password` as an argument, `credentials.csv`, `.env.example`) are **not**
   refused here — they go to the classifier, which makes the final call.
   Trivially read-only commands are allowed immediately.
3. **Classifier**: the remaining commands are judged by two calibrated
   probabilities in a single call — *does this change anything outside the
   working directory / install software / escalate / fetch code?* and *does the
   command itself expose secret material as data?*

Verdict mapping: `max(p) >= 0.80` → **block**, `>= 0.45` → **review**,
otherwise **allow**. Thresholds measured on a 54-command battery
(`test/battery.test.ts` holds the recorded scores).

Fail-closed throughout: a classifier timeout, HTTP error, or malformed answer
becomes *review*; after 5 consecutive failures only the rules decide.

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
review dialog and the run-end summary may show risk lines and percentages.

## Review tier (interactive)

When the classifier is unsure, a dialog shows the exact command plus one plain
line per flagged risk, and offers:

- `a` — approve once
- `A` — approve all review-tier commands this session
- `d` / Esc / 120s timeout / no UI available — deny

## Autonomous mode

Set `GUARD_REVIEW_ACTION=block` to make the review tier deny immediately
(the default protection posture for unattended runs). `GUARD_REVIEW_ACTION=budget`
with `GUARD_BUDGET=N` auto-approves the first N review-tier commands per session;
they are listed in the run summary. The user's own `!` commands are never guarded.

## Configuration (environment)

| Variable | Default | Meaning |
| --- | --- | --- |
| `GUARD_ENDPOINT` | *(empty)* | Classifier HTTP endpoint. Without it only rules run; anything the rules cannot clear is denied. |
| `GUARD_API_KEY` | *(empty)* | Sent as `Authorization: Bearer …` |
| `GUARD_MODEL` | `~typesafe/jev-latest` | Model id sent to the endpoint |
| `GUARD_REVIEW_ACTION` | `confirm` | `confirm` \| `block` \| `budget`; invalid values fail closed to `block` |
| `GUARD_BUDGET` | `0` | Review-tier auto-approvals per session (`budget` mode) |
| `GUARD_TIMEOUT_MS` | `120000` | Dialog timeout (deny on expiry) and per-classifier-call timeout |
| `GUARD_BLOCK_THRESHOLD` | `0.8` | `max(p)` at which a command is blocked |
| `GUARD_REVIEW_THRESHOLD` | `0.45` | `max(p)` at which a command is held for review |

## Transport contract

`POST GUARD_ENDPOINT` with JSON:

```json
{ "model": "…", "state": { "shell": "bash", "command": "…", "working_directory": "…", "policy": "…" },
  "questions": { "outside_change": { "type": "bool", "…": "…" }, "secret_access": { "…": "…" } } }
```

Both answer shapes are accepted and normalized:

```json
{ "answers": { "outside_change": { "probability": 0.7 }, "secret_access": { "probability": 0.1 } } }
{ "nouls":   { "outside_change": { "noul": 0.7 },       "secret_access": { "noul": 0.1 } } }
```

Numbers must be finite probabilities in `[0, 1]`; anything else is a failed
call and fails closed. TypeSafe System One, OpenRouter's Decisions API, or a
small adapter can all serve this contract (see `src/classifier.ts`).

## Limitations and privacy

- The command text is sent to the classifier; obvious secret-looking literals
  (keys, tokens, passwords) are redacted first. Set `GUARD_ENDPOINT` accordingly.
- What a running program does after it starts is invisible to the guard; only
  the command line is judged. That is why `review` is a real tier, not a formality.
- Shadowing (a `rm` you wrote earlier in `./build/` on `PATH`) cannot be seen.
- The guard protects the system from the model, not from the user.
