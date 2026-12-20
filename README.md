# pi-guard

Deterministic guard for [pi](https://github.com/earendil-works/pi-coding-agent).
It splits each `bash` tool call into raw commands, applies explicit deny/allow
patterns and a bounded read-only command set, and asks for one whole-call
decision when anything requires approval. The `read`, `write`, and `edit`
tools have separate deterministic file boundaries.

No classifier, decision model, provider credentials, score policy, auto mode,
approval timeout, or refusal audit log is used.

## Accepted limitations and security boundaries

These limits are part of the policy, not a sandbox guarantee:

- **Dynamic allow is powerful.** A broad allow pattern can automatically allow
  `eval`, command substitution, and other dynamic or unsupported syntax.
- **Config-write detection is best-effort.** Recognized static Bash attempts to
  modify guard configuration are refused, but indirect, encoded, dynamically
  constructed, or helper-mediated writes may not be recognized.
- **Git inspection is practical, not side-effect free.** Automatically allowed
  Git inspection trusts repository configuration/helpers and may refresh index
  state. Output-writing, external-helper, signature, mutation, and network forms
  require a pattern or approval, but repository configuration remains trusted.
- **Search checks are scoped and deterministic.** Automatic `grep`, `rg`,
  `find`, and `fd` handling is limited to recognized safe forms and checked
  working-directory, secret-path, and symlink constraints. It is not a general
  filesystem security boundary.
- **Only Bash is analyzed.** PowerShell and other shell tools are not guarded by
  this extension; explicitly enabling them can bypass these checks.
- **Bash approval is not filesystem sandboxing.** An allowed or approved Bash
  command can write outside the working directory. The file-tool boundaries
  below do not confine arbitrary Bash processes.
- **RPC confirmation text does not scroll.** Only the custom interactive TUI
  component provides a scrollable command list.

The extension must also be loaded in the session or subagent to provide any
protection. It protects against model-requested actions, not against the user.

## Install

```sh
pi install npm:pi-guard
```

Requires Node >= 22.19. There is no classifier model or external decision
service to configure.

## Bash policy

For each `bash` call, pi-guard:

1. Splits the source on `&&`, `||`, `;`, `|`, `&`, and newlines while
   respecting quotes and escapes. Separators inside quotes remain in their
   command. Each entry preserves its trimmed raw source, including leading
   variable assignments; wrappers, subshells, and unsupported constructs remain
   visible rather than being reconstructed.
2. Evaluates every split command in this order: **matching deny**, **matching
   allow**, **recognized read-only**, then **approval required**. Dynamic or
   malformed syntax never qualifies as read-only.
3. Refuses the entire original call with bare `Denied` if any command is
   denied. Otherwise, if every command is allowed or read-only, runs the
   original call unchanged.
4. If any command requires approval, shows only those approval-requiring
   commands and asks for one **Allow once** or **Deny** decision for the whole
   original call. Approval never executes only a selected subset.

Recognized read-only forms cover `pwd`, `ls`, practical local Git
`status`/`diff`/`log`/`show`/`branch`/`remote`/`rev-parse` inspection, and
scoped `grep`/`rg`/`find`/`fd` search. Unknown flags and ambiguous arguments
require approval. Git branch handling is limited to explicit local listing; Git
remote handling is limited to bare and `-v` listing. Find execution, deletion,
and output actions and fd execution aliases require approval.

Automatic search commands require existing, working-directory-confined,
non-secret, symlink-safe paths. Outside, unresolved, or escaping paths require
approval. `POSIXLY_CORRECT` operand parsing is handled conservatively.

Former special ownership refusals are gone: `git worktree add` and outside
`mkdir` now follow the same deny, allow, read-only, approval order as other
commands. Add explicit deny patterns if you want to forbid them.

## Configuration

Only these two optional files affect policy:

- Project: `<working-directory>/.pi/guard.json`
- User: `<PI_CODING_AGENT_DIR>/guard.json`, defaulting to
  `~/.pi/agent/guard.json`

A root-level `guard.json` is ignored. Missing files and `{}` are valid.
Project and user allow lists are combined; every deny from either file beats
every allow. Configuration is loaded at session start and only reloaded by
`/guard:reload`, not automatically before each call.

The schema is an object with optional `allow` and `deny` arrays of non-empty
strings and an optional `mode` of `on`, `off`, `allow`, or `deny`. Unknown
fields, wrong types, empty patterns, invalid modes, malformed JSON, and read
failures invalidate an existing file. While either existing file is invalid or
unreadable, all Bash is blocked until it is fixed and successfully reloaded.

See [`examples/guard.json`](examples/guard.json) for a non-active example. The
extension never creates or modifies either active configuration file. To use the
example, copy it manually to one of the locations above and edit it.

Patterns match the **whole raw command**, not a substring:

- `*` matches zero or more characters, including spaces.
- `?` matches exactly one character.
- Matching is case-sensitive on every platform; backslashes and all other
  characters are literal.
- A trailing space-star also matches the bare command, so `git status *`
  matches both `git status` and `git status --short`.

Allow patterns apply independently to each split command. They can deliberately
allow writes, unknown commands, and dynamic syntax; see the dynamic-allow
limitation above.

Both active config files are protected from model `write`/`edit` calls.
Recognized static Bash redirection, `tee`, copy/move, and removal attempts
targeting them are refused before configured allows. This recognition is
best-effort, not a sandbox.

## Modes

- `/guard:on` — default; apply all Bash and file checks and ask a human when
  Bash approval is required.
- `/guard:allow` — apply all checks, but automatically allow Bash calls that
  would otherwise require human approval.
- `/guard:deny` — apply all checks, but automatically deny Bash calls that
  would otherwise require human approval.
- `/guard:off` — bypass all Bash and file checks.
- `/guard:reload` — reload project and user configuration.

The `allow` and `deny` modes affect only the human-approval step. They do not
override configured denials, invalid-configuration blocking, guard-config
protection, secret-read refusals, protected paths, or file-tool boundaries.
Read-only and explicitly allow-listed commands still run without approval in
both modes.

Every new, resumed, or forked session starts in the configured `mode`, or **on**
when it is omitted. A project `mode` takes precedence over a user `mode`. Mode
changes from `/guard:on`, `/guard:off`, `/guard:allow`, and `/guard:deny` are
session-local; `/guard:reload` updates patterns without changing the active mode.
The footer shows `Guard ON`, `Guard ALLOW`, `Guard DENY`, or `NO GUARD`. There is
no auto mode. The user's own `!` commands are not guarded.

## Approval UI and fallbacks

- **Interactive TUI:** pi's standard selector shows only the raw commands that
  require approval. One Allow once/Deny action controls the unchanged whole
  call. Use the normal selector keys to choose; cancellation denies. There is no
  automatic timeout or separate approval panel.
- **RPC:** standard multiline confirmation with all approval-requiring commands
  and an explicit non-scrolling notice.
- **Other UI contexts:** selector, then confirmation fallback when available.
- **Print, JSON, missing UI, cancellation, denial, or UI errors:** refuse the
  approval-requiring call with bare `Denied`. Missing human approval never
  fails open.

Bash denials and human denials return only `Denied` to the model. No refusal
audit trail or command-history log is produced.

## File-tool boundaries

File tools are deterministic and separate from Bash analysis:

- `read` refuses names that unambiguously identify secret material, including
  `.env`, `.netrc`, SSH/GPG/cloud credential paths, common key/certificate
  extensions, and credential dotfiles. Templates such as `.env.example` remain
  readable. These refusals return bare `Denied`.
- `write` and `edit` allow paths inside the working directory and recognized
  system/per-user temp roots (`os.tmpdir()`, `TEMP`, `TMP`, and `TMPDIR`),
  including recognized `$env:TEMP`, `%TEMP%`, `/tmp`, and `/var/tmp` forms.
  Real-path checks reject symlink escapes and temp prefixes followed by `..`.
- Other outside or unresolved write/edit paths are refused with a detailed
  explanation of the working-directory and temp boundaries.
- Both guard config files and protected enforcement code remain unwritable even
  inside the working directory or a temp-looking path. Protected code includes
  pi's extension runner and pi-guard's `index.ts`, `src/`, and `package.json`.
  These refusals, like secret reads and config writes, return bare `Denied`.

Only outside-working-directory write/edit refusals expose their detailed reason
to the model. These file-tool rules do not sandbox Bash; see the limitations at
the top.

## Development verification

```sh
npm test
npx --no-install tsc --noEmit
```

Tests exercise the extension-handler seam and real temporary filesystem
boundaries, including symlinks where the platform permits them.
