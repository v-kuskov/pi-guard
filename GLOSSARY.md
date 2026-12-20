# Pi Guard

Pi Guard is the deterministic policy layer between model-requested tools and their execution in pi.

## Language

**Guard**:
The policy layer that permits, refuses, or asks a human to approve a model-requested tool call.
_Avoid_: Classifier, safety model

**Guard mode**:
The session policy for handling tool calls: on, off, allow, or deny. Off disables every guard check; allow and deny decide only actions that would otherwise require human approval.
_Avoid_: Auto mode, autopilot

**Command**:
One individual executable invocation produced by splitting a bash tool call.
_Avoid_: Statement, pipeline stage when referring to the complete guard unit

**Command analysis**:
The deterministic classification of a command as denied, allow-listed, read-only, or requiring approval.
_Avoid_: Danger score, risk classification

**Allow pattern**:
A full-command glob in guard configuration that can permit an individual command without human approval.
_Avoid_: Regex rule, substring allow list

**Deny pattern**:
A full-command glob in guard configuration that refuses an individual command before allow or read-only analysis.
_Avoid_: Block list when referring specifically to configured deny patterns

**Guard configuration**:
The optional initial guard mode and allow and deny patterns supplied through .pi/guard.json and the user-level pi guard.json.
_Avoid_: Classifier prompt, danger policy

**Read-only command**:
A member of the explicit built-in command set whose accepted arguments require no human approval.
_Avoid_: Safe command when implying a guarantee about every possible process side effect

**Allow screen**:
The human confirmation UI showing the commands that require approval before the bash call can run.
_Avoid_: Danger dialog, classifier review

**Working directory**:
The current directory against which write and edit paths are checked.
_Avoid_: Project root when the runtime cwd may differ
