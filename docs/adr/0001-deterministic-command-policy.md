# Deterministic command policy

Pi Guard replaces classifier-based danger scoring with deterministic bash command analysis and explicit human approval. Each raw split command follows deny, allow, read-only, then ask; unsupported dynamic syntax can also be auto-allowed by a matching allow pattern, which is an accepted limitation rather than a sandbox guarantee. Bash modification of guard configuration is always refused so a model cannot grant itself new policy through the shell.
