# Non-Functional AI Agent Guardrail Controls: Process-Local Session Counters & Unwired `CheckWorkspaceRoots`

| Field | Value |
|---|---|
| ID | `F7` |
| Severity | **Medium** |
| CWE | CWE-863 |

## Description

Organizations configure `blast_radius_limit`, `files_limits.max_total_file_size_kb`, and `restricted_directories` in `~/.checkmarx/policyhooks.json` as preventive guardrails limiting how many files / total bytes an AI coding agent can modify in a session and preventing prompt submission inside restricted workspaces. Due to architectural/wiring defects, both controls silently fail to enforce policy.

  - **Part A — Process-Local Counters Reset Every Hook Invocation**:
    1. [`internal/commands/agenthooks.go:158-188`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks.go#L158-L188) — each AI agent hook event spawns a fresh short-lived CLI process (`cx hooks <route>`), registers handlers, runs `cxhooks.DispatchRoute(cmd.Use)` ([`internal/commands/agenthooks/cx/dispatch.go:12-17`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/dispatch.go#L12-L17)), and exits.
    2. [`internal/commands/agenthooks/cx/hooks.go:129-138`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/hooks.go#L129-L138) — `cxBeforeFileEdit` calls `guardrails.CheckAndIncrementBlastRadius()` and `guardrails.CheckAndIncrementTotalFileSize(totalBytes)`.
    3. `internal/commands/agenthooks/guardrails/policy.go:144, 148, 162-195` — `blastRadiusCount` (`int32`) and `totalFileSizeBytes` (`int64`) are in-memory package variables that are never persisted to or loaded from disk (unlike `internal/commands/agenthooks/sessiontally`, which persists per-session counters on disk).
    4. Consequently, on every `pre-file-write` hook invocation, `blastRadiusCount` starts at `0`, increments to `1`, and `1 > limit.Threshold` is always `false` for any `threshold >= 1`. Similarly, `totalFileSizeBytes` never accumulates across edits within a session.
  - **Part B — `CheckWorkspaceRoots` Implemented & Unit-Tested but Never Wired**:
    1. [`internal/commands/agenthooks/guardrails/prompt.go:759-777`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/guardrails/prompt.go#L759-L777) defines `CheckWorkspaceRoots(roots []string)` to reject prompts whose workspace falls under `restricted_directories` (verified by unit tests in `policy_test.go:865-924`).
    2. [`internal/commands/agenthooks/cx/hooks.go:236-248`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/hooks.go#L236-L248) (`cxBeforePrompt`) computes `roots := promptWorkspaceRoots(ev.Raw)` (`hooks.go:240`) and calls `ScanPrompt`, `ScanReferencedFiles`, and `ScanWorkspaceFilesByPromptName`, but **never calls `guardrails.CheckWorkspaceRoots(roots)`** (zero non-test call sites exist anywhere in the repository).

## Assessment

**Label**: True Positive

**Discovery**: **Missed completely by `flow`** (found manually during Step 5 review of `agenthooks/`).

**Controls checked and why they fail**:
  - Unit tests (`policy_test.go`) invoke `CheckAndIncrementBlastRadius` repeatedly inside a single test process and call `CheckWorkspaceRoots` directly, masking the cross-process persistence bug and the missing hook-handler call site.

## Recommendation

Persist `blastRadiusCount` and `totalFileSizeBytes` per `ev.SessionID` on disk using file-locked state (mirroring `sessiontally`), and invoke `guardrails.CheckWorkspaceRoots(roots)` at the start of `cxBeforePrompt` (`hooks.go:240`).

## Evidence

- [`internal/commands/agenthooks.go:158`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks.go#L158)
- [`internal/commands/agenthooks/cx/dispatch.go:12`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/dispatch.go#L12)
- [`internal/commands/agenthooks/cx/hooks.go:129`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/hooks.go#L129)
- [`internal/commands/agenthooks/guardrails/prompt.go:759`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/guardrails/prompt.go#L759)
- [`internal/commands/agenthooks/cx/hooks.go:236`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/hooks.go#L236)
