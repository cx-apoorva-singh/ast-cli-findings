# AI Agent Shell Guardrail Security Policy Bypass (First-Rule Short-Circuit, Quotes, Redirections, Uncleaned Paths)

| Field | Value |
|---|---|
| ID | `F4` |
| Severity | **High** |
| CWE | CWE-863 |

## Description

Organizations configure `~/.checkmarx/policyhooks.json` as an explicit hard-block security boundary constraining an AI coding agent's shell tool calls (`cxBeforeToolCall` -> `CheckShellCommand`) against blacklisted commands, excluded arguments, and restricted files/directories (e.g., preventing prompt-injected or autonomous agents from exfiltrating `.env`, `**/*.pem`, `~/.ssh/*`, or executing banned deployment arguments). Four concrete parsing/evaluation flaws allow trivial bypass of these hard-block rules.

  1. [`internal/commands/agenthooks/cx/hooks.go:75-86`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/hooks.go#L75-L86) — `cxBeforeToolCall` passes `ev.Command, ev.WorkDir` to `guardrails.CheckShellCommand`.
  2. **Bypass 1 — First-Rule Short-Circuit ([`internal/commands/agenthooks/guardrails/policy.go:390-415`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/guardrails/policy.go#L390-L415), `shell.go:38-57`)**: `FindMatchingToolRule(command)` returns only the **first** `ToolRule` whose tool name appears anywhere in `command`. In compound shell commands invoking multiple tools (e.g., an allowed tool matched by rule #1 chained with a restricted tool matched by rule #2 via `&&` or `;`), the second tool's `args_exclude`, `restricted_files`, and `restricted_directories` are **never evaluated**. Worse, if the first rule sets `merge_strategy.restricted_files: "override"` with a narrow list, chaining it disables global `restricted_files` enforcement for the entire command.
  3. **Bypass 2 — Unstripped Quotes Defeat `restricted_files` ([`internal/commands/agenthooks/guardrails/shell.go:179-209`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/guardrails/shell.go#L179-L209), `match.go:32-52`)**: `findRestrictedFileInCommand` splits `command` with `strings.Fields(command)` (whitespace only) without stripping shell quotes. A standard quoted path argument (e.g., `cat ".env"` or `cat "/path/to/key.pem"`) retains literal `"` characters at both ends; `matchFilePattern` (`match.go:32-52`) compares literal equality, basename, suffix, and `doublestar.Match` against the quoted string, all of which return `false` (`".env"` != `.env`, `key.pem"` does not match `*.pem`). The same applies to `flag=path` tokens (`--file=.env`).
  4. **Bypass 3 — No-Space Shell Redirections Skip All File & Arg Checks (`shell.go:64-66, 97-99, 180-183`)**: Commands using standard shell redirection without whitespace (e.g., `cat<.env` or `cat</etc/shadow`) tokenize under `strings.Fields` into a single token (`len(tokens) == 1`). Line `181` (`if len(tokens) <= 1 { return "" }`) immediately returns with no violation—and lines `65` (`args_include`) and `98` (`allowed_files`) also skip inspection whenever `len(tokens) <= 1`.
  5. **Bypass 4 — Uncleaned Paths & Substring-Only Blacklist (`match.go:17-19, 71-87`, `shell.go:27-35, 45-52`)**: `normalizeForMatch` only calls `strings.ToLower(filepath.ToSlash(s))` without `filepath.Clean`, allowing `..` segments (e.g., `/safe/../restricted/file`) to evade prefix checks in `matchDirContains` (`match.go:75`). Meanwhile `blacklist_tools` (`shell.go:29`) and `args_exclude` (`shell.go:46`) use raw `strings.Contains(cmdLower, ...)`, bypassed by shell quoting/escaping inside command/argument tokens (e.g., backslash or empty-quote splitting).

## Assessment

**Label**: True Positive

**Discovery**: **Missed completely by `flow`** (found manually during Step 5 review of `agenthooks/guardrails/`).

**Controls checked and why they fail**:
  - `containsAsToken` (`policy.go:422-456`) checks token boundaries for compound commands, proving compound commands are explicitly in scope, yet `FindMatchingToolRule` returns on the first matching rule rather than evaluating all matching rules across split command segments.
  - Note that [`internal/commands/agenthooks/sca/commands.go:57-250`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/sca/commands.go#L57-L250) already implements a shell-aware splitter (`splitTopLevel`, `extractSubshells`, `tokenize`) elsewhere in the same package tree, but `guardrails/shell.go` does not use it.

## Recommendation

Reuse a proper POSIX shell parser/tokenizer (splitting on `;`, `&&`, `||`, `|`, subshells, and redirections `<`, `>`, stripping quotes/escapes, handling `k=v` flags), evaluate **every** matching tool rule (and global restrictions) on every command segment, canonicalize paths with `filepath.Clean` (and resolve relative to `workDir`), and fail closed when command syntax cannot be parsed safely.

## Evidence

- [`internal/commands/agenthooks/cx/hooks.go:75`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/cx/hooks.go#L75)
- [`internal/commands/agenthooks/guardrails/policy.go:390`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/guardrails/policy.go#L390)
- [`internal/commands/agenthooks/guardrails/shell.go:179`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/guardrails/shell.go#L179)
- [`internal/commands/agenthooks/sca/commands.go:57`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/agenthooks/sca/commands.go#L57)
