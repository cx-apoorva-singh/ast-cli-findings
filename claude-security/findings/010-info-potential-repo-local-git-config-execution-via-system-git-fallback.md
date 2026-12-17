# Potential Repo-Local `.git/config` Execution via System `git` Fallback

| Field | Value |
|---|---|
| ID | `NME-1` |
| Severity | **Info** |
| CWE | CWE-0 |

## Description

See the traced path.

  1. [`internal/commands/scan.go:2474-2477`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2474-L2477) — during `cx scan create -s <dir>` (when `!userProvidedZip`), calls `GenerateAndWrite(directoryPath, isPrivate)`.
  2. [`internal/commands/gitmetadata.go:53-99`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/gitmetadata.go#L53-L99) — if `go-git` fails to open the repository (e.g., an unsupported extension in `.git/config`), falls back to `generateViaSystemGit(repoPath, isPrivateRepo)` (`gitmetadata.go:253-308`).
  3. `internal/commands/gitmetadata.go:254, 259, 266, 283` -> `gitmetadata.go:311-321` (`gitCommand`) executes `exec.Command("git", "config", "--get", "remote.origin.url")`, `git rev-parse HEAD`, and `git log --since=... --pretty=format:%aI%x1f%H%x1f%ae%x1f%an` with `cmd.Dir = repoPath` and no config-hardening flags (`-c core.fsmonitor=false`, `-c gpg.program=...`, `-c safe.directory=...`, etc.).

## Assessment

**Label**: Needs More Evidence *(no severity assigned per audit discipline)*

**Discovery**: **Missed completely by `flow`** (found manually during Step 5 review of `exec.Command("git", ...)`).

**Controls checked**:
  - Arguments passed to `git` are hardcoded flags/subcommands (no argument injection from untrusted strings), and `scan.go:2474` skips `GenerateAndWrite` when `userProvidedZip` is true.
  - Modern Git (>= 2.35.2) enforces `safe.directory` when `.git` is owned by a different UID, but does *not* block execution when the scanned directory was unpacked by the same user (e.g., an untrusted tarball/archive containing a `.git/config` directory).

**What would settle it**:
  1. Sandboxed dynamic verification (prohibited in this static-only run) checking whether `git log --since=... --pretty=format:%aI%x1f%H%x1f%ae%x1f%an` or `git rev-parse HEAD` invokes repo-local `.git/config` executables (such as `log.showSignature=true` + `gpg.program`, `core.fsmonitor`, or `core.alternateRefsCommand`) across supported Git versions when stdout is non-TTY.
  2. Confirmation of whether supported `ast-cli` scan workflows run directory scans (`-s <dir>`) on untrusted directories that include attacker-supplied `.git/config` files (standard `git clone` does not copy `.git/config`).

No severity was assigned by the report (needs more evidence).

## Recommendation

Pass `-c core.fsmonitor=false -c gpg.program=/bin/false -c log.showSignature=false -c core.pager=cat` (or read `.git/config` and objects purely in Go without shelling out to `git`).

## Evidence

- [`internal/commands/scan.go:2474`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2474)
- [`internal/commands/gitmetadata.go:53`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/gitmetadata.go#L53)
