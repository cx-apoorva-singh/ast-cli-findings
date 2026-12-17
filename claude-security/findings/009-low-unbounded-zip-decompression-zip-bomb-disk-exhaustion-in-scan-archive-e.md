# Unbounded Zip Decompression (Zip Bomb / Disk Exhaustion) in Scan Archive Extraction

| Field | Value |
|---|---|
| ID | `F9` |
| Severity | **Low** |
| CWE | CWE-409 |

## Description

`cx scan create -s <archive.zip>` accepts an untrusted source archive (e.g., in CI/CD or developer review) and extracts it to `os.TempDir()` before running local resolvers/scans.

  1. [`internal/commands/scan.go:2784-2792`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2784-L2792) (`definePathForZipFileOrDirectory`) accepts a `.zip` file via `-s` / `--file-source`.
  2. [`internal/commands/scan.go:2722-2782`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2722-L2782) (`UnzipFile`) opens the archive (`scan.go:2730`) and extracts every entry via `io.Copy(dstFile, fileInArchive)` (`scan.go:2767`) with **no `io.LimitReader`**, **no cumulative byte limit**, and **no maximum entry count**.
  3. (Note: [`internal/services/osinstaller/windows-utils.go:70`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/services/osinstaller/windows-utils.go#L70) similarly uses unbounded `io.Copy(f, rc)`, though its archive is SHA-256 verified against Checkmarx's checksum file first; by contrast, `scan.go:2767` extracts untrusted user/CI source zips.)

## Assessment

**Label**: True Positive

**Discovery**: Adjacent to `flow` Cluster C4 (`scan.go:2730 UnzipFile` was flagged as a false-positive CWE-22 path traversal source, while `flow` missed the unbounded decompression inside `UnzipFile`).

**Controls checked and why they fail**:
  - `scan.go:2741` enforces Zip Slip containment (`strings.HasPrefix(filePath, filepath.Clean(tempDir)+string(os.PathSeparator))`), and `osinstaller/linux-mac-utils.go:30, 114` explicitly enforces a 500 MB `io.LimitReader(tarReader, maxExtractBytes)` cap against decompression bombs—confirming decompression-bomb defense is an expected control in this codebase, omitted in `scan.go:UnzipFile`.

## Recommendation

Wrap `fileInArchive` in `io.LimitReader` with per-file and total extracted size budgets (plus an entry-count limit) and abort/clean up `tempDir` when exceeded.

## Evidence

- [`internal/commands/scan.go:2784`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2784)
- [`internal/commands/scan.go:2722`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2722)
- [`internal/services/osinstaller/windows-utils.go:70`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/services/osinstaller/windows-utils.go#L70)
