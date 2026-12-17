# Arbitrary Local File Read & CI Secret Exfiltration via Symlink Following in Source Scan Archiving

| Field | Value |
|---|---|
| ID | `F3` |
| Severity | **High** |
| CWE | CWE-59 |

## Description

When `cx scan create -s <dir>` runs on an untrusted repository or fork Pull Request (a core CI/CD use case for `ast-cli`), an attacker who commits symbolic links pointing outside the workspace (e.g., to `~/.checkmarx/checkmarxcli.yaml`, `~/.aws/credentials`, `~/.ssh/id_rsa`, CI runner config, or `/etc/passwd`) causes `ast-cli` to package those host files into the uploaded source archive sent to Checkmarx One (where findings/code views or secret-detection outputs can expose contents to lower-privileged repo contributors). Directory symlinks can also point to parent directories, causing unbounded recursion.

  1. [`internal/commands/scan.go:2483`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2483) — `getUploadURLFromSource` invokes `compressFolder(directoryPath, ...)`.
  2. [`internal/commands/scan.go:1937-1967`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L1937-L1967) — `addDirFiles` iterates directory entries via `os.ReadDir(parentDir)` and classifies each entry using `util.IsDirOrSymLinkToDir(parentDir, fileInfo)` (`scan.go:1956`).
  3. [`internal/commands/util/utils.go:145-169`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/util/utils.go#L145-L169) — `IsDirOrSymLinkToDir` resolves symlinks via `os.Readlink` + `os.Stat` with **no workspace-root containment check** and **no visited-inode cycle check**, returning `true` for any symlink pointing to an external directory.
  4. [`internal/commands/scan.go:2022-2071`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2022-L2071) — `handleDir` recurses into symlinked directories via `addDirFiles` (`scan.go:2070`), or `addDirFilesIgnoreFilter` (`scan.go:2042`, `scan.go:1910-1935`), which reads every file unconditionally via `ioutil.ReadFile` (`scan.go:1924`).
  5. [`internal/commands/scan.go:1969-2020`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L1969-L2020) — `handleFile` calls `targetFileSize` (`scan.go:1884-1893`, which follows symlinks via `os.Stat`) and then reads the symlink target directly via `ioutil.ReadFile(parentDir + file.Name())` (`scan.go:2000`) and writes its bytes into the upload zip (`scan.go:2008-2015`).

## Assessment

**Label**: True Positive

**Discovery**: **Missed completely by `flow`** (found manually during Step 5 review of `compressFolder`).

**Controls checked and why they fail**:
  - `sbomAbsoluteExcludes` (`scan.go:1981`), `isGeneratedContributorsFile` (`scan.go:1990`), include/exclude filters (`scan.go:1994`), and `exceedsDefaultFilterSizeLimit` (`scan.go:1995`) operate solely on the symlink's *link name* inside the repo (e.g., a symlink named `app.yaml` or `config.json` passes default include filters and reads an arbitrary target outside the repo).
  - Neither `filepath.EvalSymlinks` nor a root-prefix containment check is performed anywhere in `addDirFiles`, `handleFile`, `handleDir`, `addDirFilesIgnoreFilter`, or `IsDirOrSymLinkToDir`.

## Recommendation

Resolve the canonical scan root once (`filepath.EvalSymlinks`), resolve every symlink target before reading or descending, reject/skip any symlink whose resolved target escapes the canonical root (trailing-separator prefix check), and track visited `(dev, ino)` pairs to prevent directory-symlink cycles.

## Evidence

- [`internal/commands/scan.go:2483`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2483)
- [`internal/commands/scan.go:1937`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L1937)
- [`internal/commands/util/utils.go:145`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/util/utils.go#L145)
- [`internal/commands/scan.go:2022`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L2022)
- [`internal/commands/scan.go:1969`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/scan.go#L1969)
