# Sensitive Credentials Leaked Unmasked in Debug & File Logs

| Field | Value |
|---|---|
| ID | `F8` |
| Severity | **Medium** |
| CWE | CWE-532 |

## Description

Developers and CI pipelines commonly enable `--debug` or `--log-file` (and upload CI logs to build systems readable by broader teams) relying on `internal/logger/utils.go`'s explicit `sanitizeLogs` control to redact credentials from dumped HTTP requests. Four credential encodings/sources evade masking and are logged verbatim.

  1. [`internal/wrappers/client.go:759`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L759) -> `client.go:836-850` — `getNewTokenInfo` calls `doPrivateRequest(client, req)` -> `request(client, req, false)`. Line `850` unconditionally calls `logger.PrintRequest(req)`, which runs `httputil.DumpRequest(r, r.ContentLength < ContentLengthLimit)` ([`internal/logger/utils.go:70`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/logger/utils.go#L70)), dumping the **full HTTP request headers and body** (the `responseBody=false` flag suppresses only the response body, not the request body).
  2. **Leak 1 — URL-Encoded Secrets in OAuth POST Bodies**: `getCredentialsPayload` (`client.go:803-809`) and `getPasswordCredentialsPayload` (`client.go:823-834`) call `url.QueryEscape` on `accessKeySecret`, `password`, and `adminClientSecret`. `logger.maskValue` ([`internal/logger/utils.go:105-111`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/logger/utils.go#L105-L111)) masks only raw `value` and JSON-escaped `value`, **not `url.QueryEscape(value)`**. Any secret/password containing URL-encoded characters (`+`, `/`, `=`, `@`, `!`, `$`, `&`, `%`, `#`, spaces) is logged unmasked.
  3. **Leak 2 — Unregistered `adminClientSecret` and Newly Created `Oath2Client.Secret`**: In [`internal/commands/auth.go:183-191`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth.go#L183-L191), `generatedClientSecret` is placed into `Oath2Client.Secret`, marshaled to JSON ([`internal/wrappers/auth-http.go:34`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/auth-http.go#L34)), and sent via `SendHTTPRequestPasswordAuth` (`auth-http.go:44`) -> `request()` -> `logger.PrintRequest(req)` (`client.go:850`). Neither `generatedClientSecret` nor `adminClientSecret` is in `sanitizeFlags` (`logger/utils.go:20-28`) or passed to `logger.RegisterSensitiveValue`.
  4. **Leak 3 — Base64-Encoded Basic Auth Headers**: [`internal/wrappers/bitbucket-http.go:195-197`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/bitbucket-http.go#L195-L197) (`encodeBitBucketAuth`) and [`internal/wrappers/azure-http.go:93`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/azure-http.go#L93) (`encodeToken`) emit `Authorization: Basic <base64(...)>`, which `logger.PrintRequest(req)` dumps via `httputil.DumpRequest`. `sanitizeLogs` only masks raw `UsernameFlag`, `PasswordFlag`, and `SCMTokenFlag`, never Base64 encodings or `Authorization` headers.

## Assessment

**Label**: True Positive

**Discovery**: **Missed completely by `flow`** (found manually while reviewing `internal/logger/utils.go` and `internal/wrappers/client.go`).

**Controls checked and why they fail**:
  - `logger.sanitizeFlags` (`logger/utils.go:20-28`) and `logger.RegisterSensitiveValue` (`credentialstore/resolver.go:85`, `client.go:712, 1120`) explicitly aim to prevent credential leakage in verbose logs, but string-replacement masking breaks under URL-encoding and Base64-encoding and misses unregistered secrets.

## Recommendation

In `logger.PrintRequest`, redact sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`) unconditionally before logging, suppress request bodies for `doPrivateRequest` / token & auth-client-creation endpoints, register `adminClientSecret` and `generatedClientSecret` via `RegisterSensitiveValue`, and also mask `url.QueryEscape(value)` in `maskValue`.

## Evidence

- [`internal/wrappers/client.go:759`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L759)
- [`internal/logger/utils.go:70`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/logger/utils.go#L70)
- [`internal/logger/utils.go:105`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/logger/utils.go#L105)
- [`internal/commands/auth.go:183`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth.go#L183)
- [`internal/wrappers/auth-http.go:34`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/auth-http.go#L34)
- [`internal/wrappers/bitbucket-http.go:195`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/bitbucket-http.go#L195)
- [`internal/wrappers/azure-http.go:93`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/azure-http.go#L93)
