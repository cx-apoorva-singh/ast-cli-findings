# Windows OS Command Injection & Missing Scheme Validation in OAuth PKCE Browser Launch

| Field | Value |
|---|---|
| ID | `F1` |
| Severity | **Medium** |
| CWE | CWE-78 |

## Description

A lower-trust configuration/invocation source (e.g., an IDE/AI-agent onboarding command, wrapper script, shared `.env`, or copied tenant/base-auth URI) passes `--base-auth-uri`, `--base-uri`, or `--tenant` (or `CX_BASE_AUTH_URI` / `CX_BASE_URI` / `CX_TENANT` / config file values) to `cx auth login`, expecting a browser navigation—not Windows `cmd.exe` command execution.

  1. [`internal/commands/auth_login.go:67`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth_login.go#L67) — `runAuthLogin` sets `viper.Set(params.ApikeyOverrideFlag, true)`, bypassing stored API key claim extraction.
  2. [`internal/commands/auth_login.go:69`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth_login.go#L69) — calls `wrappers.GetRealmURL()`.
  3. [`internal/wrappers/client.go:969-994`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L969-L994) — `GetRealmURL()` reads raw `BaseAuthURIKey` (`--base-auth-uri` / `CX_BASE_AUTH_URI`) or `BaseURIKey` (`--base-uri` / `CX_BASE_URI`) and appends tenant via `addTenantAuthURI(authURI)` ([`internal/wrappers/client.go:537-548`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L537-L548)), which interpolates raw `TenantKey` (`--tenant` / `CX_TENANT`) without URL parsing, scheme allowlisting, or metacharacter filtering.
  4. [`internal/commands/auth_login.go:77-82`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth_login.go#L77-L82) — passes `realmURL` into `wrappers.LoginWithPKCE(..., PKCELoginOptions{RealmURL: realmURL, ...})`.
  5. `internal/wrappers/oauth_pkce.go:65-66, 90` — concatenates `authorizationEndpoint := strings.TrimRight(opts.RealmURL, "/") + "/protocol/openid-connect/auth"` and `authURL := buildAuthorizeURL(...)` ([`internal/wrappers/oauth_pkce.go:165-175`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/oauth_pkce.go#L165-L175), which only encodes the query string via `q.Encode()`, leaving `authEndpoint` unvalidated).
  6. [`internal/wrappers/oauth_pkce.go:142-145`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/oauth_pkce.go#L142-L145) — calls `openBrowser(authURL)`.
  7. [`internal/wrappers/oauth_pkce.go:232-244`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/oauth_pkce.go#L232-L244) — on Windows (`case "windows"`), `openBrowser` runs:
     - `escaped := strings.ReplaceAll(targetURL, "&", "^&")` (`oauth_pkce.go:237`)
     - `exec.Command("cmd", "/c", "start", "", escaped).Start()` (`oauth_pkce.go:238`).

## Assessment

**Label**: True Positive

**Discovery**: Sink surfaced by `flow audit` / `flow taint` (`internal/commands/auth_login.go:77 -> internal/wrappers/oauth_pkce.go:238`) and cleanly sliced by `flow slice`; however, `flow`'s reported taint source ([`internal/credentialstore/secrets.go:55`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/credentialstore/secrets.go#L55)) is **incorrect** because `runAuthLogin` sets `ApikeyOverrideFlag = true`.

**Controls checked and why they fail**:
  - `strings.ReplaceAll(targetURL, "&", "^&")` (`oauth_pkce.go:237`) escapes only `&`. In `cmd.exe`, pipe (`|`, `||`), caret-escaped ampersand (`^&` becomes `^^&`, escaping the caret and leaving `&` live), redirection (`>`, `<`), environment variable expansion (`%...%`), quotes (`"`), whitespace, and newlines (`\r`, `\n`) remain active command metacharacters.
  - `url.Parse` / scheme validation (`http` or `https` only) is never performed on `opts.RealmURL` or `targetURL`, so macOS `open` (`oauth_pkce.go:240`) and Linux `xdg-open` (`oauth_pkce.go:242`) also accept non-HTTP URI schemes (e.g., `file://` or registered protocol handlers).

## Recommendation

Parse `targetURL` with `url.Parse`, strictly enforce `https` (or `http` for explicit localhost/dev) scheme, reject whitespace/control characters, and on Windows avoid `cmd.exe` entirely (use `rundll32 url.dll,FileProtocolHandler <url>` or `ShellExecuteW` via `golang.org/x/sys/windows` after strict URL validation).

## Evidence

- [`internal/credentialstore/secrets.go:55`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/credentialstore/secrets.go#L55)
- [`internal/commands/auth_login.go:67`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth_login.go#L67)
- [`internal/commands/auth_login.go:69`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth_login.go#L69)
- [`internal/wrappers/client.go:969`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L969)
- [`internal/wrappers/client.go:537`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L537)
- [`internal/commands/auth_login.go:77`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/auth_login.go#L77)
- [`internal/wrappers/oauth_pkce.go:165`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/oauth_pkce.go#L165)
- [`internal/wrappers/oauth_pkce.go:142`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/oauth_pkce.go#L142)
- [`internal/wrappers/oauth_pkce.go:232`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/oauth_pkce.go#L232)
