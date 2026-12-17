# Cross-Origin Credential Leak via HTTP 301 Redirect Header Forwarding

| Field | Value |
|---|---|
| ID | `F2` |
| Severity | **High** |
| CWE | CWE-200 |

## Description

Go's `net/http` client intentionally strips sensitive headers (`Authorization`, `WWW-Authenticate`, `Cookie`) on cross-origin redirects. An attacker controlling a redirect target (compromised/MITM endpoint, proxy, or open redirect on a configured Checkmarx/SCM host) returning `HTTP 301 Moved Permanently` with an external `Location` receives the client's bearer/SCM/basic credentials—even over a cleartext `http://` downgrade.

  1. [`internal/wrappers/client.go:182-220`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L182-L220) — `GetClient(timeout)` constructs the shared `*http.Client` used across 14 callers (Checkmarx API wrappers at `client.go:426, 478, 515, 563, 741`, OAuth PKCE at `oauth_pkce.go:191`, GitHub/GitLab/Bitbucket/BitbucketServer/Azure wrappers, and `mcp/bridge.go:205` when a proxy is configured).
  2. [`internal/wrappers/client.go:204-217`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L204-L217) — `client.CheckRedirect` overrides default redirect behavior:
     - On `req.Response.StatusCode == http.StatusMovedPermanently` (301), lines `209-213` copy **every** header present in `via[0].Header` that is absent from `req.Header`—explicitly restoring `Authorization` (and any `Cookie` / `Proxy-Authorization` headers) that Go's standard library deliberately removed for cross-host redirects, with **zero host, origin, or scheme comparison** between `via[0].URL` and `req.URL`.
  3. Secondary defect in [`internal/wrappers/client.go:880-925`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L880-L925) — `request()` calls `handleRedirect(resp, req, body)` -> `recreateRequest(req, method, redirectURL, body)` (`client.go:912-925`), which also blindly copies all headers (`client.go:918-922`) and replays the full request `body` (including credential POST bodies) to arbitrary `Location` URLs without origin/scheme checks (and `client.go:881-882` ignores `err` from `handleRedirect` and leaks `resp.Body`).

## Assessment

**Label**: True Positive

**Discovery**: **Missed completely by `flow`** (found manually while inspecting `internal/wrappers/client.go`).

**Controls checked and why they fail**:
  - `len(via) > 1` (`client.go:205`) caps redirect depth to 1 hop, which does not prevent exfiltration on the first 301 hop.
  - No host/origin equality check (`via[0].URL.Host == req.URL.Host`) and no HTTPS-downgrade check (`via[0].URL.Scheme == "https" && req.URL.Scheme != "https"`) exist in either `CheckRedirect` or `recreateRequest`.

## Recommendation

Only copy `Authorization` headers when the redirect target preserves both scheme (never `https` -> `http`) and exact host/port (same origin). In `recreateRequest`, enforce the same origin/scheme check, handle `err != nil`, and close `resp.Body`.

## Evidence

- [`internal/wrappers/client.go:182`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L182)
- [`internal/wrappers/client.go:204`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L204)
- [`internal/wrappers/client.go:880`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L880)
