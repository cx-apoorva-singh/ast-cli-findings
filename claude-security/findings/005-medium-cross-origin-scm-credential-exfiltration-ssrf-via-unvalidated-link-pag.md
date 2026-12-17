# Cross-Origin SCM Credential Exfiltration & SSRF via Unvalidated `Link` Pagination Header

| Field | Value |
|---|---|
| ID | `F5` |
| Severity | **Medium** |
| CWE | CWE-918 |

## Description

When running `cx utils scm-user-count` against a self-hosted/Enterprise GitHub or GitLab instance (or via a compromised proxy/intermediary), the CLI trusts the remote server's HTTP `Link: <...>; rel="next"` response header as the next pagination URL and explicitly attaches the user's SCM Personal Access Token (`Authorization: token ...` / `Authorization: Bearer ...`) to a fresh HTTP request to that arbitrary URL—bypassing Go `net/http`'s cross-origin redirect credential stripping.

  - **GitHub**:
    1. [`internal/commands/util/usercount/github.go:130`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/util/usercount/github.go#L130) -> [`internal/wrappers/github-http.go:108`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/github-http.go#L108) (`GetCommits`) -> `github-http.go:175-197` (`getWithPagination`).
    2. `internal/wrappers/github-http.go:219, 224-237` — `getNextPageLink(resp)` parses `resp.Header["Link"]` with `linkheader.Parse` and returns `link.URL` verbatim with **zero origin, host, or HTTPS scheme validation**.
    3. `internal/wrappers/github-http.go:189-190, 207, 239-252` — `get(client, next, ...)` constructs a brand-new `http.NewRequest(http.MethodGet, url, http.NoBody)` (`github-http.go:240`), loads `token := viper.GetString(params.SCMTokenFlag)` (`github-http.go:245`), and calls `GetWithQueryParamsAndCustomRequest` (`github-http.go:250`).
    4. [`internal/wrappers/client.go:587-597`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L587-L597) -> `client.go:550-552` (`enrichWithOath2Credentials`) attaches `Authorization: token <SCMToken>` and dispatches the request to the unvalidated `Link` URL.
  - **GitLab**:
    1. [`internal/wrappers/gitlab-http.go:175-196`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/gitlab-http.go#L175-L196) (`fetchWithPagination`) -> `gitlab-http.go:217, 221-233` (`getNextPage` returns unvalidated `link.URL`).
    2. [`internal/wrappers/gitlab-http.go:128-145`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/gitlab-http.go#L128-L145) (`getFromGitLab`) creates a fresh `http.NewRequest` with `next` and calls `GetWithQueryParamsAndCustomRequest(..., token, bearerFormat, ...)` -> [`internal/wrappers/client.go:589`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L589), attaching `Authorization: Bearer <SCMToken>`.

## Assessment

**Label**: True Positive

**Discovery**: Sinks surfaced by `flow view taint` / `flow audit` (`#20` `usercount/github.go:130`, `#31` `gitlab-http.go:190`), though `flow` reported a completely bogus taint source (`internal/wrappers/client.go:437 addReqMonitor`).

**Controls checked and why they fail**:
  - No host/origin comparison against the initial `requestURL` and no `https` scheme check exist in `getNextPageLink`, `getNextPage`, `getWithPagination`, or `fetchWithPagination`.
  - Contrast with [`internal/wrappers/bitbucket-http.go:249-250`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/bitbucket-http.go#L249-L250) (increments an integer `currentPage++`), [`internal/wrappers/bitbucketserver/bitbucket-server-http.go:215-220`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/bitbucketserver/bitbucket-server-http.go#L215-L220) (integer `nextPageStart`), and [`internal/wrappers/azure-http.go:151-160`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/azure-http.go#L151-L160) (checks only presence of `Link` header and increments `currentPage++`), none of which follow an arbitrary server-supplied URL.

## Recommendation

Parse `next` with `url.Parse`, enforce that `nextURL.Scheme == initialURL.Scheme` (and `https` unless initial was explicitly `http`) and `strings.EqualFold(nextURL.Host, initialURL.Host)` before issuing the paginated request.

## Evidence

- [`internal/commands/util/usercount/github.go:130`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/util/usercount/github.go#L130)
- [`internal/wrappers/github-http.go:108`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/github-http.go#L108)
- [`internal/wrappers/client.go:587`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L587)
- [`internal/wrappers/gitlab-http.go:175`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/gitlab-http.go#L175)
- [`internal/wrappers/gitlab-http.go:128`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/gitlab-http.go#L128)
- [`internal/wrappers/client.go:589`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/client.go#L589)
- [`internal/wrappers/bitbucket-http.go:249`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/bitbucket-http.go#L249)
- [`internal/wrappers/bitbucketserver/bitbucket-server-http.go:215`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/bitbucketserver/bitbucket-server-http.go#L215)
- [`internal/wrappers/azure-http.go:151`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/azure-http.go#L151)
