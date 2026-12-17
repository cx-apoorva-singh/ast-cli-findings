# ast-cli findings

Findings of a static review of `Checkmarx/ast-cli` at commit `38accb597e4aa6cb4a3035dc8dee080704f383dc`, split into one file per finding for dom-scan's verify-only mode.

| # | Severity | CWE | Title | Primary location |
|---|---|---|---|---|
| 1 | medium | CWE-78 | [Windows OS Command Injection & Missing Scheme Validation in OAuth PKCE Browser Launch](findings/001-medium-windows-os-command-injection-missing-scheme-validation-in-oauth-pkce-b.md) | `internal/commands/auth_login.go:67` |
| 2 | high | CWE-200 | [Cross-Origin Credential Leak via HTTP 301 Redirect Header Forwarding](findings/002-high-cross-origin-credential-leak-via-http-301-redirect-header-forwarding.md) | `internal/wrappers/client.go:182` |
| 3 | high | CWE-59 | [Arbitrary Local File Read & CI Secret Exfiltration via Symlink Following in Source Scan Archiving](findings/003-high-arbitrary-local-file-read-ci-secret-exfiltration-via-symlink-following.md) | `internal/commands/scan.go:2483` |
| 4 | high | CWE-863 | [AI Agent Shell Guardrail Security Policy Bypass (First-Rule Short-Circuit, Quotes, Redirections, Uncleaned Paths)](findings/004-high-ai-agent-shell-guardrail-security-policy-bypass-first-rule-short-circu.md) | `internal/commands/agenthooks/cx/hooks.go:75` |
| 5 | medium | CWE-918 | [Cross-Origin SCM Credential Exfiltration & SSRF via Unvalidated `Link` Pagination Header](findings/005-medium-cross-origin-scm-credential-exfiltration-ssrf-via-unvalidated-link-pag.md) | `internal/commands/util/usercount/github.go:130` |
| 6 | medium | CWE-79 | [Unescaped HTML Injection / Stored XSS in `summaryHTML` Report & `DescriptionHTML` Normalization](findings/006-medium-unescaped-html-injection-stored-xss-in-summaryhtml-report-descriptionh.md) | `internal/commands/result.go:16` |
| 7 | medium | CWE-863 | [Non-Functional AI Agent Guardrail Controls: Process-Local Session Counters & Unwired `CheckWorkspaceRoots`](findings/007-medium-non-functional-ai-agent-guardrail-controls-process-local-session-count.md) | `internal/commands/agenthooks.go:158` |
| 8 | medium | CWE-532 | [Sensitive Credentials Leaked Unmasked in Debug & File Logs](findings/008-medium-sensitive-credentials-leaked-unmasked-in-debug-file-logs.md) | `internal/wrappers/client.go:759` |
| 9 | low | CWE-409 | [Unbounded Zip Decompression (Zip Bomb / Disk Exhaustion) in Scan Archive Extraction](findings/009-low-unbounded-zip-decompression-zip-bomb-disk-exhaustion-in-scan-archive-e.md) | `internal/commands/scan.go:2784` |
| 10 | info | CWE-0 | [Potential Repo-Local `.git/config` Execution via System `git` Fallback](findings/010-info-potential-repo-local-git-config-execution-via-system-git-fallback.md) | `internal/commands/scan.go:2474` |
