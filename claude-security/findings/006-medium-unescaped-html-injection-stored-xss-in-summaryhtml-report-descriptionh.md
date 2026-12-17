# Unescaped HTML Injection / Stored XSS in `summaryHTML` Report & `DescriptionHTML` Normalization

| Field | Value |
|---|---|
| ID | `F6` |
| Severity | **Medium** |
| CWE | CWE-79 |

## Description

`cx results show --report-format summaryHTML` writes a standalone `.html` file typically published as a CI build artifact or opened in an engineer's browser, while `cx results show --report-format json` emits `descriptionHTML` consumed by web dashboards/IDE plugins. Server- or policy-supplied strings (or repository-derived values reflected in descriptions/policy names) are interpolated into HTML without escaping, enabling JavaScript execution in the viewer's browser context.

  - **Part A (`summaryHTML` uses `text/template` instead of `html/template`)**:
    1. [`internal/commands/result.go:16`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L16) — imports `"text/template"` instead of `"html/template"`.
    2. [`internal/commands/result.go:1602`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L1602) -> `result.go:933-945` (`writeHTMLSummary`) parses `wrappers.SummaryTemplate(...)` with `text/template` and writes unescaped output directly to `targetFile`.
    3. [`internal/wrappers/results-summary.go:231-277`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/results-summary.go#L231-L277) (`GeneratePolicyHTML`, called at `results-summary.go:773`) concatenates raw `policy.Name` (`results-summary.go:258`) and `strings.Join(policy.RulesViolated, ",")` (`results-summary.go:264`) directly into `<td>` HTML elements without escaping.
    4. `internal/wrappers/results-summary.go:750, 764, 863` interpolate `{{.ScanID}}`, `<a href="{{.BaseURI}}" target="_blank">`, and `{{.ScanInfoMessage}}` without HTML/attribute/URL-scheme escaping.
  - **Part B (`DescriptionHTML` escape-bypass and explicit unescape)**:
    1. [`internal/wrappers/results-modifier.go:58-64`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/results-modifier.go#L58-L64) (`ScanResult.UnmarshalJSON`): when `s.Description == ""` and `s.ScanResultData.Description != ""`, line `59` sets `s.Description = s.ScanResultData.Description` and **skips the `else` branch containing `html.EscapeString`** (`results-modifier.go:62-63`).
    2. [`internal/wrappers/results-modifier.go:75`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/results-modifier.go#L75) passes that unescaped `s.Description` to `markdown.ToHTML([]byte(s.Description), nil, nil)`, which preserves raw HTML/script elements and allows `javascript:` links even when escaped.
    3. [`internal/commands/result.go:1941`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L1941) -> `result.go:1929-1938` (`decodeHTMLEntitiesInResults`) calls `html.UnescapeString(result.DescriptionHTML)` (`result.go:1932`), undoing HTML entity escaping in exported JSON `descriptionHTML`.

## Assessment

**Label**: True Positive

**Discovery**: **Missed completely by `flow`** (`flow view parsers` missed Go `text/template` and `gomarkdown`).

**Controls checked and why they fail**:
  - `results-modifier.go:62` attempts to escape `s.Description`, proving XSS in rendered descriptions is a recognized concern, but the `if/else` structure skips escaping whenever the description originates in `ScanResultData.Description`, `markdown.ToHTML` has no HTML sanitizer (e.g., `bluemonday`), and `result.go:1932` reverses the escaping on JSON export.

## Recommendation

Switch [`internal/commands/result.go:16`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L16) to `"html/template"`, render policy tables via template ranges instead of string concatenation in `GeneratePolicyHTML`, validate `BaseURI` scheme (`http`/`https`), apply `html.EscapeString` unconditionally after the fallback copy in `results-modifier.go:58-64`, sanitize `markdown.ToHTML` output with a strict HTML allowlist sanitizer, and do not call `html.UnescapeString` on `DescriptionHTML`.

## Evidence

- [`internal/commands/result.go:16`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L16)
- [`internal/commands/result.go:1602`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L1602)
- [`internal/wrappers/results-summary.go:231`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/results-summary.go#L231)
- [`internal/wrappers/results-modifier.go:58`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/results-modifier.go#L58)
- [`internal/wrappers/results-modifier.go:75`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/wrappers/results-modifier.go#L75)
- [`internal/commands/result.go:1941`](https://github.com/Checkmarx/ast-cli/blob/38accb597e4aa6cb4a3035dc8dee080704f383dc/internal/commands/result.go#L1941)
