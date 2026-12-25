## Context

The packaged dashboard in src/argus_header/dashboard renders the last live response and can save it as JSON. The server in web.py accepts a URL on /review. The offline compare_reports function in diff/scanner_diff.py already validates scores, matches exact targets and accounts for repeated findings.

## Goals / Non-Goals

Let a reviewer work with existing reports through the local UI. Preserve the live URL workflow and exact CLI comparison results. Exclude persistent history, remote uploads, new scan methods, CI policy editing and new scoring rules.

## Decisions

1. Offer separate actions for live analysis, opening JSON and comparing two files. Clearly label saved results with their recorded time when present. Never submit a URL read from a report.
2. Read only user-selected files. Use bounded same-origin requests to the existing loopback process for validation and comparison. Reuse the CLI comparison function without gates. Keep the URL endpoint and its size limit unchanged. Do not accept filesystem paths from HTTP clients.
3. Show changes per target in baseline order. Preserve added and removed targets as separate lists. Use the original reports to supply categories for filtering where available. Keep the comparison download identical to CLI output.
4. Apply filters to the view only. Combine active filters, support clearing them and give an explicit empty state. Render imported strings as text.
5. Keep data in memory. Clear report contents, controls and downloads on reset. Do not log report bodies or save them in browser storage.

## Risks / Trade-offs

- Large batches can exhaust memory. Proposed starting limit is 5 MiB per JSON file, with a visible size error before parsing. Confirm against representative files before fixing the limit.
- Saved reports may lack optional connection details. Show unavailable fields without inventing values. A comparison export is not a scan report.
- Reports from different rule configurations can yield misleading deltas. Explain this alongside the comparison. Use fixture parity tests to avoid discrepancies with CLI output.

## Migration Plan

Ship as an additive dashboard feature with no data migration. Keep live analysis as the default and leave the standalone frontend unchanged. Verify the built wheel contains the assets and exercise the dashboard at phone and desktop widths.

## CLI decisions

Validate the supported target, rules and policy mappings on load. Reject ambiguous values and unknown fields with a location and status 2. Provide check-config [FILE] without a target. Preserve the summary score and make each detail flag independently useful. Machine stdout always takes precedence.
