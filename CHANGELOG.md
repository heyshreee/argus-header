# Changelog

## [1.3.0] - 2026-12-25

- Show changed, matching and unavailable request methods, tool versions and rule settings for each matched target in terminal, JSON and local dashboard comparisons.
- Review a batch in baseline order, then select a target to inspect its score and findings. Added and removed targets stay separate.
- Preview CI limits locally, inspect violations, copy the equivalent diff command and download the complete comparison with its policy. Existing exit codes and finding matching are unchanged.

## [1.2.0] - 2026-12-25

- Open saved JSON reports and batches in the local dashboard. Compare files offline and download the complete comparison.
- Filter findings by severity, category, rule ID or title without changing totals.
- Show a compact score by default, the category breakdown with `--score` and request details with `--verbose`.
- Add `check-config [FILE]`. Invalid configurations now exit 2 before scanning, including duplicate keys, unknown fields and incorrectly typed settings.

## [1.1.0] - 2026-12-25

- Compare single reports and JSON arrays offline, with explicit added and removed targets.
- Export comparisons with `diff --json` and count duplicate findings individually.
- Gate builds with `--fail-on-new` and `--max-score-drop`. Invalid comparisons now exit 2.

- Update checkout and Python setup to Node.js 24 actions in CI and publishing.
- Declare the MIT license using SPDX metadata and include LICENSE in both distributions.

## [1.0.0] - 2026-12-25

- Launch a packaged, loopback-only browser dashboard with `argus-header --web`.
- Report the negotiated HTTP version, TLS session and peer certificate validity.
- Check CORS origin syntax, credential directives and response header exposure.
- Switch HTTP fetching to HTTPX with HTTP/2 support. Reinstall dependencies when upgrading from source.

## [0.9.0] - 2026-12-25

### Fixed

- Honor explicit method, timeout and redirect flags over configuration defaults.
- Disable severity checks with `--fail-on none` and enforce explicit minimum scores independently.
- Preserve each target's file exports using numbered filenames.
- Emit a single parseable JSON or SARIF document on stdout, including parallel scans.

### Added

- CLI integration tests covering configuration, policy, multi-target exports and stdout.

### Removed

- Landing page site (`site/`) and its Vercel deployment. The pre-removal state is archived at tag `site-archive-2026-10-20`.

---

## [0.8.0] - 2026-09-03

### Added

- Deep security rules engine with 9 rule families (CSP, CORS, Cookies, HSTS, Cache, Cross-Origin, Referrer, Permissions, Base Headers)
- Security Score Engine 2.0 — weighted, category-aware scoring with A+ grade
- YAML configuration support (`--config .argus.yml`)
- SARIF 2.1.0 report export (`--sarif`)
- Cyberpunk-style HTML report export (`--report`)
- `diff` command to compare two scan reports (`argus-header diff before.json after.json`)
- CI/CD gating via `--fail-on` and `--min-score`
- JSON report to stdout when `--json` given without a filename
- SARIF report to stdout when `--sarif` given without a filename
- PyYAML dependency

### Changed

- Rewrote CLI for the v0.8 scan pipeline
- Rewrote output renderers (JSON, SARIF, HTML, terminal)
- Rewrote analyzer layer as modular per-header analyzers
- New `engine/`, `analyzers/`, `output/`, `diff/`, `models/` package structure
- Sorted severity into CRITICAL/HIGH/MEDIUM/LOW (added CRITICAL level)
- Expanded test coverage across analyzers, engine, reports and diff

---

## [0.7.0] - 2026-08-22

### Added

- Security Score from 0–100.
- Security Grade from A–F.
- Cookie security analysis for Secure, HttpOnly, and SameSite.
- Stable rule IDs for findings.
- Enhanced JSON security reports.
- Markdown report export.
- HTML report export.
- CLI `--score` option.
- CLI `--markdown` report export.
- CLI `--html` report export.
- API exposure of score, grade, risk level, and finding summaries.
- Dashboard display for security score and finding summaries.

### Changed

- JSON reports now contain structured scan metadata.
- JSON reports now use ISO timestamps instead of the `Now` placeholder.
- Findings now include stable rule identifiers.

### Security

- HTML report output escapes untrusted response data before rendering.

---

## [0.6.0] - 2026-08-02

### Added

- Comprehensive `--verbose` reporting mode.
- Scan Information section.
- Target Information section.
- Request Configuration section.
- Connection Information section.
- HTTP Response section.
- Redirect Information section.
- Response Headers section.
- Security Headers section.
- Missing Security Headers section.
- Present Security Headers section.
- Information Leakage section.
- Response Statistics section.
- Findings Summary section.
- Overall Assessment section.
- End of Scan section.

### Improved

- Better terminal output organization.
- Enhanced user experience for detailed analysis.
