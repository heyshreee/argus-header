## 1. Local report handling
- [x] 1.1 Define file limits and validate single reports and batches with representative v1.0 and v1.1 fixtures.
- [x] 1.2 Add bounded same-origin review and comparison handlers that reuse existing comparison logic without target requests.

## 2. Browser workflow
- [x] 2.1 Add saved-report selection, target switching, clear and error states.
- [x] 2.2 Show per-target comparisons, added and removed targets, and complete JSON export.
- [x] 2.3 Add composable severity, category and text filters with visible counts and reset.

## 3. Verification and documentation
- [x] 3.1 Verify CLI parity for swapped order, repeated findings, partial overlap, malformed input and disjoint batches.
- [x] 3.2 Test no outbound requests, no persistence, text-only rendering, origin checks and file limits.
- [x] 3.3 Check the installed dashboard on phone and desktop, keyboard controls, downloads and existing live mode.
- [x] 3.4 Update README and browser guide after implementation and run all release checks.
## 4. CLI controls
- [x] 4.1 Implement compact score, category breakdown and verbose details with clean machine output.
- [x] 4.2 Validate YAML and JSON before scans and via check-config.
- [x] 4.3 Test flags, invalid inputs, defaults, precedence and offline validation.
