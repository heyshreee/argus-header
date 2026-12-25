## 1. Local report handling
- [ ] 1.1 Define file limits and validate single reports and batches with representative v1.0 and v1.1 fixtures.
- [ ] 1.2 Add bounded same-origin review and comparison handlers that reuse existing comparison logic without target requests.

## 2. Browser workflow
- [ ] 2.1 Add saved-report selection, target switching, clear and error states.
- [ ] 2.2 Show per-target comparisons, added and removed targets, and complete JSON export.
- [ ] 2.3 Add composable severity, category and text filters with visible counts and reset.

## 3. Verification and documentation
- [ ] 3.1 Verify CLI parity for swapped order, repeated findings, partial overlap, malformed input and disjoint batches.
- [ ] 3.2 Test no outbound requests, no persistence, text-only rendering, origin checks and file limits.
- [ ] 3.3 Check the installed dashboard on phone and desktop, keyboard controls, downloads and existing live mode.
- [ ] 3.4 Update README and browser guide after implementation and run all release checks.
