## 1. Comparison context

- [x] 1.1 Add fixtures for equal, differing, absent and partial metadata in reordered batches.
- [x] 1.2 Add per-target context to JSON and terminal output without changing finding matching or exit codes.
- [x] 1.3 Confirm older reports remain readable and no raw headers appear in comparison metadata.

## 2. Dashboard review

- [x] 2.1 Implement batch summary rows, direct detail navigation and separate unmatched lists.
- [x] 2.2 Display recorded differences and unavailable fields in the selected target details.
- [x] 2.3 Reuse CLI policy validation and comparison logic for optional loopback preview and JSON downloads.
- [x] 2.4 Provide a copyable command with placeholder paths and reset stale state on file or policy changes.

## 3. Verification and release

- [x] 3.1 Test CLI and dashboard parity, threshold boundaries, invalid inputs, no external requests and existing exports.
- [x] 3.2 Test mobile, keyboard access, empty states and multi-target navigation.
- [x] 3.3 Run Python tests, static checks, package smoke tests and strict OpenSpec validation.
- [x] 3.4 Update documentation and changelog, record the downstream website rollout order in the design.
