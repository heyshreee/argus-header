## Why

Teams already save JSON reports. The terminal comparison cannot consume batches or express a regression policy, so automation must reimplement comparison logic.

## What Changes

- Accept a single report or a nonempty array on either side and compare matching targets offline.
- Print a single JSON document on request or write it to a file.
- Support optional severity and score-drop checks with distinct exit codes for regressions and invalid input.

## Capabilities

### New Capabilities

- `report-comparison` defines offline comparison, output and gate behavior.

### Modified Capabilities

None.

## Impact

Extend the diff CLI, JSON reader, terminal output and comparison tests. No new dependencies, scan traffic or score changes.
