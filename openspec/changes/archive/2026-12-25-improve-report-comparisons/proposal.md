## Why

A better score can reflect fewer enabled checks. Today the offline diff matches targets but does not show whether recorded settings changed. Reviewers must open targets one at a time, and only the CLI offers regression limits.

## What Changes

- Explain differences in recorded rule settings, method and tool version per matched target.
- Add a batch overview with direct navigation into existing comparison details.
- Preview the existing CI limits locally and copy an equivalent CLI command.
- Keep default comparisons informational. Keep saved reports local and preserve existing exit codes.

## Capabilities

### Modified Capabilities
- `report-comparison` adds comparison context in terminal and JSON.
- `dashboard-report-review` adds batch navigation and an optional policy preview.

## Impact

Proposed for v1.3.0. Changes affect the Python comparison engine, CLI rendering, loopback dashboard, documentation and tests. The public website demo remains on the published release and uses synthetic examples.
