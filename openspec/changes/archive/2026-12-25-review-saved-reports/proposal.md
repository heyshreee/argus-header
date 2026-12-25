## Why

The v1.1 dashboard can save a report but cannot reopen it. A reviewer receiving two JSON exports has to leave the dashboard to compare them. Argus already has a tested offline comparison engine that can serve this workflow.

## What Changes

Approved for 1.2.0, including CLI controls and configuration validation.

- Open an Argus JSON report or batch from disk. Select a target and inspect its recorded results without making a new request.
- Compare baseline and current files in the local dashboard. Show score deltas, new and resolved findings, and added or removed targets. Download the same comparison JSON as the CLI.
- Filter the findings list by severity, category and text. Show the visible count separately from recorded totals.

A successful review starts with two reports in a different order, identifies the target whose score fell, narrows the view to high-severity changes, and saves a complete comparison without rescanning.

## Capabilities

### New Capabilities

- `dashboard-report-review` covers local file review, comparison and filtering in the packaged browser app.

- `cli-controls` covers terminal detail flags, offline configuration checks and validation before scans.

### Modified Capabilities

None. Reuse the existing `report-comparison` semantics unchanged.

## Impact

The proposed work touches the packaged dashboard, loopback server, test fixtures and browser guide. No changes to public API routes, score calculation or report format are planned. Existing saved files can include sensitive header values. Keep them in memory only and make clearing a session explicit.
