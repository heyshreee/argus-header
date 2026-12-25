# dashboard-report-review Specification

## Purpose

Review and compare saved Argus reports locally in the packaged browser dashboard.

## Requirements

### Requirement: Review saved reports
The packaged dashboard SHALL display a saved Argus scan object or batch without fetching a target, persisting input files or contacting external services.

#### Scenario: Open a batch
- **WHEN** a reviewer opens an array of successful reports and chooses a target
- **THEN** the dashboard labels the view as saved and displays the recorded score, totals and findings for that target

#### Scenario: Unsupported input
- **WHEN** a file is malformed, exceeds the advertised limit or contains a failed scan or duplicate target
- **THEN** the dashboard explains the error without presenting previous results as the new file

#### Scenario: Clear a review
- **WHEN** the reviewer clears the session
- **THEN** the dashboard removes the imported data and disables downloads until another result is available

### Requirement: Compare files locally
The dashboard SHALL compare two saved inputs using the existing informational report-comparison semantics and allow downloading the full comparison JSON.

#### Scenario: Reordered and unmatched targets
- **WHEN** the inputs have shared targets in different orders and some targets only occur on one side
- **THEN** the dashboard shows per-target deltas, new and resolved findings, and separate added and removed target lists matching CLI results

#### Scenario: No overlap
- **WHEN** two files share no original target
- **THEN** the dashboard reports the mismatch and offers no comparison download

### Requirement: Filter findings without changing results
The dashboard SHALL combine severity, category and case-insensitive text filters on visible findings without changing saved scores, totals or exports.

#### Scenario: Narrow and reset a view
- **WHEN** the reviewer filters by severity, category and a fragment of the rule ID or title
- **THEN** the visible count and rows reflect every active filter, and clearing filters restores the full list

#### Scenario: Empty results
- **WHEN** no findings match the filters
- **THEN** the dashboard distinguishes an empty filtered list from a report with no findings

### Requirement: Navigate a comparison overview
The dashboard SHALL show matched targets in baseline order with before and after scores, changes and new and resolved counts. Added and removed targets SHALL remain separate.

#### Scenario: Inspect a target
- **WHEN** a reviewer selects a matched row with a keyboard or pointer
- **THEN** the existing details display that target, its recorded context and its findings without contacting any target

#### Scenario: Filter details
- **WHEN** a reviewer narrows findings for a selected target
- **THEN** overview totals and the complete download stay unchanged

### Requirement: Preview regression limits locally
The dashboard SHALL support optional new-finding severity and per-target score-drop limits using the existing CLI semantics. It SHALL show the overall decision, per-target violations and a copyable command with placeholder paths.

#### Scenario: Boundary and new findings
- **WHEN** a score drops exactly the allowed number of points with no other violations
- **THEN** the preview passes, and adding a new finding at the selected severity fails the preview and records the violation in the download

#### Scenario: Invalid preview
- **WHEN** a limit is invalid or a gated comparison has unequal target sets
- **THEN** the dashboard explains the error, clears any previous decision and prevents stale downloads

#### Scenario: Return to informational review
- **WHEN** both limits are cleared
- **THEN** the original informational comparison is restored, including unmatched targets and an ungated command
