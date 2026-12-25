## ADDED Requirements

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
