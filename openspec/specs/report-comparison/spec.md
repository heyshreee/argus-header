# report-comparison Specification

## Purpose

Compare saved Argus Header reports offline and let CI jobs enforce optional regression limits per target.

## Requirements

### Requirement: Offline matching
The diff command SHALL compare successful saved JSON objects or arrays by exact original target, preserving baseline order and reporting added and removed targets separately.

#### Scenario: Reordered targets
- **WHEN** two arrays contain the same targets in different orders
- **THEN** each score and finding is compared with its matching baseline

#### Scenario: Invalid comparison
- **WHEN** a report failed, is malformed, repeats a target or shares no targets with the other input
- **THEN** the command exits 2 with a diagnostic on stderr

### Requirement: Structured comparison
The command SHALL provide JSON containing scores, deltas, new and fixed findings, unmatched targets and gate outcomes.

#### Scenario: Machine-readable stdout
- **WHEN** the user supplies --json without a path
- **THEN** stdout contains exactly one JSON document without terminal formatting

### Requirement: Optional regression gates
The command SHALL exit 1 when any matched target exceeds an explicit score-drop allowance or adds a finding at or above a selected severity. Gated inputs SHALL cover identical targets.

#### Scenario: Threshold boundary
- **WHEN** a drop equals the allowed maximum and no other gate fails
- **THEN** the comparison succeeds

#### Scenario: No policy
- **WHEN** a valid comparison shows a lower score without gates
- **THEN** the comparison exits 0

#### Scenario: Incomplete gate coverage
- **WHEN** a policy is set and target sets differ
- **THEN** the command exits 2

### Requirement: Explain recorded comparison context
The CLI and JSON comparison SHALL distinguish changed, matching and unavailable recorded rule settings, request method and tool version for each matched target. Context SHALL remain informational.

#### Scenario: Rule coverage differs
- **WHEN** two matched reports differ in an enabled rule family
- **THEN** the comparison names the changed family and shows the recorded values without changing the score delta, finding identity or policy outcome

#### Scenario: Older report lacks context
- **WHEN** a valid report omits a configuration or version field
- **THEN** the comparison marks the missing context unavailable, preserves the remaining comparisons and does not assume equality

#### Scenario: Reordered input
- **WHEN** a batch contains matching targets in a different order
- **THEN** each target receives only its own context, with no response headers or unrelated settings in the added metadata
