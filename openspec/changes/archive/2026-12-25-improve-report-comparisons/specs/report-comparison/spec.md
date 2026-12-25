## ADDED Requirements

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
