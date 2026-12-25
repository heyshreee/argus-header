## ADDED Requirements

### Requirement: Browser reports
The CLI SHALL launch a local dashboard with --web and no target.

#### Scenario: Review
- **WHEN** a public URL succeeds
- **THEN** the score and severity totals precede findings and connection details

#### Scenario: Blocked request
- **WHEN** a private address is entered
- **THEN** the server rejects the target before fetching
