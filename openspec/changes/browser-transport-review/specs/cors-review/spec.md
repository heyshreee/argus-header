## ADDED Requirements

### Requirement: Explain response consistency
The analyzer SHALL report malformed CORS origins and credential directives without inferring reflection.

#### Scenario: Origin list
- **WHEN** multiple origins appear in the allow-origin value
- **THEN** a finding explains the single-origin requirement

#### Scenario: Fixed origin
- **WHEN** a valid fixed origin is supplied
- **THEN** the analyzer does not allege reflection
