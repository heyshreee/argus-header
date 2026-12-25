# cli-controls Specification

## Purpose

Control terminal detail and validate scan configuration before network access.

## Requirements

### Requirement: Terminal detail controls
The CLI SHALL show a compact score by default, category scores with --score and request metadata, timing and headers with --verbose.

#### Scenario: Machine output
- **WHEN** detail flags accompany JSON or SARIF stdout
- **THEN** stdout contains one parseable document without terminal text

#### Scenario: Combined display
- **WHEN** both flags are used in terminal mode
- **THEN** the breakdown and verbose request details appear together

### Requirement: Validate configuration
The CLI SHALL reject malformed YAML or JSON, duplicate or unsupported keys, wrong section and value types, invalid methods, severity names and numeric ranges before any request.

#### Scenario: Preflight
- **WHEN** check-config is invoked with a file or an auto-discovered configuration
- **THEN** the command validates offline and exits 0 for valid input or 2 with a diagnostic on failure

#### Scenario: Invalid automatic configuration
- **WHEN** a scan finds an invalid default file
- **THEN** the CLI exits 2 and writes a configuration error to stderr before fetching
