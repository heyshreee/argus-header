## ADDED Requirements

### Requirement: Observe the delivered response
Reports SHALL expose negotiated HTTP version, TLS version, cipher, certificate identity and expiry when available.

#### Scenario: HTTPS
- **WHEN** a verified response negotiates HTTP/2
- **THEN** the report identifies HTTP/2 and remaining certificate lifetime

#### Scenario: Plain HTTP
- **WHEN** a response has no TLS session
- **THEN** the report shows no certificate

#### Scenario: Verification error
- **WHEN** certificate validation fails
- **THEN** the scan fails without bypassing validation
