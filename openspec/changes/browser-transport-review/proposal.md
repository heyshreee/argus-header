## Why
Operators need to see the connection that delivered a header report and review it locally without deploying an API.

## What Changes
- Launch a packaged browser dashboard from the CLI.
- Record negotiated HTTP and TLS metadata, certificate identity and lifetime.
- Explain malformed CORS response policies and credential restrictions.

## Capabilities
### New Capabilities
- `local-dashboard` provides summary-first single URL reviews.
- `connection-report` describes the verified connection and certificate.
- `cors-review` explains response header consistency.

### Modified Capabilities
None.

## Impact
The CLI, report pipeline and optional API gain additive fields. HTTPX with HTTP/2 replaces Requests for header fetching.
