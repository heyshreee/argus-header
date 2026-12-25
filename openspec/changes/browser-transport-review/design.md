## Context
The existing dashboard requires a separate API deployment. A normal request already has the transport information we need.

## Goals / Non-Goals
Keep CLI scans and file exports working. Do not enumerate protocols, retry failed verification without trust checks or infer origin reflection.

## Decisions
Use an HTTP/2-capable streaming client to observe the final response before close. Reuse the scanner from a loopback-only HTTP server with same-origin POST, public URL validation and no redirects. Package local assets to avoid remote scripts and optional API dependencies. Keep transport facts separate from scoring.

## Risks / Trade-offs
Missing socket metadata stays unknown. DNS validation alone is insufficient for a hosted proxy. Keep this tool local. Certificate lifetime is relative to the local clock.

## Migration Plan
Reinstall dependencies and verify the built wheel. Existing CLI commands need no migration.
