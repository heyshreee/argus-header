## Context

The scanner emits one JSON object or an array, with a numeric score, findings and original target. The existing comparison uses rule ID and evidence.

## Goals / Non-Goals

Offer repeatable offline comparisons while preserving informational use. Exclude raw headers from comparison output. Do not store reports or trigger new scans.

## Decisions

Index by exact scan.target, keeping baseline order. Reject duplicate targets, failed scans, malformed reports and disjoint inputs. For partial overlap, list added and removed targets. Require equal target sets when enforcing gates to avoid passing incomplete comparisons. Count repeated finding instances. Gate on new findings only and compare the score drop per target.

## Risks / Trade-offs

Evidence changes can make a finding appear resolved and new. Changes in rule configuration or versions can change scores, so recommend comparing like configurations.

## Migration Plan

Keep the original command and single-report terminal panel. New options are opt-in. Document input errors with exit code 2.
