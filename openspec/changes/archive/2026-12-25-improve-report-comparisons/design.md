## Context

The comparison engine already handles exact target matches, duplicate findings, unmatched targets and both regression gates. The dashboard currently requests an informational comparison, then selects the first matched target. Saved reports may omit configuration.

## Goals / Non-Goals

Help a reviewer understand a score change and reproduce a CI decision without making a network request. Exclude remote storage, new scan capabilities, scoring changes and automatic CI policy changes.

## Decisions

1. Add per-target comparison context to the existing comparison result. Report changed rule keys, recorded method and tool version. Treat missing or partial data as unknown. Compare only the recorded fields and avoid copying full headers or configuration into the diff. A version change is context, not proof of a changed rule.
2. Keep shared Python comparison logic authoritative for both interfaces. Optional loopback preview parameters must use the CLI ranges and validation. Continue supporting the existing two-file request. Reject invalid policy parameters before evaluation and clear stale preview results.
3. Keep baseline order and use existing detail rendering. Show unmatched targets separately. Use fixed placeholder filenames in copyable commands, with a reminder to substitute actual paths.
4. Keep metadata additions backward compatible with saved reports. Do not change finding identity, scoring, CLI exit codes or default gating.

## Risks / Trade-offs

- Comparisons with incomplete history could imply certainty. Label unknown fields explicitly and allow review.
- Preview and CI could disagree. Exercise both against the same fixture matrix, including equality at the limit.
- Large batches can make navigation cumbersome. Test keyboard navigation and small screens with multiple targets.

## Rollout

Ship context first, batch overview second and optional gate preview last. Verify existing JSON consumers, package assets, offline behavior and accessibility before updating release documentation.
