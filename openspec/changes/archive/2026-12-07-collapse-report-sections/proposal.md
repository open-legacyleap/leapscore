# Proposal

## Why

The report page front-loads long, always-open content: the restore-levers panel, the full next-band path, and a two-column scorecard that lists every indicator row of every category. The verdict is buried under evidence, and a repeated per-row `rubric` link adds noise without explaining itself.

## What Changes

- `Top restore-levers` and `Path to the next band` (including its cost-class subsections) render collapsed by default, with a summary line that stays visible.
- The `Category scorecard` renders as a single column. Each category is a collapsed card whose header (id, name, score, tier, row count) stays visible; its indicator list expands on demand. Several categories may be open at once.
- The per-row `rubric` link is removed from the collapsed row line. The rubric-definition link moves into the expanded row detail, shown once per opened row.
- In-page anchors (`#row-<ID>`) from levers and band-path steps expand the owning category and row, then scroll to it, so collapsing never strands a link.
- On wide screens the identity card moves to the top of the second column, above the restore-levers, to use the space freed by collapsing.
- Applies to every surface that renders the report view, including sample detail pages.

## Capabilities

### New Capabilities

### Modified Capabilities
- `report-rendering`: collapse-by-default behavior for levers, next-band path and scorecard categories; single-column scorecard; relocated rubric link; anchor navigation that expands collapsed targets.

## Impact

- `apps/site/components/report-view.tsx`, `blockers.tsx`, `band-path.tsx`, `category-section.tsx`.
- Existing tests: `band-path.test.tsx`, `verify-effort.test.tsx`.
- CLI `report.html` / `report.md` are out of scope; this change is site-only.
