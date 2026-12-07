# Design

## Context

See proposal.md for motivation. Today `report-view.tsx` renders `TopBlockers` and `BandPath` as always-open panels and maps categories into `CategorySection` cards in a `lg:grid-cols-2` grid. Each row is already its own base-ui `Accordion` item. `ui/accordion.tsx` and `ui/collapsible.tsx` wrap `@base-ui/react`. Levers and band-path steps link to `#row-<ID>`, and the rubric link is a per-row sibling of the accordion in `category-section.tsx`.

## Goals / Non-Goals

**Goals:** collapse the three sections by default; make hash navigation work through collapsed state; keep content, ordering and data contracts unchanged.

**Non-Goals:** CLI `report.html` / `report.md`; changing the gates cockpit; changing scoring, ranking or the rubric browser.

## Decisions

1. **Reuse `ui/collapsible` for levers and path.** Same primitive family the site already ships; avoids bare `<details>`, which can't be driven programmatically. Alternative: native `<details>` (simpler, but no controlled open state and awkward for print).
2. **Scorecard categories open independently.** Each category is a collapsible with its own state, rather than one single-open accordion, so categories can be compared. The header is the trigger.
3. **Hash-driven expansion lives in the report view.** A small client hook reads `location.hash` on mount and on `hashchange`, parses `row-<ID>`, derives the category from the row id prefix (via the registry), and sets open state for that category and row, then scrolls after the DOM updates. Open state therefore needs to be lifted from `CategorySection` / `Row` into the report view (or a context) instead of local to each card. Alternative: DOM `:target` plus CSS; rejected because collapsed content isn't rendered and it can't open the row accordion.
4. **Same-hash re-clicks must work.** Clicking a lever whose hash is already set fires no `hashchange`, so lever and step links also invoke the expand handler directly.
5. **Rubric link moves into `RowDetail`.** One labelled link (e.g. "Open rubric definition") at the end of the detail, rendered only when `tryIndicatorHref` returns a path. The row line becomes a single full-width trigger.
6. **Print / no-JS:** collapsed content is unrendered; print behavior is left as-is for levers and path. Out of scope unless a print requirement exists.
7. **Identity card moves to the second column on wide screens.** With levers and path collapsed, the second column was mostly empty. The card stays first in document order (tests and reading order are unchanged) and is placed above the levers with CSS grid (`lg:col-start-2 lg:row-start-1`); the gauge column spans both rows. Narrow screens stack as before; reports without an identity block keep the old layout.

## Risks / Trade-offs

- [Anchors silently fail if state lifting is incomplete] → spec scenarios for lever click, URL load and unknown fragment; test all three.
- [Hidden evidence lowers scan-ability] → category header keeps score, tier and row count visible.
- [Existing tests assume always-open panels] → update `band-path.test.tsx` and `verify-effort.test.tsx` to expand first.
- [Scroll before layout settles] → scroll in an effect after state commit.

## Migration Plan

Front-end only; no data or API changes. Ship with the site; rollback is reverting the commit.
