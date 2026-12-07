# Tasks

## 1. Collapsible levers and next-band path

- [x] 1.1 Wrap `TopBlockers` in the collapsible primitive, collapsed by default with a summary line (title plus lever count / top `+pp`); verify a render test shows the summary and no lever rows until expanded.
- [x] 1.2 Wrap `BandPath` the same way (summary = destination and points needed; whole block incl. cost classes inside); update `band-path.test.tsx` to expand first and verify all cost classes, shortfall and unreached disclosure render identically once open, and that an absent path still renders nothing.
- [x] 1.3 Update `verify-effort.test.tsx` for the collapsed default; verify `npm test` passes for both files.

## 2. Single-column collapsible scorecard

- [x] 2.1 Switch the scorecard container in `report-view.tsx` to one column and make each `CategorySection` a collapsible whose header stays visible and whose row list is hidden until expanded; verify a test renders all categories collapsed with no rows visible, and that empty categories stay hidden.
- [x] 2.2 Verify two categories can be open simultaneously and toggle independently (component test).

## 3. Rubric link relocation

- [x] 3.1 Remove the per-row `rubric` link from the row line in `category-section.tsx` so the trigger spans the full row; add one labelled "Open rubric definition" link to `RowDetail` when `tryIndicatorHref` returns a path; verify a test finds no `rubric` link on collapsed rows and exactly one in an expanded row, and none when no definition exists.

## 4. Anchor-driven expansion

- [x] 4.1 Lift category and row open state into the report view (or a context) and add a hash handler that parses `#row-<ID>`, derives the category from the registry, opens both, and scrolls after commit; verify tests for load-with-hash and unknown-fragment (nothing opens, no error).
- [x] 4.2 Make lever and band-path step links call the expand handler directly so re-clicking the current hash still works; verify a test clicking a lever with a collapsed category opens its category and row, including a second click on the same hash.

## 5. Integration

- [x] 5.1 Run typecheck, lint and the site test suite, then load a sample detail page in the browser and confirm collapsed defaults, single column, lever and step navigation, and the rubric link in expanded detail; run `openspec validate collapse-report-sections`.

## 6. Layout

- [x] 6.1 Place the identity card at the top of the second column above the levers on wide screens, keeping it first in document order; verify the existing identity-card tests pass.

## Workflow follow-up

- Archive the change after review.
