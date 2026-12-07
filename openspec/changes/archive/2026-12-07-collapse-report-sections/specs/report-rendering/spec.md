## ADDED Requirements

### Requirement: Restore levers and next-band path collapse by default

On site report views, the `Top restore-levers` panel and the `Path to the next band` block SHALL render collapsed, each showing a visible summary line and a control to expand. Expanding the path block SHALL reveal all of its cost-class subsections together. Their content, ordering and links SHALL be unchanged once expanded.

#### Scenario: Default render is collapsed

- **WHEN** a sealed report with levers and a next-band path is viewed
- **THEN** both panels show only their summary line and the lever rows and cost-class steps are not visible

#### Scenario: Expand reveals unchanged content

- **WHEN** the user expands `Path to the next band`
- **THEN** every cost class with its steps, arrival state and unreached-row disclosure is visible, identical to the previous always-open rendering

#### Scenario: Absent path still renders nothing

- **WHEN** the report has no next-band path
- **THEN** no path block or summary line renders

### Requirement: Category scorecard is a single column of collapsible categories

The `Category scorecard` SHALL render categories in a single column. Each category card SHALL show its header (id, name, score, tier, row count) at all times and its indicator rows only when expanded. All categories SHALL start collapsed, and the user SHALL be able to expand and collapse each category independently, with any number open at once.

#### Scenario: All categories collapsed initially

- **WHEN** a report with several non-empty categories is viewed
- **THEN** the scorecard is one column of category headers with no indicator rows visible

#### Scenario: Independent expansion

- **WHEN** the user expands category `SEC` and then category `DATA`
- **THEN** both stay expanded until the user collapses them

#### Scenario: Empty categories remain hidden

- **WHEN** a category has no indicator rows
- **THEN** it does not appear in the scorecard, as before

### Requirement: Rubric link appears in expanded row detail only

An indicator row's collapsed line SHALL NOT carry a `rubric` link. When a row is expanded, its detail SHALL offer one link to that indicator's rubric definition, when such a definition exists, using a label that states its destination.

#### Scenario: Collapsed rows are link-free

- **WHEN** a category is expanded and its rows are collapsed
- **THEN** no row shows a `rubric` link

#### Scenario: Expanded row offers the definition link

- **WHEN** the user expands a row whose indicator has a rubric definition
- **THEN** the detail contains exactly one link to that definition

### Requirement: Row anchors expand collapsed targets

Navigating to `#row-<ID>`, by clicking a restore lever, a next-band step, or loading the URL with that fragment, SHALL expand the category containing that row and the row itself, then bring the row into view.

#### Scenario: Lever click opens its row

- **WHEN** the user clicks a restore lever for `SEC-05` while its category is collapsed
- **THEN** the `SEC` category and the `SEC-05` row expand and the row is scrolled into view

#### Scenario: Deep link on load

- **WHEN** a report URL ending in `#row-DATA-02` is opened
- **THEN** the `DATA` category and `DATA-02` row are expanded on first render and in view

#### Scenario: Unknown fragment is ignored

- **WHEN** the fragment names no rendered row
- **THEN** nothing expands and no error is shown

## MODIFIED Requirements

### Requirement: Report sections are ordered subject, verdict, evidence

Every rendered sealed report SHALL order its content in four bands, top to bottom: **subject** (the identity card), **verdict** (headline, coverage, blockers, next-band path), **evidence** (gates, category scorecard, full table, deep-dive scope), and **provenance** (schema, rubric, engine identity, run id, duration, budget, scan time, plus raw-artifact affordances).

The identity card SHALL come first in document order. On wide viewports it MAY be placed above the restore-levers in the verdict band's second column, beside the headline gauge, so that column is used while its panels are collapsed; on narrow viewports it SHALL stack above the headline.

No provenance value SHALL be rendered above the verdict band. Provenance SHALL remain reachable without leaving the report.

#### Scenario: Subject precedes verdict

- **WHEN** a sealed report renders
- **THEN** the identity card is the first content band in document order and the headline score follows it; on narrow viewports it appears above the headline

#### Scenario: Wide viewport uses the second column

- **WHEN** a sealed report with an identity block renders on a wide viewport
- **THEN** the identity card sits at the top of the second column above the restore-levers, beside the headline gauge

#### Scenario: Instrument metadata is not chrome

- **WHEN** a sealed report renders
- **THEN** no schema, rubric, engine, duration, budget, or run-identifier value appears above the headline, and the repo title appears once

#### Scenario: Provenance stays available

- **WHEN** a reader needs the producing instrument's identity
- **THEN** the provenance band is reachable below the evidence band, or in the raw JSON, without a second request

