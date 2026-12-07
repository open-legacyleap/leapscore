# Spec Delta

## MODIFIED Requirements

### Requirement: Full-table consolidation uses registry

The system SHALL build `full_table` (105 rows) and `deep_dive_scope` by iterating the registry's 105 IDs, marking requested-but-undone rows `unknown` with `unknown_measure_path` and FE rows `not_applicable` where the repo has no client. All placeholder rows SHALL carry the registry's `name` and `effort` (`⚡/🔶/🔷`). For `measured` and `estimated` rows where the encyclopedia defines a remediation playbook, the system SHALL also carry the registry's `remediation` (`quick_win`, `structural`, `gold_standard`, `effort`) on `IndicatorRow.remediation`; `unknown` and `not_applicable` rows SHALL NOT carry `remediation` (they carry `unknown_measure_path` instead). The registry source for `remediation` is `docs/rubric/indicators/` parsed by `tooling/scripts/compile-rubric.ts` into `apps/scanner/src/scan/scoring/rubric.json` and `apps/site/lib/generated/rubric.ts`; no detector or scorer SHALL hand-author remediation text.

Categories in the scorecard grid SHALL be derived only from indicator rows that were requested or have a measured/estimated/unknown status. A category with zero `indicator_rows` SHALL be omitted from `report.categories` and SHALL NOT contribute `category_score` or `weighted_contribution` to the headline; the headline is the sum over non-empty categories. This is the excluding-not-zero semantics for empty categories. `coverage` (`34/105`) is unchanged.

#### Scenario: Measured row carries rubric-derived remediation
- **WHEN** the scanner seal or the committed sample envelope builds a `measured` row for `ARCH-01` (Cognitive Complexity)
- **THEN** `row.remediation.quick_win` equals the encyclopedia `Remediation playbook: Quick win:` clause (e.g. contains `carve the top 5 offenders`), `row.remediation.structural` contains the `Structural fix:` clause, `row.remediation.gold_standard` contains the `Gold standard` clause, and `row.remediation.effort` equals the entry's `Verify effort` tag; `RowDetail` renders the three sections under a `Remediation` heading.

#### Scenario: Estimated row also carries remediation
- **WHEN** a row is `estimated` (score clamped 1–2, confidence low/medium) and its encyclopedia has a playbook
- **THEN** `row.remediation` is still present and rendered with an `estimated` badge indicating the underlying finding is heuristic, not a measured fact.

#### Scenario: Unknown row does not carry remediation
- **WHEN** a `full_table` placeholder is `unknown` (e.g. `PERF-03`)
- **THEN** the row has `unknown_measure_path` and no `remediation`; the deep-dive scope entry explains what it takes to make it measured.

#### Scenario: Live full-table placeholders carry correct metadata
- **WHEN** the scanner's full-table builder constructs the unknown placeholders for a partial-indicator scan
- **THEN** each placeholder has `name` and `effort` from the registry, and `unknown_measure_path` per the encyclopedia/delta spec, not hardcoded `⚡ ≤30 min`.

#### Scenario: API not in scorecard when no API rows requested
- **WHEN** scan requests only the 34 implemented ids (no `API-*`) and `full_table` still has 105 rows
- **THEN** `report.categories` contains 7-8 entries (no `API`), `API`'s 10% weight contributes `0` (not `0% *10%` tiered Critical), and `CoverageStrip` still shows `34/105`
