# Spec Delta

## ADDED Requirements

### Requirement: PQC section in the verdict band
Every report surface with a sealed PQC block (`report.md`, `report.html`, the site report view) SHALL render a PQC section in the verdict band, directly after the headline and before the top risks. It SHALL show:
- the score out of 100, or no number when the score is null;
- the verdict word;
- the profile and its source.

When `capped` is true, it SHALL also show the cap statement with the uncapped score.

#### Scenario: Scored section
- **WHEN** a report seals with PQC score 26, verdict `migration-owed`, profile `nist`, and the cap binding at an uncapped 33
- **THEN** each surface renders the score 26, the verdict, `NIST IR 8547 (2026-10)`, and a cap statement naming 33

#### Scenario: Unscored section
- **WHEN** the verdict is `no-crypto-in-source`
- **THEN** each surface renders the verdict and the not-examined list, with no number

#### Scenario: Section order
- **WHEN** a sealed report with a PQC block renders
- **THEN** the PQC section follows the headline and precedes the top risks

### Requirement: PQC inventory and effort render in plain language
The PQC section SHALL render the algorithm inventory as a table: algorithm, status under the profile, and counts by key exchange, signature and unclassified. It SHALL render the effort disclosure as plain-language lines, and list what was not examined. On the site the inventory and effort SHALL be collapsible, while the score and verdict stay visible.

#### Scenario: Inventory table in Markdown
- **WHEN** `report.md` renders a PQC block with RSA and ECDH findings under `nist`
- **THEN** it contains one table row per algorithm with its IR 8547 status and per-use counts

### Requirement: One-line PQC summary
Stdout and the Action job summary SHALL each carry one PQC line: the verdict, the score (or `unscored`), and the profile. The line SHALL come from the sealed block.

#### Scenario: Stdout line
- **WHEN** a CLI scan seals with verdict `not-started`, score 17, under `nist`
- **THEN** stdout carries the line `PQC: not-started (17/100, NIST)` after the sealed-run line

## MODIFIED Requirements

### Requirement: Band-specific next step

The system SHALL render a result-specific next step, never a generic banner: High or Critical directs to booking a $0 Assessment; Moderate names the concentrated areas; Low advises keeping the scan in CI without a peer benchmark; a suppressed headline states the coverage limit, that this is not a clean bill of health, and invites a conversation about making it measurable. The sentence SHALL print once on the sealed-run CLI stdout line, with the tracked assessment URL (the `release-funnel` grammar: `band` only for a scored report, `verdict` and no `band` for a suppressed one) as its final token.

#### Scenario: Critical band CTA

- **WHEN** a report seals at score 20 (Critical)
- **THEN** HTML, Markdown, and stdout all carry the High/Critical booking line with the tracked assessment URL

#### Scenario: Low band CTA stays soft

- **WHEN** a report seals at score 85 (Low)
- **THEN** all three surfaces carry the keep-in-CI line, do not claim a peer benchmark, and keep the assessment link present but de-emphasized

#### Scenario: Suppressed report gets its own next step

- **WHEN** a report seals with the `insufficient-signal` verdict
- **THEN** HTML, Markdown, and stdout carry the coverage-limit sentence, and the tracked URL carries `verdict=insufficient-signal` with no `band`

#### Scenario: Stdout sentence and URL land once

- **WHEN** any sealed run completes
- **THEN** the sealed-run stdout line's status fields keep their order, the verdict-specific sentence appears once after them, and the tracked URL is the final token appearing exactly once

#### Scenario: Path clause precedes the next-step sentence

- **WHEN** a sealed run's report carries a next-band path
- **THEN** the stdout line reads status fields, then the compact path clause, then the verdict-specific sentence, then the tracked URL as the final token
