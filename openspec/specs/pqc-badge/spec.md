# pqc-badge Specification

## Purpose

Lets a sealed PQC readiness result leave the report as a small, dated, separately labelled badge, so a repository can cite its post-quantum verdict without blending it into the legacy headline badge.

## Requirements

### Requirement: PQC badge is a derived view of the sealed PQC block
The PQC badge SHALL be derived only from `report.pqc`, `report.status`, `report.snapshot.scanned_at`, and the sample marker of an already-sealed envelope. It SHALL NOT compute or reinterpret any graded quantity, and generating it SHALL NOT change the envelope or its `score_fingerprint`.

#### Scenario: Badge agrees with the report
- **WHEN** an envelope seals with PQC verdict `in-transition`, score 67, profile `nist`
- **THEN** the PQC badge reads `in-transition 67` and `NIST`

#### Scenario: Envelope untouched
- **WHEN** the same envelope is rendered with and without a PQC badge
- **THEN** the sealed report and `score_fingerprint` are identical

### Requirement: Fixed label and four facts
The badge SHALL carry the constant label `PQC readiness` and a value with exactly these facts, in order: verdict, score (when not null), profile, and scan month (`YYYY-MM`, UTC). It SHALL carry no other number. The verdict SHALL be rendered as words, never as color alone.

#### Scenario: Scored value
- **WHEN** the PQC block has verdict `not-started`, score 17, profile `nist`, and the scan ran at 2026-12-03T10:00:00Z
- **THEN** the value reads `not-started 17 · NIST · 2026-12`

### Requirement: Unscored, incomplete and absent states
An unranked verdict SHALL render without a number, with the verdict in words (`no crypto in source`, `insufficient data`). An incomplete scan SHALL append the `incomplete` marker. When the envelope is a sample, or carries no `report.pqc`, no badge SHALL be written and the caller SHALL get an explicit refusal naming the reason.

#### Scenario: No crypto in source
- **WHEN** the PQC verdict is `no-crypto-in-source` under `nist` in 2026-12
- **THEN** the value reads `no crypto in source · NIST · 2026-12` and contains no number

#### Scenario: Envelope sealed before PQC existed
- **WHEN** PQC badge generation is asked for an envelope with no `report.pqc`
- **THEN** no file is written and the refusal names the missing PQC block

#### Scenario: Sample envelope
- **WHEN** PQC badge generation is asked for an envelope whose `sample` marker is true
- **THEN** no file is written and the refusal names `sample`

### Requirement: Verdict tint from the existing band palette
The claim segment SHALL be tinted from the contract band palette, mapping `quantum-safe` → Low, `in-transition` → Moderate, `migration-owed` → High, and `not-started` → Critical. Unranked verdicts SHALL be untinted. The qualifier segment SHALL be visually subordinate and untinted.

#### Scenario: Not-started tint
- **WHEN** the verdict is `not-started`
- **THEN** the claim segment carries the Critical band color and the qualifier carries no tint

### Requirement: Accessible sentence and embed snippet
The badge SHALL carry a full sentence naming the verdict, score, profile with its source, and month in its accessible name. An embed snippet in Markdown and HTML SHALL be written beside the SVG with that sentence as alternative text. It SHALL follow the score badge's permalink rule and carry no assessment campaign parameters.

#### Scenario: Alt text is a sentence
- **WHEN** a PQC embed snippet is written for verdict `in-transition`, score 67, `nist`, 2026-12
- **THEN** its alternative text names post-quantum readiness, in-transition, 67 of 100, NIST IR 8547, and December 2026

### Requirement: Deterministic, self-contained output
The same sealed envelope SHALL produce a byte-identical PQC badge on any machine. It SHALL reference no external font, image, script or stylesheet, and SHALL embed no generation time or host.

#### Scenario: Same envelope, identical bytes
- **WHEN** the same envelope's PQC badge is rendered twice on different machines
- **THEN** both SVGs are byte-identical
