## MODIFIED Requirements

### Requirement: Out directory with three reports
The system SHALL treat `--out <dir>` as a directory and write `report.json`, a self-contained `report.html` and a pasteable `report.md` on every sealed run, and print one sealed-run stdout line ending in the band-specific next-step sentence and the tracked assessment URL, once. Further stdout lines (delta, PQC summary) SHALL follow it and never carry the URL.

#### Scenario: All three files land together
- **WHEN** a local scan seals with score 62 band Moderate
- **THEN** `./out/report.json`, `./out/report.html`, and `./out/report.md` all exist, share the same score and `runId`, and the first stdout line (the sealed-run line) has status fields that contain `62/Moderate` plus the next-step sentence and the assessment link exactly once, followed by the PQC summary line

#### Scenario: Path clause appears on the local stdout line
- **WHEN** a local scan seals with a next-band path present
- **THEN** the stdout line carries the compact path clause between the status fields and the next-step sentence, and the tracked URL remains the final token appearing exactly once

#### Scenario: Band gate appends threshold state
- **WHEN** a local scan runs with a band threshold gate set
- **THEN** the stdout line's status fields append the band gate's pass-or-trip state alongside the existing gate fields, and the report files are written regardless of the outcome

#### Scenario: Status fields keep their order
- **WHEN** a local scan seals
- **THEN** the sealed-run line reads score, band, gates and coverage, with threshold state appended when a numeric or band gate is set, then the compact next-band path clause when a path is sealed, then the next-step sentence and the URL as its final token
