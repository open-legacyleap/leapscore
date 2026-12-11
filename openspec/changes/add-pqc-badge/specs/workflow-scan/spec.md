# Spec Delta

## ADDED Requirements

### Requirement: PQC badge output in the CLI and Action
The CLI SHALL accept `--pqc-badge <path>`, which writes the PQC badge SVG at `<path>` and its embed snippet beside it as `<name>.snippet.md`. The Action SHALL expose a `pqc_badge` input and a `pqc-badge-path` output. A PQC badge refusal (no PQC block, sample envelope) SHALL be reported on stderr and SHALL NOT change the exit code.

#### Scenario: CLI writes the PQC badge
- **WHEN** the CLI runs with `--out ./out --pqc-badge ./out/pqc-badge.svg`
- **THEN** `./out/pqc-badge.svg` and `./out/pqc-badge.snippet.md` are written beside the reports

#### Scenario: Refusal does not fail the run
- **WHEN** a PQC badge is requested but cannot be produced
- **THEN** stderr names the reason and the exit code is the one the scan and gates determine
