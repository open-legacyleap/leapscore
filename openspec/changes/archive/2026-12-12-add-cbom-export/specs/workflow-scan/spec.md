# Spec Delta

## ADDED Requirements

### Requirement: CBOM output in the CLI and Action
The CLI SHALL accept `--cbom <path>` in local-path and `--repo` modes. It SHALL write the CycloneDX CBOM at `<path>` after seal, without changing the exit code the scan and gates determine. The Action SHALL expose a `cbom` input and a `cbom-path` output. The CBOM SHALL be written even when a threshold or PQC verdict gate trips.

#### Scenario: CLI writes a CBOM
- **WHEN** the CLI runs with `--out ./out --cbom ./out/cbom.cdx.json`
- **THEN** `./out/cbom.cdx.json` is written beside the three reports

#### Scenario: Gate trip keeps the CBOM
- **WHEN** a run with `--cbom` trips `--fail-under`
- **THEN** the process exits `3` and the CBOM file is still written
