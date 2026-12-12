# Spec Delta

## ADDED Requirements

### Requirement: SARIF output in the CLI and Action
The CLI SHALL accept `--sarif <path>` in local-path and `--repo` modes. It SHALL write the SARIF log after seal, in every sealed outcome including threshold, ratchet and PQC verdict trips, and SHALL NOT change the exit code. The Action SHALL expose a `sarif` input and a `sarif-path` output. It SHALL NOT upload the log or request `security-events: write`.

#### Scenario: CLI writes a SARIF log
- **WHEN** the CLI runs with `--out ./out --sarif ./out/leapscore.sarif`
- **THEN** `./out/leapscore.sarif` is written beside the three reports

#### Scenario: Action leaves upload to the workflow
- **WHEN** a workflow sets the Action's `sarif` input
- **THEN** the Action writes the file and sets `sarif-path`, and uploading it requires a separate step that the workflow grants `security-events: write`
