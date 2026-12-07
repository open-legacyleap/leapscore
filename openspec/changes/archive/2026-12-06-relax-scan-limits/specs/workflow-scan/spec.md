# Spec Delta

## ADDED Requirements

### Requirement: Limits selection in the CLI and Action

The CLI SHALL accept `[--limits <relaxed|bounded>] [--limit <name>=<value>]...` and resolve them per the `scan-limits` capability in both local-path and `--repo` modes. The Action SHALL expose one limits input that is passed through to the CLI unchanged, so a workflow can enforce `bounded` or set overrides without editing the scan command.

#### Scenario: CLI flags select the profile
- **WHEN** the CLI runs as `leapscore scan ./app --out ./out --limits bounded --limit read-budget=64MB`
- **THEN** the scan runs under `bounded` with a 64 MB detector read budget and the envelope records both

#### Scenario: Action passes the limits profile through
- **WHEN** a workflow uses the Action with its limits input set to `bounded`
- **THEN** the CLI scan runs under `bounded` and the sealed envelope records it
