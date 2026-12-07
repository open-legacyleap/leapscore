# Spec Delta

## MODIFIED Requirements

### Requirement: README states coverage and non-benchmark status

The repository README SHALL state, on its first screen, that the rubric contains 105 indicators, that up to 34 have a detector today with 28 on a local scan, and that the rest are disclosed as not implemented. It SHALL state that the score is not a peer benchmark. The coverage statement SHALL pair any detector count with the release version and date.

#### Scenario: Coverage is above the fold

- **WHEN** a visitor reads the README from its start
- **THEN** the coverage statement appears before secondary reference material, alongside the privacy and primary-command sections

#### Scenario: No full-coverage claim

- **WHEN** the README describes the rubric
- **THEN** it does not claim that all 105 indicators are scored or measured

#### Scenario: Not a benchmark

- **WHEN** the README describes the score
- **THEN** it states that the score is not a peer benchmark
