# Spec Delta

## ADDED Requirements

### Requirement: Limits profile on the envelope

The envelope `meta` SHALL record the effective limits profile and its per-limit overrides as a comparability input whenever they differ from plain `bounded`. An envelope with no recorded limits SHALL be read as `bounded` with no overrides, which is what every run before this field existed used.

#### Scenario: Relaxed run records its limits

- **WHEN** a scan seals under `relaxed` with `--limit read-budget=64MB`
- **THEN** `meta` records the profile `relaxed` and the `read-budget` override, and a differ reads them without opening the report body

#### Scenario: Bounded run omits the field

- **WHEN** a scan seals under plain `bounded`
- **THEN** `meta` carries no limits field, and a differ reads the run as `bounded`

#### Scenario: Historical envelope reads as bounded

- **WHEN** a differ reads an envelope written before limits profiles existed
- **THEN** it reads the profile as `bounded` with no overrides rather than as a missing comparability input
