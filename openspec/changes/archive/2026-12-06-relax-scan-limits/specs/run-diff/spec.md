# Spec Delta

## ADDED Requirements

### Requirement: Limits difference is classified, not refused

The comparability verdict SHALL take the two runs' limits profiles as an input. A difference in limits profiles SHALL NOT make the runs incomparable. It SHALL yield at least `comparable-with-coverage-change`, and the verdict SHALL name the limits difference as the differing input. A run with no recorded limits SHALL be treated as `bounded`.

#### Scenario: Limits difference is named, not refused

- **WHEN** a `bounded` baseline is compared with a `relaxed` run of the same subject, era, rubric and requested set
- **THEN** the verdict is `comparable-with-coverage-change`, the limits difference is named, and rows are still compared

#### Scenario: Baseline without a recorded profile is bounded

- **WHEN** a baseline envelope records no limits profile
- **THEN** it is treated as `bounded` rather than as a missing comparability input

### Requirement: Truncation-dependent rows across limits profiles

When the two runs' limits profiles differ, a row truncated by a coverage limit in either run SHALL be classified `coverage-change`, taking precedence over `scored-change`, even when its score moved. A row truncated by a coverage limit in neither run SHALL be classified as if the profiles matched.

#### Scenario: Truncated lower bound under a different budget is a coverage change

- **WHEN** SEC-12 was graded from a truncated read under `bounded`, and the `relaxed` run reads further, finds more weak algorithms and grades lower
- **THEN** the difference is classified `coverage-change`, excluded from code attribution, and does not trip a ratchet

#### Scenario: Untruncated row compares across profiles

- **WHEN** ARCH-01 was not truncated in either a `bounded` baseline or a `relaxed` run, and its score dropped
- **THEN** the difference is classified `scored-change` and counts as code-attributable
