# Spec Delta

## MODIFIED Requirements

### Requirement: The rubric surface discloses coverage honestly

The rubric surface SHALL state, in the vocabulary the report uses, how many indicators are `measured`, `estimated`, `unknown`, and `not implemented`, and SHALL give the current detector count with its version and 105-row denominator. It SHALL NOT present an indicator as graded when the release has no detector for it.

#### Scenario: Coverage strip

- **WHEN** the rubric index or a category page renders
- **THEN** the four status groups are stated with counts, and the detector sentence carries a version, a date, and the denominator

#### Scenario: An indicator without a detector says so

- **WHEN** an indicator has no detector in the current release
- **THEN** its document and its row identify that state rather than showing a score, a verdict, or a measurement claim
