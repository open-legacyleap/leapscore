# sarif-export Specification

## Purpose

Delivers a sealed scan's located findings as a SARIF 2.1.0 log, so developers see them in code-scanning tools they already use, without LeapScore-specific integrations and without overstating what the scan measured.

## Requirements

### Requirement: SARIF 2.1.0 log of a sealed scan
When requested, the system SHALL write one SARIF 2.1.0 log with one run, after seal. The log SHALL validate against the vendored SARIF 2.1.0 schema offline. The run SHALL name the tool `leapscore-scan` with the installed version, and SHALL carry the score fingerprint and the runId as run properties.

#### Scenario: Valid log
- **WHEN** a scan writes a SARIF log
- **THEN** it validates offline against the vendored SARIF 2.1.0 schema and names `leapscore-scan` with the installed version

### Requirement: One rule per graded indicator
The run SHALL define a rule for every indicator that has at least one result. Each rule SHALL carry the indicator ID as its id, the canonical indicator name, the remediation quick win and structural fix as help text, and a help URI to the indicator's rubric page on the site.

#### Scenario: Rule for SEC-11
- **WHEN** SEC-11 produces results
- **THEN** the run has a rule `SEC-11` named "Quantum-Vulnerable Asymmetric Cryptography" whose help URI ends in `/rubric/` + its category + `/SEC-11`

### Requirement: Results from located occurrences
A row scoring 0–2 SHALL produce one result per located occurrence, each with a file-relative URI and a start line when known. SEC-11 and SEC-12 SHALL use every counted and discounted finding from their fact records. Other rows SHALL use their sealed evidence pointers. A row scoring 3 SHALL produce no result.

#### Scenario: Every RSA call site
- **WHEN** SEC-11 scores 0 with 40 classical-only findings
- **THEN** the log has 40 SEC-11 results, one per file and line

#### Scenario: Clean row
- **WHEN** a row scores 3
- **THEN** no result is emitted for it

### Requirement: Levels follow grade, status and path class
The result level SHALL be `error` for a row scoring 0, `warning` for 1, and `note` for 2. An `estimated` row SHALL be capped at `warning`. A finding on a test, fixture, example or vendored path SHALL be `note`. Each result SHALL carry the row status, grade and path class as properties.

#### Scenario: Estimated row at grade 0
- **WHEN** SEC-12 (estimated) scores 0 and a finding is on a core path
- **THEN** that result's level is `warning`, with properties naming status `estimated` and grade 0

#### Scenario: Vendored finding
- **WHEN** a SEC-11 finding is under a vendored path
- **THEN** its result level is `note`

### Requirement: Stable fingerprints
Each result SHALL carry a `partialFingerprints` entry derived from the rule id, file path, finding kind and algorithm or pointer detail. It SHALL exclude line numbers, so a result keeps its identity when unrelated lines move.

#### Scenario: Line drift
- **WHEN** a finding moves from line 22 to line 30 between two scans with no other change
- **THEN** its partial fingerprint is identical in both logs

### Requirement: Honest omissions
The log SHALL NOT invent a location. Rows scoring 0–2 with no file location SHALL be listed in the run properties with their grade and reason, not emitted as results. `unknown`, `not_applicable` and `not_implemented` rows SHALL produce no result. The run properties SHALL state the coverage counts.

#### Scenario: Repository-level row
- **WHEN** a row such as release cadence scores 1 with no file pointer
- **THEN** it appears in the run's unlocated-rows property and not as a result

#### Scenario: Unknown row
- **WHEN** a row is `unknown`
- **THEN** no result is emitted and the coverage property counts it as unknown

### Requirement: Deterministic SARIF output
The same sealed report and fact records SHALL produce a byte-identical log. Rules, results and properties SHALL be sorted canonically. The log SHALL contain no generation time, host or duration.

#### Scenario: Same scan content
- **WHEN** the same target content is scanned twice with the same release and flags
- **THEN** both SARIF logs are byte-identical
