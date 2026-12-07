# Spec Delta

## ADDED Requirements

### Requirement: Public-repository samples carry attribution
A sample sealed from a public repository SHALL name that repository and its scanned commit, and SHALL link to the repository, on the gallery row and on the report page. It SHALL be sealed by the engine and rubric versions current at the commit that adds it.

#### Scenario: Public repository sample renders its source
- **WHEN** a committed sample was sealed from a scan of `juice-shop/juice-shop`
- **THEN** its gallery row and report page name `juice-shop/juice-shop`, show the scanned commit, and link to the repository

#### Scenario: Sample sealed by the current engine
- **WHEN** a public-repository sample is added
- **THEN** the engine and rubric versions in its provenance equal those of the scanner at that commit

### Requirement: The gallery describes its sample sources accurately
The gallery and its page metadata SHALL describe the committed samples by their actual sources. They SHALL NOT state that every sample is a synthetic fixture when any sample was sealed from a public repository.

#### Scenario: Mixed fixture and public samples
- **WHEN** the committed set contains one synthetic fixture and several public-repository samples
- **THEN** the gallery copy says samples come from synthetic fixtures and public repositories, and every sample is still labelled illustrative

### Requirement: The sample set demonstrates the cryptographic-posture indicators
Across the committed samples, SEC-12 SHALL appear at each grade from 0 to 3, and SEC-11 SHALL appear at grade 0, grade 3, and at least one of grades 1 or 2. Every such row SHALL be graded (not `unknown`), and the sample set SHALL NOT contain SEC-13 at a single grade only.

#### Scenario: Grade spread is checked at build
- **WHEN** the sample manifest is generated from the committed set
- **THEN** a test fails if any required SEC-11 or SEC-12 grade is missing or if every SEC-13 row has the same grade
