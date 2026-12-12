# Spec Delta

## ADDED Requirements

### Requirement: PQC readiness in the sealed report
The sealed report SHALL carry an optional `pqc` block defined by the `pqc-readiness` capability. It SHALL be typed once in the shared contract, be derived once at seal time, and live inside `report` as an optional member, not as a fifth envelope part. The contract SHALL define the verdict vocabulary, the verdict ranks and the profile vocabulary, so no consumer re-derives them.

#### Scenario: Block rides inside the report
- **WHEN** an envelope carrying a PQC block is inspected
- **THEN** the envelope still consists of `meta`, `report`, `trace` and `score_fingerprint`, and the block is reachable only under `report.pqc`

#### Scenario: One derivation serves every surface
- **WHEN** stdout, `report.md`, `report.html`, the Action summary and the site report view show a PQC verdict for the same run
- **THEN** all of them read the sealed block rather than recomputing it from rows or facts

### Requirement: PQC block is derived and excluded from the fingerprint
The PQC block and the selected profile SHALL NOT contribute any hashed input to `score_fingerprint`, because the block is derived from facts that are already fingerprinted. The block SHALL NOT alter `meta`, the headline, the coverage counts, the gates, or any sealed row.

#### Scenario: Profiles share a fingerprint
- **WHEN** the same target is sealed under `nist` and under `cnsa2` with the same release and flags
- **THEN** both envelopes carry the same `score_fingerprint`

### Requirement: Envelopes without a PQC block degrade gracefully
A reader SHALL treat an absent `pqc` block as "not assessed". It SHALL render the report without a PQC section, and SHALL NOT synthesize a verdict or score from rows.

#### Scenario: Envelope sealed before this change
- **WHEN** a consumer reads an envelope written before the PQC block existed
- **THEN** it renders the report normally with no PQC section and no fabricated verdict
