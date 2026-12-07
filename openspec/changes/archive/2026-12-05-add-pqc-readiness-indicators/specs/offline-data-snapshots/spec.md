# Spec Delta

## ADDED Requirements

### Requirement: Vendored crypto-library PQC-support data
The release SHALL ship a versioned dataset listing, per ecosystem, crypto libraries and the minimum version offering ML-KEM, ML-DSA, or hybrid key exchange, each entry citing its upstream release record. The dataset SHALL be rebuilt by the documented snapshot refresh procedure, usable offline, and fingerprinted like other snapshots.

#### Scenario: PQC support resolved offline
- **WHEN** a target locks a crypto library version the dataset records as PQC-capable
- **THEN** SEC-13 records that library as PQC-ready from the dataset with no socket opened

#### Scenario: Refreshing the PQC dataset changes the fingerprint
- **WHEN** only the PQC-support dataset changes between two scans of the same target and release
- **THEN** the score fingerprint differs and the dataset version is recorded in the report provenance

#### Scenario: Library missing from the dataset
- **WHEN** a crypto library in use has no entry in the PQC-support dataset
- **THEN** its PQC path is reported as unknown with a refresh hint, never as ready
