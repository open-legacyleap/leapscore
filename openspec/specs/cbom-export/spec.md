# cbom-export Specification

## Purpose

Produces a machine-readable cryptographic bill of materials (CycloneDX CBOM) from a scan's crypto findings, so the inventory that post-quantum migration starts from can be consumed by other tools, auditors, and later scans.

## Requirements

### Requirement: CycloneDX 1.6 JSON output
When requested, the system SHALL write a CBOM as CycloneDX 1.6 JSON that validates against the vendored CycloneDX 1.6 schema with no network access. Cryptographic findings SHALL be `cryptographic-asset` components, and crypto libraries SHALL be `library` components.

#### Scenario: Valid document
- **WHEN** a scan with crypto findings writes a CBOM
- **THEN** the file validates offline against the vendored CycloneDX 1.6 schema

### Requirement: Algorithm assets with occurrences
Each distinct algorithm, with its parameter set or curve and use, SHALL be one algorithm asset. It SHALL carry the primitive, the parameter set when known, and NIST quantum security level when the standard defines one. It SHALL list every counted and discounted occurrence as a file path and line, with path class as a property.

#### Scenario: RSA signatures across many files
- **WHEN** RSA signing appears at 40 call sites
- **THEN** the CBOM has one RSA signature asset listing all 40 occurrences with file, line and path class

#### Scenario: ML-KEM parameter set
- **WHEN** source uses ML-KEM-768
- **THEN** its asset records parameter set `768` and NIST quantum security level 3

#### Scenario: Unknown parameter set
- **WHEN** an ML-KEM use has no visible parameter set
- **THEN** its asset omits the parameter set and the quantum security level rather than guessing

### Requirement: Certificate and key material carry no secrets
Certificate and key-material assets SHALL carry only the public-key algorithm, key size or curve, and the file. The CBOM SHALL NOT contain key bytes, certificate bodies, subject or issuer names, or secrets.

#### Scenario: Committed private key
- **WHEN** a PEM private key is committed in the tree
- **THEN** the CBOM lists a key-material asset with algorithm and file only, and no byte of the key appears in the document

### Requirement: Protocol assets from configuration
TLS and SSH configuration findings SHALL be protocol assets that reference the key-exchange groups and host-key algorithms they configure, including hybrid groups. Each SHALL carry the file and line where it is configured.

#### Scenario: Hybrid TLS group
- **WHEN** an nginx configuration lists `X25519MLKEM768:X25519`
- **THEN** a TLS protocol asset references the `X25519MLKEM768` and `X25519` algorithm assets and the configuring file

### Requirement: Library components with PQC path
Every crypto library the cryptographic-posture scan recognized SHALL be a `library` component with its package URL, its locked version (or no version when unresolved), and its PQC path as a property.

#### Scenario: Library needing an upgrade
- **WHEN** `bcprov-jdk18on` 1.76 is locked and the snapshot's PQC minimum is 1.79
- **THEN** its component records version `1.76` and PQC path `upgrade-required`

### Requirement: Coverage is disclosed, never implied
The CBOM metadata SHALL state:
- the producing tool and version, and the rule-pack version;
- ecosystems covered and uncovered;
- what was not examined (runtime TLS negotiation, CDN- or HSM-terminated crypto, compiled binaries);
- whether a read budget left files unread.

An empty inventory SHALL NOT be presented as "no cryptography".

#### Scenario: Truncated walk
- **WHEN** the crypto walk hit its byte cap
- **THEN** the CBOM metadata states the inventory is a lower bound and names the cap

#### Scenario: No findings
- **WHEN** a scan finds no crypto in source
- **THEN** the CBOM contains no cryptographic assets and its metadata lists what was not examined

### Requirement: Deterministic CBOM
The same fact records SHALL produce a byte-identical CBOM. `serialNumber` SHALL be a UUIDv5 derived from the score fingerprint. The metadata timestamp SHALL be the scan time. Components and occurrences SHALL be sorted canonically, and bom-refs SHALL be stable names, not random identifiers.

#### Scenario: Same scan content
- **WHEN** the same target content is scanned twice with the same release and flags
- **THEN** both CBOMs are byte-identical

### Requirement: CBOM is not a scored input
Writing a CBOM SHALL NOT change any sealed value or the fingerprint. A CBOM produced by LeapScore SHALL NOT satisfy SEC-13's `cbom_present` test for the scan that produced it.

#### Scenario: CBOM in the output directory
- **WHEN** a CBOM is written into the scan's output directory
- **THEN** the sealed SEC-13 facts for that run are unchanged
