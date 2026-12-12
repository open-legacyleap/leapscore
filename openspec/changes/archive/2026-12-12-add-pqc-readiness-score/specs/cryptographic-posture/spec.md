# Spec Delta

## ADDED Requirements

### Requirement: PQC findings record standardization status
Every SEC-11 PQC adoption finding SHALL record the algorithm token as matched and a standardization class: `fips` (FIPS 203, 204 or 205, SP 800-208, or a hybrid with an ML-KEM input) or `non-standard` (pre-FIPS Kyber or Dilithium drafts, X-Wing, sntrup761, FN-DSA, HQC, or an unidentified PQC library). Normalizing a draft name to its standard successor SHALL NOT erase the class.

#### Scenario: Draft Kyber group
- **WHEN** a configuration lists `X25519Kyber768Draft00`
- **THEN** the SEC-11 adoption finding records the matched token `X25519Kyber768Draft00` and class `non-standard`

#### Scenario: Standard hybrid group
- **WHEN** a configuration lists `X25519MLKEM768`
- **THEN** the finding records class `fips`

#### Scenario: Dilithium import
- **WHEN** source imports a `dilithium3` implementation
- **THEN** the finding records class `non-standard`

### Requirement: PQC findings record a visible parameter set
A SEC-11 PQC finding SHALL record its parameter set (for example `ML-KEM-768`, `ML-DSA-87`) when the matched token, the certificate OID, or the same line names it, and `null` otherwise. The detector SHALL NOT guess a parameter set from a default.

#### Scenario: Parameter set named in the call
- **WHEN** Go source calls `mlkem.GenerateKey1024`
- **THEN** the finding records parameter set `ML-KEM-1024`

#### Scenario: Parameter set not named
- **WHEN** source references a generic ML-KEM API with no parameter set on the line
- **THEN** the finding records parameter set `null`

### Requirement: Classical findings record their use where the rule determines it
A SEC-11 classical-only finding SHALL record its use as `kex`, `sig` or `unclassified`. The use SHALL come from the matched rule only:
- JWT algorithms and signature APIs are `sig`;
- key-agreement APIs, TLS groups and SSH key-exchange settings are `kex`;
- generic key generation and other ambiguous sites are `unclassified`.

#### Scenario: JWT algorithm
- **WHEN** a configuration pins JWT algorithm `RS256`
- **THEN** the finding records use `sig`

#### Scenario: Key agreement
- **WHEN** Java source calls `KeyAgreement.getInstance("ECDH")`
- **THEN** the finding records use `kex`

#### Scenario: Ambiguous key generation
- **WHEN** Java source calls `KeyPairGenerator.getInstance("RSA")`
- **THEN** the finding records use `unclassified`

### Requirement: Recording status, parameter set and use leaves grades unchanged
Recording standardization class, parameter set and use SHALL NOT change any SEC-11, SEC-12 or SEC-13 grade, status or evidence ordering. The rule-pack version SHALL change, because facts change.

#### Scenario: Grades are stable across the rule-pack bump
- **WHEN** the committed crypto fixtures are scanned before and after this change
- **THEN** every SEC-11, SEC-12 and SEC-13 grade and status is identical, and the recorded rule-pack version differs
