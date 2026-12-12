# pqc-readiness Specification

## Purpose

States how ready a scanned codebase is for post-quantum cryptography against a named standard — a score, a verdict, an algorithm inventory, and the size of the migration — derived from the sealed cryptographic-posture facts without moving the headline score.

## Requirements

### Requirement: Standard profiles pinned to a source document
The system SHALL grade PQC readiness under exactly one profile per run: `nist` (default) or `cnsa2`. Each profile SHALL name the document version it encodes. `nist` names NIST IR 8547 (2026-10) with FIPS 203, FIPS 204, FIPS 205 and SP 800-208. `cnsa2` names CNSA 2.0. The block SHALL record the profile and its source.

#### Scenario: Default profile
- **WHEN** a scan runs without a PQC profile selection
- **THEN** the sealed PQC block records profile `nist` and source `NIST IR 8547 (2026-10)`

#### Scenario: CNSA profile selected
- **WHEN** a scan runs with the `cnsa2` profile
- **THEN** the sealed PQC block records profile `cnsa2` and source `CNSA 2.0`

### Requirement: Standardization status under the profile
Under `nist`, ML-KEM, ML-DSA, SLH-DSA, LMS/HSS, XMSS/XMSS^MT, and hybrid key exchanges with an ML-KEM input SHALL count as standard. Pre-FIPS Kyber or Dilithium drafts, X-Wing, sntrup761, and algorithms not yet approved (FN-DSA, HQC) SHALL count as non-standard. Under `cnsa2`, a standard PQC use SHALL also need a Category 5 parameter set (ML-KEM-1024, ML-DSA-87, or the 256-bit LMS/XMSS variants) visible in source.

#### Scenario: Hybrid with ML-KEM is standard
- **WHEN** a TLS configuration lists `X25519MLKEM768` and the profile is `nist`
- **THEN** that use is standard

#### Scenario: Draft Kyber hybrid is non-standard
- **WHEN** a configuration lists `X25519Kyber768Draft00` and the profile is `nist`
- **THEN** that use is recorded as PQC adoption but non-standard

#### Scenario: Category 3 under CNSA
- **WHEN** source uses ML-KEM-768 and the profile is `cnsa2`
- **THEN** that use is non-standard for the profile, because CNSA 2.0 requires ML-KEM-1024

#### Scenario: Parameter set not visible under CNSA
- **WHEN** source uses ML-KEM with no parameter set visible and the profile is `cnsa2`
- **THEN** that use is non-standard for the profile, and the block states the parameter set could not be confirmed

### Requirement: Graded inputs per profile
Under `nist` the result SHALL combine an exposure grade and an agility grade. Under `cnsa2` it SHALL also combine a strength grade. Each grade SHALL be 0–3. The exposure grade SHALL apply the SEC-11 score predicates to the SEC-11 facts, counting non-standard PQC as adoption. The agility grade SHALL equal the sealed SEC-13 grade.

#### Scenario: NIST grades
- **WHEN** a report seals under `nist`
- **THEN** the PQC block carries exposure and agility grades and no strength grade

#### Scenario: Exposure matches SEC-11 when nothing is filtered
- **WHEN** a scan under `nist` has no non-standard PQC findings
- **THEN** the exposure grade equals the sealed SEC-11 grade

### Requirement: Strength grade under CNSA 2.0
Under `cnsa2` the strength grade SHALL be 3 when no CNSA-strength finding is counted. It SHALL be 2 when such findings appear only on non-core or discounted paths, and 1 when one is on a core path. CNSA-strength findings are the SEC-12 Yellow findings other than P-256, plus standard-family PQC uses below Category 5. P-256 SHALL NOT be graded here, because the exposure grade already counts it.

#### Scenario: AES-128 on a core path
- **WHEN** an authentication module encrypts with AES-128-GCM and the profile is `cnsa2`
- **THEN** the strength grade is 1

#### Scenario: AES-128 is not graded under NIST
- **WHEN** the same target is graded under `nist`
- **THEN** no strength grade exists and AES-128 does not affect the PQC score

### Requirement: Classically broken primitives are excluded
The PQC result SHALL NOT be lowered by MD5, SHA-1, DES, 3DES, RC4, ECB mode, sub-2048-bit RSA keys or static IVs. Those findings SHALL stay graded by SEC-12 and reflected only in the headline.

#### Scenario: MD5 password hashing
- **WHEN** a target hashes passwords with MD5 and has no other change
- **THEN** its PQC score and verdict are the same as without that finding

### Requirement: Equal-weight combination
The PQC score SHALL be the mean of the profile's grades divided by 3, multiplied by 100 and rounded half-up to an integer. Grade weights SHALL be defined in the shared scoring configuration, and this change sets them equal.

#### Scenario: NIST combination
- **WHEN** the exposure grade is 1 and the agility grade is 3 under `nist`
- **THEN** the PQC score is 67

### Requirement: Exposure cap
When the exposure grade is 0, the PQC score SHALL be capped at one below the High band floor of the public band vocabulary. The block SHALL then record `capped: true`, the score before the cap, and a reason naming classical-only use on core paths with no PQC anywhere. When the cap does not bind, `capped` SHALL be false.

#### Scenario: Agility cannot lift an exposed target
- **WHEN** the exposure grade is 0 and the agility grade is 2 under `nist`
- **THEN** the PQC score is 26, `capped` is true, and the uncapped score 33 is recorded

#### Scenario: Cap below the computed score does not bind
- **WHEN** the exposure grade is 0 and the agility grade is 1
- **THEN** the PQC score is 17 and `capped` is false

### Requirement: Ranked verdicts
The block SHALL state one verdict. Ranked verdicts, best first:
- `quantum-safe`: exposure 3, PQC adoption present, every adoption standard under the profile, and strength 3 under `cnsa2`.
- `in-transition`: adoption present but not `quantum-safe`.
- `migration-owed`: no adoption and either exposure 2 or exposure 0 with agility 2 or more.
- `not-started`: no adoption, exposure 0, agility 1 or less.

#### Scenario: Core RSA, no PQC, scattered calls
- **WHEN** RSA signing is on a core path, no PQC use exists, and the agility grade is 1
- **THEN** the verdict is `not-started`

#### Scenario: Hybrid key exchange with RSA signatures remaining
- **WHEN** key exchange uses `X25519MLKEM768` and JWTs are still signed with RS256 on a core path
- **THEN** the verdict is `in-transition`

#### Scenario: Non-standard PQC alone
- **WHEN** the only PQC use is a draft Kyber hybrid and no classical-only use is counted
- **THEN** the verdict is `in-transition`, not `quantum-safe`

### Requirement: No PQC-relevant crypto in source
When no classical-only asymmetric use is counted and no PQC use exists, the block SHALL state verdict `no-crypto-in-source` and no score. It SHALL list what was not examined. Under `cnsa2`, if the strength grade is below 3, the verdict SHALL be `migration-owed` and the score SHALL be computed.

#### Scenario: Static site with no crypto
- **WHEN** a target has no asymmetric or PQC crypto findings outside discounted paths, under `nist`
- **THEN** the PQC block carries verdict `no-crypto-in-source`, a null score, and the not-examined list

#### Scenario: Never described as quantum-safe
- **WHEN** the verdict is `no-crypto-in-source`
- **THEN** no report surface describes the target as quantum-safe or post-quantum ready

### Requirement: Insufficient data
The block SHALL state verdict `insufficient-data` and no score when SEC-11 or SEC-13 is `unknown` or `not_implemented`. It SHALL also do so when the crypto rule pack covers none of the target's detected source ecosystems. This verdict SHALL take precedence over every other verdict.

#### Scenario: Uncovered language
- **WHEN** a target's only source language is C and the rule pack covers none of its ecosystems
- **THEN** the verdict is `insufficient-data` and the block names the uncovered ecosystems

### Requirement: Algorithm inventory with standard status
The block SHALL list every asymmetric and PQC algorithm found, and every CNSA-strength symmetric or hash finding under `cnsa2`. Each entry SHALL give its counts by use (key exchange, signature, unclassified), counted versus discounted path counts, and its status under the profile.

#### Scenario: Classical algorithm under NIST
- **WHEN** RSA signatures are found under `nist`
- **THEN** the RSA entry's status reads deprecated after 2030 and disallowed after 2035, citing IR 8547

#### Scenario: Standard PQC under NIST
- **WHEN** ML-DSA-65 is found under `nist`
- **THEN** its entry reads approved, citing FIPS 204

### Requirement: Migration effort disclosure
The block SHALL disclose the size of the migration as counts:
- classical-only uses on core paths, split into key exchange, signature and unclassified;
- distinct files with direct crypto calls, and how many are on core paths;
- crypto libraries by PQC path (`upgrade-required`, `none`, `unknown`);
- non-standard PQC uses;
- wrapper modules, whether algorithms are configuration-selected, and whether a CBOM is present.

The effort counts SHALL NOT enter the score.

#### Scenario: Two targets with the same score
- **WHEN** two targets both score 17 under `nist`, one with 3 core call sites and one with 300
- **THEN** their effort counts differ while their scores are equal

### Requirement: Opt-in verdict gate
When a minimum verdict is requested, the run SHALL trip when the sealed verdict ranks below it. An unranked verdict (`no-crypto-in-source`, `insufficient-data`) SHALL pass with a warning naming the verdict, unless PQC strict mode is requested, in which case it SHALL trip. The gate SHALL NOT cap or change the headline, SHALL NOT join the G1–G8 roster, and SHALL be evaluated after seal.

#### Scenario: Below the threshold
- **WHEN** the minimum verdict is `in-transition` and the sealed verdict is `not-started`
- **THEN** the gate trips

#### Scenario: Unranked verdict without strict mode
- **WHEN** the minimum verdict is `in-transition` and the sealed verdict is `no-crypto-in-source`
- **THEN** the gate passes and a warning names the unranked verdict

#### Scenario: Unranked verdict with strict mode
- **WHEN** the same run also requests PQC strict mode
- **THEN** the gate trips

### Requirement: Headline independence
Deriving the PQC result SHALL NOT change the headline score, band, gates, coverage counts, category scores, or any sealed row. Selecting a different profile SHALL change only the PQC block.

#### Scenario: Profile switch leaves the headline alone
- **WHEN** the same target is scanned under `nist` and under `cnsa2` with the same release and flags
- **THEN** both envelopes carry the same headline, rows and `score_fingerprint`, and differ only in the PQC block

### Requirement: Deterministic derivation
The PQC block SHALL be derived at seal time only from the scan's fingerprinted fact records, the sealed row statuses, and the profile. The same fact records and profile SHALL yield a byte-identical block.

#### Scenario: Re-derivation
- **WHEN** the PQC block is recomputed from the same fact records and profile
- **THEN** the result equals the sealed block

### Requirement: Inventory and effort counts are complete
Inventory and effort counts SHALL cover every counted finding, not only the findings listed in row evidence, which are capped. When a crypto read budget left files unread, the block SHALL mark itself scope-limited and state that the counts are a lower bound.

#### Scenario: More findings than are listed
- **WHEN** a target has 400 RSA call sites and row evidence lists only the first findings
- **THEN** the PQC inventory's RSA counts total 400

#### Scenario: Budget hit
- **WHEN** the crypto walk hit its byte cap with core files unread
- **THEN** the PQC block carries `scope_limited: true` and the rendered effort lines say "at least"
