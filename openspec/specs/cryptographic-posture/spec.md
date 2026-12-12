# cryptographic-posture Specification

## Purpose

Grades a target's cryptographic posture from its tree, git history, and vendored snapshots — quantum-vulnerable asymmetric crypto (SEC-11), weak and legacy primitives (SEC-12), and crypto agility / PQC readiness (SEC-13) — so post-quantum migration debt is visible in the score and in surfaced issues.

## Requirements

### Requirement: Quantum-vulnerable asymmetric crypto is detected
The SEC-11 detector SHALL record every classical-only asymmetric use it finds — RSA, ECDSA, ECDH, DH, DSA, Ed25519, X25519 — across source call sites in every supported ecosystem, JWT algorithm choices, TLS/SSH/IaC configuration, and committed key or certificate material, each with file, line, algorithm, and source kind.

#### Scenario: Call site in source
- **WHEN** a Java file calls `KeyPairGenerator.getInstance("RSA")`
- **THEN** the SEC-11 facts list that file and line with algorithm `RSA` and kind `call-site`

#### Scenario: Committed certificate
- **WHEN** the tree contains a PEM certificate whose public key is EC P-256
- **THEN** the SEC-11 facts list the file with algorithm `ECDSA-P256` and kind `key-material`, and no key bytes appear in the facts or evidence

#### Scenario: JWT algorithm
- **WHEN** a configuration or source file pins a JWT algorithm of `RS256` or `ES256`
- **THEN** the SEC-11 facts list it with kind `jwt-alg`

### Requirement: Post-quantum and hybrid use is credited
The SEC-11 detector SHALL record ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, and hybrid key-exchange groups (for example `X25519MLKEM768`) found in source or configuration, and grading SHALL treat a key-exchange path that uses a hybrid or PQC group as not quantum-vulnerable.

#### Scenario: Hybrid TLS group configured
- **WHEN** a server configuration lists `X25519MLKEM768` as its preferred group
- **THEN** SEC-11 facts record PQC adoption and that configuration is not counted as a vulnerable key-exchange finding

#### Scenario: Classical component of a hybrid construction in source
- **WHEN** a source file implements or calls a hybrid key exchange that combines X25519 with ML-KEM (for example an `mlkem768x25519` recipient) and the X25519 use is part of that construction
- **THEN** the X25519 use is recorded as a hybrid component with PQC adoption credited, and it is not counted as a classical-only finding

#### Scenario: Classical signature beside ML-KEM
- **WHEN** a file that uses ML-KEM also signs with Ed25519
- **THEN** the Ed25519 signature is still counted as a classical-only finding

#### Scenario: Hybrid group list in a non-TLS file
- **WHEN** a compose file, environment file, or source line lists hybrid groups together with classical groups such as `prime256v1` (for example `DEFAULT_GROUPS: "x25519:prime256v1:X25519MLKEM768"`)
- **THEN** that line records PQC adoption and yields neither a SEC-11 classical-group finding nor a SEC-12 P-256 finding

### Requirement: SEC-11 grading follows the core-path rule
SEC-11 SHALL grade 3 when no classical-only asymmetric use remains or every key-exchange path is hybrid/PQC; 2 when vulnerable use is confined to non-core paths; 1 when vulnerable use is on a core path and PQC/hybrid is adopted somewhere; 0 when vulnerable use is on a core path and no PQC/hybrid use exists. Core is the global core-path rule in `docs/rubric/model/scale.md`.

#### Scenario: Core-path RSA with no PQC anywhere
- **WHEN** RSA signing is found in an authentication module and no PQC or hybrid use exists in the tree
- **THEN** SEC-11 scores 0 with the authentication file as the first evidence pointer

#### Scenario: Vulnerable use only in tests and tooling
- **WHEN** every classical asymmetric finding is under test, fixture, or build-script paths
- **THEN** SEC-11 scores 2 and the evidence states the findings are outside core paths

### Requirement: Test, fixture, and vendored paths are reported but discounted
Findings under test, fixture, example, and vendored-dependency paths SHALL be listed in the facts with their path class and SHALL NOT by themselves produce a score of 0 or 1 for any of SEC-11, SEC-12, or SEC-13.

#### Scenario: Vendored library contains MD5
- **WHEN** MD5 use appears only inside a vendored third-party directory
- **THEN** the finding is listed with path class `vendored` and SEC-12 is not scored below 2 on that finding

### Requirement: Weak and legacy primitives are detected with context
The SEC-12 detector SHALL classify MD5 or SHA-1 in a security context, DES, 3DES, RC4, ECB mode, RSA keys under 2048 bits, and static or hardcoded IVs as Red findings, and AES-128, SHA-256 used for signatures or key derivation, and P-256 as Yellow (CNSA 2.0 non-compliant) findings.

#### Scenario: Password hashed with MD5
- **WHEN** a login handler hashes a password with MD5
- **THEN** SEC-12 records a Red finding of kind `broken-hash`

#### Scenario: AES-128 in GCM mode
- **WHEN** a service encrypts with AES-128-GCM
- **THEN** SEC-12 records a Yellow finding of kind `cnsa-strength`, not a Red one

#### Scenario: Digest function imported by name
- **WHEN** a Python module does `from hashlib import md5` and later compares a stored hash with `md5(password.encode()).hexdigest()`
- **THEN** SEC-12 records a Red `broken-hash` finding at the call line, exactly as it would for `hashlib.md5(...)`

### Requirement: Non-security digest use is not a weak-crypto finding
SEC-12 SHALL NOT record MD5 or SHA-1 as a finding when the call is explicitly marked non-security (for example Python `usedforsecurity=False`) or when the digest feeds only a cache key, ETag, or content checksum context the rule pack documents. The name of the function or method that wraps the digest SHALL NOT by itself establish a non-security context, and a security context at a call of that wrapper in the same file SHALL count as the digest's context.

#### Scenario: MD5 for an ETag
- **WHEN** MD5 is computed only to set an HTTP ETag header
- **THEN** no SEC-12 finding is recorded for that call

#### Scenario: Password hashed through a wrapper named after the digest
- **WHEN** a Go file defines `func Md5Sum(text string) string` around `md5.New()` and a login handler in the same file calls `Md5Sum(r.FormValue("password"))`
- **THEN** SEC-12 records a Red `broken-hash` finding at the `md5.New()` line and the call is not counted as suppressed

#### Scenario: Wrapper used only for a checksum
- **WHEN** a file wraps MD5 in `func fileChecksum(...)` and every call of that wrapper in the file computes a download checksum
- **THEN** no SEC-12 finding is recorded and the call is counted as suppressed

### Requirement: SEC-12 is estimated, never measured
SEC-12 rows SHALL seal with status `estimated`, confidence `low`, and a score clamped to [0,2] when any finding exists, and SHALL state the rule-pack version in the evidence basis. A tree with no findings SHALL score 3 only when the rule pack covered every detected ecosystem; otherwise the row SHALL be `unknown` with a measure path.

#### Scenario: Ecosystem outside rule-pack coverage
- **WHEN** a target's only source language has no SEC-12 rules
- **THEN** SEC-12 is `unknown` with an `unknown_measure_path` naming the uncovered ecosystem, not scored 3

### Requirement: Crypto agility and library PQC readiness are assessed
The SEC-13 detector SHALL record each crypto library and version resolved from manifests and lockfiles, whether the vendored PQC snapshot lists a PQC-capable version for it, the number of distinct files calling crypto primitives directly, whether algorithm identifiers are read from configuration, and whether a CycloneDX CBOM is present.

#### Scenario: Library pinned below its PQC-capable version
- **WHEN** a Java project locks a BouncyCastle version the snapshot records as predating ML-KEM support
- **THEN** SEC-13 facts record the library as `pqc_path: upgrade-required` with the snapshot's minimum PQC-capable version

#### Scenario: Library absent from the snapshot
- **WHEN** a crypto library in use has no entry in the PQC snapshot
- **THEN** that library is recorded as `pqc_path: unknown` and is not treated as PQC-ready

#### Scenario: Library declared in a root requirements file
- **WHEN** a Python project's only manifest is a root `requirements.txt` that pins `PyJWT==2.6.0`
- **THEN** SEC-13 facts list PyJWT with its version and snapshot resolution

#### Scenario: Key read from configuration with a literal algorithm
- **WHEN** a line reads a secret or key from configuration while the algorithm is a string literal, as in `jwt.decode(token, app.config.get('SECRET_KEY'), algorithms=["HS256"])`
- **THEN** SEC-13 does not record configuration-selected algorithms for that line

#### Scenario: Algorithm read from configuration
- **WHEN** a line reads the algorithm identifier itself from configuration or the environment, as in `algorithm = os.environ["JWT_ALGORITHM"]`
- **THEN** SEC-13 records configuration-selected algorithms with that file

### Requirement: SEC-13 grading reflects migration effort
SEC-13 SHALL grade 3 when crypto calls go through a small set of wrapper modules, algorithms are configuration-selected, and every crypto library has a PQC-capable version in use; and 0 when direct crypto calls are scattered across core paths and a core crypto library has no PQC path. Intermediate states SHALL grade 1 or 2 per the indicator file, with status `estimated`. A tree with no direct crypto call sites and no crypto library SHALL NOT grade 3.

#### Scenario: Scattered direct calls on libraries with no PQC path
- **WHEN** direct crypto primitive calls appear in many core files and the only crypto library has no PQC-capable version in the snapshot
- **THEN** SEC-13 scores 0 with status `estimated`

#### Scenario: No crypto found in source
- **WHEN** a target has no direct crypto call sites and no crypto library, even if a configuration-selected algorithm signal exists
- **THEN** SEC-13 scores at most 2 and the basis states that agility could not be demonstrated from source

### Requirement: Unseen crypto is disclosed, never assumed clean
Every SEC-11, SEC-12, and SEC-13 row SHALL state in its evidence basis that runtime TLS negotiation, CDN- or HSM-terminated crypto, and compiled binaries were not examined. A target with no crypto use found in source SHALL NOT be described as quantum-safe.

#### Scenario: Repo with no crypto call sites
- **WHEN** a target has no asymmetric crypto findings in its tree
- **THEN** the SEC-11 row's basis states what was not examined, and no report or ticket text claims the target is quantum-safe

### Requirement: No new gate is fed
SEC-11, SEC-12, and SEC-13 SHALL NOT feed any gate in the G1–G8 roster, and no new gate SHALL be added by this capability.

#### Scenario: Worst-case crypto posture
- **WHEN** SEC-11, SEC-12, and SEC-13 all score 0
- **THEN** the verdict is not capped by any gate on their account, and the score reflects them only through the SEC category

### Requirement: Detectors run on local and remote scans offline
The SEC-11, SEC-12, and SEC-13 detectors SHALL run on both local-path scans and clone-based remote scans, SHALL open no network socket, and SHALL produce identical facts for the same tree and snapshot versions.

#### Scenario: Offline local scan
- **WHEN** `leapscore-scan` scans a local directory with no network access
- **THEN** SEC-11, SEC-12, and SEC-13 rows are produced and a repeat scan yields the same `score_fingerprint`

### Requirement: Findings carry no secret material
Facts and evidence for SEC-11, SEC-12, and SEC-13 SHALL carry algorithm, key size, file, and line only, and SHALL NOT include key bytes, certificate bodies, or literal IV or key values.

#### Scenario: Hardcoded IV
- **WHEN** a source file contains a literal IV byte array
- **THEN** the SEC-12 finding names the file, line, and kind `static-iv` without reproducing the bytes

### Requirement: Evidence leads with the most severe finding
SEC-11, SEC-12, and SEC-13 evidence SHALL order findings by severity first (Red before Yellow), then path class (core, non-core, discounted), then file and line. The finding a reason names as worst, and the first evidence pointer, SHALL be the most severe one, so the cited finding matches the grade.

#### Scenario: Red and Yellow findings on core paths
- **WHEN** a core file carries a Yellow `cnsa-strength` finding and another core file, later in file order, carries a Red `broken-hash` finding
- **THEN** the SEC-12 basis names the `broken-hash` finding as worst and the first evidence pointer is that finding

### Requirement: Core classification recognises compound security names
Crypto path classification SHALL treat `security`, `auth`, `crypto`, or `password` at the end of a compound lowercase file or directory stem (for example `insecurity`, `appsecurity`, `oauthauth`) as a core signal. Existing word-boundary core signals SHALL keep their classification.

#### Scenario: Compound security module
- **WHEN** a finding is in `lib/insecurity.ts`
- **THEN** its path class is `core`

#### Scenario: Account controller stays core
- **WHEN** a finding is in `app/controllers/api/v1/users_controller.rb`
- **THEN** its path class is `core`

#### Scenario: Unrelated compound stem
- **WHEN** a finding is in `lib/obscurity.ts` and no other core signal is present in the path
- **THEN** its path class is `non-core`

### Requirement: Runtime readiness rows require a declared ecosystem
SEC-13 SHALL emit a language-runtime readiness row (`node`, `jdk`, `dotnet`, `go-stdlib`) only when that ecosystem's manifest is present in the tree. JavaScript call sites in a tree with no `package.json` SHALL NOT add a `node` row.

#### Scenario: Browser JavaScript in a Java project
- **WHEN** a Maven project's only JavaScript files are browser assets and the tree has no `package.json`
- **THEN** SEC-13 lists no `node` runtime row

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

### Requirement: Inventory-only findings for strong primitives
The crypto rule pack SHALL record strong primitives (AES-192 and AES-256, ChaCha20-Poly1305, SHA-384, SHA-512, SHA-3, HMAC, HKDF, PBKDF2, Argon2, scrypt, bcrypt) as `info` findings, with file, line and path class. These SHALL appear only in an uncapped inventory aggregate. They SHALL NOT enter any SEC-11, SEC-12 or SEC-13 count, grade, status, suppression or evidence ordering.

#### Scenario: AES-256-GCM in a service
- **WHEN** a service encrypts with AES-256-GCM
- **THEN** the inventory aggregate records an `info` AES-256 finding, and the SEC-12 grade is the same as without it

#### Scenario: Argon2id password hashing
- **WHEN** a login handler hashes passwords with Argon2id
- **THEN** the inventory aggregate records it and no SEC-12 finding is produced

### Requirement: LeapScore-generated CBOMs do not count as present
SEC-13 SHALL NOT treat a CBOM as present when that CBOM's tool metadata names `leapscore-scan`. A third-party CBOM SHALL still count.

#### Scenario: Committed LeapScore CBOM
- **WHEN** a repository commits a CBOM generated by `leapscore-scan`
- **THEN** SEC-13 records `cbom_present: false` and its basis notes the excluded file

#### Scenario: Third-party CBOM
- **WHEN** a repository commits a CycloneDX CBOM produced by another tool
- **THEN** SEC-13 records `cbom_present: true`
