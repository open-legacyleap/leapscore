# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
