# SEC-11 — Quantum-Vulnerable Asymmetric Cryptography

> **Category:** [Security, Compliance & Vulnerability](./README.md) · **Shared configuration:** [model/config.md](../../model/config.md) · **Catalog guide:** [README.md](../../README.md)
>
> **Half boundary:** §1–§4 carry rubric semantics (identity, definition, scoring, remediation); §5–§10 carry the detector contract (inputs, detection, facts, statusing, gates, evidence). One canonical file, not two.

## 1. Identity

| field | value |
|---|---|
| ID | SEC-11 |
| Name | Quantum-Vulnerable Asymmetric Cryptography |
| Category | SEC — Security, Compliance & Vulnerability |
| Engine tier | A |
| Default status | measured |
| v1 flag | YES |
| Gates fed | none |
| Rollup / deep-dive | standard · folds into SEC category % |
| Verify effort | 🔶 ~2–4 h — crypto rule-pack run plus a hand check of the core-classified files. |
| Thresholds & 0–3 criteria | see §3 and `model/config.md`; thresholds are not duplicated here |

## 2. Definition and impact

- **Definition:** Key exchange and digital signatures rely only on classical public-key algorithms that a cryptographically relevant quantum computer breaks with Shor's algorithm — RSA, ECDSA, ECDH, finite-field DH, DSA, Ed25519, X25519 — with no post-quantum (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS) or hybrid (for example `X25519MLKEM768`) path.
- **Why it signals obsolescence:** CNSA 2.0 names ML-KEM-1024, ML-DSA-87, and LMS/XMSS as the replacement asymmetric suite. Data protected by classical key exchange today can be recorded now and decrypted later ("harvest now, decrypt later"), so the exposure starts at deployment, not at the arrival of the quantum computer. A codebase whose key exchange and signing are hardwired to classical algorithms belongs to the pre-PQC era and carries a migration bill.
- **Where it manifests:** `KeyPairGenerator.getInstance("RSA")`, `crypto.generateKeyPairSync('ec')`, `rsa.GenerateKey`, `ec.generate_private_key`, `ECDiffieHellman.Create()`, `OpenSSL::PKey::RSA.new`, `openssl_pkey_new`, JWT algorithms pinned to `RS256`/`ES256`/`EdDSA`, `ssl_ecdh_curve`/`Groups` lists without a hybrid group, `KexAlgorithms`/`HostKeyAlgorithms` in SSH configs, Terraform KMS `key_spec = "RSA_2048"`, committed `.pem`/`.crt`/`.der` certificates and keys.
- **Objective metric:** `# classical-only asymmetric findings by algorithm`; `# on core paths`; `# PQC/hybrid uses`; `share of key-exchange configs carrying a hybrid group`.
- **Yellow flag (warning):** Classical asymmetric crypto remains, but only outside core paths (tooling, build scripts, non-sensitive services), or core paths already carry a PQC/hybrid path alongside it. *(Rationale: migration is still owed, but the sensitive surface is either untouched or already moving.)*
- **Red flag (critical):** Classical-only key exchange or signatures on a core path (auth, session, token, payment, PII) with no PQC or hybrid use anywhere in the tree. *(Rationale: every recorded session on the sensitive surface is exposed to later decryption and no migration has started.)*
- **Example symptom:** "Session tokens are signed with `RS256`, service-to-service TLS pins `ssl_ecdh_curve prime256v1`, and the KMS key spec is `RSA_2048`. Nobody has an inventory; the CNSA 2.0 acquisition date arrives and procurement asks for one."
- **Blast radius:** Long-lived confidential data, signed artifacts and firmware, identity tokens, partner integrations, procurement eligibility for national-security customers.

## 3. Scoring semantics

- **Scoring criteria (0–3, per global core-path taxonomy):** 3 = no classical-only asymmetric use remains outside discounted paths, or every key-exchange path is hybrid/PQC; 2 = vulnerable use confined to non-core paths (including test, fixture, example, vendored, and build-script paths); 1 = vulnerable use on a core path and PQC/hybrid is adopted somewhere in the tree; 0 = vulnerable use on a core path and no PQC/hybrid use exists.

Threshold values and category weighting remain owned by `model/config.md`; the criteria above are the indicator-specific mapping and are not reinterpreted by the implementation sections below.

## 4. Remediation

- **Remediation playbook:** Quick win: inventory every finding this row lists, enable a hybrid key-exchange group (`X25519MLKEM768`) wherever the TLS stack already supports it, and stop committing key and certificate material. Structural fix: route key exchange and signing through one wrapper so the algorithm is a configuration value, move key exchange to ML-KEM (hybrid first), move signatures to ML-DSA or LMS/XMSS for firmware and code signing, and reissue certificates from a PQC-capable CA.
- **Gold standard / target state:** Every key-exchange path negotiates ML-KEM (hybrid or pure); long-lived signatures use ML-DSA-87 or LMS/XMSS; a cryptographic bill of materials (CBOM) lists every asymmetric use and is kept current in CI.

The verify-effort tag is defined once in §1 and applies to this remediation path.

## 5. Applicability and inputs

- **Planes:** static-src
- **Tools:** built-in documented crypto rule pack (`crypto-rules`, shared with SEC-12 and SEC-13): call-site and import rules for Java/Kotlin (JCA, BouncyCastle), JS/TS (`node:crypto`, `jose`, `jsonwebtoken`), Python (`cryptography`, `pycryptodome`, PyJWT), Go (`crypto/*`, `crypto/mlkem`), C# (`System.Security.Cryptography`), Ruby (`OpenSSL::PKey`), PHP (`openssl_*`), Rust (`rsa`, `ring`, `ml-kem`); config rules for nginx/apache, OpenSSL `Groups`, `sshd_config`/`ssh_config`, Terraform KMS key specs; JWT algorithm rules; a minimal in-house DER reader for SubjectPublicKeyInfo (algorithm OID and key size only).
- **Rate-cost:** none
- **Ecosystems:** agnostic (rule coverage is per ecosystem and is listed in the facts)
- **Applicability:** never N/A for scored repos — absence of crypto in source is a finding with a disclosure, not an exemption.

## 6. Detection recipe

- **Detection method:** Walk the sorted tree once; match the crypto rule pack line by line over source and configuration; parse committed certificate and key files for their public-key algorithm; classify every finding by path class; separate PQC/hybrid uses from classical-only uses.

1. Walk the tree in canonical order (shared walk, cached for SEC-12/SEC-13). Skip binaries and lockfiles. Read core paths first, then non-core, then discounted paths, within the pooled per-detector byte caps of the requested crypto detectors; a cap hit sets `truncated`, and `truncated_counted` when a core/non-core file went unread.
2. For each text file, skip comment-only lines for known languages and apply the `call-site`, `import`, `jwt-alg`, `tls-config`, `ssh-config`, `iac-key-spec`, and `pqc-use` rules.
3. For `.pem`, `.crt`, `.cer`, `.der` files, read the SubjectPublicKeyInfo algorithm OID and key size (RSA modulus bits, EC named curve). Private-key PEM blocks yield an algorithm-only `key-material` finding. Keystores (`.jks`, `.p12`, `.pfx`) are recorded as `key-material: opaque` with no parse attempt. No key bytes are retained.
4. A line that lists a hybrid or PQC group — in **any** file family (TLS/SSH config, compose and environment files, IaC, source) — is a PQC adoption, and the classical groups or curves on that same line are not counted (no SEC-11 group finding, and no SEC-12 P-256 finding). In a source file that names a recognised hybrid construction (`X25519MLKEM768`, `mlkem768x25519`, `x25519mlkem768`, `X-Wing`, `Kyber768X25519`, `sntrup761x25519`, `SecP256r1MLKEM768`), key-exchange findings (X25519, X448, ECDH) are recorded as `pqc` / `hybrid-component` with the classical algorithm retained: they count toward `pqc_adoption` and `hybrid_components`, not toward `vulnerable_*`. The credit is file-level, because the identifier and the X25519 call usually sit on different lines. Signature algorithms (RSA, ECDSA, Ed25519, DSA) are never exempted, and a file that uses ML-KEM without a hybrid identifier keeps its X25519 findings.
5. Classify every finding: `core`, `non-core`, `test`, `fixture`, `vendored`, `example` (path and name signals; see §10 Scope/overlaps).

Preconditions: tree enumerated. No target code is executed.

## 7. Fact schema

```json
{"sec11": {
  "findings": [{"algorithm": "RSA", "kind": "call-site", "file": "src/auth/jwt.ts", "line": 22, "path_class": "core", "ecosystem": "js", "use": "sig"}],
  "vulnerable_total": 17,
  "vulnerable_counted": 15,
  "vulnerable_core": 9,
  "by_algorithm": {"RSA": 14, "ECDH": 3},
  "by_algorithm_use": {"RSA": {"core": {"kex": 0, "sig": 6, "unclassified": 3}, "non_core": {"kex": 0, "sig": 2, "unclassified": 3}, "discounted": {"kex": 0, "sig": 0, "unclassified": 0}}},
  "pqc_by_class": [{"algorithm": "X25519MLKEM768", "std_class": "fips", "param_set": "ML-KEM-768", "core": 0, "counted": 1, "discounted": 0}],
  "pqc_adoption": [{"algorithm": "X25519MLKEM768", "kind": "tls-config", "file": "deploy/nginx.conf", "line": 12, "path_class": "non-core", "token": "X25519MLKEM768", "std_class": "fips", "param_set": "ML-KEM-768"}],
  "hybrid_kex": true,
  "hybrid_components": 2,
  "rule_pack_version": "1.3",
  "files_scanned": 412,
  "not_examined": ["runtime TLS negotiation", "CDN/HSM-terminated crypto", "compiled binaries"]}}
```

**Rule pack 1.2 fields (facts only; no grade reads them).**
- `use` (`kex` | `sig` | `unclassified`) on a classical finding is declared by the matched rule only where its API is unambiguous (`Signature`, JWT algorithm, `KeyAgreement`, TLS groups, SSH `KexAlgorithms` vs host-key lists); every other rule yields `unclassified`. It is never inferred from nearby identifiers.
- `token`, `std_class` (`fips` | `non-standard`) and `param_set` (named set or `null`, never defaulted) on a PQC finding come from the matched token. Draft Kyber/Dilithium, SPHINCS+, X-Wing, sntrup761, FN-DSA, HQC and the bare `PQC-library` fallback are `non-standard`; they still count as `pqc_adoption`, so this row's grade is unchanged.
- `by_algorithm_use` and `pqc_by_class` are uncapped aggregates over every finding, because the listed `findings` and `pqc_adoption` are capped. `hybrid-component` findings are classical halves of a hybrid and are not counted in `pqc_by_class`.

## 8. Status and score mapping

### Statusing rules

```yaml
measured_when:  crypto rule pack completed over the enumerated tree
estimated_when: never                        # rule-pack output is fact; heuristic path class is disclosed, not clamped
unknown_when:   rule pack failed to run, or the walk left a core/non-core file unread and no counted finding exists
na_when:        never
clamp:          n/a                           # measured-only row
confidence:     medium; low when any finding's core classification rests on a name signal alone
scope_limited:  a byte-cap hit that leaves a core/non-core file unread (`truncated_counted`) withholds the top grade; findings already read stand as a lower bound and are graded `scopeLimited`; with no counted findings the row is `unknown` with the files-scanned count
```

### Score mapping predicates

Criteria: see §3.

- `3`: `vulnerable_counted = 0` (no classical-only use outside test/fixture/example/vendored paths; hybrid-group config lines excluded)
- `2`: `vulnerable_counted > 0 ∧ vulnerable_core = 0`, or only discounted-path findings
- `1`: `vulnerable_core > 0 ∧ pqc_adoption ≠ ∅`
- `0`: `vulnerable_core > 0 ∧ pqc_adoption = ∅`

## 9. Gate, failure, and budget behavior

### Gate hooks

none. Private-key PEM blocks remain SEC-02's G1 input; SEC-11 records them algorithm-only and never feeds a gate.

### Failure and budget semantics

- Budget class: `fast` (one shared walk with SEC-12/SEC-13)
- Byte cap: a byte-cap hit that leaves a core/non-core file unread (`truncated_counted`) withholds the top grade; findings already read stand as a lower bound and are graded `scopeLimited`; with no counted findings the row is `unknown` with the files-scanned count; crash → `unknown`

## 10. Evidence and output

### Evidence string

```
evidence: "crypto-rules: RSA×{n} ECDH×{m} … on core ({file}:{line} …); hybrid KEX {yes|none}; not examined: runtime TLS, HSM/CDN, binaries"
```

The first evidence pointer is always a core-classified file when one exists. A tree with no findings is reported as "no classical asymmetric use found in source", never as quantum-safe.

### Report-facing emission text

A report row emits the indicator name, lifecycle status, score/verdict when gradeable, and exactly one evidence or basis string. Measured and estimated rows may carry the remediation in §4; unknown rows disclose the measure path instead.

### Scope/overlaps

Classical-only asymmetric algorithms (quantum exposure). Classically broken primitives and CNSA 2.0 strength gaps are SEC-12; migration effort, library PQC paths, and CBOM presence are SEC-13; private-key exposure as a credential leak is SEC-02 (G1). Core classification narrows the global rule to path and name signals (`auth`, `login`, `session`, `token`, `jwt`, `oauth`, `crypto`, `security`, `payment`, `billing`, `pii`, `user`, `account`, `identity`); `security`, `auth`, `crypto`, or `password` at the *end* of a compound lowercase file or directory stem (`insecurity`, `appsecurity`) is also a core signal; `keys?` and `users?` are deliberately not narrowed to whole segments, because that would demote genuine account and key-handling files such as `users_controller.rb`. `test`/`fixture`/`example`/`vendored` paths are listed but discounted.
