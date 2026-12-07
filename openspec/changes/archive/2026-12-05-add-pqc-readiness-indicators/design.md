# Design

## Context

See `proposal.md` (Why) for motivation. Constraints this design operates under:

- The rubric has 102 indicators in 10 categories. SEC (Security, Compliance & Vulnerability) is weighted 20% base / 18% FE-active in `docs/rubric/model/config.md`, carries SEC-01..SEC-10, and has no deep-dive rows. No indicator covers cryptography.
- The headline uses a **frozen denominator**: every applicable `measured`/`estimated`/`unknown` row counts. Adding a row that ships with a detector moves every applicable target's score.
- Detectors implement the `Detector` contract (`apps/scanner/src/scan/detector.ts`), run offline over `clonePath`, and must be deterministic (repeat scan, same `score_fingerprint`). 25 of 31 detectors are clone/local-capable.
- SEC-02 is the precedent for a built-in, documented regex rule pack (`scan/secrets.ts`) that discloses what it did not scan. Its `private-key` rule already fires G1 on committed PEM private-key blocks.
- "Core path" is applied by path class in practice: `arch05` marks files `in_core_path` with a `NON_CORE` regex; `ecos03` uses import reachability.
- Vendored reference data lives in `scan/snapshots/` (`eol.json`, `advisories.json`), is refreshed by `tooling/scripts/refresh-snapshots`, and is a fingerprinted score input.
- Issue surfacing (`apps/surface`) opens one ticket per non-Green `measured`/`estimated` row; it is driven entirely by the sealed envelope.

## Goals / Non-Goals

**Goals:**
- Three independently graded SEC rows so quantum exposure, already-broken crypto, and migration effort each get their own score and ticket.
- Pure static, offline, deterministic detection across all eight supported ecosystems plus config/IaC and committed key material.
- Honest disclosure of what static analysis cannot see.

**Non-Goals:**
- Runtime TLS probing, binary or HSM analysis, CDN configuration.
- Emitting a full CBOM. SEC-13 only checks whether one is present.
- Data-flow analysis to prove a key reaches a network boundary.
- A G9 gate (deferred; see Decisions).

## Decisions

### D1. Three standard SEC indicators, not one indicator and not a deep-dive set
Chosen: SEC-11 (quantum-vulnerable asymmetric), SEC-12 (weak/legacy primitives), SEC-13 (agility/PQC readiness) as standard rows.

- *One indicator (SEC-11 only)*: rejected. It merges "MD5 password hashes" (broken today, fix now) with "RSA key exchange" (harvest-now-decrypt-later, plan migration), so one ticket hides the urgent one.
- *Deep-dive set PQC-01..05 folding in only on a `pqc` audit*: rejected. It avoids the score shift but leaves the default scan blind to the issue the advisory calls urgent. Revisit if the score shift proves unacceptable (see Migration Plan, rollback).

Agility (SEC-13) is the modernization-relevant measure: it predicts migration cost, which is what a legacy score is for.

### D2. No new gate in this change
G1/G2 gate present, exploitable harm. Quantum risk is deferred harm, and SEC-11's core-path call is heuristic. Gating on unproven precision would cap verdicts on false positives. A narrow G9 candidate is recorded for follow-up: committed RSA/EC private key material on a core path, or a hardcoded `RS*`/`ES*` JWT algorithm in auth code. It should be decided after the precision measurement in Migration Plan step 3.

### D3. One shared crypto rule pack feeds all three detectors
A single module, the crypto analogue of `secrets.ts`, owns a documented rule list `{id, kind, ecosystem, algorithm, severity, re}` and walks the sorted tree once. The result is cached in `ctx.cache` so SEC-11/12/13 share one walk. Rule kinds: `call-site`, `import`, `jwt-alg`, `tls-config`, `ssh-config`, `iac-key-spec`, `key-material`, `pqc-use`.

- *Per-detector walks*: rejected. Triple I/O cost inside a shared budget.
- *AST parsing per language*: rejected for v1. Eight parsers, no runtime deps allowed in the single-file bundle. Regex plus context heuristics, marked `estimated` where precision is weak (SEC-12, SEC-13), is consistent with how SEC-02 ships.

Rule coverage targets (v1): Java/Kotlin JCA (`KeyPairGenerator`, `Cipher.getInstance`, `MessageDigest`, `Signature`), BouncyCastle; Node `crypto` and `jose`/`jsonwebtoken`; Python `cryptography`, `hashlib`, `pycryptodome`, PyJWT; Go `crypto/*` and `crypto/mlkem`; .NET `System.Security.Cryptography`; Ruby `OpenSSL::PKey`; PHP `openssl_*`; Rust `rsa`, `ring`, `ml-kem`; configs (nginx/apache `ssl_ciphers`/`ssl_ecdh_curve`, OpenSSL `Groups`, `sshd_config`/`ssh_config` `KexAlgorithms`/`HostKeyAlgorithms`, Terraform KMS `key_spec`/`customer_master_key_spec`).

### D4. Key material: parse public algorithm, never emit bytes; private keys stay SEC-02's
For `.pem`, `.crt`, `.cer`, and `.der` files, SEC-11 decodes only the SubjectPublicKeyInfo algorithm OID and key size using a minimal in-house DER reader (no dependency). Private-key PEM blocks are still recorded by SEC-11 as algorithm-only `key-material` findings, but G1 continues to fire only through SEC-02, so one file never double-gates. Keystores (`.jks`, `.p12`) are recorded as `key-material: opaque` with no parse attempt.

### D5. Path classes drive core vs. discounted
Every finding carries `path_class ∈ {core, non-core, test, fixture, vendored, example}`. `test`/`fixture`/`vendored`/`example` reuse the existing NON_CORE-style patterns plus vendored directories (`vendor/`, `third_party/`, `node_modules/`). `core` uses the global core-path rule approximated by path and name signals (`auth`, `login`, `session`, `token`, `crypto`, `payment`, `billing`, `pii`, `user`) plus the import-reachability helper where a manifest exists. This is the heuristic that keeps SEC-11 from being a gate input (D2).

### D6. SEC-12 is `estimated` with documented false-positive suppression
MD5/SHA-1 rules only fire in a security context: password, signature, HMAC, token, or key-derivation identifiers within a small window. They are suppressed by `usedforsecurity=False`, ETag/cache-key/checksum identifiers, and Git-object hashing. Clamp: [0,2] when any finding exists; 3 only with full ecosystem coverage, otherwise `unknown` (spec: *SEC-12 is estimated, never measured*).

### D7. PQC readiness snapshot is a new vendored dataset
`scan/snapshots/pqc.json`: `{version, source, entries: [{ecosystem, package, pqc_min_version, algorithms[], source_url}]}`. Seed entries (to be verified against upstream release notes during implementation): OpenSSL 3.5 (ML-KEM/ML-DSA/SLH-DSA), BouncyCastle Java/.NET (ML-KEM/ML-DSA), Go stdlib 1.24 (`crypto/mlkem`), liboqs and its language bindings, Node (version that exposes ML-KEM via OpenSSL 3.5), Python `cryptography`, Rust `ml-kem`/`ml-dsa` crates. It is wired into the fingerprint exactly like `eol.json`.

### D8. Evidence and tickets reuse existing contracts
Evidence strings follow the §10 pattern, for example `pqc: RSA×14 ECDH×3 on core (auth/jwt.ts:22 …); hybrid KEX none; not examined: runtime TLS, HSM/CDN, binaries`. The surface app needs no code change: three new IDs flow through the token grammar.

## Risks / Trade-offs

- [Score shift for every existing user, landing near the 2027-01-01 date] → Release notes lead with it. Regenerate sample envelopes. Offer `--score-policy legacy` (the existing one-release escape hatch) only if the shift is judged disruptive. Fingerprint versioning already distinguishes eras.
- [Regex false positives, especially SEC-12 MD5/SHA-1 and SEC-11 in comments/docs] → Skip comment-only lines where the language is known. Context windows (D6). `estimated` + low confidence. Fixture repos with known-negative cases in tests.
- [False negatives from indirection: algorithm names built at runtime, wrappers] → Disclosed in the basis string. SEC-13 rewards centralization, which also makes static detection easier.
- [Core-path heuristic misclassifies] → Grade bands 1 vs 0 depend on it, so evidence always names the core-classified file first for reviewer verification. Not a gate input (D2).
- [Secondary-source advisory details are wrong] → Proposal carries the caveat. A task verifies against the primary NSA document before rubric text is finalized. Rubric files cite CNSA 2.0 algorithms (stable since 2022) rather than advisory wording.
- [Budget pressure from a full-tree walk] → One shared walk (D3). Respects `budgetLease.byteCap`. Truncation is disclosed as `scopeLimited`.
- [Snapshot staleness as PQC library support moves fast] → `pqc.json` absent-entry rule yields `unknown`, never "ready". The refresh procedure is documented.

## Migration Plan

1. Land rubric files and the compiled rubric (102 → 105) with detectors registered but rows sealing `not_implemented`. No score shift yet; all count-bearing specs and checks updated.
2. Land the crypto rule pack, the `pqc.json` snapshot, and the three detectors behind the registry, with fixture tests per ecosystem.
3. Precision pass: run against committed sample targets and a handful of known-crypto-heavy OSS repos; hand-label findings; record precision per rule. Rules below an agreed bar are dropped or downgraded to Yellow before release. This data feeds the G9 decision (D2).
4. Regenerate sample envelopes and the README/rubric-browser counts. Release notes call out the score shift and the new fingerprint inputs.
5. Release as a minor version.
   - **Rollback:** unregister the three detectors so the rows seal `not_implemented` and drop out of numerator and denominator. That restores prior scores without touching the rubric catalog.

## Open Questions

- The exact Node.js and Python `cryptography` versions that expose ML-KEM need confirming from upstream release notes when seeding `pqc.json`. This does not change the approach.
- The precision bar for step 3 (for example ≥ 0.8 per rule) can be set when the labeled data exists.

## Exploration Record (2026-12-05)

The outline of the exploration session this change came from, kept so the reasoning survives the conversation.

**Trigger.** The user asked to extend LeapScore with analyzers for the NSA's post-quantum move. Research found the 2026-12-02 advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956). It urges immediate acceleration for NSS owners and vendors, sets no new date, and arrives 30 days before the CNSA 2.0 acquisition gate (2027-01-01). Later milestones are 2030-12-31 (non-CNSA 2.0 phase-out) and 2031-12-31 (full quantum resistance). An executive order reportedly moved the federal completion date from 2035 to 2030. Sources disagreed on the trigger (one cites frontier-AI findings reported to government, another says it was not a quantum computer). All coverage found was secondary: CyberScoop, Quantum Computing Report, Encryption Consulting, Cyble, HOL, CASRAI, the CSA research note, MLQ.

**Threat taxonomy used.**
```
  BROKEN BY SHOR (quantum)     WEAKENED (Grover / CNSA)     CNSA 2.0 TARGET
  RSA, ECDSA/ECDH, Ed25519,    AES-128/192, SHA-256,        ML-KEM-1024, ML-DSA-87,
  X25519, DH, DSA              P-256/P-384                  LMS/XMSS, AES-256, SHA-384/512
  ALREADY BROKEN (classical): MD5, SHA-1, DES/3DES, RC4, RSA < 2048
```

**What static scanning can and cannot see.** It can see call sites, config/IaC, committed key material, and library versions against a snapshot. It cannot see runtime TLS negotiation, CDN/HSM crypto, or binaries, so these are disclosed per the measurement-honesty contract.

**Codebase findings that shaped the design.** No crypto indicator exists. SEC is the 20% category with no deep-dives. The frozen denominator means any new measured row shifts scores. Issue surfacing is per-indicator. The snapshot mechanism and the SEC-02 rule pack are reusable patterns. Core path is applied by path class in `arch05`.

**Options weighed.** (A) one indicator; (B) a SEC split into 2–3 rows; (C) an opt-in deep-dive set. B was recommended and accepted by the user, for separate urgency per ticket and agility as a migration-cost signal. C remains the fallback if the score shift is rejected.

**Gate question.** No gate was recommended for v1 (deferred harm, heuristic core path). The user accepted the recommendation without asking for the narrow G9 alternative. G9 is to be revisited with precision data.
