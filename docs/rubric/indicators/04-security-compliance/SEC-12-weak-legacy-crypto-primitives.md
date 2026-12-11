# SEC-12 — Weak & Legacy Cryptographic Primitives

> **Category:** [Security, Compliance & Vulnerability](./README.md) · **Shared configuration:** [model/config.md](../../model/config.md) · **Catalog guide:** [README.md](../../README.md)
>
> **Half boundary:** §1–§4 carry rubric semantics (identity, definition, scoring, remediation); §5–§10 carry the detector contract (inputs, detection, facts, statusing, gates, evidence). One canonical file, not two.

## 1. Identity

| field | value |
|---|---|
| ID | SEC-12 |
| Name | Weak & Legacy Cryptographic Primitives |
| Category | SEC — Security, Compliance & Vulnerability |
| Engine tier | B |
| Default status | estimated |
| v1 flag | PART (estimated-only; low-confidence label mandatory) |
| Gates fed | none |
| Rollup / deep-dive | standard · folds into SEC category % |
| Verify effort | ⚡ ≤ 30 min — rule-pack run plus a hand check of each Red finding's context. |
| Thresholds & 0–3 criteria | see §3 and `model/config.md`; thresholds are not duplicated here |

## 2. Definition and impact

- **Definition:** The code uses primitives that are already broken on classical computers — MD5 or SHA-1 in a security context, DES, 3DES, RC4, ECB mode, RSA keys under 2048 bits, static or hardcoded IVs — or primitives below CNSA 2.0 strength (AES-128, SHA-256 for signatures or key derivation, P-256).
- **Why it signals obsolescence:** The broken set was deprecated by NIST between 2011 and 2023 and is exploitable today without a quantum computer. The CNSA 2.0 strength set (AES-256, SHA-384/512) exists because Grover's algorithm halves effective symmetric strength. Both are the fingerprints of code written before modern crypto guidance and never revisited.
- **Where it manifests:** `hashlib.md5(password)`, `MessageDigest.getInstance("SHA-1")` for signatures, `Cipher.getInstance("DES/ECB/PKCS5Padding")`, `crypto.createCipheriv('aes-128-cbc', key, Buffer.from('0000000000000000'))`, `RC4`, `RSA_1024`, `secp256r1` for long-lived keys.
- **Objective metric:** `# Red findings (broken)`, `# Yellow findings (CNSA strength)`, `# on core paths`, `# suppressed as non-security`.
- **Yellow flag (warning):** Only CNSA 2.0 strength gaps (AES-128, SHA-256 in signatures/KDFs, P-256), or broken primitives confined to non-core paths. *(Rationale: not exploitable today on a sensitive surface, but non-compliant for national-security procurement.)*
- **Red flag (critical):** A broken primitive on a core path — MD5/SHA-1 password hashing or signatures, DES/3DES/RC4, ECB, sub-2048-bit RSA, or a static IV in auth/session/payment code. *(Rationale: exploitable with today's hardware.)*
- **Example symptom:** "The login handler stores `md5(salt + password)`; the legacy export job encrypts with `DES/ECB`; the IV is a sixteen-zero literal copied from a 2009 blog post."
- **Blast radius:** Password databases, session integrity, encrypted exports, regulatory findings (PCI DSS, FIPS 140-3), procurement eligibility.

## 3. Scoring semantics

- **Scoring criteria (0–3, per global core-path taxonomy):** 3 = no weak or legacy primitive found and the rule pack covered every detected ecosystem; 2 = only CNSA-strength (Yellow) findings, or findings only on test, fixture, example, or vendored paths; 1 = broken (Red) primitives confined to non-core paths; 0 = a broken (Red) primitive on a core path.

Threshold values and category weighting remain owned by `model/config.md`; the criteria above are the indicator-specific mapping and are not reinterpreted by the implementation sections below.

## 4. Remediation

- **Remediation playbook:** Quick win: replace MD5/SHA-1 password hashing with Argon2id/scrypt/bcrypt, replace DES/3DES/RC4/ECB with AES-256-GCM, and generate IVs with a CSPRNG per message. Structural fix: route all hashing and encryption through one vetted wrapper, ban the broken set with a lint rule in CI, and move remaining symmetric and hash choices to AES-256 and SHA-384/512.
- **Gold standard / target state:** No broken primitive anywhere; AES-256 and SHA-384/512 by default; a CI rule rejects new uses of the broken set; non-security digests are explicitly marked (for example `usedforsecurity=False`).

The verify-effort tag is defined once in §1 and applies to this remediation path.

## 5. Applicability and inputs

- **Planes:** static-src
- **Tools:** built-in documented crypto rule pack (`crypto-rules`, shared with SEC-11 and SEC-13) with security-context and suppression logic
- **Rate-cost:** none
- **Ecosystems:** java, js, py, go, csharp, ruby, php, rust (other source languages are reported as uncovered)
- **Applicability:** never N/A for scored repos.

## 6. Detection recipe

- **Detection method:** Reuse the shared crypto walk; apply the weak-primitive rules; require a security context for MD5/SHA-1; apply documented suppressions; classify by path class.

1. Reuse the cached crypto walk (one walk serves SEC-11/12/13).
2. MD5/SHA-1 rules fire only when a security identifier (`password`, `passwd`, `secret`, `signature`, `sign`, `hmac`, `token`, `auth`, `credential`, `kdf`, `pbkdf`, `derive`) appears within a small window (the matched line and the two lines either side).
3. Suppressions (documented, never silent — the suppressed count is a fact): Python `usedforsecurity=False`; an ETag, cache-key, checksum, fingerprint, or content-hash identifier in the window; Git object hashing (`git hash-object`, `blob <size>` framing). Suppression is judged on the digest's *use*: the enclosing function's own declared name is removed from the window first, so a wrapper such as `Md5Sum` or `fileChecksum` never suppresses itself. Shell `md5sum`/`sha1sum` commands still suppress.
   - **Digest imported by name (Python):** `from hashlib import md5|sha1 [as x]` and aliased `from Crypto.Hash import MD5|SHA1 as x` bind that name file-locally, and a bare call (`md5(...)`, `x.new(...)`) is matched with the same security-context gate as `hashlib.md5(...)`. A name that is not imported in the file is never matched.
   - **One-hop wrapper context:** when a digest call has no security or suppression context in its own window, the nearest enclosing declaration (`func`, `def`, `function`, `fn`, method signature) within 20 lines above is taken as a wrapper, and the windows of every call to that name in the **same file** are tested: any security context → finding at the digest line; only suppression contexts → suppressed (counted); neither → no finding. The resolution is one hop and one file; a wrapper called from another file is not followed (a documented limit).
4. Red kinds: `broken-hash`, `broken-cipher`, `ecb-mode`, `short-rsa`, `static-iv`. Yellow kind: `cnsa-strength` (AES-128, SHA-256 in a signature or KDF context, P-256).
5. Detect the source ecosystems present from file extensions; an ecosystem with no SEC-12 rules is listed as uncovered.

## 7. Fact schema

```json
{"sec12": {
  "findings": [{"kind": "broken-hash", "severity": "red", "algorithm": "MD5", "file": "src/auth/login.py", "line": 41, "path_class": "core"}],
  "red_core": 1,
  "red_counted": 2,
  "yellow_counted": 3,
  "cnsa_strength": {"AES-128": {"core": 1, "non_core": 1, "discounted": 0}},
  "inventory": {"AES-256": {"core": 2, "non_core": 0, "discounted": 1}},
  "discounted": 4,
  "suppressed": 6,
  "ecosystems_detected": ["py"],
  "ecosystems_uncovered": [],
  "rule_pack_version": "1.3",
  "files_scanned": 212}}
```

**Rule pack 1.3 field (facts only; no grade reads it).** `inventory` is an uncapped tally, by algorithm and path class, of the inventory-only rules: AES-192/256, ChaCha20-Poly1305, SHA-384/512, SHA-3, HMAC, HKDF, PBKDF2, Argon2, scrypt, bcrypt. A match is an `info` finding that enters no count, grade, status, suppression or evidence ordering; it exists so the opt-in CBOM is an inventory and not only a list of problems.

## 8. Status and score mapping

### Statusing rules

```yaml
measured_when:  never                        # context windows are heuristic
estimated_when: rule pack completed and covered every detected ecosystem, or any finding exists
unknown_when:   no findings and an ecosystem is uncovered; rule pack failed; no findings and the walk left a core/non-core file unread
na_when:        never
clamp:          [0,2] when any finding exists; 3 only with zero findings and full ecosystem coverage
confidence:     low
scope_limited:  a byte-cap hit that leaves a core/non-core file unread (`truncated_counted`) withholds the top grade; findings already read stand as a lower bound and are graded `scopeLimited`; with no counted findings the row is `unknown` with the files-scanned count
```

### Score mapping predicates

Criteria: see §3.

- `3`: zero counted findings ∧ `ecosystems_uncovered = ∅`
- `2`: only `cnsa-strength` counted findings, or only discounted-path findings
- `1`: `red_counted > 0 ∧ red_core = 0`
- `0`: `red_core > 0`
- unknown: zero findings ∧ `ecosystems_uncovered ≠ ∅` → `unknown_measure_path` names the uncovered ecosystems

## 9. Gate, failure, and budget behavior

### Gate hooks

none.

### Failure and budget semantics

- Budget class: `fast` (shared walk)
- Byte cap: a byte-cap hit that leaves a core/non-core file unread (`truncated_counted`) withholds the top grade; findings already read stand as a lower bound and are graded `scopeLimited`; with no counted findings the row is `unknown` with the files-scanned count; crash → `unknown`

## 10. Evidence and output

### Evidence string

```
basis: "crypto-rules v{ver}: red={r} (core {c}) yellow={y} suppressed={s}; worst {kind}@{file}:{line}; not examined: runtime TLS, HSM/CDN, binaries"
```

Findings name the file, line, kind, and algorithm only — literal IV, key, or digest values are never reproduced.

`worst` is the most severe finding: Red before Yellow, then core before non-core, then file and line. The leading evidence pointers use the same order, so the cited finding always matches the grade.

### Report-facing emission text

A report row emits the indicator name, lifecycle status, score/verdict when gradeable, and exactly one evidence or basis string. Measured and estimated rows may carry the remediation in §4; unknown rows disclose the measure path instead.

### Scope/overlaps

Classically broken primitives and CNSA 2.0 strength gaps. Quantum exposure of classical asymmetric algorithms is SEC-11 (a sub-2048-bit RSA key is recorded by both: SEC-11 for quantum exposure, SEC-12 as `short-rsa`); migration effort is SEC-13. Path classes follow SEC-11 §10.
