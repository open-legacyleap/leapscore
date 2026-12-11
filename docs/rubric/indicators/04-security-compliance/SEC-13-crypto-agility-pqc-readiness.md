# SEC-13 — Crypto Agility & PQC Readiness

> **Category:** [Security, Compliance & Vulnerability](./README.md) · **Shared configuration:** [model/config.md](../../model/config.md) · **Catalog guide:** [README.md](../../README.md)
>
> **Half boundary:** §1–§4 carry rubric semantics (identity, definition, scoring, remediation); §5–§10 carry the detector contract (inputs, detection, facts, statusing, gates, evidence). One canonical file, not two.

## 1. Identity

| field | value |
|---|---|
| ID | SEC-13 |
| Name | Crypto Agility & PQC Readiness |
| Category | SEC — Security, Compliance & Vulnerability |
| Engine tier | B |
| Default status | estimated |
| v1 flag | PART (estimated-only; snapshot-backed library readiness) |
| Gates fed | none |
| Rollup / deep-dive | standard · folds into SEC category % |
| Verify effort | 🔷 ~1–2 days — library upgrade path plus wrapper consolidation. |
| Thresholds & 0–3 criteria | see §3 and `model/config.md`; thresholds are not duplicated here |

## 2. Definition and impact

- **Definition:** How expensive the move to post-quantum cryptography will be: whether the crypto libraries in use have a PQC-capable version, whether crypto calls are funnelled through a few wrapper modules or scattered across the codebase, whether algorithms are chosen by configuration or hardcoded, and whether a cryptographic bill of materials (CBOM) exists.
- **Why it signals obsolescence:** Crypto agility is what turns an algorithm change into a configuration change. Code that calls primitives directly from dozens of files, on libraries that will never ship ML-KEM, needs a rewrite rather than an upgrade — the defining cost of legacy.
- **Where it manifests:** `Cipher.getInstance(...)` repeated across forty services, a BouncyCastle version that predates ML-KEM, algorithm names as string literals at every call site, no `crypto` wrapper module, no CycloneDX CBOM.
- **Objective metric:** `# distinct files calling crypto primitives directly`; `# of those on core paths`; `libraries by pqc_path (ready / upgrade-required / none / unknown)`; `config-selected algorithms (bool)`; `CBOM present (bool)`.
- **Yellow flag (warning):** Libraries have a PQC path but need upgrading, or calls are centralized but algorithms are hardcoded. *(Rationale: migration is an upgrade project, not a rewrite.)*
- **Red flag (critical):** Direct crypto calls scattered across core files and a core crypto library with no known PQC path. *(Rationale: migration requires touching every call site and replacing the library.)*
- **Example symptom:** "Thirty-one files call `javax.crypto` directly with literal algorithm names; the locked BouncyCastle predates its ML-KEM release; there is no CBOM, so nobody can say how many call sites the migration touches."
- **Blast radius:** PQC migration cost and duration, audit readiness, procurement timelines.

## 3. Scoring semantics

- **Scoring criteria (0–3, per global core-path taxonomy):** 3 = crypto calls go through a small set of wrapper modules (at most three files), algorithms are configuration-selected, and every crypto library has a PQC-capable version in use (a tree with no direct crypto call sites and no crypto library cannot score 3: agility is not demonstrable from absence, so it caps at 2); 2 = two of those three properties hold, or a CBOM is present and one holds; 1 = at most one holds, without the scattered-and-no-path combination that scores 0; 0 = direct crypto calls are scattered across core paths (more than five files, at least one core) and a crypto library has no known PQC path (`none`, or `unknown` because the snapshot does not list it; an undeclared version of a listed library or runtime fails the readiness property but does not by itself score 0).

Threshold values and category weighting remain owned by `model/config.md`; the criteria above are the indicator-specific mapping and are not reinterpreted by the implementation sections below.

## 4. Remediation

- **Remediation playbook:** Quick win: generate a CycloneDX CBOM and upgrade every crypto library the snapshot marks `upgrade-required` to its PQC-capable version. Structural fix: introduce a single crypto wrapper module per service, move algorithm identifiers into configuration, replace libraries with no PQC path, and keep the CBOM current in CI.
- **Gold standard / target state:** One wrapper per service, algorithms selected by configuration, every crypto library on a PQC-capable version, and a CBOM regenerated on every release.

The verify-effort tag is defined once in §1 and applies to this remediation path.

## 5. Applicability and inputs

- **Planes:** static-src, ecosystem
- **Tools:** shared `crypto-rules` walk (call-site files, config-selection signals), `lockfile-parse` (crypto libraries and locked versions), vendored `pqc-snapshot` (`apps/scanner/src/scan/snapshots/pqc.json`, minimum PQC-capable version per library)
- **Rate-cost:** none
- **Ecosystems:** java, js, py, go, csharp, ruby, php, rust
- **Applicability:** never N/A for scored repos.
- **Manifest discovery:** a root `requirements.txt` with no `pyproject.toml` is a Python manifest, so libraries such as `PyJWT` reach this row (and ECOS rows no longer report "no dependency manifest" for such repositories). When both files exist, `pyproject.toml` stays the manifest. PyPI names are matched under PEP 503 normalisation (`PyJWT` = `pyjwt`; `py-jwt` is a different distribution).

## 6. Detection recipe

- **Detection method:** Join the crypto walk's call-site files with the dependency scan and the PQC snapshot; detect configuration-selected algorithms and CBOM presence.

1. Reuse the cached crypto walk: the set of distinct files carrying `call-site` findings, with path classes; files whose path names a crypto wrapper (`crypto`, `cipher`, `security`, `keys`) are wrapper candidates.
2. Parse manifests and lockfiles; keep dependencies the snapshot or the crypto-library list names; resolve each locked version against `pqc.json`: `ready` (version ≥ `pqc_min_version`), `upgrade-required` (below it), `none` (snapshot lists the library with no PQC version), `unknown` (no snapshot entry, or no resolved version — never treated as ready).
3. Config-selected algorithms: the *algorithm identifier itself* is read from configuration or the environment. Two shapes count: (a) a config/env access whose key or attribute names the algorithm — `config.get('JWT_ALGORITHM')`, `os.environ["JWT_ALG"]`, `settings.SIGNING_ALGORITHM`, `@Value("${jwt.algorithm}")`, `viper.GetString("crypto.kem")`; (b) an algorithm-named assignment or keyword argument whose value is such an access — `algorithm=settings.JWT_ALG`. A line that reads a key or secret from configuration while the algorithm is a literal (`jwt.decode(t, app.config.get('SECRET_KEY'), algorithms=["HS256"])`, `key = os.environ["SIGNING_KEY"]`) does not count.
4. CBOM presence: a CycloneDX document declaring `cryptographic-asset` components (`bom.json`, `*.cdx.json`, `cbom.json`). A CBOM whose `metadata.tools` names `leapscore-scan` is excluded (`cbom_excluded`) and never counts, so LeapScore's own output cannot raise the producing repository's grade.
5. Runtime rows (`node`, `jdk`, `dotnet`, `go-stdlib`) are emitted only when that ecosystem's manifest is declared in the tree *and* a direct call site exists in that ecosystem. JavaScript call sites in a tree with no `package.json` (for example browser assets in a Maven project) add no `node` row.

## 7. Fact schema

```json
{"sec13": {
  "libraries": [{"ecosystem": "java", "package": "org.bouncycastle:bcprov-jdk18on", "version": "1.76", "pqc_path": "upgrade-required", "pqc_min_version": "1.79"}],
  "direct_call_files": 31,
  "direct_call_files_core": 12,
  "wrapper_modules": ["src/main/java/com/acme/crypto/CryptoService.java"],
  "wrapper_modules_total": 1,
  "config_selected_algorithms": false,
  "cbom_present": false,
  "cbom_path": null,
  "cbom_excluded": [],
  "snapshot_version": "2026-12-05.1"}}
```

## 8. Status and score mapping

### Statusing rules

```yaml
measured_when:  never                        # agility is a heuristic composite
estimated_when: crypto walk and dependency scan completed
unknown_when:   rule pack failed; manifest read budget exhausted
na_when:        never
clamp:          n/a                          # 0 and 3 are reachable by construction (spec)
confidence:     low; medium when every library resolved against the snapshot
scope_limited:  a crypto-walk byte-cap hit that leaves a core/non-core file unread withholds the top grade (graded `scopeLimited`)
```

### Score mapping predicates

Criteria: see §3. `centralized = direct_call_files ≤ 3`; `libraries_ready = libraries ≠ ∅ ∧ every pqc_path = ready`, or no third-party crypto library and no call sites; `scattered = direct_call_files > 5 ∧ direct_call_files_core > 0`; `no_path = ∃ pqc_path ∈ {none, unknown}`; `agility_not_demonstrable = direct_call_files = 0 ∧ no non-runtime crypto library listed` (runtime rows do not count). When it holds and the row would score 3, it scores 2 and the basis adds "agility not demonstrable: no crypto call sites or libraries found in source".

- `3`: `centralized ∧ config_selected_algorithms ∧ libraries_ready ∧ ¬agility_not_demonstrable`
- `2`: two of {`centralized`, `config_selected_algorithms`, `libraries_ready`}, or `cbom_present` and one of them
- `0`: `scattered ∧ no_path`
- `1`: otherwise

## 9. Gate, failure, and budget behavior

### Gate hooks

none.

### Failure and budget semantics

- Budget class: `fast` (shared walk plus manifest reads)
- Manifest read budget hit → `unknown`; crypto-walk byte cap → top grade withheld, `scopeLimited`; crash → `unknown`

## 10. Evidence and output

### Evidence string

```
basis: "crypto-rules v{rule-pack}+pqc-snapshot {ver}: {n} direct-call files ({c} core); libraries {lib}@{v}={pqc_path} …; config-selected={bool}; CBOM={bool}; not examined: runtime TLS, HSM/CDN, binaries"
```

### Report-facing emission text

A report row emits the indicator name, lifecycle status, score/verdict when gradeable, and exactly one evidence or basis string. Measured and estimated rows may carry the remediation in §4; unknown rows disclose the measure path instead.

### Scope/overlaps

Migration effort and readiness. Which algorithms are quantum-vulnerable is SEC-11; broken primitives are SEC-12; general dependency staleness is ECOS-02/03. SEC-13 checks only that a CBOM exists; it does not emit one. Path classes follow SEC-11 §10.
