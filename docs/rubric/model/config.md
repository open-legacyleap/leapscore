# Weights, thresholds & gates (canonical configuration)

> **Status:** canonical configuration. Every weight, tier threshold, and gate rule in the rubric is defined *here* and referenced from the generated views in [`../sheets/`](../sheets/) and the authored [`scale.md`](./scale.md). Change the numbers here, never in the derived views.
>
> **Governance:** any change to this file updates the single source of truth; `npm run check:rubric-consistency` verifies the derived views still match. Weights and thresholds are **v1 asserted defaults** — calibrated on the schedule defined in §4 below.

---

## 1 — Category weights

### Base weight set (repo has no user-facing client → FE rows are N/A)

| Category | Weight |
|----------|--------|
| Security, Compliance & Vulnerability | 20% |
| Architecture & Code Quality | 15% |
| Dependency & Ecosystem Health | 10% |
| Testing & Quality Engineering | 10% |
| Data & Schema Evolution | 10% |
| API & Integration Surface | 10% |
| Developer Velocity & Operational Drag | 10% |
| Performance & Cloud/Infrastructure Fit | 10% |
| Documentation & Knowledge Continuity | 5% |
| **Total** | **100%** |

### FE-active weight set (repo has a user-facing client → FE rows apply)

When at least one FE indicator is applicable, FE becomes a 10% category and the nine base categories scale **proportionally by ×0.9** so the set still sums to 100%:

| Category | Weight (FE-active) |
|----------|--------------------|
| Security, Compliance & Vulnerability | 18% |
| Architecture & Code Quality | 13.5% |
| Dependency & Ecosystem Health | 9% |
| Testing & Quality Engineering | 9% |
| Data & Schema Evolution | 9% |
| API & Integration Surface | 9% |
| Developer Velocity & Operational Drag | 9% |
| Performance & Cloud/Infrastructure Fit | 9% |
| Documentation & Knowledge Continuity | 4.5% |
| Frontend & Client Health | 10% |
| **Total** | **100%** |

**Parameter note:** the FE weight (10%) is a parameter, not a law — adjust it here and the derived views regenerate. Proportional ×0.9 scaling keeps the *relative* importance of the nine base categories constant.

### Headline denominator and reference score

The default sealed headline uses a **frozen denominator**. For each category, measured and estimated scores contribute to the numerator; every applicable `unknown` row remains in the denominator as disclosed but unscored. `not_applicable` and `not_implemented` rows are excluded from both numerator and denominator. Category weights use the selected canonical set above (base or FE-active); categories with no scored or unknown applicable rows contribute no category score. Do not renormalize the headline around unknown or absent categories.

The report may also carry `renormalized_score` as a **reference-only** value. That alternate calculation drops unknown rows from the denominator and proportionally renormalizes weights over categories with measured or estimated rows. It does not replace the default headline. The one-release `--score-policy legacy` escape hatch may select that reference calculation when explicitly requested.

Applicability is determined from `archetype + planeInventory` (`has_server/has_data/has_deploy/has_client/has_test`) via exhaustive tree enumeration; see the `indicator-applicability` specification. `not_applicable` and `not_implemented` rows remain distinct in coverage. A category with no implemented-and-applicable rows has no percentage and does not contribute to the headline.

---

## 2 — Scoring formulas

**2a — Service category %:**

```
Category% = (sum of measured and estimated row scores ÷ ((measured + estimated + applicable unknown row count) × 3)) × 100
```

- Every indicator has explicit 4-level scoring criteria (score 3 / 2 / 1 / 0) in its unified file — see `indicators/<NN-slug>/<ID>-*.md`.
- Count `measured`, `estimated`, and applicable `unknown` rows in the denominator. Only measured and estimated scores contribute to the numerator; unknown remains disclosed as unscored.
- A row that is `not_applicable` or `not_implemented` is excluded from *both* numerator and denominator. Record the reason; indicator applicability rules live in the unified indicator files.
- **Deep-dive rows fold into the category** when a deep audit runs them. Include each applicable measured, estimated, or unknown deep-dive row in the denominator when run; exclude not-applicable and not-implemented rows. A standard audit may have less measured coverage than a deep audit; unknowns remain visible in either.
- A category may hold a **variable number of standard rows** (e.g., ARCH has 10, ECOS has 8). The formula is row-count agnostic by construction.

**2b — Service → system category %.** Weight each service by business criticality (not LOC):

```
System category% = Σ (service category% × service criticality weight) / Σ weights
```

**2c — System total.** Weights come from §1 — the **base set** when the repo has no client, the **FE-active set** when it does:

```
System score = Σ (system category% × category weight)
```

---

## 3 — Tier thresholds & gate override

| Tier | Score | Verdict |
|------|-------|---------|
| Low | ≥ 80% | Maintain continuous refactoring & incremental updates |
| Moderate | 53–79% | Dedicated refactoring sprints; fix security & EOL first |
| High | 27–52% | Modernization initiative required; isolate core domain behind a facade |
| Critical | < 27% | Immediate modernization mandatory; system impedes business continuity |

> **Band naming (one release only):** the Low band shipped previously as "Healthy" and the High band as "High Risk / Obsolete"; thresholds are unchanged (80/53/27). The legacy names survive **only** as machine aliases carried in the sealed envelope (`headline.tier_legacy`: Low→Healthy, High→High Risk) and are never displayed as band labels.

### Gate roster (G1–G8)

If **any** of the following is Red Flag, the verdict is **capped at "High"** no matter the numeric total. These are debts that make the system *unsafe or impossible to modernize incrementally*.

| # | Gate | Red Flag trigger | Source indicator |
|---|------|------------------|--------------------|
| G1 | Credential exposure | Active plaintext secrets/credentials in source, history, or config | SEC-02 |
| G2 | Critical vuln exposure | Any Critical CVE > 14 days unpatched on an internet-exposed path | SEC-01 |
| G3 | Runtime EOL, no path out | Core domain logic on EOL runtime/language with no upgrade path | ECOS-01 |
| G4 | OWASP Top-10 reachable | SQLi / RCE / broken auth reachable in core flows | SEC-03, SEC-04 |
| G5 | Untested core | Zero test coverage in the highest-criticality service | TEST-06 |
| G6 | Delivery is on fire | CFR > 30% AND deployments require manual intervention | VEL-03, VEL-08 |
| G7 | Data-rescue risk | No backups, or restore never successfully performed / untestable, in a system holding critical data | DATA-06 |
| G8 | Copyleft in closed-source distribution | GPL/AGPL (or equivalent copyleft) detected in a proprietary, closed-source distribution | ECOS-05 |

> **Escalation semantics:** a gate in Red Flag means the numeric score is *informational only* — the reported verdict is "High" (or "Critical" if the score is also < 27% — the stricter verdict wins).

**Gate override:** if any gating kill-switch above (G1–G8) is Red Flag, the verdict is capped at **High** — the numeric score is informational only, unless it is already < 27%, in which case **Critical** wins.

---

## 4 — Calibration schedule & log

Weights, tier thresholds, and per-indicator Yellow/Red thresholds are **asserted until calibrated**. Calibration is a scheduled, evidence-driven activity, not a one-time event:

1. **Pre-v1 A-tier spot-check:** before the LeapScore engine cuts over, run every A-tier indicator with a mechanical threshold against 5–10 diverse real public repos (the cross-check quiz formerly recorded in the retired planning corpus). Adjust thresholds that misclassify; record every adjustment in §5.
2. **Post-audit calibration:** after every N completed audits (target: 20), fit the tier thresholds and category weights against the collected `score-vs-outcome` data (audit score vs. subsequent incident/refactor/velocity observations). Re-visit any threshold that classifies a known-good or known-bad system the wrong way.
3. **Review cadence:** quarterly review of this file; every change lands here first and propagates to derived views.

---

## 5 — Threshold Calibration Log

> One row per adjusted threshold. Evidence = how the current value was validated (spot-check repo, audit sample, incident history).

| Date | ID | Field | Old | New | Evidence / rationale |
|------|----|-------|-----|-----|----------------------|
| 2026-10-17 | `dotnetfx` | EOL snapshot lifecycle framing (drives `is_past_eol` / ECOS-01) | absent from the vendored EOL dataset (resolve → `unknown`) | OS-bound component lifecycle encoded per cycle: 4.5/4.5.1/4.6/4.6.1 lineages past (2016-01-12 · 2022-04-26), 4.6.2–4.8.1 in support with `eol: null` (no date claim) | legacy-stacks design D4 — .NET Framework ships as a Windows component; a blanket EOL would be a false claim. Vendor lifecycle records curated in `tooling/scripts/snapshot-data.ts`; framing asserted in `apps/scanner/src/scan/__tests__/legacy-stacks.test.ts` (3.1/3.3) |
| 2026-10-17 | `vb6` | EOL snapshot lifecycle framing (drives `is_past_eol` / ECOS-01) | absent from the vendored EOL dataset (resolve → `unknown`) | single cycle `6.0`, `eol: 2008-04-08` — *toolchain* end-of-life with an OS-bound runtime; the dataset source note says exactly that | design D4 — the claim is the toolchain, not the deployed runtime. Date = VB6 mainstream-support end; `EOL_SNAPSHOT_SOURCE` carries the framing and is asserted in the 3.3 tests |
| 2026-10-17 | `delphi` | EOL snapshot lifecycle framing (drives `is_past_eol` / ECOS-01) | absent from the vendored EOL dataset (resolve → `unknown`) | version-graded Embarcadero release cycles (6 → 12, current `eol: null`) with **exact-cycle matching only** — an unmappable project version resolves to `null` → `unknown`, never to a lower cycle | design D4 — Delphi release lineages are not semver-ordered (XE2/XE8/10.2/…); nearest-lower fallback would imply dead. `exact_cycles` honored in `snapshots.ts`; tested with 99.0/XE10 → `null`; the 4.1 `.dproj` ProjectVersion table maps onto these labels |

---

## 6 — PQC readiness

> The PQC readiness block is **derived and excluded**: it reads sealed SEC-11/12/13 facts, never feeds the headline, and joins no gate or fingerprint. Behavior is specified in `openspec/specs/pqc-readiness`; the numbers and status strings below are its only canonical home.

### Profiles (one per run; the default is `nist`)

| Profile | Source | Grades | Standard rule |
|---------|--------|--------|---------------|
| nist | NIST IR 8547 (2026-10) | exposure, agility | FIPS 203, FIPS 204, FIPS 205 and SP 800-208 families, including hybrids with an ML-KEM input; drafts and unapproved schemes are non-standard |
| cnsa2 | CNSA 2.0 | exposure, agility, strength | as `nist`, and a Category 5 parameter set (ML-KEM-1024, ML-DSA-87, 256-bit LMS/XMSS) must be visible in source |

### Grade weights and combination

| Grade | Weight |
|-------|--------|
| exposure | 1 |
| agility | 1 |
| strength | 1 |

Score = `round_half_up(100 × Σ(weight × grade) ÷ (3 × Σ weight))` over the profile's grades. **Exposure cap:** when the exposure grade is 0 the score is capped at one below the High band floor of §3 (resolved from the public band vocabulary, not restated here); the sealed block records `capped`, `uncapped_score` and the reason.

### Verdict ranks

| Verdict | Rank |
|---------|------|
| quantum-safe | 3 |
| in-transition | 2 |
| migration-owed | 1 |
| not-started | 0 |

Unranked verdicts: `no-crypto-in-source`, `insufficient-data`.

### Algorithm status strings

Rows are keyed by profile and normalized algorithm. `hybrid` covers `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; `non-standard` covers any PQC use classified non-standard by the rule pack.

| Profile | Algorithm | Status | Reference |
|---------|-----------|--------|-----------|
| nist | RSA | deprecated after 2030, disallowed after 2035 | IR 8547 Tables 2, 4 |
| nist | ECDSA | deprecated after 2030, disallowed after 2035 | IR 8547 Table 2 |
| nist | EC | deprecated after 2030, disallowed after 2035 | IR 8547 Tables 2, 4 |
| nist | ECDH | deprecated after 2030, disallowed after 2035 | IR 8547 Table 4 |
| nist | DH | deprecated after 2030, disallowed after 2035 | IR 8547 Table 4 |
| nist | DSA | not approved for signature generation; quantum-vulnerable | FIPS 186-5 |
| nist | Ed25519 | deprecated after 2030, disallowed after 2035 | IR 8547 Table 2 |
| nist | Ed448 | deprecated after 2030, disallowed after 2035 | IR 8547 Table 2 |
| nist | X25519 | deprecated after 2030, disallowed after 2035 | IR 8547 Table 4 |
| nist | X448 | deprecated after 2030, disallowed after 2035 | IR 8547 Table 4 |
| nist | ML-KEM | approved (ML-KEM-768 is the stated default) | FIPS 203; IR 8547 Table 5 |
| nist | ML-DSA | approved | FIPS 204; IR 8547 Table 3 |
| nist | SLH-DSA | approved | FIPS 205; IR 8547 Table 3 |
| nist | LMS/XMSS | approved | SP 800-208; IR 8547 Table 3 |
| nist | hybrid | approved when one input is an approved scheme | IR 8547 §3.2.1, §4.1.2 |
| nist | non-standard | not a NIST-approved standard (draft or approval pending) | IR 8547 §2, §4.1.2 |
| cnsa2 | RSA | not CNSA 2.0; replace with ML-KEM-1024 or ML-DSA-87 | CNSA 2.0 |
| cnsa2 | ECDSA | not CNSA 2.0; replace with ML-DSA-87 | CNSA 2.0 |
| cnsa2 | EC | not CNSA 2.0; replace with ML-KEM-1024 or ML-DSA-87 | CNSA 2.0 |
| cnsa2 | ECDH | not CNSA 2.0; replace with ML-KEM-1024 | CNSA 2.0 |
| cnsa2 | DH | not CNSA 2.0; replace with ML-KEM-1024 | CNSA 2.0 |
| cnsa2 | DSA | not CNSA 2.0; replace with ML-DSA-87 | CNSA 2.0 |
| cnsa2 | Ed25519 | not CNSA 2.0; replace with ML-DSA-87 | CNSA 2.0 |
| cnsa2 | Ed448 | not CNSA 2.0; replace with ML-DSA-87 | CNSA 2.0 |
| cnsa2 | X25519 | not CNSA 2.0; replace with ML-KEM-1024 | CNSA 2.0 |
| cnsa2 | X448 | not CNSA 2.0; replace with ML-KEM-1024 | CNSA 2.0 |
| cnsa2 | ML-KEM | approved at ML-KEM-1024 only | CNSA 2.0 |
| cnsa2 | ML-DSA | approved at ML-DSA-87 only | CNSA 2.0 |
| cnsa2 | SLH-DSA | not listed in CNSA 2.0 | CNSA 2.0 |
| cnsa2 | LMS/XMSS | approved at the 256-bit variants | CNSA 2.0 |
| cnsa2 | hybrid | approved only with a Category 5 ML-KEM input | CNSA 2.0 |
| cnsa2 | non-standard | not a CNSA 2.0 algorithm | CNSA 2.0 |
| cnsa2 | AES-128 | CNSA 2.0 requires AES-256 | CNSA 2.0 |
| cnsa2 | SHA-256 | CNSA 2.0 requires SHA-384 or SHA-512 | CNSA 2.0 |
