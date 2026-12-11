# Design

## Context

See proposal.md (Why). The decisions below come from the 2026-12-11 explore session.
- **What exists today.** One shared crypto walk (`src/scan/crypto/index.ts`) feeds SEC-11/12/13. `sealScan` (`src/scan/scoring/seal.ts`) already composes derived-and-excluded blocks: `next_band_path` and `identity`.
- **What the facts lack.** `pqcAlg()` in `crypto/rules.ts` currently normalizes drafts to their standard successors (`x25519_kyber768` → `X25519MLKEM768`, `kyber` → `ML-KEM`, `dilithium` → `ML-DSA`, `sphincs` → `SLH-DSA`). So today's facts cannot tell standard PQC from non-standard PQC.
- **What a finding does not record.** Classical findings carry an algorithm but no key-exchange vs signature use. ML-KEM parameter sets survive only from certificate OIDs (`crypto/der.ts`).

## Source document (read 2026-12-11)

NIST IR 8547 final, October 2026 (supersedes the 2024 IPD):

| Item | IR 8547 reference | Encoded as |
|---|---|---|
| ECDSA, EdDSA, RSA signatures | Table 2 | deprecated after 2030, disallowed after 2035 |
| FF-DH/MQV, EC-DH/MQV, RSA key transport | Table 4 | deprecated after 2030, disallowed after 2035 |
| ML-DSA-44/65/87, SLH-DSA (all), LMS/HSS and XMSS/XMSS^MT (192- and 256-bit variants) | Table 3 | approved (signatures) |
| ML-KEM-512/768/1024 (768 is the stated default) | Table 5 | approved (key establishment) |
| Hybrid key establishment | §3.2.1, §4.1.2 | approved when one input is an approved scheme |
| FN-DSA (Falcon) | §2 ("is developing a FIPS") | not approved, so non-standard |
| HQC | §4.1.2 ("After publication … will also be approved") | not approved, so non-standard |
| Symmetric ≥128-bit (AES-128 included) | §4.1.3, Table 6 | Category 1+, so no PQC penalty under `nist` |
| Federal deadlines | §1, §4 (EO 14412, OMB M-26-15) | key exchange by 2030-12-31, signatures by 2031-12-31 (disclosure text only) |

CNSA 2.0 parameter requirements (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) are those SEC-11/12 already encode.

## Goals / Non-Goals

**Goals:**
- One derivation at seal time, consumed by every surface; nothing re-derived downstream.
- Grades reuse the documented SEC-11 and SEC-13 predicates. The only new numeric rule is the combination and the cap, owned by `model/config.md`.
- Headline, rows and grades are unchanged.

**Non-Goals:**
- Effort expressed in time units.
- Runtime TLS probing.
- New ecosystems.
- Changing what SEC-11/12/13 count.
- A CycloneDX CBOM (that is `add-cbom-export`).
- A badge (that is `add-pqc-badge`).

## Decisions

**D1 — Profiles are data, not code paths.**
- `config.md` gains a §6 "PQC readiness" that holds four things:
  - the profile table (`nist`, `cnsa2`: source, grades included, standard-class rule, Category 5 requirement);
  - the grade weights (equal);
  - the cap rule (High floor − 1, resolved through `BAND_FLOORS`);
  - the verdict ranks.
- `compile-rubric` carries §6 into `rubric.json` and `rubric.ts`, and a generated sheet section. `--check` covers it.
- *Alternative:* hard-code the profiles in `pqc.ts`. Rejected, because config.md is the single owner of weights.

**D2 — Grades come from re-applied predicates, not re-scored rows.**
- **Exposure.** Run the SEC-11 §8 predicates over the SEC-11 facts (`vulnerable_counted`, `vulnerable_core`, `pqc_adoption`). Under both profiles non-standard PQC still counts as adoption for exposure. It gives real post-quantum protection; its non-standard status is handled by the verdict (D5).
  - So exposure equals the sealed SEC-11 grade in every case today. Its predicate is computed separately so a future profile can diverge without touching SEC-11.
- **Agility** is the sealed SEC-13 grade.
- **Strength** (`cnsa2` only):
  - 3 when there is no counted CNSA-strength finding;
  - 2 when they are only non-core or discounted;
  - 1 when one is on a core path.
  - CNSA-strength findings are SEC-12 Yellow findings except P-256 (already exposure), plus standard-family PQC findings whose parameter set is below Category 5.
- *Alternative:* a count-based effort formula. Rejected in explore: its thresholds would be invented. The counts are disclosed instead (D7).

**D3 — Combination and cap.**
- The score is `round_half_up(100 × mean(grades) / 3)`.
- When exposure is 0, the score is `min(score, BAND_FLOORS.high − 1)`, which is 26 today. `uncapped_score` and `cap_reason` are recorded.
- *Alternatives:* weighted grades, or no cap. Rejected: weights would be a judgment call on day one, and without the cap "a nice wrapper" could read as "mostly ready" while every session is RSA.

**D4 — Verdict ladder (total over the grade space).**
Evaluated in order:
1. `insufficient-data`: SEC-11 or SEC-13 is `unknown`/`not_implemented`, or `ecosystems_uncovered` covers every detected source ecosystem.
2. When adoption = ∅ and `vulnerable_counted` = 0:
   - `no-crypto-in-source`;
   - except under `cnsa2` with strength < 3, which gives `migration-owed`.
3. When adoption ≠ ∅:
   - `quantum-safe` if exposure = 3, every adoption is standard under the profile, and (under `cnsa2`) strength = 3;
   - otherwise `in-transition`.
4. When adoption = ∅:
   - `not-started` if exposure = 0 and agility ≤ 1;
   - otherwise `migration-owed`.

| exposure | adoption | agility | verdict (nist) | score |
|---|---|---|---|---|
| 0 | ∅ | 0–1 | not-started | 0 / 17 |
| 0 | ∅ | 2–3 | migration-owed | 26 (capped from 33 / 50) |
| 1 | ≠∅ | any | in-transition | 17–67 |
| 2 | ≠∅ | any | in-transition | 33–83 |
| 2 | ∅ | any | migration-owed | 33–83 |
| 3 | ≠∅, all standard | any | quantum-safe | 50–100 |
| 3 | ≠∅, some non-standard | any | in-transition | 50–100 |
| 3 | ∅ | — | no-crypto-in-source | null |

Exposure 1 implies adoption, by the SEC-11 predicates, so the table is total.

**D5 — Standardization class is a fact, set by the rule pack (rule pack 1.2).**
- **Findings.** `pqcAlg()` keeps its normalized `algorithm` (for grouping) and the finding gains:
  - `token`, the matched text;
  - `std_class`, either `fips` or `non-standard`;
  - `param_set`, a named set or `null`.
- **Which tokens are non-standard.** Draft tokens (`Kyber768Draft00`, `x25519_kyber768`, `kyber\d+`, `dilithium\d`, `sphincs`), `X-Wing`, `sntrup761`, `falcon`/`fn-dsa`, `hqc`, and the bare `PQC-library` fallback.
- **Classical findings** gain `use: kex | sig | unclassified` from the matched rule's declared use. A rule declares a use only when its API is unambiguous: `Signature`, `jwt-alg`, `KeyAgreement`, TLS groups, SSH `KexAlgorithms` vs `HostKeyAlgorithms`. Everything else is `unclassified`.
- *Alternative:* infer use from nearby identifiers. Rejected: it would be a heuristic posing as a fact.

**D6 — The block is derived-and-excluded; the profile is not a fingerprint input.**
- This follows the `identity` and `next_band_path` precedent. The block derives from already-fingerprinted facts plus the profile, and the profile changes nothing that is hashed.
- So a `nist` run and a `cnsa2` run of the same content share a fingerprint and stay comparable for `run-diff` and the ratchet.
- This revises the explore-session assumption that the profile would join the fingerprint flags. Joining would have made the two profiles' runs `incomparable` for the headline ratchet over a block that never feeds the headline.
- The rule-pack 1.2 fact fields do move the fingerprint once (new facts), as in any rule-pack bump.

**D7 — Effort counts and inventory are copied from facts, never scored.**
- **Where the counts come from.** Sealed row evidence caps listed findings (`MAX_LISTED`), and `evidence.facts` holds only flat values. So SEC-11 gains uncapped aggregates in its fact record:
  - `by_algorithm_use`: `{algorithm → {kex, sig, unclassified} × {counted, discounted}}`;
  - `pqc_by_class`: `{token, std_class, param_set → count}`.
- **Who derives.** `pqc.ts` runs inside `sealScan` over the fact records. It does not read the envelope.
- **Re-derivation.** It means "same fact records → same block", not "rebuild from `report.json`".
 The inventory is grouped by normalized algorithm plus `std_class`/`param_set`. Status strings come from the profile table in config.md (IR 8547 rows or CNSA 2.0 rows). Effort counts are listed in the `pqc-readiness` spec.

**D8 — Gate flags are separate from `--strict`.**
- The gate uses `--pqc-min-verdict` and `--pqc-strict`.
- This revises the explore-session plan to reuse `--strict`, for two reasons:
  - `--strict` is the offline zero-socket mode;
  - it is rejected with `--repo` and joins the fingerprint, so reusing it would couple PQC gating to an unrelated scan mode and change the headline fingerprint.
- The gate trips with exit `3`, like `--fail-under`.

**D9 — Contract shape.**

```ts
interface PqcReadiness {
  profile: 'nist' | 'cnsa2'; profile_source: string;
  score: number | null; uncapped_score: number | null;
  capped: boolean; cap_reason: string | null;
  verdict: PqcVerdict;                       // ranked ∪ unranked
  grades: { exposure: RowScore; agility: RowScore; strength?: RowScore };
  confidence: 'low' | 'medium';              // min over input rows (SEC-13 is estimated)
  scope_limited: boolean;                    // any input row graded scopeLimited
  inventory: PqcInventoryEntry[];
  effort: PqcEffort;
  not_examined: string[];
  uncovered_ecosystems: string[];
}
```

`PQC_VERDICT_RANK` and `PQC_PROFILES` are exported beside `BAND_FLOORS`.

## Risks / Trade-offs

- **[Risk] Grades and verdict disagree in tone**, for example `quantum-safe` at score 50 when exposure is 3, adoption is standard and agility is 0. → The verdict answers "are you exposed", the score adds agility. The spec scenario and the rendered cap or score line make both visible. Revisit after sample scans.
- **[Risk] SEC-13 is always `estimated`**, so every PQC block has low or medium confidence. → `confidence` is carried and rendered, never hidden.
- **[Risk] The `unclassified` use bucket is large for Java and Go `KeyPairGenerator`-style APIs.** → It is reported honestly. Narrowing it is a rule-pack follow-up, not a reason to guess.
- **[Risk] IR 8547 is revised.** → `profile_source` is pinned and the profile table lives in config.md. A revision is a deliberate config change with release notes.
- **[Risk] Sample re-seal churn.** → Samples are re-sealed once, in this change, by the release engine.

## Migration Plan

1. Rule pack 1.2 facts (no grade change, proven by fixture parity).
2. config.md §6 and compile.
3. Contract type.
4. `pqc.ts`, then seal.
5. Renderers, CLI and Action.
6. Re-seal the samples.

Rollback: revert the release. Envelopes with `report.pqc` stay readable by older readers, because the block is optional and ignored by them.
