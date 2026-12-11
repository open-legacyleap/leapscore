# Proposal

## Why

Buyers now ask "how post-quantum compatible is this codebase, and how much work is the migration?" SEC-11/12/13 already find quantum-vulnerable crypto and grade migration cost (add-pqc-readiness-indicators). Their grades fold into the SEC category, though, so a repository with no PQC readiness at all loses only a few headline points. No surface states the answer against the NIST standards. NIST IR 8547 went final in October 2026, and OMB M-26-15 now sets PQC key-establishment and signature deadlines (2030-12-31 and 2031-12-31). This change makes the existing signal a separate, prominent, standards-anchored result without moving the headline.

## What Changes

- **PQC readiness block (`report.pqc`):** sealed with every report, derived at seal time from SEC-11/12/13 facts. It carries:
  - a 0–100 score;
  - a verdict ladder: `quantum-safe > in-transition > migration-owed > not-started`, plus the unranked `no-crypto-in-source` and `insufficient-data`;
  - an exposure cap;
  - an algorithm inventory with each algorithm's status under the profile's standard;
  - effort counts split into key exchange, signature and unclassified;
  - what was not examined.
- **Standard profiles:**
  - `nist` (default), sourced to NIST IR 8547 (2026-10) and FIPS 203/204/205 / SP 800-208.
  - `cnsa2`, which adds symmetric/hash strength and requires the Category 5 parameter sets.
  - The profile is selected with `--pqc-profile nist|cnsa2` and the Action `pqc_profile` input.
- **Scoring:**
  - The profile re-applies the existing SEC-11 and SEC-13 predicates (and SEC-12 CNSA-strength predicates under `cnsa2`) to the facts it keeps. The results are combined with equal weights, which `model/config.md` owns.
  - When exposure grades 0, the score is capped at the Critical ceiling and the cap is disclosed.
  - When no crypto is found in source, no number is given: the verdict is `no-crypto-in-source`.
  - Classically broken primitives (MD5, DES, RC4, ECB) stay in SEC-12 and the headline. They are not part of the PQC score.
- **Standardization status on findings (rule pack 1.2):**
  - PQC findings record whether the algorithm is NIST-standard (FIPS 203/204/205, SP 800-208) or non-standard. Non-standard covers pre-FIPS Kyber/Dilithium drafts, X-Wing, sntrup761, and not-yet-approved FN-DSA/HQC.
  - They also record the parameter set when it can be seen in source.
  - Classical findings record their use (key exchange, signature, or unclassified) where the matched rule states it.
  - SEC-11/12/13 grades are unchanged.
- **Opt-in verdict gate:**
  - `--pqc-min-verdict <verdict>` (Action input `pqc_min_verdict`) exits `3` when the sealed verdict ranks below the threshold.
  - An unranked verdict warns and passes, unless `--pqc-strict` is set, in which case it fails.
  - It is not a G1–G8 gate and never caps the headline.
- **Rendering:** the PQC section renders directly under the headline in `report.md`, `report.html` and the site report view. Stdout gets one summary line, and so does the Action job summary.
- **Headline-neutral:** no headline score, band, gate, coverage or row grade changes. The score fingerprint does change once, because SEC-11 facts gain fields (rule-pack version 1.2). The release notes state both.

## Capabilities

### New Capabilities
- `pqc-readiness`: the derived post-quantum readiness result. Covers standard profiles, graded inputs per profile, combination and exposure cap, the verdict ladder, the no-crypto rule, the inventory and effort disclosure, and the opt-in verdict gate semantics.

### Modified Capabilities
- `cryptographic-posture`: PQC findings carry standardization status and parameter set; classical findings carry key-exchange/signature use where the rule determines it.
- `report-envelope`: the sealed report carries an optional, derived-and-excluded `pqc` block.
- `report-rendering`: the PQC section renders in the verdict band of every report surface.
- `workflow-scan`: the CLI and Action accept the PQC profile and the verdict gate, and the exit-code map adds the PQC verdict trip.

## Impact

- **Contracts:** `packages/contracts` gains the `PqcReadiness` type, the verdict ladder and ranks, and the profile vocabulary. It is optional on `Report`, so no contract-version break.
- **Scanner:**
  - `src/scan/crypto/rules.ts` and `der.ts` (standardization status, parameter set, use).
  - `detectors/sec11.ts` (fact fields).
  - A new `src/scan/scoring/pqc.ts`, called from `seal.ts`.
  - `bin/scan.ts` (flags, gate, stdout line) and `src/scan/render.ts`.
  - Rebuilt `dist/leapscore-scan.mjs`.
- **Rubric:**
  - A new PQC section in `docs/rubric/model/config.md`, compiled into `rubric.json`, `rubric.ts` and the sheets.
  - SEC-11 §6–§7 (fact schema) and `cryptographic-posture` references.
- **Action:** `action.yml` gains the `pqc_profile`, `pqc_min_verdict` and `pqc_strict` inputs and the `pqc-verdict` and `pqc-score` outputs; the committed `action/dist` is rebuilt.
- **Site:** a PQC section component in the report view; committed sample envelopes are re-sealed so they carry `report.pqc`.
- **Release:** shipped with `add-pqc-badge`, `add-cbom-export` and `add-sarif-export` in one release. The notes state "headline score impact: none; fingerprint era moves (rule pack 1.2)".
- **Out of scope:**
  - A time-based effort estimate (needs calibration on real scans).
  - Runtime TLS probing.
  - C/C++ rule coverage.
  - A G-roster gate.
  - Any change to SEC-11/12/13 grades.
