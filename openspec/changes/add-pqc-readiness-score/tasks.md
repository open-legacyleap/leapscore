# Tasks

## 1. Rule pack 1.2: standardization class, parameter set, use

- [x] 1.1 In `crypto/rules.ts`, keep the matched `token` and add `std_class` (`fips` | `non-standard`) and `param_set` to PQC findings; draft Kyber/Dilithium, SPHINCS, X-Wing, sntrup761, Falcon/FN-DSA, HQC and the `PQC-library` fallback classify `non-standard`. Verify: new `crypto-rules.test.ts` cases for each token class pass.
- [x] 1.2 Extract `param_set` from tokens (`GenerateKey1024`, `ML-KEM-768`, `mldsa87`, `MLKEM1024`) and from `der.ts` OIDs; `null` otherwise, never defaulted. Verify: rules tests cover named, OID and absent cases.
- [x] 1.3 Declare `use` (`kex` | `sig` | `unclassified`) on each classical rule whose API is unambiguous (Signature, jwt-alg, KeyAgreement, TLS groups, SSH Kex/HostKey) and emit it on findings. Verify: tests for `RS256` → sig, `KeyAgreement ECDH` → kex, `KeyPairGenerator RSA` → unclassified.
- [x] 1.3a Add uncapped SEC-11 aggregates `by_algorithm_use` and `pqc_by_class` (design D7). Verify: a fixture with more findings than `MAX_LISTED` reports the full counts.
- [x] 1.4 Bump the rule-pack version to `1.2` and update the SEC-11 §6–§7 fact schema in `docs/rubric/indicators/04-security-compliance/SEC-11-quantum-vulnerable-asymmetric-crypto.md`. Verify: `npm run check:schemas` and `npm run check:rubric-consistency` pass.
- [x] 1.5 Prove grade parity: every SEC-11/12/13 grade and status on the crypto fixtures and the committed public samples is unchanged. Verify: a parity test in `crypto-detectors.test.ts` compares grades before and after.

## 2. Shared configuration and contract

- [x] 2.1 Add `config.md` §6 "PQC readiness": profile table with source, grades and standard rule; per-profile status strings from IR 8547 Tables 2–5 and CNSA 2.0; equal grade weights; the cap rule as High floor − 1; verdict ranks. Verify: the section renders and cites IR 8547 table numbers.
- [x] 2.2 Extend `tooling/scripts/compile-rubric.ts` to carry §6 into `rubric.json`, `rubric.ts` and a generated sheet section, with `--check` covering it. Verify: `npm run compile:rubric` then `npm run check:rubric-consistency` pass, and a hand-edited weight fails the check.
- [x] 2.3 Add `PqcReadiness`, `PqcVerdict`, `PQC_VERDICT_RANK` and `PQC_PROFILES` to `packages/contracts/src/index.ts`, with `report.pqc` optional. Verify: contracts type-assertion tests pass, and a fixture envelope without `pqc` still type-checks.

## 3. Derivation and seal

- [x] 3.1 Implement `src/scan/scoring/pqc.ts`: exposure, agility and strength grades, combination, cap, verdict ladder (design D4, in order), inventory, effort, not-examined and uncovered ecosystems. Verify: a table-driven test covers every D4 row under both profiles, plus the spec scenarios (67, 26-capped-from-33, 17-not-capped).
- [x] 3.2 Call it from `sealScan` after rows are graded; seal `report.pqc` and leave it out of the fingerprint payload. Verify: `deterministic-scoring.test.ts` gains cases showing (a) `nist` vs `cnsa2` share a `score_fingerprint` and headline, and (b) re-derivation from the same fact records reproduces the block byte-for-byte, and (c) a byte-capped walk yields `scope_limited: true`.
- [x] 3.3 Thread the profile from the CLI and local/remote orchestrators into seal. Verify: a seal test with `cnsa2` records the profile and a strength grade.

## 4. CLI, gate and Action

- [x] 4.1 Add `--pqc-profile`, `--pqc-min-verdict` and `--pqc-strict` to `bin/scan.ts` with usage text; reject an unknown profile, and `--pqc-strict` without a threshold, with exit `2` before any work. Verify: `workflow-scan-cli.test.ts` cases for both refusals.
- [x] 4.2 Evaluate the verdict gate after seal: exit `3` on trip, warn and pass on an unranked verdict, trip under `--pqc-strict`; report files are always written. Verify: CLI tests for trip, unranked warn, unranked strict, and `--repo` with `--pqc-strict` accepted.
- [x] 4.3 Print the stdout line `PQC: <verdict> (<score>/100 | unscored, <PROFILE>)` from the sealed block. Verify: the CLI test asserts the line.
- [x] 4.4 Add Action inputs `pqc_profile`, `pqc_min_verdict` and `pqc_strict`, outputs `pqc-verdict` and `pqc-score`, and the job-summary line; rebuild `action/dist`. Verify: `action/src/main.test.ts` covers pass-through and outputs; `npm run check:dist` passes.

## 5. Report surfaces

- [x] 5.1 Render the PQC section (score or verdict, profile source, cap statement, inventory table, effort lines, not-examined) in `renderMarkdown` and `renderHtml`, after the headline and before the top risks. Verify: render tests for scored, capped and `no-crypto-in-source`; the HTML stays offline (no external refs).
- [x] 5.2 Add a site `pqc-section.tsx` in the report view's verdict band, with inventory and effort collapsible and absent when `report.pqc` is missing. Verify: component tests for present, capped, unscored and absent blocks; `npm run check:site-boundary` passes.
- [x] 5.3 Re-seal the committed samples in `apps/site/lib/samples/` with the release engine so each carries `report.pqc`; check that the set spans at least `not-started`, `in-transition` and `no-crypto-in-source`. Verify: `apps/site/lib/sample-grade-spread.test.ts` asserts the verdict spread.

## 6. Integration and release

- [x] 6.1 Rebuild `dist/leapscore-scan.mjs`. Verify: `npm run check:dist` and `bundle-parity.test.ts` pass.
- [x] 6.2 Draft the release note section: the PQC readiness headline, "headline score impact: none", and "fingerprint era moves (rule pack 1.2 facts)". Verify: `npm run check:release-notes` passes against the release's notes file.
- [x] 6.3 Run `npm run release:gates`. Verify: it exits 0.
- [x] 6.4 Validate the change. Verify: `openspec validate add-pqc-readiness-score --strict` passes.

## Workflow follow-up

- Ship together with `add-pqc-badge`, `add-cbom-export` and `add-sarif-export` in one release.
- Archive after the release, which syncs `pqc-readiness` into `openspec/specs/`.
