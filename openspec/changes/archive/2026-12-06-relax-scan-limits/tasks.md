# Tasks

## 1. Limits model (bounded-only, no behaviour change)

- [x] 1.1 Add `ScanLimits`, the `BOUNDED` and `RELAXED` tables, the closed override-key list and `resolveScanLimits({ flag, overrides, env, entryPoint })` in `apps/scanner/src/scan/limits.ts`. Verify with unit tests covering precedence (flag > env > default), `LEAPSCORE_LIMITS` parsing with overrides, size/count normalization, and usage errors for an unknown profile, an unknown key and a safety-cap key
- [x] 1.2 Thread `ScanLimits` through `runLocalScan`, `runUnifiedScan` and `server.ts`, defaulting to `BOUNDED` everywhere. Verify `npm test --workspace leapscore-scan` passes unchanged
- [x] 1.3 Replace the module-local coverage constants with values from `ScanLimits`: detector and identity budgets, clone cap, `computeSampleN`, tree depth, the `secrets.ts` file/finding/commit counts, `sourcefiles.ts`, `testfiles.ts` and `git.ts` churn commits. Leave per-file caps, filters and rubric thresholds untouched. Verify with a test asserting every `BOUNDED` value equals the previous constant
- [x] 1.4 Verify the refactor changes no result: sealed sample-report fingerprints are unchanged and `budget-facts`/`budget-indicator` tests pass without edits

## 2. Relaxed profile behaviour

- [x] 2.1 Make every limit check correct with `Infinity`: `partitionByteCap`, the read wrappers in `local.ts`/`clone.ts`, `computeSampleN` (returns "full"), the tree walk and the module count checks. Verify with a fixture whose reads exceed 256 KB per detector, which seals with no coverage-limit truncation under `relaxed` and truncated under `bounded`
- [x] 2.2 Select the killer per profile (240 s / 30 min), with `LEAPSCORE_KILLER_MS` and the `killer` override taking precedence. Verify with unit tests on the resolved killer, and a test that a killer trip under `relaxed` still fails with `budget-exceeded` and no headline
- [x] 2.3 Verify per-file safety caps and relevance filters hold under `relaxed`: a large generated file is still counted in `files_skipped_large`, and `node_modules/` is still not walked
- [x] 2.4 Name the lifting profile or override in the "what it takes" text of every coverage-limit truncation (detector budget, `sampleN`, crypto walk, secrets, test files). Verify with snapshot tests on a bounded truncated row

## 3. Disclosure and fingerprint

- [x] 3.1 Add an optional `limits: { profile, overrides }` to `ContractMeta` in `packages/contracts`, written only when not plain `bounded`. Verify with contract tests that the field is absent for bounded runs and present for relaxed runs, and that `meta` still renders the run-history list
- [x] 3.2 Add the canonical limits string to the `computeScoreFingerprint` payload only when not plain `bounded`, keeping `FINGERPRINT_VERSION` at 3. Verify with tests that bounded fingerprints are unchanged and that relaxed fingerprints differ from bounded ones with identical facts
- [x] 3.3 Record the effective profile and overrides in the budget-phase trace entry. Verify with a trace test for each profile

## 4. Run diff classification

- [x] 4.1 Read the limits profile from `meta` in the differ, treating absence as `bounded`, and name a limits difference in the verdict as at least `comparable-with-coverage-change`. Verify with `run-diff.test.ts` cases: bounded vs relaxed, historical baseline without the field, and an identical-profile pair that stays `comparable`
- [x] 4.2 Classify rows truncated by a coverage limit in either run as `coverage-change` when profiles differ, taking precedence over `scored-change`; untruncated rows classify as before. Verify with tests for a SEC-12 lower bound that moved (coverage-change, no ratchet trip) and an untruncated ARCH-01 drop (scored-change, ratchet trips)
- [x] 4.3 Verify `baseline-diff.test.ts` and the ratchet tests pass, and that the headline decomposition still sums within rounding for a bounded-vs-relaxed pair

## 5. CLI, Action and hosted surface

- [x] 5.1 Add `--limits <profile>` and repeatable `--limit <name>=<value>` (plus `=` forms) to `apps/scanner/bin/scan.ts` and its usage text. Verify that exit `2` with no report files is produced for an unknown profile or key
- [x] 5.2 Add a `limits` input to `action.yml` that maps to `LEAPSCORE_LIMITS`, and rebuild the Action bundle. Verify `npm run check:dist` and `npm run check:bin-wiring` pass
- [x] 5.3 Keep `server.ts` resolving limits once at startup from its own environment with a `bounded` default, and ignore any request-supplied limits. Verify with a server test where a request carrying a limits parameter still runs `bounded`
- [x] 5.4 Flip the CLI and Action defaults to `relaxed`, and update tests that pin budgets so they select `bounded` explicitly. Verify `npm test` passes and a default CLI run's envelope records `relaxed`
- [x] 5.5 Document profiles, overrides, `LEAPSCORE_LIMITS`, the Action input and the new default in the README and the CLI docs, and update the 240 s killer wording in `docs/diagrams` sources where it is now profile-dependent. Verify that `npm run check:documentation-structure` and `npm run check:diagrams` pass

## 6. Integration

- [x] 6.1 Scan a large real repository locally under both profiles. Record the truncation counts, run time and peak memory in the change notes, and confirm `relaxed` shows no coverage-limit truncation and memory stays bounded by the per-file caps
- [x] 6.2 Run `openspec validate relax-scan-limits --strict` and fix any findings

## Workflow follow-up

- Archive the change after review, syncing the delta specs into `scan-limits`, `deterministic-scoring`, `report-envelope`, `run-diff` and `workflow-scan`.
