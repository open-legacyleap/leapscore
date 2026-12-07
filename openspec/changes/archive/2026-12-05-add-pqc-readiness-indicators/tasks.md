# Tasks

## 1. Source verification

- [x] 1.1 Skipped by maintainer decision (2026-12-05). The NSA advisory (PP-26-4956) and the CNSA 2.0 milestone table could not be retrieved: the official hosts return 403 to automated fetches. The rubric relies only on the CNSA 2.0 algorithm list. Advisory details remain secondary-sourced, as recorded in `docs/releases/1.1.0-nsa-source-note.md` and the `proposal.md` caveat.

## 2. Rubric catalog (102 → 105, rows not yet scored)

- [x] 2.1 Author `docs/rubric/indicators/04-security-compliance/SEC-11-quantum-vulnerable-asymmetric-crypto.md` with all ten sections (identity, definition, 0–3 criteria, remediation, inputs, recipe, fact schema, status rules, gate hooks = none, evidence) per `specs/cryptographic-posture`; verify `npm run check:documentation-structure` parses it
- [x] 2.2 Author `SEC-12-weak-legacy-crypto-primitives.md` (estimated, low confidence, clamp [0,2], suppression rules documented); verify the same check
- [x] 2.3 Author `SEC-13-crypto-agility-pqc-readiness.md` (snapshot-backed library readiness, centralization, config-selected algorithms, CBOM presence); verify the same check
- [x] 2.4 Add the three rows to the SEC charter table in `04-security-compliance/README.md` (Standard indicators SEC-01–SEC-13); verify the charter-links check passes
- [x] 2.5 Update `tooling/checks/documentation-structure.ts` canonical count to 105; verify `npm run check:documentation-structure` passes and fails on a temporarily removed file
- [x] 2.6 Run `npm run compile:rubric` to regenerate `rubric.json`, `apps/site/lib/generated/rubric.ts`, and `docs/rubric/sheets/*`; verify `npm run check:rubric-consistency` and `npm run check:schemas` pass and the new rows seal `not_implemented` in an offline fixture scan
- [x] 2.7 Update the 102-count references in the report full-table builder, rubric-browser coverage copy, and the rubric-browser spec Purpose line (`openspec/specs/rubric-browser/spec.md`) to 105; verify site and scanner suites pass (`npm test`)

## 3. PQC-support snapshot

- [x] 3.1 Add `apps/scanner/src/scan/snapshots/pqc.json` with version, source note, and seed entries per design D7, each with an upstream release URL; confirm the Node and Python `cryptography` ML-KEM versions; verify the schema check accepts it
- [x] 3.2 Teach `tooling/scripts/refresh-snapshots.ts` / `snapshot-data.ts` to rebuild `pqc.json` and document the procedure in `snapshots/README.md`; verify a refresh run bumps the version with no hand edits
- [x] 3.3 Add `pqc.json` version to fingerprint inputs and report provenance; verify a test where only the PQC snapshot changes yields a different `score_fingerprint`

## 4. Crypto rule pack

- [x] 4.1 Implement the shared crypto rule pack module (rule list `{id, kind, ecosystem, algorithm, severity, re}`, single sorted-tree walk, `ctx.cache` reuse, byte-cap truncation flagged) per design D3; verify unit tests show one walk serves three callers
- [x] 4.2 Add path classification (`core`/`non-core`/`test`/`fixture`/`vendored`/`example`) per design D5; verify unit tests over representative paths in each class
- [x] 4.3 Add call-site and import rules for Java/Kotlin, JS/TS, Python, Go, C#, Ruby, PHP, Rust plus PQC-use rules (ML-KEM/ML-DSA/SLH-DSA/hybrid groups); verify per-ecosystem positive and negative fixtures under `apps/scanner/src/scan/__tests__/fixtures/crypto/`
- [x] 4.4 Add config/IaC rules (nginx/apache, OpenSSL `Groups`, ssh configs, Terraform KMS key specs) and JWT-alg rules; verify fixtures
- [x] 4.5 Add the minimal DER/PEM SubjectPublicKeyInfo reader for committed certs and keys (algorithm OID and size only, no bytes retained; keystores recorded opaque) per design D4; verify tests including a private-key PEM that produces an algorithm-only finding and still fires G1 only via SEC-02
- [x] 4.6 Add SEC-12 context and suppression logic (security-context window; `usedforsecurity=False`, ETag/cache/checksum, git-object suppression); verify negative fixtures produce no findings

## 5. Detectors and scoring

- [x] 5.1 Implement `detectors/sec11.ts` with facts, evidence pointers (core-classified file first), and the unseen-crypto basis disclosure; verify scenarios in `specs/cryptographic-posture` for SEC-11 as tests
- [x] 5.2 Implement `detectors/sec12.ts` sealing `estimated`/low with clamp [0,2] and `unknown` for uncovered ecosystems; verify SEC-12 spec scenarios as tests
- [x] 5.3 Implement `detectors/sec13.ts` resolving crypto libraries from manifests/lockfiles against `pqc.json` (absent → `unknown` path), centralization count, config-selected algorithms, and CBOM presence; verify SEC-13 spec scenarios as tests
- [x] 5.4 Add SEC-11/12/13 score predicates to the scorer and register the detectors as clone/local-capable with no gate hooks; verify `detector.contract.test.ts`, `detector-honesty.test.ts`, `gate-cap.test.ts` (no gate fires on worst-case crypto), and `deterministic-scoring.test.ts` pass
- [x] 5.5 Verify offline local scan: `npm run check:detector-isolation` passes and `cli-offline-scan` shows the three rows with no socket opened and identical fingerprints on repeat

## 6. Precision pass and gate decision input

- [x] 6.1 Run the scanner over the committed sample targets and at least three crypto-heavy OSS repos; hand-label findings per rule and record precision in a note under `docs/releases/`; drop or downgrade rules below the agreed bar; verify the note lists each rule's precision
- [x] 6.2 Record the G9 recommendation (gate or not, and exact trigger) in the same note for a follow-up change; verify the note exists

## 7. Presentation, release materials, and build

- [x] 7.1 Regenerate committed sample envelopes; verify `sample-seal-matrix.test.ts` and site sample pages build
- [x] 7.2 Update the README coverage statement (105 indicators, 34 detectors, 28 local, with version and date); verify the open-source-release-materials checks pass
- [x] 7.3 Draft release notes leading with the SEC score shift, new fingerprint inputs, and rollback path; verify the draft exists under `docs/releases/`
- [x] 7.4 Rebuild `dist/leapscore-scan.mjs` and the action dist; verify `npm run check:dist` and `npm run release:gates` pass

## Workflow follow-up

- Open a follow-up change for G9 if task 6.2 recommends a gate.
- Archive this change after review and release.
