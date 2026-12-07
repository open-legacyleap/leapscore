# Proposal

## Why

Trial scans of 20 public repositories with the 1.1.0 engine (2026-12-06) showed that the SEC-11/12/13 rule pack grades several targets wrongly. Two deliberately insecure apps that hash passwords with MD5 score a clean SEC-12 = 3 (dvpwa, govwa). An API that hardcodes `HS256` and depends on PyJWT scores SEC-13 = 3 (VAmPI). WebGoat's SEC-12 reason cites a broken primitive while its evidence points at a CNSA-strength finding. The one committed sample (`maven-multi-module`) scores 3 / 3 / 2 on these rows, so the site demonstrates none of the post-quantum indicators. These defects must be fixed before any crypto-heavy sample is published, because a published page would display them.

## What Changes

- **Evidence ordering (SEC-12):** the "worst" finding and the leading evidence pointers rank by severity first (Red before Yellow), then path class, then file and line.
- **Python digest imports (SEC-12):** MD5/SHA-1 imported by name (`from hashlib import md5` then `md5(...)`) is detected like the qualified call.
- **Suppression scope (SEC-12):** non-security suppressions are judged on the digest's use (ETag, cache key, checksum identifiers at the call), not on the name of a wrapper function such as `Md5Sum`.
- **Library discovery (SEC-13):** a root `requirements.txt` is discovered as a Python manifest, so libraries such as PyJWT reach SEC-13. This also corrects ECOS rows that reported "no dependency manifest".
- **Config-selected algorithms (SEC-13):** only an algorithm identifier read from configuration or the environment counts. A line that reads a key or secret from config while the algorithm is a literal does not.
- **Core-path classification:** security names at the end of compound stems (`insecurity.ts`) classify as core. Narrowing `key`/`user` was considered and rejected: it would demote genuine account and key-handling files such as `users_controller.rb`.
- **Wrapped digests (SEC-12):** when MD5/SHA-1 sits inside a same-file wrapper function, the security context at the wrapper's call sites counts as the digest's context.
- **Hybrid constructions in code (SEC-11):** a classical key-exchange component (X25519, ECDH) used inside a recognised hybrid ML-KEM construction is credited as hybrid, not counted as classical-only. Signatures are not exempted.
- **Hybrid-line exemption everywhere:** a line that lists a hybrid or PQC group does not also yield a P-256 (or other classical-group) finding, in any file family.
- **PQC snapshot coverage:** add researched rows for widely used crypto and JWT libraries the snapshot currently resolves to `unknown`: `golang.org/x/crypto`, `io.jsonwebtoken:jjwt*`, `com.auth0:java-jwt`, `System.IdentityModel.Tokens.Jwt`, `PyJWT`. Snapshot version bumps.
- **Runtime rows (SEC-13):** a runtime row (`node`, `jdk`, `dotnet`, `go-stdlib`) is emitted only when that ecosystem's manifest is present in the tree, so browser-side JavaScript no longer adds an undeclared `node` runtime.
- **No credit for absence (SEC-13):** a tree with no crypto call sites and no crypto libraries cannot score 3, and the basis states that agility could not be demonstrated.
- **Crypto showcase samples:** after the fixes, publish sealed envelopes of public repositories as committed samples, at least one per SEC-11 and SEC-12 grade from 0 to 3, with attribution. Candidates: `juice-shop/juice-shop`, `digininja/DVWA`, `open-quantum-safe/oqs-demos`, `rosenpass/rosenpass` (core), plus `OWASP/wrongsecrets` for SEC-12 = 1. The gallery copy stops claiming every sample is a synthetic fixture.
- **BREAKING (score):** SEC-11/12/13 grades change for affected targets, the rule-pack version moves to `1.1`, and the PQC snapshot version moves, so `score_fingerprint` changes. The committed `maven-multi-module` sample is re-sealed.

## Capabilities

### New Capabilities
<!-- none -->

### Modified Capabilities
- `cryptographic-posture`: evidence severity ordering; direct-import digest detection; use-scoped suppressions; config-selected precision; compound-name core classification; code-level hybrid credit and a hybrid-line exemption in every file family; manifest-gated runtime rows; no top SEC-13 grade from absence; requirements.txt libraries resolved.
- `sample-reports`: samples may be sealed scans of public repositories with attribution and pinned commit; the gallery describes its sources accurately; the sample set demonstrates the cryptographic-posture grade range.

## Impact

- **Scanner:**
  - `apps/scanner/src/scan/crypto/` (`rules.ts`, `index.ts`, `pathclass.ts`, `disclosure.ts`).
  - `detectors/sec11.ts`, `sec12.ts`, `sec13.ts`.
  - Manifest discovery (`ecosystem.ts` / `deps.ts`).
  - `snapshots/pqc.json`, scorer reasons in `scoring/scorer/mvp.ts`.
  - Rebuilt `dist/leapscore-scan.mjs`.
- **Rubric docs:** SEC-11/12/13 indicator files (§6–§8 detection, predicates and statusing); regenerated `rubric.json` and sheets.
- **Site:**
  - New envelopes in `apps/site/lib/samples/`.
  - Gallery copy in `apps/site/app/samples/page.tsx`.
  - The re-sealed `maven-multi-module.json` and the identity-card pins that follow it.
- **Tests:** crypto rule, detector and path-class suites gain one regression case per defect above; sample-manifest and site tests cover the new samples.
- **Release:** release notes flag the SEC-11/12/13 score movement.
- **Out of scope:**
  - Remote-scan robustness: the GitHub rate limit, and the crash when `GH_TOKEN` is set.
  - Overall-score calibration: every scanned repo seals Critical.
  - A gate fed by crypto rows.
  - New ecosystems such as C.
