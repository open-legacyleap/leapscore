# Tasks

Regression references for every fix are the 2026-12-06 trial scans (design.md, Evidence). Each fixture below reproduces the shape of the referenced file. Third-party code is never copied.

## 1. Evidence ordering (defect 1)

- [x] 1.1 Add a severity-first comparator to `crypto/disclosure.ts` and use it for SEC-12's ordered list, worst finding and pointers, and for SEC-11's ordering (design D1). Verify with a new `crypto-detectors.test.ts` case: a core Yellow `cnsa-strength` in `a/CryptoUtil.java` plus a core Red MD5 in `b/HashingAssignment.java` gives a basis naming `broken-hash@b/HashingAssignment.java` and a first pointer to that file. Confirm the test fails on the current engine.
- [x] 1.2 Update SEC-12 §10 of the indicator file so the evidence string's "worst" is defined as the most severe finding. Verify `npm run check:documentation-structure` passes.

## 2. SEC-12 detection accuracy (defects 2, 3)

- [x] 2.1 Add per-file Python import binding for `from hashlib import md5|sha1 [as x]` and `from Crypto.Hash import MD5|SHA1`, with file-local bare-call rules gated by security context (design D2). Verify:
  - a positive fixture under `fixtures/crypto/py/positive/` (dvpwa shape: `from hashlib import md5` then `pwd_hash == md5(password.encode()).hexdigest()`) yields a Red `broken-hash`;
  - a negative fixture with `from hashlib import md5` used for a file checksum yields none.
- [x] 2.2 Exclude the enclosing function's declared name from the suppression window (design D3). Verify a Go fixture with `func Md5Sum` around `md5.New()` and no other context is no longer counted as suppressed.
- [x] 2.3 Add one-hop same-file wrapper context (design D3), with tests for each outcome:
  - govwa shape (`pass := Md5Sum(r.FormValue("password"))` in the same file): a Red finding at the `md5.New()` line;
  - `fileChecksum` wrapper used only for checksums: suppressed, with the `suppressed` count incremented;
  - a wrapper with no calls: unchanged behaviour.
- [x] 2.4 Document D2 and D3 in SEC-12 §6 (detection recipe, including the one-hop/same-file limit) and the suppression notes. Verify the documentation check passes.

## 3. SEC-13 inputs (defects 4a, 4b, 9)

- [x] 3.1 Trace why a root `requirements.txt` without `pyproject.toml` is not discovered on a local scan, and fix it in `ecosystem.ts`/`deps.ts` (design D4). Verify with a fixture tree containing a Dockerfile plus a root `requirements.txt` that pins `connexion[swagger-ui]==2.14.2`, `flask==2.2.2` and `PyJWT==2.6.0`:
  - ECOS-02 no longer reports "no dependency manifest";
  - SEC-13 lists `PyJWT`.
- [x] 3.2 Match crypto library names under PEP 503 normalisation (`PyJWT` = `pyjwt`). Verify a unit test resolves `PyJWT`, `pyjwt` and `py-jwt` consistently against `KNOWN_CRYPTO_LIBS` and the snapshot.
- [x] 3.3 Replace `CONFIG_SELECTED` with the two accepted shapes from design D5. Verify the table-driven tests:
  - positives: `config.get('JWT_ALGORITHM')`, `os.environ["JWT_ALG"]`, `settings.SIGNING_ALGORITHM`, `@Value("${jwt.algorithm}")`, `viper.GetString("crypto.kem")`, `algorithm=settings.JWT_ALG`;
  - negatives: `jwt.decode(t, app.config.get('SECRET_KEY'), algorithms=["HS256"])` and `key = os.environ["SIGNING_KEY"]`.
- [x] 3.4 Gate runtime rows on declared manifests (design D10). Verify:
  - a Maven fixture with browser JS and no `package.json` has no `node` row;
  - a fixture with `package.json` `engines.node` still has a `node` row with the declared floor.
- [x] 3.5 Document D4, D5 and D10 in SEC-13 §5–§7. Verify the documentation check passes.

## 4. SEC-13 grading (defect 10)

- [x] 4.1 Cap SEC-13 at 2 when there are no direct call files and no non-runtime crypto library, and add the "agility not demonstrable" basis clause in `scoring/scorer/mvp.ts` and `detectors/sec13.ts` (design D11). Verify:
  - a scorer test where the VAmPI shape (no calls, no libraries, config-selected true) scores 2 with the clause in the reason;
  - existing SEC-13 0/1/2/3 scorer tests still pass.
- [x] 4.2 Update SEC-13 §3 criteria and §8 predicates for the cap. Verify `npm run compile:rubric` and `npm run check:rubric-consistency` pass.

## 5. Path classification (defect 5)

- [x] 5.1 Add the compound-stem core test for `security|auth|crypto|password` endings (design D6). Verify `pathclass` unit tests:
  - `lib/insecurity.ts` → core;
  - `app/controllers/api/v1/users_controller.rb` → core;
  - `agessh/encrypted_keys.go` → core (unchanged);
  - `lib/obscurity.ts` → non-core;
  - every existing path-class case is unchanged.
- [x] 5.2 Record the compound-name rule in SEC-11 §10 (Scope/overlaps core classification). Verify the documentation check passes.

## 6. Hybrid credit (defects 6, 7)

- [x] 6.1 Extend the hybrid identifier set with code identifiers, and mark key-exchange findings in files that carry one as `pqc` / `hybrid-component` (design D7). Add `hybrid_components` to SEC-11 facts. Verify fixtures:
  - a Go file with an `mlkem768x25519` recipient using `ecdh.X25519()` → X25519 credited, `vulnerable_counted` excludes it;
  - the same file also calling `ed25519.Sign` → Ed25519 still counted;
  - a file with ML-KEM but no hybrid identifier → X25519 still counted.
- [x] 6.2 Move the hybrid-line exemption into the shared line loop for every file family (design D8). Verify a compose fixture with `DEFAULT_GROUPS: "x25519:x448:prime256v1:secp384r1:mlkem768:X25519MLKEM768"` yields PQC adoption, no SEC-11 group finding and no SEC-12 P-256 finding.
- [x] 6.3 Update SEC-11 §6 step 4 and §7 (fact schema `hybrid_components`). Verify `npm run compile:rubric` and the documentation check pass.

## 7. PQC snapshot coverage (defect 8)

- [x] 7.1 For `golang.org/x/crypto`, `io.jsonwebtoken:jjwt` and `jjwt-api`, `com.auth0:java-jwt`, `System.IdentityModel.Tokens.Jwt` and `PyJWT`, research the first release that exposes ML-KEM, ML-DSA, SLH-DSA or a hybrid group through the public API, and record the upstream release URL. Use `null` when none exists (design D9). Verify every new row has `source_url` and that `npm run check:schemas` accepts `pqc.json`.
- [x] 7.2 Bump the snapshot version through `tooling/scripts/refresh-snapshots.ts` and update `snapshots/README.md`. Verify `pqc-snapshot.test.ts` passes and a fingerprint test shows the new snapshot version changes `score_fingerprint`.

## 8. Version, bundle and rubric regeneration

- [x] 8.1 Bump `RULE_PACK_VERSION` to `1.1` and the engine version to the next minor per `docs/releases/` runbook (design D12). Verify `npm run release:guard` is consistent and SEC-11/12/13 bases print `v1.1`.
- [x] 8.2 Run `npm run compile:rubric` and `npm run build:cli`. Verify `npm run check:rubric-consistency`, `npm run check:dist` and `npm test` pass.
- [x] 8.3 Re-scan the 2026-12-06 reference clones (dvpwa, govwa, VAmPI, WebGoat, juice-shop, age, oqs-demos) with the rebuilt bundle. Verify each "After" column of the design.md Evidence table holds, and record any divergence in this file before continuing.
  - **Re-scan result (2026-12-06, bundle engine 1.2.0, rule pack 1.1, fresh shallow clones):** defects 1, 2, 3, 4a, 4b, 5, 7, 8, 9 and 10 hold. WebGoat's worst SEC-12 finding is the Red `broken-hash` at `HashingAssignment.java:39`; dvpwa `sqli/dao/user.py:41` and govwa `user/user.go:160` score SEC-12 0; VAmPI lists `PyJWT@2.6.0=none`, config-selected false, SEC-13 1; oqs-demos has no P-256 finding (SEC-12 3, SEC-11 2 from `haproxy.cfg` ECDHE cipher list); WebGoat and juice-shop emit no `node` runtime row.
  - **Divergence, defect 6 (age): the "After" does not hold on age.** SEC-11 is 1 with X25519×12 still counted, all non-core: `x25519.go` (4, a genuinely classical recipient), `agessh/agessh.go` (6), and `plugin/encode.go` (2). `pq.go` has no X25519 call site, because age's hybrid goes through `hpke.MLKEM768X25519()`. In `plugin/encode.go`, `EncodeHybridRecipient` calls `ecdh.X25519()` next to `crypto/mlkem`, but names the construction only as `MLKEM768-X25519` in a comment and `EncodeHybridRecipient`, neither of which is in the D7 identifier set. Nothing was changed for this: widening the identifier set (for example hyphenated `MLKEM768-X25519` or `Hybrid` names) is outside D7 as written and needs a decision. Circl was not re-scanned.
  - `age` SEC-12 is 2 (Yellow only, discounted Red in tests) and SEC-13 is 1, both as expected.

## 9. Public-repository samples

- [x] 9.1 Confirm `report.sample` is outside `score_fingerprint` and is not read by any score rendering. Verify with a test that toggling it leaves the fingerprint unchanged.
- [x] 9.2 Seal remote scans, one at a time and without a token, using `--repo <owner/repo> --engine-ref <this commit>`, for `juice-shop/juice-shop`, `digininja/DVWA`, `OWASP/wrongsecrets`, `open-quantum-safe/oqs-demos` and `rosenpass/rosenpass` (design D13). Set `report.sample: true` and commit each as `apps/site/lib/samples/<owner>__<repo>.json`. Verify every envelope's `engine_version`/`engineSha7` matches the rebuilt engine and `meta.repoUrl` is the GitHub URL.
  - Sealed 2026-12-06 with the rebuilt bundle (engine 1.2.0, `engineSha7` `1c00d33`), remote, one at a time, no token. Every envelope's `meta.repoUrl` is the GitHub URL. Scanned commits: `juice-shop/juice-shop` `bbcf269`, `digininja/DVWA` `502ac15`, `OWASP/wrongsecrets` `a83ae1b`, `rosenpass/rosenpass` `e8356f6`, `FiloSottile/age` `27282b6`.
  - File names are lowercased (`digininja__dvwa.json`, `owasp__wrongsecrets.json`): the site's slug rule is lowercase kebab-case and GitHub names are case-insensitive. The rule now also accepts one `__` between owner and repo.
  - `open-quantum-safe/oqs-demos` was sealed too (SEC-11 2, SEC-12 3, SEC-13 2) and then swapped out; see 9.3.
- [x] 9.3 Add a grade-spread test over the committed set (SEC-12 0–3, SEC-11 0, 3 and one of 1/2, all graded, SEC-13 not a single grade), per the sample-reports spec. If it fails, swap a sample from the D14 replacement pool and record the swap here. Verify the test passes.
  - **Swap (D14):** `open-quantum-safe/oqs-demos` no longer shows its intended SEC-12 = 2 (the P-256 finding on the hybrid group line is gone, so it scores SEC-12 3), and no committed sample then showed SEC-12 = 2. Replaced by `FiloSottile/age`, the first repository in the D14 pool (SEC-11 1, SEC-12 2, SEC-13 1). Final set: juice-shop 0/0/1, DVWA 3/0/1, wrongsecrets 2/1/1, age 1/2/1, rosenpass 3/3/1, maven-multi-module 3/3/2 (SEC-11/SEC-12/SEC-13).
  - The age page shows SEC-11 = 1 with X25519 still counted; see the 8.3 divergence.
- [x] 9.4 Re-seal `maven-multi-module.json` with the rebuilt engine and update the identity-card pins. Verify `apps/site` tests pass.
  - Re-sealed locally with `--strict --engine-ref 1c00d33` (engine 1.2.0, scanned commit `1c00d33`); the identity-card and score-consistency pins follow. Headline score is unchanged at 10.9.
- [x] 9.5 Render the repository link and short scanned commit on the gallery row and the identity card for public-repository samples, and keep the illustrative label before the first score. Verify site tests assert the link, commit and label order for `juice-shop__juice-shop`.
- [x] 9.6 Replace the "real scans of checked-in synthetic fixtures" copy and the metadata description in `apps/site/app/samples/page.tsx` with copy naming both fixtures and public repositories. Verify a site test asserts the new copy and that `npm run build` (site) produces every `/samples/<slug>` page.
  - Also updated the homepage sample line and the coverage-claim version (1.2.0), which the build asserts against the generated manifest.
- [x] 9.7 Maintainer review: open each new sample page in the built site and confirm it reads as illustrative and does not read as a verdict on the project. Record the decision per sample here, and swap any rejected sample from the D14 pool (re-run 9.3).
  - Maintainer review completed 2026-12-07; the published samples were accepted as illustrative and none was swapped.

## 10. Release notes and integration

- [x] 10.1 Add release notes under `docs/releases/` covering:
  - the SEC-11/12/13 grade movement and the reason for each (defects 1–10);
  - the ECOS change for root `requirements.txt` repositories;
  - the new snapshot and rule-pack versions;
  - the new samples.

  Verify `npm run check:documentation-structure` passes.
- [x] 10.2 Run `npm run release:gates`. Verify every check, the bundle-parity check and all workspace suites pass.

## Workflow follow-up

- Archive the change after review, and sync the `cryptographic-posture` and `sample-reports` deltas into `openspec/specs/`.
