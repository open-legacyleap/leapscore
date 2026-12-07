# Design

## Context

See proposal.md (Why). The rule pack is regex plus context windows (no AST, no dependency, add-pqc-readiness-indicators D3). One shared walk (`crypto/index.ts`) feeds SEC-11/12/13. Path class comes from `crypto/pathclass.ts`, and ordering helpers from `crypto/disclosure.ts`. SEC-13 joins the walk with `deps.ts` (manifest discovery in `ecosystem.ts`) and `snapshots/pqc.json`. Evidence for every defect below was collected by scanning shallow clones on 2026-12-06 (see the Evidence table). Those repositories are the regression references.

## Goals / Non-Goals

**Goals:**
- Fix every confirmed grading defect with a fixture-based regression test that fails on today's engine.
- Keep the rule pack regex-based, offline, deterministic, and free of new runtime dependencies.
- Publish public-repository samples only after the fixes, sealed by the fixed engine.

**Non-Goals:**
- Interprocedural or cross-file data flow (wrapper resolution stays within one file).
- C/C++ rule coverage, a crypto gate, and remote-scan robustness.
- Recalibrating the overall score.

## Evidence

| # | Defect | Reference (file:line) | Today | After |
|---|---|---|---|---|
| 1 | SEC-12 worst pointer ignores severity | WebGoat `lessons/cryptography/HashingAssignment.java` (Red MD5) vs `CryptoUtil.java:67` (Yellow) | basis cites Yellow | basis cites Red |
| 2 | `from hashlib import md5` missed | dvpwa `sqli/dao/user.py:41` | SEC-12 = 3 | 0 |
| 3 | `Md5Sum` name suppresses | govwa `user/user.go:160`, called at `:88` with `password` | SEC-12 = 3, suppressed 3 | 0 |
| 4a | root `requirements.txt` not discovered | VAmPI `requirements.txt` (`PyJWT==2.6.0`) | libraries [] | PyJWT listed |
| 4b | key-from-config read as config-selected | VAmPI `models/user_model.py:48` | config-selected = true | false |
| 5 | compound security stem non-core | juice-shop `lib/insecurity.ts` | non-core | core |
| 6 | X25519 inside hybrid KEM counted | age (`mlkem768x25519`), circl | counted classical | hybrid component |
| 7 | P-256 on a hybrid group line | oqs-demos `postgresql/docker-compose.yml:7` | Yellow P-256 | PQC adoption only |
| 8 | common libraries resolve `unknown` | `golang.org/x/crypto`, `jjwt`, `java-jwt`, `System.IdentityModel.Tokens.Jwt`, PyJWT | unknown | researched rows |
| 9 | `node` row from browser JS | WebGoat, NodeGoat, DVWA | `node@?=unknown` | no row |
| 10 | absence earns top SEC-13 | VAmPI (with 4b) | 3 | ≤ 2 |

## Decisions

**D1 — One severity-first comparator.** `disclosure.ts` gains a comparator that orders by severity rank (red, yellow, quantum, info), then path class, then file and line. SEC-12's `ordered` list, worst finding and pointers use it. SEC-11 keeps core-first ordering, because all its counted findings share one severity, but goes through the same helper.
*Alternative:* sort Red and Yellow separately in `sec12.ts` only. Rejected so all three rows share one ordering rule.

**D2 — Import-aware bare digest calls (Python).** The walker records, per file, names bound by `from hashlib import md5|sha1 [as alias]` (and `from Crypto.Hash import MD5`). For those names it applies a file-local bare-call rule `\b<name>\(` with the same `context: 'security'` gate.
*Alternative:* always match bare `md5(` in Python. Rejected because it would flag unrelated helpers that happen to be named `md5`.

**D3 — Use-scoped suppression and one-hop wrapper context.**
- **Suppression scope.** Suppression identifiers are tested on the window *after* removing the enclosing function's declared name. Names that contain the digest (`Md5Sum`, `sha1sum`) therefore no longer suppress by themselves. Shell `md5sum`/`sha1sum` commands still suppress.
- **Wrapper resolution.** When a digest call has no security or suppression context in its own window, the walker finds the nearest enclosing declaration (`func`, `def`, `function`, method signature) within 20 lines above it. It then tests the windows of every call to that name in the same file:
  - Any security context → finding.
  - Only suppression contexts → suppressed.
  - Neither → no finding (unchanged).
- **Limits.** One hop and one file only, so results stay deterministic and cheap.
- *Alternative:* cross-file call graph. Rejected as out of scope for a regex pack.

**D4 — Manifest discovery for root `requirements.txt`.**
- **Root cause.** Trace first, starting from the local-scan manifest enumeration in `ecosystem.ts`. The parser already accepts extras such as `connexion[swagger-ui]==2.14.2`.
- **Fix and test.** Add a fixture that mirrors VAmPI's layout (Dockerfile + root `requirements.txt`, no `pyproject.toml`).
- **Library recognition.** PyJWT is matched case-insensitively (PEP 503 normalisation) against `KNOWN_CRYPTO_LIBS` and the snapshot.
- **Side effect.** The fix also changes ECOS rows for such repositories; release notes say so.

**D5 — Config-selected means the algorithm comes from config.** `CONFIG_SELECTED` becomes two accepted shapes:
- (a) a config or environment access whose key or attribute names the algorithm, for example `config.get('JWT_ALGORITHM')`, `os.environ["JWT_ALG"]`, `settings.SIGNING_ALGORITHM`, `@Value("${jwt.algorithm}")`, `viper.GetString("crypto.kem")`;
- (b) an assignment or keyword argument whose value is such an access, as in `algorithm=settings.JWT_ALG`.

A literal algorithm on the same line as an unrelated config read no longer matches.

**D6 — Compound security stems.** `pathclass.ts` adds a second core test: a lowercase stem or segment *ending* in `security|auth|crypto|password`. The existing word-boundary regex is unchanged.
*Considered and rejected:* restricting `keys?` and `users?` to whole segments. It demoted `users_controller.rb` and `encrypted_keys.go`, which handle accounts and private keys.

**D7 — Hybrid components in code.**
- **Hybrid identifiers.** `HYBRID_GROUP` (already used for config) is extended with code identifiers: `mlkem\d+x25519`, `x25519mlkem\d+`, `X-?Wing`, `xwing`, `Kyber768X25519`, `sntrup761x25519`, `SecP256r1MLKEM768`.
- **Which findings are exempt.** In a source file containing such an identifier, key-exchange findings (X25519, X448, ECDH) become severity `pqc`, with kind `hybrid-component` and the classical algorithm retained. They count toward `pqc_adoption`, not `vulnerable_*`.
- **What stays counted.** Signature algorithms (RSA, ECDSA, Ed25519, DSA) are never exempted.
- **Granularity.** File-level, not line-level: the hybrid identifier and the X25519 call usually sit in different lines of the same construction.
- **Facts.** SEC-11 facts add `hybrid_components: n`.
- *Alternative:* require ML-KEM and X25519 within N lines. Rejected as brittle across code styles.

**D8 — Hybrid-line exemption in every file family.** The config-only rule "a line naming a hybrid/PQC group records adoption and counts no classical group on that line" moves into the shared line loop for all families. It covers both SEC-11 group rules and the SEC-12 `p256` rule.

**D9 — Snapshot rows, researched not assumed.**
- **New rows.** Add `go/golang.org/x/crypto`, `java/io.jsonwebtoken:jjwt` (and `jjwt-api`), `java/com.auth0:java-jwt`, `csharp/System.IdentityModel.Tokens.Jwt`, `py/PyJWT`.
- **How each row is filled.** Use the snapshot's existing selection rule: the first release exposing ML-KEM, ML-DSA, SLH-DSA or a hybrid group through the public API. Each row cites its upstream release record. A library with no such release is recorded with `pqc_min_version: null` (resolves `none`). It is never left out to dodge a grade.
- **Versioning.** Snapshot version bumps through `tooling/scripts/refresh-snapshots.ts`.
- **Expected effect.** WebGoat's SEC-13 0 most likely stays 0 (unknown becomes none), now on a cited basis rather than a coverage gap.

**D10 — Runtime rows follow declared ecosystems.** `resolveRuntimes` takes the ecosystems of `ctx.manifests` intersected with call-site ecosystems, instead of call-site ecosystems alone. Without a `package.json` there is no `node` row; without a `pom.xml` or `build.gradle` there is no `jdk` row; and so on.

**D11 — No top grade from absence.** `scoreSec13` caps at 2 when `direct_call_files = 0` and no non-runtime crypto library is listed. The basis adds "agility not demonstrable: no crypto call sites or libraries found in source". This matches the existing "never quantum-safe" disclosure on SEC-11. The rubric file's §3 and §8 predicates are updated together.

**D12 — Versioning and fingerprint.**
- **Rule pack.** `RULE_PACK_VERSION` → `1.1`.
- **Snapshot.** The snapshot version changes (D9).
- **Fingerprint.** Both feed provenance, so `score_fingerprint` moves.
- **Engine.** The engine version takes the next minor per the release runbook.
- **Rubric docs.** SEC-11/12/13 docs (§6, §8, §10) document D2, D3, D5, D7, D8, D10 and D11. `compile:rubric` regenerates the derived views.

**D13 — Sealing public-repository samples.**
- **How samples are sealed.** Remote scans (`--repo owner/repo --engine-ref <commit>`), run one at a time without a token (five scans stay within the anonymous limit). Remote envelopes carry `meta.repoUrl` and `repoSha`, and include the six GH-API detectors that a local scan omits.
- **Sample marker.** Each committed envelope gets `report.sample: true`, so badge minting refuses it. A task verifies that this field is outside `score_fingerprint` and outside every rendered score.
- **File naming.** `<owner>__<repo>.json`, which gives a stable path that doesn't depend on a timestamp.
- **Attribution.** The gallery row and identity card render the repository link and short commit from `meta`.

**D14 — Sample selection is verified, not assumed.**
- **Initial set.** `juice-shop/juice-shop` (SEC-11 0, SEC-12 0), `digininja/DVWA` (SEC-12 0, PHP), `OWASP/wrongsecrets` (SEC-12 1), `open-quantum-safe/oqs-demos` (SEC-11 2, SEC-12 2), and `rosenpass/rosenpass` (SEC-11 3, SEC-12 3).
- **Re-check after the fixes.** Re-scan the set with the fixed engine and check the grade-spread requirement with a test over the committed set.
- **Replacements.** If a repository no longer shows its intended grade, replace it from the 2026-12-06 candidate pool, in this order: age, circl, NodeGoat, railsgoat, dvcsharp-api, liboqs-python. Record the replacement in tasks.md.

## Risks / Trade-offs

- **Real projects show Critical overall.** oqs-demos and rosenpass are maintained projects, and every scanned repo seals Critical overall. → Each sample keeps the illustrative label and attribution. The maintainer reviews each rendered page before merge, and either can be swapped for a deliberately insecure app (D14 pool) if the page reads as a verdict on the project.
- **File-level hybrid credit can over-credit.** A file that mentions a hybrid identifier but also runs a separate pure-X25519 path will under-count. → The facts list `hybrid_components` separately so a reviewer can see what was credited.
- **One-hop wrapper context misses cross-file wrappers.** For example, govwa's `csa.go` calls `Md5Sum` from another file. → Accepted. The same-file case is the common legacy pattern, and the limitation is documented in SEC-12 §6.
- **Snapshot research may find "no PQC path" for popular JWT libraries.** That pushes more repositories to SEC-13 0. → This is the honest result. Release notes explain the movement.
- **Remote scans depend on anonymous GitHub API quota.** → Sealing is a one-time maintainer step. The fallback is waiting out the hourly window, never a local-scan envelope with hand-edited attribution.

## Migration Plan

1. Land the fixes and tests, then rebuild `dist`; `check:dist` keeps the bundle in step.
2. Recompile the rubric, then re-seal `maven-multi-module.json` and update the identity-card pins.
3. Seal and commit the public samples, then run the grade-spread test and the site tests.
4. Release notes flag the SEC-11/12/13 and ECOS movement.

Rollback is a revert of the change. Samples are build inputs only, and there is no stored state.
