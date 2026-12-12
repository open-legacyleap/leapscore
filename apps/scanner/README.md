# leapscore-scan

Local-first legacy/maintainability scanner. Published as the unscoped npm package
`leapscore-scan`, so the package name and the command name are the same. Default entry
scans a local directory — no clone, no GH-API:

```sh
npx leapscore-scan scan ./claims-core --out ./out
npx leapscore-scan scan ./app --strict --out ./out
npx leapscore-scan --repo vercel/next.js --out ./out
```

Prerequisite: Node.js 20 or newer. A registry install needs no repository checkout and no
build step; the package is a single readable bundle with zero runtime dependencies.

`--out <dir>` always receives all three files: `report.json` (machine),
`report.html` (self-contained, no external assets), `report.md` (pasteable).
Stdout prints one line: score/band, gates, coverage, threshold state, plus the
tracked assessment URL once.

Exits: `0` pass · `1` crash · `2` usage-or-refused · `3` threshold trip
(`--fail-under <0-100>`, evaluated after seal; files are still written).

`--strict` is zero-socket mode (vendored snapshots only; any network attempt
aborts) and conflicts with `--repo` (exit 2, before any work).

## Entry point

`leapscore-scan` runs the built release artifact — `apps/scanner/dist/leapscore-scan.mjs`, a
single readable ESM bundle with zero runtime dependencies (JSON assets inlined; `git` is
the only binary it spawns). It runs on stock Node ≥ 20; nothing else. The build is
`npm run build:cli` at the repo root, and the root `prepare` script runs it on every
`npm install`. All install topologies point at the committed launcher
`apps/scanner/bin/leapscore-scan.mjs`, which execs that artifact, and all of them must stay
wired:

- **Registry install (primary):** `npx leapscore-scan …` or a local/global install of the
  published package. The tarball carries the launcher, the bundle, `README.md`, `LICENSE`,
  and the manifest; the installed version is stamped into the bundle, so the sealed
  `engine_version` equals the installed package version. No checkout, no build step.
- **Workspace install:** `apps/scanner/package.json` declares
  `"bin": { "leapscore-scan": "./bin/leapscore-scan.mjs" }`. A `npm install` at the repo root
  links `node_modules/.bin/leapscore-scan` to the launcher, so the command runs from any npm
  context — `npm run`, `npm exec`, Action scripts. Invoke it as `leapscore-scan …`; do not
  fall back to `npx tsx apps/scanner/bin/scan.ts` (that form bypasses the wiring and hides a
  broken shim).
- **Git install (secondary; exact-commit pinning):** a git install of this repo installs
  only the root package, so the root `package.json` `bin` block keeps the same
  `leapscore-scan` → `apps/scanner/bin/leapscore-scan.mjs` mapping. Use it to pin a commit
  (`npx -p "github:open-legacyleap/leapscore#<sha>" leapscore-scan …`), not as the primary
  install path; it installs the monorepo and runs `prepare`.

**Why the launcher, not the bundle:** npm links `node_modules/.bin/*` during reify, before
the root `prepare` script runs, and it skips a `bin` target that does not exist yet — so a
mapping straight at the gitignored `dist/leapscore-scan.mjs` yields *no shim at all* on a
clean checkout, and the command is unreachable even though the bundle is built a moment
later. The launcher is committed, so the shim is always linked; it execs the bundle as
`node <bundle>` (preserving the artifact's `argv[1]` and exit codes) and fails loudly,
naming `npm run build:cli`, when the bundle is missing.

The workspace `bin` is the local authority: the shim is generated from it, and any
rename must move it there. `npm run check:bin-wiring` at the repo root enforces both
sides — declaration parity across topologies and a resolving, executable shim.

## Score badge

`--badge <path>` writes a self-contained score badge SVG beside the report trio,
plus a copy-paste embed snippet at `<name>.snippet.md`:

```sh
leapscore-scan scan ./claims-core --strict --out ./out --badge ./docs/leapscore-badge.svg
```

The badge states four facts — band, score, coverage, and the scan month — and is
a derived view of the sealed envelope: it never changes `report.json`,
`report.html`, `report.md`, or `score_fingerprint`. Its coverage is the same
`(measured + estimated) / (measured + estimated + unknown)` quantity that gates
headline suppression, so a printed score and a printed coverage cannot
contradict each other. Fixtures (`report.sample`) and delta documents are
refused (exit 2) rather than emitting a badge with nothing real to cite.

**Regenerate in CI; never hand-edit the date.** The month is the *scan* month,
not the generation date, so re-rendering an old report keeps the old month. The
only way to refresh a badge is to run a new scan — a badge that says `2026-10`
in 2028 is correctly saying the scan is old.

The snippet carries both forms. The CLI's deployment is stateless and does not
host sealed reports, so the default snippet embeds the badge without a per-run
link: the host page supplies any link it can actually resolve. Markdown:

```
![LeapScore badge: score 62, band Moderate, 65% gradeable, measured October 2026.](docs/leapscore-badge.svg)
```

HTML:

```html
<img src="docs/leapscore-badge.svg" alt="LeapScore badge: score 62, band Moderate, 65% gradeable, measured October 2026.">
```

A deployment that does host sealed reports can set `linkReport` when rendering
the snippet; it then wraps the image in a provenance citation to the sealed
report. That link carries no assessment campaign parameters. The `alt` is the
full sentence, not "badge".

## PQC readiness badge

`--pqc-badge <path>` writes a second, separately labelled badge (`PQC readiness`) plus
`<name>.snippet.md`, derived only from `report.pqc`:

```sh
leapscore-scan scan ./claims-core --out ./out --badge ./docs/leapscore-badge.svg --pqc-badge ./docs/pqc-badge.svg
```

It states the verdict (and the score when ranked), the profile and the scan month, e.g.
`in-transition 67 · NIST · 2026-12`; unranked verdicts read `no crypto in source` or
`insufficient data` with no number. The claim takes the band tint of the matching severity.
Same rules as the score badge: it never changes the report or `score_fingerprint`, and the month
is the scan month. A refusal (no `report.pqc`, a sample) is printed on stderr and does not change
the exit code. The Action input is `pqc_badge`, the output `pqc-badge-path`. Both snippets fit on
one line:

```
![LeapScore badge](docs/leapscore-badge.svg) ![PQC readiness](docs/pqc-badge.svg)
```

## Cryptographic bill of materials (CBOM)

`--cbom <path>` writes a CycloneDX 1.6 JSON CBOM of what the crypto walk saw, in local-path and `--repo` modes.
It is opt-in, derived from the scan only (no change to the report or `score_fingerprint`), and written even when a gate trips:

```sh
leapscore-scan scan ./claims-core --out ./out --cbom ./out/cbom.cdx.json
```

The Action input is `cbom`, the output `cbom-path`. The file validates offline against the vendored CycloneDX 1.6 schema
(`npm run check:schemas`) and is byte-identical for identical scan content: `serialNumber` is a UUIDv5 of the score
fingerprint and `metadata.timestamp` is the scan time.

| Scan observation | CycloneDX |
|---|---|
| Algorithm use (RSA, ECDSA, ML-KEM-768, AES-256, SHA-512, …) | `cryptographic-asset`, `assetType: algorithm`; one per algorithm, parameter set and use; `primitive` from the use (`signature`, `key-agree`, `kem`, `combiner`, `block-cipher`, `ae`, `hash`, `mac`, `kdf`, else `unknown`) |
| Parameter set / curve | `parameterSetIdentifier` (`768`) / `curve`, only when visible in source; never guessed |
| NIST quantum security level | `nistQuantumSecurityLevel`: 0 for classical asymmetric; the FIPS 203/204/205 category for a named ML-KEM, ML-DSA or SLH-DSA set; AES-192 3, AES-256 5, SHA-384 4. Omitted otherwise |
| Every occurrence | `evidence.occurrences[{location, line}]`, sorted, with `leapscore:path_class=<class>` in `additionalContext`; none dropped |
| Committed key or certificate | `related-crypto-material` / `certificate` asset: algorithm, size and file only. No key bytes, certificate bodies or names |
| TLS / SSH configuration | `assetType: protocol` with `cryptoRefArray` to the groups and host-key algorithms it configures (a hybrid group also references its classical half) |
| Crypto library | `library` component: package URL, locked version, `leapscore:pqc_path` |
| Rule pack, covered and uncovered ecosystems, not examined, truncation | `metadata.properties` (`leapscore:*`); a truncated walk says the inventory is a lower bound |

Strong primitives the pack does not grade (AES-192/256, ChaCha20-Poly1305, SHA-384/512, SHA-3, HMAC, HKDF, PBKDF2, Argon2,
scrypt, bcrypt) are recorded as inventory-only findings: they appear in the CBOM and in `sec12.inventory` and enter no count or
grade. A CBOM produced by `leapscore-scan` never counts as a CBOM present for SEC-13 (its `metadata.tools` names the tool).
Static analysis only: an empty inventory is not evidence that no cryptography is used.

## SARIF output and code-scanning recipes

`--sarif <path>` writes a SARIF 2.1.0 log of the scan's located findings, in local-path and `--repo` modes. It is opt-in,
derived from the scan only (no change to the report or `score_fingerprint`), written even when a gate trips, and never
changes the exit code:

```sh
leapscore-scan scan ./claims-core --out ./out --sarif ./out/leapscore.sarif
```

The Action input is `sarif`, the output `sarif-path`. The log validates offline against the vendored SARIF 2.1.0 schema
(`npm run check:schemas`) and is byte-identical for identical scan content (no time, host or duration).

| Part of the log | Content |
|---|---|
| Rule | One per indicator with at least one result: id (`SEC-11`), canonical name, quick win and structural fix as help, `helpUri` to `/rubric/<NN>/<ID>` |
| Result | One per located occurrence of a row scoring 0-2. SEC-11 and SEC-12 list **every** finding from the crypto walk (uncapped); other rows use their sealed evidence pointers that name a file |
| Level | Grade 0 `error`, 1 `warning`, 2 `note`. An estimated row is at most `warning`. A test, fixture, example or vendored path is always `note`. No `security-severity` is set |
| `partialFingerprints` | `leapscore/v1`: sha256 of rule id, file, finding kind and algorithm (or pointer detail). Lines are excluded, so alerts survive edits above them |
| Run properties | Score fingerprint, runId, coverage counts, and `unlocated_rows`: rows scoring 0-2 with no file location (repository-level facts, a missing directory, `manifest:` markers). They are disclosed, never given an invented location |

`unknown`, `not_applicable` and `not_implemented` rows produce no result. Pointer-based rows emit only the files their
detector named, so a row's results can be fewer than the findings behind its grade; the report row has the full account.

**GitHub code scanning.** The Action never uploads: the scan step keeps `contents: read`. Upload in a separate step that holds `security-events: write`:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - id: leapscore
    uses: open-legacyleap/leapscore@v1
    with:
      sarif: leapscore-report/leapscore.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always() && steps.leapscore.outputs.sarif-path != ''
    with:
      sarif_file: ${{ steps.leapscore.outputs.sarif-path }}
      category: leapscore
```

**Jenkins.** No LeapScore plugin: run the CLI, then read the file with the Warnings Next Generation plugin's SARIF parser.

```groovy
stage('LeapScore') {
  steps { sh 'npx leapscore-scan scan . --out leapscore-report --sarif leapscore-report/leapscore.sarif' }
  post { always { recordIssues tools: [sarif(pattern: 'leapscore-report/leapscore.sarif', id: 'leapscore', name: 'LeapScore')] } }
}
```

**Azure DevOps.** Publish the log as a build artifact named `CodeAnalysisLogs`; the SARIF SAST Scans Tab extension renders it.

```yaml
- script: npx leapscore-scan scan . --out $(Build.ArtifactStagingDirectory)/CodeAnalysisLogs --sarif $(Build.ArtifactStagingDirectory)/CodeAnalysisLogs/leapscore.sarif
  displayName: LeapScore
  continueOnError: true
- publish: $(Build.ArtifactStagingDirectory)/CodeAnalysisLogs
  artifact: CodeAnalysisLogs
  condition: always()
```

## Generic CI (any pipeline, not just GitHub Actions)

The bundle is the portable unit: copy `leapscore-scan.mjs` (or the container image) into
any pipeline that can run `node ≥ 20`, or run the container:

```sh
# direct — one file, zero install beyond node
node leapscore-scan.mjs scan ./repo --out ./leapscore-report --strict --fail-under 53

# container — same artifact, same seal (verified byte-parity of score/band/fingerprint)
docker run --rm -v "$PWD/repo:/work/repo:ro" -v "$PWD/out:/work/out" leapscore-scan \
  scan /work/repo --out /work/out --strict
```

Exit-code contract (stable across CLI, Action, and container):

| exit | meaning | CI handling |
| ---- | ------- | ----------- |
| `0` | scan sealed, no gate tripped | pass |
| `1` | scanner crash | fail loudly; artifacts may be absent |
| `2` | usage error or refusal (bad path, `--strict`+`--repo`, incomparable ratchet, unreadable `LEAPSCORE_CLI`) | fail the invocation, not the repo |
| `3` | threshold trip (`--fail-under <0-100>` or `--fail-under-band critical|high|moderate|low`) | fail; the three report files are still written |

Gates run **after seal**, so a tripped gate still produces the full report trio —
archive the `--out` directory on every outcome (`if: always()` / `when: always()`),
that artifact is the evidence either way.

## Network posture

Two postures, no surprises:

- **Default local scan** may make allowlisted open-internet `GET` requests only:
  `registry.npmjs.org`, `pypi.org`, `proxy.golang.org`,
  `repo.maven.apache.org`, `packagist.org`, `crates.io`, `endoflife.date`,
  `osv.dev` (registry lookups, runtime-EOL tables, vuln DB).
- **`--strict`** opens zero sockets: detectors use vendored EOL/vuln snapshots
  and emit `unknown` with a re-run hint where live data would be needed. Any
  network attempt aborts the scan instead of degrading silently.

**Never-send rule:** code, file paths, and repository names never leave the
machine. Allowlisted hosts receive only registry/package identifiers and
version strings via `GET` — never source, paths, or repo names.

The only telemetry is the click on the tracked assessment URL
(`https://www.legacyleap.ai/legacy-codebase-assessment?utm_campaign=cli-scan-v1&band=<band>`) printed once on stdout and rendered in
HTML/Markdown.
