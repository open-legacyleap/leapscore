# Spec Delta

## ADDED Requirements

### Requirement: PQC profile selection in the CLI and Action
The CLI SHALL accept `--pqc-profile <nist|cnsa2>`, defaulting to `nist`, in both local-path and `--repo` modes. The Action SHALL expose a `pqc_profile` input that passes through unchanged. An unknown profile SHALL exit `2` before any scan work. The selected profile SHALL be recorded in the sealed PQC block.

#### Scenario: CNSA profile from the CLI
- **WHEN** the CLI runs as `leapscore-scan ./app --out ./out --pqc-profile cnsa2`
- **THEN** the sealed PQC block records profile `cnsa2`

#### Scenario: Unknown profile
- **WHEN** the CLI runs with `--pqc-profile fips`
- **THEN** it exits `2` naming the accepted profiles and writes no report file

### Requirement: PQC verdict gate in the CLI and Action
The CLI SHALL accept `--pqc-min-verdict <quantum-safe|in-transition|migration-owed|not-started>` and `--pqc-strict`, evaluated after seal per the `pqc-readiness` capability. The Action SHALL expose `pqc_min_verdict` and `pqc_strict` inputs and `pqc-verdict` and `pqc-score` outputs. `--pqc-strict` without `--pqc-min-verdict` SHALL exit `2`. `--pqc-strict` SHALL NOT imply or conflict with `--strict`.

#### Scenario: Gate trips in the Action
- **WHEN** a workflow sets `pqc_min_verdict: in-transition` and the scan seals `not-started`
- **THEN** the step fails, the report artifacts are written, and the `pqc-verdict` output is `not-started`

#### Scenario: Strict without a threshold
- **WHEN** the CLI runs with `--pqc-strict` and no `--pqc-min-verdict`
- **THEN** it exits `2` naming the missing flag and writes no report file

#### Scenario: PQC strict with a remote target
- **WHEN** the CLI runs with `--repo owner/repo --pqc-min-verdict in-transition --pqc-strict`
- **THEN** the run is accepted, because `--pqc-strict` is not the offline `--strict` flag

## MODIFIED Requirements

### Requirement: Exit-code map
A sealed report (`complete` or `degraded`, gates fired or not) SHALL exit `0` unless `--fail-under <n>` or `--pqc-min-verdict <v>` trips, which exits `3`. `--fail-under` compares against the frozen-denominator headline; `--pqc-min-verdict` against the sealed PQC verdict. Gate and score verdicts live in the envelope, never in the step conclusion except for a threshold trip. Crash (clone failure, API outage, killer-timeout with no headline) exits `1`; refused or unsupported input exits `2`.

#### Scenario: Fired gate still exits zero
- **WHEN** a scan seals with a fired gate and tier `High`
- **THEN** the process exits `0` and the artifact contains the gate and tier

#### Scenario: Threshold trip exits three
- **WHEN** the CLI runs with `--fail-under 53` and the frozen headline seals at score 41
- **THEN** the process exits `3`, all three report files are still written, and stdout names the threshold and the gated score

#### Scenario: PQC verdict trip exits three
- **WHEN** the CLI runs with `--pqc-min-verdict in-transition` and the scan seals verdict `not-started`
- **THEN** the process exits `3`, all three report files are still written, and stdout names the required and the sealed verdict

#### Scenario: Missing repo exits two
- **WHEN** the target does not exist
- **THEN** the process exits `2` with a `not-found` reason and no file is written

#### Scenario: Killer timeout exits one with no headline
- **WHEN** the wall-clock killer fires before deterministic work completes
- **THEN** the process exits `1` with a `budget-exceeded` run-failure reason, writes no headline, and CI treats the step as failed rather than threshold-tripped

#### Scenario: Usage errors exit two
- **WHEN** the CLI runs with a non-empty `--sha`, `--strict` with `--repo`, a bad `<path>`, an unknown `--pqc-profile`, or `--pqc-strict` without `--pqc-min-verdict`
- **THEN** the process exits `2` and writes no report

### Requirement: Artifact envelope file
The CLI SHALL write `report.json` as the envelope `{ report, meta, trace }` mirroring the website shape, plus `report.html` and `report.md` sharing its score, `runId` and `score_fingerprint`, and the artifact SHALL be uploaded with `if: always()` under a per-run name with 30-day retention. Stdout stays human (the sealed-run line with the URL once, then any delta and PQC lines); the files stay machine and human.

#### Scenario: Artifact round-trips the website shape
- **WHEN** a scan seals for `vercel/next.js`
- **THEN** `report.json` parses as `{ report, meta, trace }` with `report_snapshot.repo` normalized, `meta.repoSha` the clone HEAD or `"unknown"`, `meta.score_fingerprint` present, and `trace` ending in the seal entry

#### Scenario: Upload runs even on refusal
- **WHEN** the scan exits non-zero but a partial envelope was written
- **THEN** the workflow still uploads whatever file exists under the per-run artifact name

#### Scenario: Envelope fields
- **WHEN** a scan seals
- **THEN** `report.report_schema` is `"1"`, `meta` carries `runId`/`repo`/`repoSha`/`score`/`tier`/`tier_legacy`/`status`/`budgetMs`/`durationMs`/`engineSha7`/`score_fingerprint`/`fingerprint_version`, and `trace` is the ordered engine trace, truncated with a sentinel when over 200 entries
