## Purpose

Run the LeapScore scan from a GitHub Actions workflow (self repo or public target), keep a machine-readable sealed envelope, and sync the sealed report into runner-repo issues (warn-only).

## Requirements

### Requirement: Workflow trigger and target selection
The system SHALL provide a `workflow_dispatch`-only scan with optional `target_repo` (`owner/repo`) and reserved `sha` inputs, where an empty `target_repo` scans the runner repo itself and a non-empty value scans that public target through the same code path. No `push`, `pull_request`, or `schedule` triggers exist in v1.

#### Scenario: Self scan defaults to runner repo
- **WHEN** the workflow is dispatched with empty `target_repo`
- **THEN** the scan subject is `github.repository` at default-branch HEAD

#### Scenario: Target scan uses explicit owner/repo
- **WHEN** the workflow is dispatched with `target_repo: "vercel/next.js"`
- **THEN** the scan subject is `vercel/next.js` at default-branch HEAD through the identical scan path

#### Scenario: Repo slug rejects URL forms
- **WHEN** `target_repo` is `https://github.com/vercel/next.js` or `vercel/next.js.git`
- **THEN** the CLI refuses with an unsupported-input error naming the expected `owner/repo` form

### Requirement: Thin CLI contract
The system SHALL expose `scan <path> | --repo <owner/repo> [--sha <sha>] --out <dir> [--strict] [--fail-under <0-100> | --fail-under-band <critical|high|moderate|low>] [--format json,html,md]` which runs the scan and terminal scoring and writes a report directory. The CLI SHALL construct the scan URL as `https://github.com/<owner/repo>` for `--repo` mode and SHALL read the filesystem directly for `<path>` mode with no checkout or clone step. The numeric and band thresholds SHALL be mutually exclusive in a single invocation, and the band threshold SHALL resolve through the same public band vocabulary the report renders.

#### Scenario: Minimal invocation seals a file
- **WHEN** the CLI runs with `--repo vercel/next.js --out ./out`
- **THEN** it writes `./out/report.json`, `./out/report.html`, and `./out/report.md` and prints a single human line with score, tier, gates, and coverage

#### Scenario: Minimal local invocation seals a directory
- **WHEN** the CLI runs as `leapscore scan ./app --out ./out`
- **THEN** it writes all three report files from local detectors only and prints the same single human line plus the tracked assessment URL

#### Scenario: Band threshold is accepted in workflow mode
- **WHEN** the workflow CLI runs with a band threshold alongside `--repo <owner/repo>`
- **THEN** the run seals and the gate is evaluated against the public band threshold after seal, without a second threshold table

#### Scenario: Conflicting thresholds fail before work
- **WHEN** the CLI runs with both `--fail-under` and `--fail-under-band`
- **THEN** it exits `2` stating the flags conflict and writes no report file

#### Scenario: Reserved sha fails loudly
- **WHEN** the CLI runs with any non-empty `--sha`
- **THEN** it exits `2` with a message stating sha pinning is not yet supported, and writes no report file

### Requirement: Auth passthrough and honest refusal
The system SHALL read `GH_TOKEN` (fallback `GITHUB_TOKEN`) for GH API quota and pass it to the engine; public targets SHALL scan and surface with zero extra secrets, and private targets without a capable token SHALL refuse loudly with `private_requires_app` (or the GH-derived `not_found` alias) rather than a partial score. The workflow SHALL declare minimal `permissions: contents: read` plus `issues: write` (labels + open/comment/reopen/close). No other permissions are granted.

#### Scenario: Public target with default token
- **WHEN** the workflow runs against a public repo with only `secrets.GITHUB_TOKEN`
- **THEN** the scan proceeds and seals a report

#### Scenario: Private target without capable token
- **WHEN** the target is private (or invisible) to the provided token
- **THEN** the CLI exits `2`, writes no report file, and the error names the private-token requirement

#### Scenario: Surface writes ride the default token
- **WHEN** surfacing runs with only `secrets.GITHUB_TOKEN`
- **THEN** all issue and label operations succeed with no extra secret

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

### Requirement: Surface input and surface step
The workflow SHALL accept a `surface` input (default `true`). When `true` and the scan sealed (exit `0` with an envelope file), a surface step SHALL sync the envelope into runner-repo issues per the `issue-surfacing` capability. When `false`, the workflow SHALL behave exactly as before (execution-only). The surface step SHALL run only when the envelope exists and the scan exit is `0`.

#### Scenario: Surface defaults on
- **WHEN** the workflow is dispatched without the `surface` input and the scan seals
- **THEN** issue sync runs and the summary carries surface counts

#### Scenario: Surface off preserves execution-only
- **WHEN** the workflow is dispatched with `surface: false`
- **THEN** no issue writes occur and the run is indistinguishable from the pre-change behavior

#### Scenario: Refused scan never surfaces
- **WHEN** the scan exits `2` (e.g. non-empty `sha`, private-without-token)
- **THEN** the surface step is skipped and no issue writes occur

### Requirement: Warn-only surfacing semantics
Issue/label write failures SHALL never rewrite a sealed scan verdict: the job exit follows the scan exit map, and surfacing shortfalls land in stdout, the step summary, and the trace while the artifact still uploads via `if: always()`. A `surface: false` run or a guardrail skip SHALL note the skip loudly and exit per the scan map.

#### Scenario: Failed writes keep exit zero
- **WHEN** a scan seals (exit `0`) but half the issue writes fail on rate limits
- **THEN** the job exits `0` and the summary records the shortfall counts

### Requirement: Strict flag conflict
The system SHALL reject `--strict` combined with `--repo` as a usage error before any scan work starts.

#### Scenario: Conflicting flags fail fast
- **WHEN** the CLI receives both `--strict` and `--repo owner/repo`
- **THEN** it exits `2` naming the conflict and performs no GH, clone, or filesystem scan work

### Requirement: Baseline pass-through and ratchet gate for workflow scans

The workflow CLI and the Action SHALL accept a baseline envelope and a ratchet gate. When both are supplied the run SHALL evaluate the ratchet per the `run-diff` capability after seal, SHALL fail the step on a code-attributable regression, and SHALL refuse to report a pass when the comparability verdict is `incomparable`. The baseline SHALL be accepted as a file path so a workflow can restore it from a previously uploaded run artifact. Report artifacts SHALL be uploaded in every outcome, including a tripped ratchet and a refusal.

#### Scenario: Workflow gates against a restored artifact

- **WHEN** a workflow restores a previous run's report as the baseline and sets the ratchet gate
- **THEN** the run seals, compares, and passes or fails according to the code-attributable movement

#### Scenario: Coverage-only movement does not fail the step

- **WHEN** the headline moves only because indicators became graded or ungraded
- **THEN** the step does not fail on the ratchet

#### Scenario: Regression fails the step with artifacts kept

- **WHEN** a graded row regresses beyond tolerance with unchanged producers
- **THEN** the step fails and the report artifacts are still uploaded

#### Scenario: Incomparable refuses in the job summary

- **WHEN** the verdict is `incomparable`
- **THEN** the step refuses rather than passing, and the job summary names the blocking cause

#### Scenario: No baseline behaves exactly as before

- **WHEN** a workflow supplies neither a baseline nor the ratchet gate
- **THEN** the run behaves identically to the pre-change workflow, with no delta document and no additional gate

### Requirement: Limits selection in the CLI and Action

The CLI SHALL accept `[--limits <relaxed|bounded>] [--limit <name>=<value>]...` and resolve them per the `scan-limits` capability in both local-path and `--repo` modes. The Action SHALL expose one limits input that is passed through to the CLI unchanged, so a workflow can enforce `bounded` or set overrides without editing the scan command.

#### Scenario: CLI flags select the profile
- **WHEN** the CLI runs as `leapscore scan ./app --out ./out --limits bounded --limit read-budget=64MB`
- **THEN** the scan runs under `bounded` with a 64 MB detector read budget and the envelope records both

#### Scenario: Action passes the limits profile through
- **WHEN** a workflow uses the Action with its limits input set to `bounded`
- **THEN** the CLI scan runs under `bounded` and the sealed envelope records it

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

### Requirement: PQC badge output in the CLI and Action
The CLI SHALL accept `--pqc-badge <path>`, which writes the PQC badge SVG at `<path>` and its embed snippet beside it as `<name>.snippet.md`. The Action SHALL expose a `pqc_badge` input and a `pqc-badge-path` output. A PQC badge refusal (no PQC block, sample envelope) SHALL be reported on stderr and SHALL NOT change the exit code.

#### Scenario: CLI writes the PQC badge
- **WHEN** the CLI runs with `--out ./out --pqc-badge ./out/pqc-badge.svg`
- **THEN** `./out/pqc-badge.svg` and `./out/pqc-badge.snippet.md` are written beside the reports

#### Scenario: Refusal does not fail the run
- **WHEN** a PQC badge is requested but cannot be produced
- **THEN** stderr names the reason and the exit code is the one the scan and gates determine

### Requirement: CBOM output in the CLI and Action
The CLI SHALL accept `--cbom <path>` in local-path and `--repo` modes. It SHALL write the CycloneDX CBOM at `<path>` after seal, without changing the exit code the scan and gates determine. The Action SHALL expose a `cbom` input and a `cbom-path` output. The CBOM SHALL be written even when a threshold or PQC verdict gate trips.

#### Scenario: CLI writes a CBOM
- **WHEN** the CLI runs with `--out ./out --cbom ./out/cbom.cdx.json`
- **THEN** `./out/cbom.cdx.json` is written beside the three reports

#### Scenario: Gate trip keeps the CBOM
- **WHEN** a run with `--cbom` trips `--fail-under`
- **THEN** the process exits `3` and the CBOM file is still written

### Requirement: SARIF output in the CLI and Action
The CLI SHALL accept `--sarif <path>` in local-path and `--repo` modes. It SHALL write the SARIF log after seal, in every sealed outcome including threshold, ratchet and PQC verdict trips, and SHALL NOT change the exit code. The Action SHALL expose a `sarif` input and a `sarif-path` output. It SHALL NOT upload the log or request `security-events: write`.

#### Scenario: CLI writes a SARIF log
- **WHEN** the CLI runs with `--out ./out --sarif ./out/leapscore.sarif`
- **THEN** `./out/leapscore.sarif` is written beside the three reports

#### Scenario: Action leaves upload to the workflow
- **WHEN** a workflow sets the Action's `sarif` input
- **THEN** the Action writes the file and sets `sarif-path`, and uploading it requires a separate step that the workflow grants `security-events: write`
