# Proposal

## Why

Scans read far less of a repository than their limits suggest. The 4 MB detector budget is
split across ~28 detectors, so every detector sits on the 256 KB floor. A detector that may
read "600 files" stops after 256 KB, and its row comes back `unknown` or as a lower bound.
On a developer's own machine those limits buy nothing: the time is the user's, and the
per-file caps already protect memory. The limits are still the right call for the shared
hosted scanner, so they need to stay available. They should be chosen at run time instead
of being hard-coded.

## What Changes

- Scans run under a named **limits profile**:
  - `relaxed` removes every aggregate coverage budget: the detector and identity read
    budgets, per-module file and commit counts, slow-detector `sampleN`, tree depth and the
    remote clone read cap. It also raises the wall-clock killer to a long local value.
  - `bounded` reproduces today's numbers exactly.
- Per-file safety caps (large-file skip, text-per-file, long lines, key-material blocks),
  relevance filters (vendored and generated paths, lockfiles, prose) and rubric thresholds
  do not change in any profile.
- The profile is chosen at run time. Precedence is CLI flag, then environment variable,
  then the entry point's default. Individual limits can be overridden on top of a profile.
- **BREAKING (default behaviour):** the CLI (local and `--repo`) and the GitHub Action
  default to `relaxed`. The hosted scan service defaults to `bounded`, and only its
  operator can change that. A client request never can.
- A non-`bounded` profile is recorded in the envelope `meta` and joins the score
  fingerprint. `bounded` runs hash exactly as today, so the fingerprint scheme version does
  not change and existing baselines stay comparable.
- Run comparison classifies a difference in limits. A row that was not truncated in either
  run compares normally. A row that was truncated in either run is treated as a coverage
  change, so a ratchet never trips on a budget difference.

## Capabilities

### New Capabilities

- `scan-limits`: limits profiles, run-time selection and precedence, the boundary between
  relaxable coverage budgets and fixed safety/relevance caps, per-entry-point defaults
  (including the operator-only hosted default), and disclosure of the effective limits.

### Modified Capabilities

- `deterministic-scoring`: the score fingerprint gains the limits profile as a semantic
  input. It is left out when the profile is `bounded`.
- `report-envelope`: the comparability inputs in `meta` gain the effective limits profile.
  When it is absent, the profile is `bounded`.
- `run-diff`: the comparability verdict takes the limits profile into account, and
  truncation-dependent rows are classified as coverage changes when profiles differ.
- `workflow-scan`: the thin CLI contract gains the profile flag and per-limit overrides.

## Impact

- **Scanner code:** `apps/scanner/src/scan/budget.ts`, `local.ts`, `orchestrator.ts`,
  `clone.ts`, `tree.ts`, `secrets.ts`, `sourcefiles.ts`, `testfiles.ts`, `git.ts`,
  `identity.ts`, `crypto/index.ts` and `scoring/fingerprint.ts`. Module-local constants
  move into one resolved limits object passed down the scan.
- **CLI and Action:** `apps/scanner/bin/scan.ts` (new flags and env var), `action.yml`
  (new input), and the rebuilt Action bundle.
- **Hosted service:** `apps/scanner/src/server.ts` keeps `bounded` unless the operator's
  environment says otherwise.
- **Contracts:** `packages/contracts` gains the `meta` field and the diff classification.
- **Tests:** suites that pin today's budgets must select `bounded` explicitly. Sealed sample
  reports stay valid because they are bounded runs.
- **Runtime:** local scans of very large repositories get slower instead of truncated.
  Supersedes the "dedicated crypto read allocation" follow-up suggested in the archived
  `add-pqc-readiness-indicators` scan-limits note.
