# Proposal

## Why

Rajat asked where LeapScore runs: npm, the GitHub Action and Jenkins. Teams act on findings in the tool they already watch, which for most of them is a code-scanning view. Examples are GitHub code scanning, Azure DevOps through its SARIF SAST extension, and the many SARIF viewers that Jenkins and IDEs carry. Today LeapScore's findings live only in its own reports, and in issues through `apps/surface`. SARIF puts every located finding, including each quantum-vulnerable call site, in front of developers inline in their pull requests, with no LeapScore-specific integration.

## What Changes

- **SARIF 2.1.0 output:** an opt-in file written by the CLI and the Action after seal, from the sealed report plus the fact records of rows that provide complete occurrences.
  - **Rules:** one rule per graded indicator: ID, canonical name, remediation as help text, and a `helpUri` to the indicator's `/rubric/<category>/<id>` page.
  - **Results:** a row scoring below 3 produces one result per located occurrence.
    - **Occurrences:** crypto rows (SEC-11, SEC-12) list every counted and discounted finding. Other rows use their sealed evidence pointers.
    - **Level:** comes from the row grade and the occurrence's path class. Estimated rows are capped at `warning`; discounted paths are `note`.
    - **Fingerprint:** stable `partialFingerprints`, so code-scanning deduplication survives line drift.
- **Honest omissions:**
  - Rows without a file location (repository-level facts) are listed in the run's properties, not fabricated as results.
  - `unknown`, `not_applicable` and `not_implemented` rows produce no result.
  - The run states coverage and the score fingerprint.
- **Entry points:** CLI `--sarif <path>`; Action input `sarif` and output `sarif-path`. The Action does not upload; workflows add `github/codeql-action/upload-sarif` with `security-events: write`. This keeps the scan step `contents: read`.
- **CI recipes:** documentation for a Jenkins pipeline (`npx leapscore-scan` plus the Warnings NG SARIF parser) and an Azure DevOps pipeline. Jenkins needs no plugin of its own.

## Capabilities

### New Capabilities
- `sarif-export`: SARIF 2.1.0 output of sealed findings. Covers rule metadata, result levels, locations, fingerprints, honest omissions and determinism.

### Modified Capabilities
- `workflow-scan`: the CLI and Action accept a SARIF path and report it as an output; the Action's permissions stay unchanged.

## Impact

- **Scanner:** a new `src/scan/sarif.ts`, plus `bin/scan.ts` and the rebuilt `dist/`.
- **Tooling:** a vendored SARIF 2.1.0 schema; `check:schemas` validates a fixture SARIF offline.
- **Action:** `action.yml`, `action/src/main.ts` and the rebuilt `action/dist`.
- **Docs:** CI recipes for GitHub, Jenkins and Azure DevOps in `docs/` and the README.
- **Score:** no score, fact or fingerprint change.
- **Release:** independent of the PQC changes, but shipped in the same release.
- **Out of scope:**
  - The GitLab SAST report format (not SARIF).
  - Uploading from the Action.
  - A Jenkins plugin.
  - SARIF from the hosted service.
