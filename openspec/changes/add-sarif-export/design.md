# Design

## Context

- **Sealed rows.** They carry status, grade, reason, remediation, and up to about six evidence pointers (`EvidencePointer{file, line, detail}`).
- **Complete crypto occurrences.** SEC-11/12 complete occurrences exist only in fact records, uncapped after `add-pqc-readiness-score` and `add-cbom-export`.
- **Rubric pages.** Indicator pages are statically exported at `/rubric/<categoryId>/<indicatorId>` under `SITE_BASE_URL`.
- **Permissions.** The Action runs `contents: read`, and `issues: write` only for surfacing (`workflow-scan`). Scan and write-side tokens are kept apart (`check:surface-boundary`).

## Goals / Non-Goals

**Goals:**
- A log that code scanning accepts as-is.
- Every result traceable to a sealed row.
- No fabricated locations.

**Non-Goals:**
- SARIF `fixes`.
- Code flows.
- Taxonomies beyond rule properties.
- Uploading.
- GitLab's SAST JSON format.

## Decisions

**D1 — Occurrence providers.**
- `sarif.ts` asks each row for occurrences through a small provider map.
- SEC-11 and SEC-12 read their fact records (complete).
- Every other row falls back to sealed evidence pointers that carry a `file`.
- More detectors can register complete providers later, without a spec change.
- *Alternative:* evidence pointers only. Rejected: six RSA sites out of 400 would make code scanning misleading for the very row this release is about.

**D2 — Level policy.**

| grade | measured | estimated | discounted path |
|---|---|---|---|
| 0 | error | warning | note |
| 1 | warning | warning | note |
| 2 | note | note | note |

`security-severity` is not set, because LeapScore has no CVSS-like scale and inventing one would overstate the result.

**D3 — `partialFingerprints`.** `leapscore/v1` = sha256 over `ruleId`, `uri`, finding `kind` and `algorithm`, or pointer `detail`. Lines are excluded, so code-scanning alerts survive edits above them.

**D4 — Unlocated rows.** These are disclosed in `runs[0].properties.unlocatedRows[]` as `{id, grade, reason}`. GitHub code scanning requires a location for a result, and a fake one (for example the repository root) would be fabricated.

**D5 — No upload from the Action.**
- Uploading needs `security-events: write`, which the scan step must not hold.
- The documented recipe adds `github/codeql-action/upload-sarif` as a separate step with that permission.
- Jenkins uses Warnings NG's SARIF parser on the file.
- Azure DevOps uses the SARIF SAST Scans Tab extension.

**D6 — Schema.** SARIF 2.1.0 (OASIS) JSON schema is vendored under `tooling/checks/vendor/sarif-2.1.0/` and validated offline in `check:schemas`.

## Risks / Trade-offs

- **[Risk] Noisy alerts on large legacy repos** (hundreds of SEC-11 results). → Levels demote estimated and discounted findings. Results are per occurrence, which is what code scanning expects, and SARIF is opt-in.
- **[Risk] Pointer-based rows emit few results**, which under-represents them. → Accepted and disclosed: the rule help links to the full report row, and the run properties carry the coverage.
- **[Risk] A rubric URL changes.** → `helpUri` comes from the same `SITE_BASE_URL` contract constant the reports use. A site route change already has to update that.
