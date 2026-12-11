# Proposal

## Why

The PQC readiness result (`add-pqc-readiness-score`) is meant to be prominent. Most of a scanned repository's readers never open the report, so the result also has to travel to the README, the same way the score badge does. A second, separately labelled badge lets a maintainer cite "PQC: in-transition" without blending it into the legacy headline.

## What Changes

- **New PQC badge:** a self-contained SVG derived only from a sealed envelope's `report.pqc`, with the fixed label `PQC readiness`.
  - The claim segment shows the verdict word plus the score, or the verdict alone when unscored.
  - The qualifier segment shows the profile and the scan month (`YYYY-MM`, UTC).
- **States:**
  - **scored**: `in-transition 67 · NIST · 2026-12`.
  - **unscored**: `no crypto in source · NIST · 2026-12` or `insufficient data · NIST · 2026-12`.
  - **incomplete**: the `incomplete` marker is appended when the scan verdict is incomplete.
  - **absent**: no badge is written when the envelope is a sample or has no `report.pqc`, and the caller gets an explicit refusal.
- **Color:** ranked verdicts take tints from the existing band palette (quantum-safe → Low, in-transition → Moderate, migration-owed → High, not-started → Critical). Unranked verdicts are untinted. No new palette.
- **Embed snippet:** written beside the SVG in Markdown and HTML, carrying the full accessible sentence, under the same permalink rule as the score badge.
- **Entry points:** CLI `--pqc-badge <path>`; Action input `pqc_badge` and output `pqc-badge-path`.

## Capabilities

### New Capabilities
- `pqc-badge`: the PQC readiness badge as a derived, deterministic, self-contained view of a sealed PQC block. Covers its facts, states, tinting, accessible sentence and embed snippet.

### Modified Capabilities
- `workflow-scan`: the CLI and Action accept a PQC badge path and report it as an output.

## Impact

- **Contracts:** a `PqcBadgeViewModel` builder beside `BadgeViewModel`, and the verdict-to-palette mapping.
- **Scanner:** `src/scan/badge.ts` (a shared pill renderer and a PQC entry point), `bin/scan.ts`, and the rebuilt `dist/`.
- **Action:** `action.yml`, `action/src/main.ts` and the rebuilt `action/dist`.
- **Docs:** a README badge section showing the second snippet.
- **Depends on:** `add-pqc-readiness-score` (the `report.pqc` contract).
- **The score badge is unchanged.**
