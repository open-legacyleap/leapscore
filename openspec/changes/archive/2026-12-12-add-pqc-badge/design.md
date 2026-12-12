# Design

## Context

- **Score badge.** It already exists: `src/scan/badge.ts` renders the markup, and `BadgeViewModel` in `@leapscore/contracts` supplies the facts, state and colors. Geometry is a pure function of text (a character-width table), which is what makes the output byte-identical.
- **PQC data.** The PQC block, its verdict vocabulary and its ranks come from `add-pqc-readiness-score`.

## Goals / Non-Goals

**Goals:**
- Reuse the score badge's renderer, geometry and determinism. Only the view-model differs.

**Non-Goals:**
- A combined score+PQC badge.
- A hosted badge endpoint.
- A delta occupant.

## Decisions

**D1 — Separate badge, separate label.**
- The score badge spec fixes its label for the product and allows exactly four facts. Putting PQC into it would break both rules and blend two different claims.
- A second badge with its own label keeps each one honest.
- *Alternative:* a value-segment occupant on the score badge. Rejected: that slot is reserved for event-shaped occupants of the same claim.

**D2 — One renderer, two view-models.**
- Extract the pill renderer in `badge.ts` into `renderPill(vm)`.
- `BadgeViewModel` and the new `PqcBadgeViewModel` both produce `{label, claim, qualifier, claimFill, accessibleSentence}`.
- The existing score badge's bytes must not change; existing golden tests prove it.

**D3 — Verdict tint reuses `BAND_PALETTE`.**
- The mapping `PQC_VERDICT_TINT` lives in contracts next to `PQC_VERDICT_RANK`.
- A ranked verdict carries the band color that means the same severity.
- *Alternative:* a new PQC palette. Rejected: one color vocabulary per product.

**D4 — Verdict words.**
- Hyphenated verdict ids render with spaces only for the unranked states (`no crypto in source`, `insufficient data`).
- Ranked verdicts keep their ids (`in-transition`) so they match the report text and CLI output exactly.

**D5 — Profile rendering.** `nist` → `NIST`, `cnsa2` → `CNSA 2.0`. The source document version appears only in the accessible sentence, which keeps the pill short.

## Risks / Trade-offs

- **[Risk]** Two badges side by side read as clutter. → The README snippet shows them on one line, and the PQC badge is opt-in (`--pqc-badge`).
- **[Risk]** "quantum-safe" on a badge is a strong public claim. → It is reachable only through the strict verdict rules (exposure 3, all adoption standard), and the month makes staleness visible.
