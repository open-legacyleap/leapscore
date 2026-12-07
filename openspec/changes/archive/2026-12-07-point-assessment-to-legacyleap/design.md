# Design

## Context

See proposal.md for motivation. Today `ASSESSMENT_BASE_URL` (`packages/contracts/src/index.ts`) is the single source for report links (`assessmentNextStep()`), and `apps/site/lib/assessment.ts` re-exports it for the site's own `/assessment` page. The header link is separately hard-coded to the internal route (`ASSESSMENT_ROUTE`). `tooling/checks/assessment-destination.ts` enforces single-sourcing and that the advertised route exists as `apps/site/app/<route>/page.tsx`. `action/dist/leapscore-scan.mjs` is a built bundle that embeds its own copy of the constant.

## Goals / Non-Goals

**Goals:**
- One constant, one canonical URL, consumed by CLI reports, site band, and header.
- Keep attribution (`utm_campaign`, `band`, `verdict`) on report links unchanged in shape.

**Non-Goals:**
- Changing the band/verdict grammar, CTA copy, or positioning line.
- Building any redirect for old `leapscore.dev/assessment` links (the site is static; see Risks).
- Verifying liveness of the legacyleap.ai page over the network at release time.

## Decisions

**D1 - Reuse `ASSESSMENT_BASE_URL`; add no second constant.** The header imports it from `@leapscore/contracts` and renders it bare. Alternative: a separate `ASSESSMENT_PAGE_URL` for the header. Rejected: two constants for one destination is the drift the existing check exists to prevent.

**D2 - Header is a plain external anchor, bare URL.** Matches the existing `GitHub` utility (`<a href=...>`, same muted class) rather than Next `<Link>`. No query params, as before.

**D3 - Retire the `/assessment` route entirely** (page, booking panel, mailto fallback, `ASSESSMENT_BOOKING_URL` env var, attribution helpers). Alternative: keep it as a legacy page or redirect. Rejected per the "always" requirement: a surviving second destination contradicts it, and the site is statically exported, so a server redirect is not available; a client-side meta-refresh page is extra surface for little value.

**D4 - The release check becomes an offline equality check.** It asserts exactly one `ASSESSMENT_BASE_URL` definition, parseable `https`, and equality with the canonical URL. The "served route exists / data-handling statements present" checks are deleted with the page. No network probing, consistent with the no-contact stance and offline CI.

**D5 - `action/dist` is regenerated via the existing bundle build (`npm run build:cli`), never hand-edited.**

## Risks / Trade-offs

- [Previously printed reports and the released action/npm package link to `leapscore.dev/assessment`, which will 404] -> Accepted; cannot be recalled. Ship a new CLI/action release promptly; optionally add a static redirect at the host level outside this repo.
- [Attribution quality depends on a page we don't own reading query params] -> Params are still emitted; confirm with the legacyleap.ai owners that analytics capture `utm_campaign`/`band`/`verdict`.
- [Hard-coding a third-party-owned URL] -> Single constant plus equality check makes any future change one deliberate edit.

## Migration Plan

1. Land contract constant, header, route removal, check, tests, docs in one PR.
2. Rebuild `action/dist`; release a new CLI/action version.
3. Rollback: revert the PR; the old route and constant return together.
