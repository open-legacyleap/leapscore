# Proposal

## Why

Every `$0 Assessment` link in LeapScore currently targets `https://leapscore.dev/assessment`, a placeholder route on the LeapScore site that hosts its own data-handling copy and booking form. The real assessment offer lives at `https://www.legacyleap.ai/legacy-codebase-assessment`. Visitors should always land there, from the CLI, reports, README, and site header alike, rather than on a second, parallel destination.

## What Changes

- `ASSESSMENT_BASE_URL` in `packages/contracts` becomes `https://www.legacyleap.ai/legacy-codebase-assessment`. It stays the single source of truth for every assessment link.
- Report next-step links keep their tracked grammar on the new base: `?utm_campaign=cli-scan-v1&band=<tier>` for scored reports, `?utm_campaign=cli-scan-v1&verdict=insufficient-signal` (no `band`) for suppressed ones. Still exactly once per artifact.
- The site header `$0 Assessment` utility becomes an external link to the bare destination URL (no query parameters), taken from the same contract constant, instead of the internal `/assessment` route.
- **BREAKING**: the site's internal `/assessment` page is retired, including its data-handling copy, booking panel, `mailto:` fallback, `ASSESSMENT_BOOKING_URL` / `NEXT_PUBLIC_ASSESSMENT_BOOKING_URL` configuration, and `lib/assessment.ts` attribution/booking helpers. Already-printed reports that carry `leapscore.dev/assessment?...` links will no longer have a destination on this site.
- `tooling/checks/assessment-destination.ts` stops requiring a served `/assessment` route; it instead asserts the contract defines the constant exactly once and that it equals the canonical legacyleap.ai URL.
- README wording and example URL, tests asserting the old URL/route, and the bundled `action/dist/leapscore-scan.mjs` (regenerated, not hand-edited) are updated.

## Capabilities

### New Capabilities
<!-- none -->

### Modified Capabilities
- `release-funnel`: the tracked next-step link grammar is anchored to the legacyleap.ai base URL (query grammar unchanged).
- `site-shell`: the header `$0 Assessment` utility is an external link to the legacyleap.ai page with no campaign parameters, replacing the internal `/assessment` route.
- `assessment-destination`: the destination is the single contract constant pointing at the legacyleap.ai page; the site-hosted data-handling and booking-path requirements are removed.

## Impact

- Code: `packages/contracts/src/index.ts`, `apps/site/components/site-header.tsx`, `apps/site/app/assessment/*` (removed), `apps/site/lib/assessment.ts` (removed or reduced), `tooling/checks/assessment-destination.ts`, `package.json` script, `README.md`, `apps/scanner/README.md`, `apps/site/README.md`, `action/dist/leapscore-scan.mjs` (regenerated).
- Tests: `apps/site/lib/assessment.test.ts`, `chrome-honesty.test.tsx`, scanner CLI/baseline/band-path tests that match the URL, `report-next-step` tests.
- Specs: `release-funnel`, `site-shell`, `assessment-destination` (see above). `report-rendering` and `open-source-release-materials` reference the grammar generically and need no requirement change.
- External: previously published reports and the already-released action bundle still contain `leapscore.dev/assessment` links; those are out of this repo's control.
