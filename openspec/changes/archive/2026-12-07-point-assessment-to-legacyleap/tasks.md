# Tasks

## 1. Contract and report links

- [x] 1.1 Change `ASSESSMENT_BASE_URL` in `packages/contracts/src/index.ts` to `https://www.legacyleap.ai/legacy-codebase-assessment`; verify `assessmentNextStep()` tests in `packages/contracts/src/index.test.ts` pass for scored and suppressed headlines with the new base
- [x] 1.2 Update scanner tests that match the old URL (`apps/scanner/src/scan/__tests__/cli-offline-scan.test.ts` allowlist case, `band-path-cli`, `baseline-diff`, `suppression-matrix`, `badge`) and verify `npm test --workspace` for the scanner passes, including the "exactly once per artifact" assertions
- [x] 1.3 Update the example URL and wording in `README.md` (line ~116) and `apps/scanner/README.md`, and verify `grep -rn "leapscore.dev" README.md apps/scanner/README.md` returns nothing assessment-related

## 2. Site header and route removal

- [x] 2.1 In `apps/site/components/site-header.tsx`, render `$0 Assessment` as a plain `<a href={ASSESSMENT_BASE_URL}>` with the existing muted class; verify the rendered header test shows the bare legacyleap.ai href
- [x] 2.2 Update `apps/site/lib/chrome-honesty.test.tsx` (utilities hrefs, "assessment route once" case) to expect `[SOURCE_URL, ASSESSMENT_BASE_URL]` and no `/assessment` target; verify the test passes
- [x] 2.3 Delete `apps/site/app/assessment/` (page, booking), `apps/site/lib/assessment.ts`, and `apps/site/lib/assessment.test.ts`; remove the `NEXT_PUBLIC_ASSESSMENT_BOOKING_URL` reference and update `apps/site/README.md`; verify `npm run build --workspace` for the site succeeds and exports no `/assessment` page
- [x] 2.4 Confirm `apps/site/components/report-next-step.tsx` and its tests still pass against the new base with no site-local copy of the URL

## 3. Release check

- [x] 3.1 Rewrite `tooling/checks/assessment-destination.ts` to assert single definition, parseable `https` URL, and equality with the canonical URL; drop the route/page/data-handling checks; verify `npm run check:assessment-destination` passes, and fails when the constant is edited to `https://leapscore.dev/assessment` or duplicated

## 4. Bundle and integration

- [x] 4.1 Regenerate `action/dist/leapscore-scan.mjs` with `npm run build:cli`; verify `grep -c "leapscore.dev/assessment" action/dist/leapscore-scan.mjs` is 0 and the new URL appears
- [x] 4.2 Run the full test suite and all `check:*` scripts and verify green; run `grep -rn "leapscore.dev/assessment" . --exclude-dir=node_modules --exclude-dir=archive` and verify no live references remain
- [x] 4.3 Run `openspec validate point-assessment-to-legacyleap` and verify it passes

## Workflow follow-up

- Release a new CLI/action version so emitted links use the new destination.
- Confirm with the legacyleap.ai owners that `utm_campaign`, `band`, and `verdict` are captured.
- Archive the change after review.
