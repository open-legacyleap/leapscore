# Tasks

## 1. View-model and renderer

- [x] 1.1 Add `PqcBadgeViewModel`, `PQC_VERDICT_TINT` and the profile display names to `packages/contracts`, with states scored, unscored, incomplete and absent. Verify: contracts unit tests cover each state and the refusal reasons (no `pqc`, `sample`).
- [x] 1.2 Extract `renderPill(vm)` from `src/scan/badge.ts` and render both badges through it. Verify: existing `badge.test.ts` golden SVGs are byte-identical.
- [x] 1.3 Add PQC badge rendering, plus a snippet with the accessible sentence as alt text. Verify: new golden tests for `not-started 17`, `in-transition 67` and `no crypto in source`; a test for no external references; determinism across two renders.

## 2. CLI and Action

- [x] 2.1 Add `--pqc-badge <path>` to `bin/scan.ts` (usage text, writes SVG + `.snippet.md`, refusals on stderr without changing the exit code). Verify: `badge-cli.test.ts` cases for write, missing-block refusal and sample refusal.
- [x] 2.2 Add the Action `pqc_badge` input and `pqc-badge-path` output; rebuild `action/dist`. Verify: `action/src/main.test.ts` passes and `npm run check:dist` passes.
- [x] 2.3 Document the PQC badge next to the score badge in the README. Verify: `npm run check:bin-wiring` passes and the documented command runs.

## 3. Integration

- [x] 3.1 Rebuild `dist/leapscore-scan.mjs`, run `npm run release:gates`, and run `openspec validate add-pqc-badge --strict`. Verify: all three exit 0.
