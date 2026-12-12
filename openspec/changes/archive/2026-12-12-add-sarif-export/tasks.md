# Tasks

## 1. SARIF builder

- [x] 1.1 Vendor the SARIF 2.1.0 JSON schema under `tooling/checks/vendor/sarif-2.1.0/` and validate a fixture log in `check:schemas`, offline. Verify: `npm run check:schemas` passes, and an invalid fixture fails it.
- [x] 1.2 Implement `src/scan/sarif.ts`: rules with a rubric `helpUri`, occurrence providers (SEC-11/12 from fact records, other rows from pointers), the level policy (design D2), `partialFingerprints` (D3), unlocated-rows and coverage properties (D4), and canonical ordering. Verify: unit tests for each scenario in `specs/sarif-export/spec.md`, plus a byte-identical double-render test.

## 2. CLI and Action

- [x] 2.1 Add `--sarif <path>` to `bin/scan.ts`, written in every sealed outcome. Verify: CLI tests for write, `--repo` mode and a gate trip with an unchanged exit code.
- [x] 2.2 Add the Action `sarif` input and `sarif-path` output with no permission change; rebuild `action/dist`. Verify: `action/src/main.test.ts` passes and `npm run check:dist` passes.
- [x] 2.3 Write CI recipes for GitHub (upload-sarif step with `security-events: write`), Jenkins (`npx leapscore-scan` plus Warnings NG) and Azure DevOps in `docs/` and the README. Verify: `npm run check:documentation-structure` and `npm run check:bin-wiring` pass.

## 3. Integration

- [x] 3.1 Rebuild `dist/leapscore-scan.mjs`, run `npm run release:gates`, and run `openspec validate add-sarif-export --strict`. Verify: all three exit 0.
