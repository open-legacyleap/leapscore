# Tasks

## 1. Release-notes check

- [x] 1.1 Add `tooling/scripts/release-notes-check.ts` implementing design D2/D3 (explicit or manifest version; exists, not draft, headline, score-impact statement; failures name the path and the missing item). Verify: unit tests cover each failing case and a passing case, run with the repo's test runner.
- [x] 1.2 Add the `check:release-notes` script to the root `package.json` so `release:gates` derives it (D1). Verify: `npm run release:gates` lists the notes gate, and fails at it when the current 1.2.0 draft is checked.
- [x] 1.3 Make the 1.2.0 notes compliant (drop draft banner and empty evidence section, add the score-impact statement). Verify: `npm run check:release-notes -- 1.2.0` exits 0.

## 2. Workflow

- [x] 2.1 In the publish job, delete the `--generate-notes` branch, re-run the check, and fail when the notes are absent (D5). Verify: workflow lint (`actionlint` or a dry run) passes and the branch is gone.
- [x] 2.2 Build the release body as notes plus an evidence footer from the run's version, SHA256, tag commit and provenance reference, and pass it with `--notes-file` (D4). Verify: a dry-run step prints the assembled body, and its SHA256 line equals `SHA256SUMS`.

## 3. Documentation

- [x] 3.1 Update `docs/releases/README.md` (the gate, required sections, accepted draft markers, evidence footer, no hand-written evidence) and the release section of `AGENTS.md`. Verify: `npm run check:docs` (or the repo's docs checks under `release:gates`) passes.
