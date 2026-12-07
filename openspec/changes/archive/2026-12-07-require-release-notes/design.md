# Design

## Context

`release:gates` derives its family from `check:*` scripts and then runs bundle parity and the workspace suites; `release-version-guard.ts` only compares tag and manifest. The publish job already prefers `docs/releases/<version>.md` and otherwise uses `--generate-notes`. Existing notes (1.1.0, 1.2.0) are drafts with a "Draft, <date>" blockquote and an empty "Release evidence" section. See proposal.md for motivation.

## Goals / Non-Goals

**Goals:**
- One check, reachable locally, on dry run and on tag push, that refuses unready notes.
- The published body can never be a generated commit list or contain an unfilled evidence placeholder.

**Non-Goals:**
- Judging the quality or accuracy of the prose.
- Deriving npm, Marketplace or site content from the notes.
- Cleaning the README "Unreleased" list or tagging the 1.1.0/1.2.0 backlog.

## Decisions

**D1. A `check:release-notes` script, so `release:gates` picks it up automatically.** Gates are derived from `check:*`, so adding the script joins the family with no edit to the gate runner. Alternative: a hard-coded step in `release-gates.ts`; rejected because it is the drift the derivation exists to prevent.

**D2. The version under check is explicit, defaulting to the manifest version.** The script takes `X.Y.Z` (or `vX.Y.Z`) and otherwise reads `apps/scanner/package.json`, matching how the dry run resolves its version. In `release:gates` it uses the manifest default, so a tag push and a dry run check the same version the guard validated.

**D3. Structural checks only.** Required: file exists; no draft marker (a blockquote beginning `> Draft` or a title ending `(draft)`); first heading plus a bold `**Headline:` line; and a score-impact statement matched by an explicit heading or sentence (`## Score impact` containing either movement language or `No scoring change`). Structural rules are deterministic and testable; prose quality stays with review. Alternative: a front-matter schema; rejected as heavier than the existing notes need and it would force rewriting released files.

**D4. Evidence is produced by the workflow, not the file.** The publish job builds the body as `notes + footer` in a temp file and passes it with `--notes-file`. The footer uses the already computed SHA256, `GITHUB_SHA`, the tag, and the npm provenance reference. Existing notes' "Release evidence" sections are dropped from new notes; released notes are left as they are. Alternative: require the maintainer to fill evidence post-publish by editing the release; rejected because that is the drift this change removes.

**D5. Remove the fallback outright.** The `else --generate-notes` branch is deleted; with D1 the verify job already failed on a tag push, and the publish job re-checks so a re-run cannot bypass it.

## Risks / Trade-offs

- [Gate blocks an urgent patch] -> the notes can be one short, compliant file (1.0.1 is the size model); the gate checks structure, not length.
- [Marker detection misses a new draft style] -> the runbook documents the accepted draft markers and the check is one function with unit tests.
- [Existing 1.1.0/1.2.0 drafts fail the gate when tagged] -> intended; they are made compliant as part of cutting those releases.
- [Footer contents drift from assets] -> built from the same variables the checksum step wrote; scenario requires agreement with `SHA256SUMS`.

## Migration Plan

Add the script and tests, wire the workflow, update the runbook and AGENTS.md, then make 1.2.0 compliant when it is cut. No rollback concerns: the change only tightens a pre-publish gate; reverting is deleting the script and restoring the workflow branch.
