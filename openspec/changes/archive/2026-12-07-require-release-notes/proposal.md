# Proposal

## Why

Public release notes are written by hand in `docs/releases/<version>.md`, but nothing enforces them. If the file is missing or misnamed, the publish job silently falls back to `gh release create --generate-notes`, which emits a commit and PR list. A draft banner or an empty "Release evidence" section can also ship to the public GitHub release unchanged. LeapScore releases can move grades and change every `score_fingerprint` (1.1.0, 1.2.0), so a release without a human-written statement of score impact is a measurement-honesty failure, not just a documentation gap.

## What Changes

- Add a release-notes gate to `release:gates`. It requires `docs/releases/<version>.md` to exist, not be marked draft, open with a headline, and state score impact: either that scores or fingerprints move, or an explicit "no scoring change" statement.
- The gate runs on `workflow_dispatch` dry runs as well as tag pushes, so unready notes surface before tagging.
- Remove the `--generate-notes` fallback from the publish job. Missing notes fail the release before anything is published.
- The publish job appends an auto-generated evidence footer (version, tarball SHA256, tag SHA, provenance reference) to the GitHub release body. Hand-written notes no longer carry a "Release evidence" section that cannot be filled before the tag exists.

Not in scope: the `docs/releases/README.md` "Unreleased" list, the untagged 1.1.0/1.2.0 backlog, and deriving npm, Marketplace or site content from the notes.

## Capabilities

### New Capabilities

### Modified Capabilities
- `release-publication`: adds a requirement that every release has non-draft, score-impact-stating notes, and that the GitHub release body is those notes plus a workflow-written evidence footer, never generated commit notes.

## Impact

- `tooling/scripts/release-gates.ts` (new gate step) and a new helper script alongside `release-version-guard.ts`.
- `.github/workflows/release.yml` (publish job: drop fallback, append evidence footer).
- `docs/releases/README.md` runbook (document the gate, the required sections, and the footer) and `docs/releases/*.md` drafts (1.2.0 must be made compliant before it can be tagged).
- `AGENTS.md` release section mentions the new gate.
