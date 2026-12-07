## ADDED Requirements

### Requirement: Every release has written, non-draft notes

A release SHALL NOT publish unless the repository contains release notes for that exact version, written by a maintainer and not marked draft. The notes SHALL open with a headline and SHALL state score impact: either that scores or `score_fingerprint` values move, or an explicit statement that scoring is unchanged. Generated commit or pull-request lists SHALL NOT stand in for them.

#### Scenario: Missing notes block the release

- **WHEN** a release is verified for a version that has no notes file
- **THEN** the workflow exits non-zero before publishing anything and names the expected notes path

#### Scenario: Draft notes block the release

- **WHEN** the notes for the version still carry a draft marker
- **THEN** the workflow exits non-zero before publishing anything and says the notes are still a draft

#### Scenario: Score impact must be stated

- **WHEN** the notes neither describe score or fingerprint movement nor state that scoring is unchanged
- **THEN** the workflow exits non-zero and names the missing score-impact statement

#### Scenario: Compliant notes pass

- **WHEN** the notes exist, are not draft, open with a headline, and state score impact
- **THEN** the notes gate passes and the release proceeds to the remaining gates

### Requirement: Notes are checked before the tag is pushed

The release-notes check SHALL be part of the release gate family, so the same check runs locally, on a dry-run workflow dispatch, and on a tag push. A maintainer SHALL be able to learn that notes are not ready without creating a tag.

#### Scenario: Dry run reports unready notes

- **WHEN** the release workflow runs as a dry run for a version whose notes are a draft
- **THEN** the run fails at the notes gate and nothing is published

#### Scenario: Local gates include the check

- **WHEN** a maintainer runs the release gates locally
- **THEN** the notes check runs with the other gates and fails the same way

### Requirement: The GitHub release body is the notes plus a workflow-written evidence footer

The GitHub release body SHALL be the version's notes followed by a footer the workflow writes from the publish run: version, tarball SHA256, tag commit, and a provenance reference. Hand-written notes SHALL NOT be required to carry release evidence, and the publish job SHALL NOT fall back to generated notes when the notes are absent.

#### Scenario: Footer is appended

- **WHEN** a release publishes
- **THEN** the GitHub release body contains the maintained notes followed by the version, tarball SHA256, tag commit and provenance reference of that run

#### Scenario: No generated fallback

- **WHEN** the publish job runs and the notes file is absent
- **THEN** it fails and does not create a release with generated notes

#### Scenario: Footer matches the attached assets

- **WHEN** the footer's SHA256 is compared with the attached checksum file
- **THEN** the two agree
