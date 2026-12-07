## MODIFIED Requirements

### Requirement: Assessment destination resolves

Every assessment link on every surface SHALL target `https://www.legacyleap.ai/legacy-codebase-assessment`, with or without the tracked query grammar defined by `release-funnel`. The destination SHALL be defined exactly once, as `ASSESSMENT_BASE_URL` in the shared contract; no other module SHALL define or hard-code it. A release check SHALL fail when the constant is missing, defined more than once, not a parseable `https` URL, or not equal to the canonical destination above. The site SHALL NOT host its own assessment route.

#### Scenario: Report CTA resolves

- **WHEN** a visitor clicks the assessment link in any report surface or the site header
- **THEN** the browser navigates to `https://www.legacyleap.ai/legacy-codebase-assessment`

#### Scenario: Destination is single-sourced

- **WHEN** the assessment destination is changed
- **THEN** the shared contract is the only place that defines it, and every report surface and the header follow

#### Scenario: Release check fails on a dead destination

- **WHEN** the contract constant is absent, duplicated, or differs from the canonical URL during a release check
- **THEN** the check fails and the release does not ship

#### Scenario: Placeholder base URL is stable

- **WHEN** the site is built
- **THEN** the contract points at the canonical legacyleap.ai URL, no placeholder base URL remains, and the site exports no `/assessment` page

## REMOVED Requirements

### Requirement: Assessment page states data handling

**Reason**: The site no longer hosts an assessment page; the destination is the legacyleap.ai page, which owns its own copy.
**Migration**: None in this repo. Data-handling copy is maintained on the legacyleap.ai page.

### Requirement: Assessment booking path works

**Reason**: Booking, forms, and attribution capture move to the legacyleap.ai page. The site no longer has a booking panel, `mailto:` fallback, or vendor-link configuration.
**Migration**: Campaign attribution continues to travel as `utm_campaign`, `band`, and `verdict` query parameters on the outbound link; resolving them is the destination's concern.
