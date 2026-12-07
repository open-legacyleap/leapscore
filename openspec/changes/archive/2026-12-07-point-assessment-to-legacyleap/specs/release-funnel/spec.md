## MODIFIED Requirements

### Requirement: Tracked next-step link grammar

Every next-step link the system emits — CLI reports, CLI stdout, site next-step bands — SHALL be built by the shared helper on the single assessment base URL `https://www.legacyleap.ai/legacy-codebase-assessment`. For a scored report the link SHALL carry exactly `utm_campaign=cli-scan-v1` and `band=<tier>` with the public band lowercased. For a suppressed report the link SHALL carry `utm_campaign=cli-scan-v1` and `verdict=insufficient-signal`, and SHALL NOT carry a `band` parameter. The tracked URL SHALL appear exactly once in each artifact (HTML report, Markdown report, stdout line, site band). The system SHALL NOT contact the assessment host during a scan; clicking is the only telemetry.

#### Scenario: One link per artifact

- **WHEN** a sealed run writes `report.html`, `report.md`, and stdout
- **THEN** each contains the tracked URL exactly once

#### Scenario: Links target the legacyleap.ai assessment page

- **WHEN** any next-step link is emitted
- **THEN** its origin and path are `https://www.legacyleap.ai/legacy-codebase-assessment` and no emitted link targets `leapscore.dev`

#### Scenario: Grammar follows the sealed band

- **WHEN** the sealed band is Low, Moderate, High, or Critical
- **THEN** the `band` parameter reads `low`, `moderate`, `high`, or `critical` respectively

#### Scenario: Suppressed report carries no band

- **WHEN** the sealed report has the `insufficient-signal` verdict
- **THEN** its next-step link carries `verdict=insufficient-signal` and no `band` parameter

#### Scenario: No automatic contact

- **WHEN** a default scan completes
- **THEN** no request to the assessment host is made (the link exists only as text)
