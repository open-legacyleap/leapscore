## MODIFIED Requirements

### Requirement: Header roster and responsive rows

The header SHALL render exactly five navigation targets: three reading links — `Samples`, `Method`, `Rubric` — in that order, and two utilities: `GitHub`, a static anchor to the public repository, and `$0 Assessment`, an external link to `https://www.legacyleap.ai/legacy-codebase-assessment` taken from the shared contract constant. The header SHALL NOT render a `Stacks` entry and SHALL NOT link any path to `/stacks`, and SHALL NOT link to a site-hosted `/assessment` route.

Every header link SHALL use the same plain muted treatment. No header link SHALL be rendered as a bordered, filled, or pill-shaped call to action.

The three reading links SHALL form one navigation group and the two utilities SHALL form a second group. Below the `sm` breakpoint the header SHALL render two rows — the brand mark and the two utilities on the first row, the three reading links on the second — and at `sm` and above it SHALL render a single row. The reading links SHALL precede the utilities in document order in both arrangements, so visual order and focus order agree.

#### Scenario: Desktop roster

- **WHEN** the header renders at `sm` and above
- **THEN** one row shows the brand mark, Samples, Method, Rubric, GitHub, and $0 Assessment, with the reading links before the utilities in document order

#### Scenario: Narrow viewport renders two rows

- **WHEN** the header renders below the `sm` breakpoint
- **THEN** the brand mark, GitHub, and $0 Assessment occupy the first row and Samples, Method, and Rubric occupy the second, with no item clipped or scrolled out of reach

#### Scenario: The assessment link is the site route and carries no campaign

- **WHEN** a visitor follows `$0 Assessment`
- **THEN** the link's `href` is exactly `https://www.legacyleap.ai/legacy-codebase-assessment`, with no query parameters and no site-internal `/assessment` target

#### Scenario: The stacks entry is gone

- **WHEN** any page renders the header
- **THEN** no header link is labelled `Stacks` and no header link resolves to `/stacks`
