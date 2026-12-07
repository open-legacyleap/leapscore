# Spec Delta

## MODIFIED Requirements

### Requirement: Canonical indicator catalog is complete and navigable

The repository SHALL carry exactly one canonical file per indicator under `docs/rubric/indicators/<NN-slug>/<ID>-<slug>.md`, each conforming to the ten-section skeleton (or the approved reduced form), and each category SHALL carry a charter at `docs/rubric/indicators/<NN-slug>/README.md` that links every indicator file in that category. The charter is the category index; there is no separate root-level index file.

Category order SHALL be carried by the `NN-` prefix on the category directory name and by no other artifact. Indicator identity SHALL be carried by the `<ID>-` prefix on the filename and by no other filename component. Lowercase kebab-case SHALL be used for every path segment after the numeric prefix; underscores SHALL NOT appear in indicator or category path segments.

#### Scenario: An indicator file is missing or duplicated
- **WHEN** the canonical count is not 105, or two files declare the same ID
- **THEN** `npm run check:documentation-structure` fails and names the discrepancy

#### Scenario: A category index omits an indicator
- **WHEN** a category charter does not link every canonical file of its category, or links an ID that no canonical file declares
- **THEN** the check fails and reports the expected and actual ID lists

#### Scenario: Category order is asserted outside the directory name
- **WHEN** a hand-maintained ordering table, manifest, or numeric filename prefix duplicates the category order already carried by the `NN-` directory prefix
- **THEN** the check fails and names the redundant ordering source

#### Scenario: An indicator or category path segment is not kebab-case
- **WHEN** a canonical path segment after the numeric prefix contains an underscore, an uppercase letter, or a space
- **THEN** the check fails and names the offending path
