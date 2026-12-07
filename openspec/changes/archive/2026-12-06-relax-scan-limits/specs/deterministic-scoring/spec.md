# Spec Delta

## ADDED Requirements

### Requirement: Limits profile is a fingerprinted input

The effective limits profile and its per-limit overrides SHALL be a semantic flag of the score fingerprint, alongside `--strict`, the requested indicator set, archetype and score policy. The wall-clock killer SHALL NOT be a fingerprinted input, because a run it stops never seals.

#### Scenario: Limits profile changes the fingerprint

- **WHEN** the same target is scanned once under `bounded` and once under `relaxed` with the same release and other flags
- **THEN** the two fingerprints differ even if every fact is identical, because the limits profile is a fingerprinted input

#### Scenario: Killer override leaves the fingerprint unchanged

- **WHEN** the same target is scanned twice under `bounded`, once with `LEAPSCORE_KILLER_MS` set, and both runs seal
- **THEN** both envelopes carry the same fingerprint and neither records a limits field

### Requirement: Bounded limits keep the existing fingerprint

The limits profile and its per-limit overrides SHALL enter the fingerprint payload only when the effective limits differ from `bounded` with no overrides. A plain `bounded` run SHALL hash exactly as it did before limits were selectable, and `fingerprint_version` SHALL NOT change because of this input.

#### Scenario: Bounded runs keep the existing hash

- **WHEN** a target is scanned under `bounded` with no overrides
- **THEN** the fingerprint equals the one computed for the same facts and flags without the limits input, and `fingerprint_version` is unchanged
