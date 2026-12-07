# scan-limits Specification

## Purpose

Lets the scan read as much of a target as the caller can afford. Coverage limits are chosen
at run time through named profiles, so a scan can run unbounded on a user's machine and stay
bounded on a shared service, and every run says which limits it ran under.

## Requirements

### Requirement: Named limits profiles

The system SHALL run every scan under exactly one named limits profile: `relaxed` or `bounded`. `bounded` SHALL apply today's coverage limits with their current values. `relaxed` SHALL apply no aggregate coverage limit. The effective limits SHALL be resolved once, before any read, and SHALL NOT change during the scan.

#### Scenario: Bounded reproduces current limits

- **WHEN** a target is scanned under `bounded`
- **THEN** every detector reads under the same per-detector byte cap, file counts, commit counts, `sampleN`, tree depth and clone read cap as before this change, and seals the same facts

#### Scenario: Relaxed lifts aggregate budgets

- **WHEN** a target whose reads exceed the bounded per-detector byte cap is scanned under `relaxed`
- **THEN** no detector stops on a read budget, and no row is `unknown` or `truncated` because of a coverage limit

### Requirement: Coverage limits are distinct from safety caps, relevance filters and rubric thresholds

The relaxable coverage limits SHALL be: the detector and identity read budgets, per-module file and history-commit counts, the slow-detector sample bound, the tree walk depth and the remote clone read cap. Per-file safety caps, relevance filters (vendored, generated, minified, lockfile and prose paths) and rubric thresholds SHALL NOT vary with the profile.

#### Scenario: Per-file cap holds under relaxed

- **WHEN** a 5 MB generated file is in the tree and the scan runs under `relaxed`
- **THEN** the cryptographic walk still skips it as a large file and counts it in `files_skipped_large`

#### Scenario: Relevance filter holds under relaxed

- **WHEN** the target contains `node_modules/` and the scan runs under `relaxed`
- **THEN** no detector walks `node_modules/`

#### Scenario: Rubric threshold is not a limit

- **WHEN** a scan runs under `relaxed`
- **THEN** grading thresholds such as the ARCH-05 minimum commit count apply unchanged

### Requirement: Run-time selection and precedence

The profile SHALL be selectable at run time by a CLI flag and by the `LEAPSCORE_LIMITS` environment variable. The flag SHALL take precedence over the environment variable, which SHALL take precedence over the entry point's default. An unknown profile name SHALL fail as a usage error before any scan work starts.

#### Scenario: Flag overrides environment

- **WHEN** `LEAPSCORE_LIMITS=relaxed` is set and the CLI runs with `--limits bounded`
- **THEN** the scan runs under `bounded`

#### Scenario: Unknown profile is a usage error

- **WHEN** the CLI runs with `--limits generous`
- **THEN** it exits `2` naming the valid profiles, and writes no report file

### Requirement: Per-limit overrides

The system SHALL accept named overrides for individual coverage limits on top of the selected profile. An override SHALL apply only to the limit it names. An override naming a safety cap, a relevance filter or an unknown limit SHALL fail as a usage error before any scan work starts.

#### Scenario: Override tightens one limit

- **WHEN** the CLI runs with `--limits relaxed --limit read-budget=64MB`
- **THEN** the detector read budget is 64 MB and every other coverage limit stays relaxed

#### Scenario: Safety cap cannot be overridden

- **WHEN** the CLI runs with an override naming the large-file skip size
- **THEN** it exits `2` stating that the cap is not a coverage limit, and writes no report file

### Requirement: Entry-point defaults

The CLI (both local-path and `--repo` modes) and the GitHub Action SHALL default to `relaxed`. The hosted scan service SHALL default to `bounded`.

#### Scenario: CLI default is relaxed

- **WHEN** the CLI runs with no limits flag and no `LEAPSCORE_LIMITS`
- **THEN** the scan runs under `relaxed`

#### Scenario: Hosted default is bounded

- **WHEN** the hosted scan service starts with no `LEAPSCORE_LIMITS` in its environment
- **THEN** every scan it serves runs under `bounded`

### Requirement: Hosted limits are operator-only

The hosted scan service SHALL take its limits profile only from its own environment. No request parameter, header or body field SHALL change the limits a hosted scan runs under.

#### Scenario: Request cannot relax a hosted scan

- **WHEN** a client requests a hosted scan and includes a limits parameter
- **THEN** the scan runs under the operator-configured profile and the parameter has no effect

### Requirement: Wall-clock killer follows the profile

The wall-clock killer SHALL stay a fixed constant for the profile, independent of the requested indicator list: 240 seconds under `bounded` and at least 30 minutes under `relaxed`. `LEAPSCORE_KILLER_MS` SHALL continue to override it. A killer trip SHALL keep its existing run-failure semantics under every profile.

#### Scenario: Relaxed scan outlives the bounded killer

- **WHEN** a `relaxed` local scan needs 6 minutes of deterministic work
- **THEN** it seals normally rather than failing with `budget-exceeded`

#### Scenario: Killer trip still fails loudly

- **WHEN** the killer fires under any profile
- **THEN** the run fails with a `budget-exceeded` run-failure reason and writes no headline

### Requirement: Effective limits are disclosed

Every sealed run SHALL disclose its effective limits profile and any per-limit overrides in the envelope and the trace. A row left `unknown` or truncated by a coverage limit SHALL name, in its "what it takes", the profile or override that would lift that limit.

#### Scenario: Truncated row names the remedy

- **WHEN** SEC-12 is truncated by the read budget under `bounded`
- **THEN** its "what it takes" names re-running under `relaxed` or raising the read budget override

#### Scenario: Trace records the limits

- **WHEN** any scan seals
- **THEN** the trace's budget phase records the effective profile and every override applied
