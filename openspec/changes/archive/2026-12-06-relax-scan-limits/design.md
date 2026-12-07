# Design

## Context

See proposal.md (Why). The coverage limits are module-local constants and default
parameters scattered across the scanner:

| Limit | Where | Bounded value |
|---|---|---|
| Detector read budget | `budget.ts` `DETECTOR_TREE_BYTE_BUDGET`, partitioned by `partitionByteCap` | 4 MB total, 256 KB floor per detector |
| Identity read allocation | `budget.ts` `IDENTITY_READ_ALLOCATION` | 2 MB |
| Remote clone read cap | `orchestrator.ts` → `shallowClone({ byteCap })` | 4 MB |
| Slow-detector sample bound | `budget.ts` `computeSampleN` | 500 files |
| Tree walk depth | `tree.ts` `walkSortedTree` | 12 |
| Secrets files / tree findings / history commits | `secrets.ts` | 600 / 500 / 200 |
| Import-graph files | `sourcefiles.ts` | 400 |
| Test files read | `testfiles.ts` | 80 |
| Churn commits | `git.ts` | 4000 |
| Wall-clock killer | `budget.ts` `KILLER_TIMEOUT_MS` | 240 s |

Constraints that shape the design:

- The byte counter in `bindLocalReadFilePartitioned` and `clone.ts` is checked after a whole
  file has been read. The aggregate budgets therefore bound total work, not memory. Memory is
  bounded by the per-file caps (1 MB / 512 KB in the crypto walk, 256 KB per file in
  `secrets.ts`, `sourcefiles.ts` and `testfiles.ts`, and the identity per-file caps). Those
  caps stay.
- deterministic-scoring forbids a deadline-driven control loop: the killer fails a run, it
  never shapes a result. So "read until time runs out" is not an option.
- The fingerprint already includes `engine_sha7`, so every release changes fingerprints.
  Runs are compared row by row through `run-diff`, which reads its inputs from `meta`.

## Goals / Non-Goals

**Goals:**

- One resolved `ScanLimits` value per scan is the single source for every coverage limit.
- `bounded` produces byte-identical facts and fingerprints to the current code.
- A scan never silently mixes profiles: the effective limits are in `meta`, the trace and the
  fingerprint.

**Non-Goals:**

- Changing per-file safety caps, relevance filters, or rubric thresholds (the rubric
  thresholds include sec13 `CENTRALIZED_MAX`, arch05 `MIN_COMMITS` and ecos03 months).
- Display caps that do not affect grades (`MAX_LISTED`, stackcensus evidence paths,
  ARCH-05 hotspots, trace truncation).
- Deepening the remote shallow clone. History-dependent limits are lifted, but a shallow
  clone still has only the history it fetched.
- Streaming reads or any memory-model change.

## Decisions

### D1. A resolved limits object, not tunable constants

`resolveScanLimits({ flag, overrides, env, entryPoint })` returns a frozen `ScanLimits`.
`runLocalScan`, `runUnifiedScan` and the server pass it down. Each module takes its limit
from the context or options instead of a module constant. The constants stay as the
`BOUNDED` table, so `bounded` is defined in one place and checked by one test.

An unbounded value is represented as `Infinity`, not `undefined`. With `Infinity`, "no limit"
is explicit, every `bytesRead > cap` and `files.length > max` check stays as written, and
`computeSampleN` returns `undefined` (meaning "full") through its existing path. Under
`relaxed`, `partitionByteCap(Infinity, n)` is `Infinity`, so the partition rule from
deterministic-scoring 1.3 still holds trivially.

*Alternatives:*

- A single multiplier (for example "×16"): rejected. It is still a cap, so truncation stays
  possible and still needs disclosing.
- Environment variables per constant: rejected. That scatters the run-time surface and makes
  disclosure hard.

### D2. Profiles plus per-key overrides; precedence flag > env > entry default

Profiles cover the common case: overrides like `read-budget`, `identity-budget`,
`clone-budget`, `sample-files`, `tree-depth`, `secrets-files`, `secrets-commits`,
`source-files`, `test-files`, `churn-commits` and `killer`. The override key set is a closed
list. Safety caps are not in it, so they cannot be named at all. Overrides are accepted
through repeated `--limit` flags and, for the Action and the server, through
`LEAPSCORE_LIMITS=bounded,read-budget=64MB`, one comma-separated string. The Action gets one
`limits` input that maps to that string.

Entry-point defaults: CLI (local and `--repo`) and Action use `relaxed`; `server.ts` uses
`bounded`. The server resolves limits once at startup from its own environment and never
reads them from a request. That keeps the admission controller's cost model valid.

### D3. Killer per profile

`bounded` keeps 240 s. `relaxed` uses 30 minutes. `LEAPSCORE_KILLER_MS` and the `killer`
override still take precedence. The killer stays a run-failure net: a `relaxed` scan of a huge
monorepo becomes slow rather than partial, and only pathological input fails it.

*Alternative:* no killer under `relaxed`. Rejected, because a hung subprocess (git, jscpd)
would then block CI forever.

### D4. Fingerprint: omit-when-bounded, no era bump

`computeScoreFingerprint` adds `limits: <canonical string>` to the payload only when the
effective limits differ from `BOUNDED` with no overrides. The canonical string is the profile
name plus overrides sorted by key, with values normalized to bytes or counts.

Bounded runs therefore hash exactly as before. Every historical run was bounded, so leaving
the key out is a true statement, not a compatibility fudge. `FINGERPRINT_VERSION` stays 3.

*Alternative:* always include the key and bump to v4. Rejected: under the "era mismatch is
incomparable" rule this would refuse every existing `--baseline` and `--ratchet` comparison
after upgrade, for no gain in honesty.

### D5. Diff classification keyed on truncation

A row truncated in neither run read everything it wanted, so a larger budget cannot change
it. Its difference is classified as if the profiles matched. A row truncated in either run,
when profiles differ, is `coverage-change`. This covers both unknown→measured and a graded
lower bound that moved (SEC-11/12 count findings from what was read). That reuses the
existing taxonomy, keeps the headline decomposition's four parts, and inherits the ratchet's
"never trip on coverage" rule.

The differ sees only sealed envelopes, so a graded row now carries `evidence.truncated: true`
when its producing fact was truncated. The row marker is part of the report body, not the
fingerprint. The fact flag is also set by some non-limit causes, such as an abort or a missing
git history. Treating those rows as coverage changes is the conservative error: it can only
keep movement out of code attribution, never blame code for it.

The verdict names the limits difference. A profile difference does not move the verdict to
`incomparable`.

*Alternative:* a new `limits-change` kind. Rejected, because it would add a fifth headline
part and new ratchet rules for no behavioural difference.

### D6. Disclosure

- `meta.limits` records `{ profile, overrides }`, written only when the limits are not plain
  `bounded`, so it mirrors D4. Readers treat its absence as `bounded`.
- The budget-phase trace entry records the same information.
- Truncation "what it takes" text names the profile or override that would lift the limit
  that fired, extending the stack-coverage "raised read budget" measure path.

### D7. Git history falls back to the bounded depth

The secrets history scan (`git log -p --all`) and ARCH-05 churn buffer git's output in a fixed
64 MB buffer with a 20 s per-call timeout. Both are safety caps and do not change by profile.
With an unlimited commit depth, a large repository can overflow them, and the call would then
report history as not scanned at all, which is worse than `bounded`. So when the unlimited call
fails, it is re-run at the bounded depth (200 / 4000 commits) and the history is disclosed as
partial (`history_scanned_full: false` / `history_truncated: true`).

*Alternatives:*

- Stream `git log -p` instead of buffering it. This gives truly unlimited history but adds a
  streaming git helper. It is deferred and can replace the fallback later.
- Keep 200 commits under `relaxed`. Rejected: it contradicts "relaxed lifts every coverage
  limit".

## Risks / Trade-offs

- [Default change makes local scans slower on large repos] → The trace reports the read
  volume. `--limits bounded` restores today's behaviour. The README states the new default.
- [CI runs that used to finish in 240 s could hit the 30 min killer on huge monorepos] →
  Accepted. Teams that want a time bound set `limits: bounded` or a `killer` override in the
  Action.
- [First `relaxed` run against an old baseline reports many coverage changes] → This is
  correct: those rows really were limited before. The diff names the limits difference so
  the reason is visible.
- [Tests and fixtures that pin current budgets start failing under the new default] → Test
  helpers select `bounded` explicitly. Separate tests exercise `relaxed`.
- [`Infinity` leaking into JSON (serialises as `null`)] → The canonical string and
  `meta.limits` record only the profile name and explicit overrides, never resolved numbers.
- [The shallow remote clone limits history regardless of profile] → Out of scope. The
  existing `history_scanned_full` disclosure stays truthful.

## Migration Plan

1. Land `ScanLimits` with `bounded` as the default everywhere. This is a no-op refactor that
   is proven by unchanged fingerprints on the sample reports.
2. Add `relaxed`, the flags, the env var, the Action input, fingerprint, `meta` and diff
   classification, still defaulting to `bounded`.
3. Flip the CLI and Action defaults to `relaxed`, and update the README and the Action docs.
4. Rebuild the Action bundle and release.

Rollback: revert step 3. Bounded fingerprints were never affected, so no envelope written in
the meantime becomes unreadable.
