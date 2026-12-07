# Scan limits reference (add-pqc-readiness-indicators)

Working note, 2026-12-05. Every read, time, and depth limit that bounds what a scan
(and the SEC-11/12/13 crypto walk) can see, where each lives, and whether it can be
lifted. Values are read from the code on branch `feat/add-pqc-readiness-indicators`.

## 1. Scan-wide budgets — `apps/scanner/src/scan/budget.ts`

| Limit | Value | Effect |
|---|---|---|
| `DETECTOR_TREE_BYTE_BUDGET` | 4 MB total | Read budget shared by all detectors on a scan |
| `partitionByteCap(total, n)` | `max(256 KB, total ÷ n)` | Per-detector read cap. With 28 local detectors, 4 MB ÷ 28 ≈ 146 KB, so every detector sits on the **256 KB floor** |
| `IDENTITY_READ_ALLOCATION` | 2 MB | Separate budget for the identity pass (never shared with detectors) |
| Scan deadline (`budgetForIndicators`) | `base + Σ cost class`, clamped 10 s–240 s (max 15 s with no clone) | Indicator-count-driven deadline. Costs: `fast` 5 s, `api-budgeted` 10 s, `slow-dissolvable` 40 s; base 30 s with clone, 5 s without |
| `KILLER_TIMEOUT_MS` | 240 s (override: `LEAPSCORE_KILLER_MS`) | Wall-clock killer: fails the run without sealing |
| Remote clone read cap (`orchestrator.ts`) | 4 MB | Byte cap on the shallow clone reader |

The per-detector partition is deliberate (deterministic-scoring 1.3): each detector reads
through its own counter, so scheduling order cannot let one detector starve another.

## 2. Tree walk — `apps/scanner/src/scan/tree.ts`

- Maximum depth **12**.
- Skips dot-directories (except `.github`) and `node_modules`, `dist`, `build`, `.next`,
  `.git`, `obj`, `target`, `.gradle`, `.vs`, `__history`, `__recovery`.

## 3. Existing per-module caps

| Module | Cap |
|---|---|
| `secrets.ts` (SEC-02) | 600 files, 256 KB per file, 200 history commits, 500 tree findings |
| `sourcefiles.ts` (import graph) | 400 files, 256 KB per file |
| `testfiles.ts` (TEST-03/05) | 80 files read, 256 KB per file |
| `git.ts` | 4000 commits for churn, 64 MB buffer |
| `deps.ts` | parent-POM resolution depth 6 |
| `ecosystem.ts` | .NET project discovery depth 4 |
| `stackcensus.ts` | 20 evidence paths |

## 4. Crypto walk limits — `apps/scanner/src/scan/crypto/`

| Limit | Value | Effect |
|---|---|---|
| Read budget | Pooled per-detector caps of the requested crypto detectors (≈ 3 × 256 KB) | One shared walk for SEC-11/12/13; never another detector's budget |
| Read order | core → non-core → test/fixture/example/vendored | A cap hit drops discounted paths first |
| Large files | > 1 MB skipped, counted in `files_skipped_large` | Generated/minified blobs |
| Text per file | first 512 KB | |
| Long lines | > 2000 chars skipped | Minified code |
| Skipped files | `.min.js`, `.d.ts`, prose (`.md`, `.rst`, `.txt`, `.adoc`, `.html`), lockfiles, binaries | |
| Key material | first 256 KB per file, ≤ 32 PEM blocks | Algorithm OID + size only |

**Honesty rules on truncation:**

- `truncated`: some candidate was left unread.
- `truncated_counted`: a core/non-core file was left unread. When set, no crypto detector
  awards its top grade; a "no findings" result becomes `unknown`, never clean.
- Findings that were read still stand (they are a lower bound) and are graded.

## 5. Can the limits be removed?

Technically yes. `runLocalScan` already accepts a `byteCap` option; the CLI just does not
expose it, and the 256 KB is only `partitionByteCap(4 MB, n)`. The costs:

1. **Scope.** The budgets are part of the current spec contracts (unified budget,
   deterministic scoring) and are pinned by tests. Changing them affects all 34 detectors,
   not just crypto, so it is its own OpenSpec change, not part of this one.
2. **Remote scans.** These run under the 240 s killer and a 4 MB clone cap. With no cap,
   large repositories get killed instead of returning a disclosed partial result.
3. **Determinism.** A configurable budget must join `score_fingerprint`; otherwise two
   runs with different budgets look comparable when they are not.

**Middle ground (recommended follow-up change):** a `--read-budget <MB>` flag, or a larger
default, for **local scans only**, recorded in provenance and the fingerprint. An
alternative is a dedicated crypto read allocation alongside the per-detector partition,
modelled on `IDENTITY_READ_ALLOCATION`.

**Sizing input:** the precision pass (tasks.md 6.1) records how often the crypto walk
truncates on real repositories. Use those rates to choose the new budget.
