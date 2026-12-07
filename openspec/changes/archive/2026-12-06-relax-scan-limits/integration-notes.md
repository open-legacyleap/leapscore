# Integration notes (relax-scan-limits, task 6.1)

Run on 2026-12-05 with the rebuilt bundle (`node apps/scanner/dist/leapscore-scan.mjs scan <path> --strict --limits <p>`).
Memory is the process's peak RSS from `/usr/bin/time`.

| Target | Profile | Wall | Peak RSS | Truncated rows | Unknown rows | SEC-12 files read | SEC-02 files read | Score |
|---|---|---|---|---|---|---|---|---|
| leapscore (~2.9k files, full history) | bounded | 2.42 s | 236 MB | 4 (TEST-03, TEST-05, SEC-11, SEC-12) | 18 | 76 / 575 | 35 | 13.92 |
| leapscore | relaxed | 3.07 s | 236 MB | 1 (SEC-01, see below) | 13 | 583 / 583 | 1710 | 17.89 |
| e5-f2f-ground-truth (~27k files, 506 MB, mostly data) | bounded | 0.82 s | 92 MB | 3 (SEC-11, SEC-12, SEC-13) | 17 | 89 / 109 | 34 | 11.96 |
| e5-f2f-ground-truth | relaxed | 0.55 s | 95 MB | 0 | 16 | 109 / 109 | 293 | 15.30 |

Findings:

- Under `relaxed`, no row was truncated by a coverage limit, and peak memory did not change. The
  per-file caps bound memory, as design Context expected.
- The SEC-01 `truncated` flag under `relaxed` does not come from a limit. SEC-01 sets it when an
  ecosystem is uncovered or a per-file cap applies, and its evidence carries no count-limit pointer.
- `files_total` grows under `relaxed` (575 → 583) because the tree walk is no longer capped at
  depth 12.
- **Pre-existing, out of scope:** under `bounded`, SEC-02 silently stops reading when its
  per-detector byte budget ends. `secrets.ts` `readText` swallows the `QuotaExceededError`, so
  the row seals `measured` with `files_scanned: 35` and no truncation flag. `relaxed` avoids it.
  The `bounded` profile needs a separate fix that discloses the read budget, as `testfiles.ts`
  already does.
