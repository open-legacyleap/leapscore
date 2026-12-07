# Vendored offline datasets

These files are the reference data an offline scan needs, compiled from the
curated source in `tooling/scripts/snapshot-data.ts`.

- `eol.json` (`eol-snapshot`) — runtime/language end-of-life cycles, framework
  support status, and a small package metadata table (`latest_major`,
  `last_release`, `license`) used by ECOS-01/02/03/05/08.
- `advisories.json` (`advisory-snapshot`) — a pinned advisory subset (GHSA/CVE)
  scoped to the ecosystems the manifest sniffer parses, used by SEC-01.
- `pqc.json` (`pqc-snapshot`) — crypto libraries and runtimes with the first
  release offering ML-KEM, ML-DSA, SLH-DSA, or hybrid ML-KEM key exchange
  (`pqc_min_version`, `null` when no release offers any), each citing its
  upstream release record; used by SEC-13. A library absent from the table is
  `pqc_path: unknown`, never ready.

Every dataset carries a `version` id (content hash). The version ids join
`report.provenance.snapshot_versions` and the score fingerprint, so a refresh is
a deliberate, visible score input.

## Refresh (never hand-edit these files)

```bash
# 1. edit tooling/scripts/snapshot-data.ts
# 2. rebuild the JSON with a fresh content-hash version id
npx tsx tooling/scripts/refresh-snapshots.ts
# 3. commit the regenerated files
```

Refreshing `pqc.json`: add or update the row in `PQC_SOURCE` (in
`snapshot-data.ts`) with the upstream release URL that shows the PQC API landed,
bump `data_date`, and run the same command. Entries are sorted before hashing,
so only a data change moves the `pqc-2026.12-…` version id.

`--now <ISO>` pins `generated_at`; the version id is a hash of the data payload,
so `generated_at` never affects the fingerprint.

## Absent data is never guessed

A lookup miss returns `null`/`[]`. Detectors MUST then report the row `unknown`
with a what-it-takes note (the snapshot refresh hint in `snapshots.ts`) — never a
permissive default such as "in support" or "clean".

## PQC snapshot rows added for crypto-rule accuracy

`golang.org/x/crypto` (0.39.0, the first tag exporting `ssh.KeyExchangeMLKEM768X25519`),
`System.IdentityModel.Tokens.Jwt` (8.19.0, ML-DSA), and `io.jsonwebtoken:jjwt`,
`jjwt-api`, `com.auth0:java-jwt` and `PyJWT` (no PQC release, `pqc_min_version: null`,
resolving to `none`). Each row cites its upstream record and was checked on 2026-12-06.
Adding the rows moved the `pqc-2026.12-…` version id, so `score_fingerprint` changes.
