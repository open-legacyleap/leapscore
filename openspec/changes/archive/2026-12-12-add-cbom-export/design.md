# Design

## Context

- **Crypto walk.** One shared walk (`src/scan/crypto/index.ts`) produces every crypto finding. Row evidence caps listed findings (`MAX_LISTED`), and `evidence.facts` holds only flat values, so the envelope cannot serve as the CBOM source.
- **What change 1 adds.** `add-pqc-readiness-score` adds the standardization class, parameter set and use to findings, plus uncapped SEC-11 aggregates.
- **Library data.** SEC-13 already resolves crypto libraries against `snapshots/pqc.json`.
- **Network.** The scanner has no network path outside `gh.ts`, so schema validation must be offline.

## Goals / Non-Goals

**Goals:**
- A CBOM that a CycloneDX-aware tool accepts as-is, built only from what the scan observed.
- Byte-identical for identical fact records.

**Non-Goals:**
- Cross-file data flow (which key feeds which cipher).
- Certificate chain analysis.
- XML output.
- SPDX.
- Uploading the CBOM anywhere.

## Decisions

**D1 — Source: fact records at seal time, not the envelope.**
- `cbom.ts` takes the SEC-11/12/13 fact records plus `meta` (fingerprint, scan time, engine version).
- The CLI writes the file after seal.
- *Alternative:* embed full occurrence lists in the envelope. Rejected: it inflates every `report.json` and the site samples for an opt-in artifact.

**D2 — CycloneDX 1.6.**
- 1.6 is the first version with `cryptoProperties` (`assetType` algorithm, certificate, protocol and related-crypto-material; `algorithmProperties.primitive`, `parameterSetIdentifier`, `curve`, `cryptoFunctions`, `nistQuantumSecurityLevel`).
- The schema is vendored under `tooling/checks/vendor/cyclonedx-1.6/` with its upstream release tag recorded. The implementation re-checks whether a later minor version is final before vendoring.
- *Alternative:* a LeapScore-native inventory JSON. Rejected: consumers expect CycloneDX.

**D3 — Asset identity and mapping.**
- **Key.** One algorithm asset per `(normalized algorithm, param_set|curve, use)`. The bom-ref is `crypto/algorithm/<slug>`, for example `crypto/algorithm/rsa-sig` or `crypto/algorithm/ml-kem-768`.
- **Primitive** comes from use:
  - `sig` → `signature`;
  - `kex` → `key-agree`, or `kem` for ML-KEM/HQC;
  - `unclassified` → `unknown`;
  - symmetric and hash map to `ae`, `block-cipher`, `hash`, `mac` or `kdf`.
- **`nistQuantumSecurityLevel`.** 0 for classical asymmetric. For PQC and symmetric primitives it is the category from the IR 8547 tables, and only when the parameter set is known.
- **`std_class`** is a property: `leapscore:std_class`.

**D4 — Occurrences are complete.** Every counted and discounted finding becomes `evidence.occurrences[{location, line}]`, sorted by path then line, with a `leapscore:path_class` property. There is no cap: the per-detector byte cap already bounds the walk, and the metadata discloses it.

**D5 — Inventory-only rules.**
- `info`-severity rules live in the same rule table. The walker routes `info` findings only into a new uncapped `sec12.inventory` aggregate.
- Grade parity on every fixture and committed sample proves isolation, as in change 1 task 1.5.

**D6 — Determinism.**
- `serialNumber = urn:uuid:` followed by a UUIDv5 over the LeapScore namespace and `score_fingerprint`.
- `metadata.timestamp = scanned_at`.
- Components, properties and occurrences are sorted.
- No generation host or time anywhere.

**D7 — Self-reference.** Generated CBOM paths are excluded when SEC-13 tests `cbom_present`. The detector ignores a CBOM whose `metadata.tools` names `leapscore-scan`, so a committed LeapScore CBOM cannot raise the producing repository's agility grade.

## Risks / Trade-offs

- **[Risk] Regex findings mislabel a primitive's use**, for example RSA used for both signing and key transport. → `unclassified` and `primitive: unknown` are emitted rather than guessed.
- **[Risk] Large repos produce large CBOMs.** → The file is opt-in and outside the envelope. Size is bounded by the walk's byte caps.
- **[Risk] CycloneDX field semantics are misread.** → A fixture CBOM is validated against the vendored schema in `check:schemas`, and the mapping table is documented in `apps/scanner/README` beside the flag.
- **[Risk] D7 hides a legitimately committed CBOM that LeapScore produced.** → Accepted: LeapScore's own output proves nothing about the repository's practice.
