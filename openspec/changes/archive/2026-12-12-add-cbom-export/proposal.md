# Proposal

## Why

"Find out the cryptographic inventory" is the first step NIST IR 8547 (2026-10) names: organisations begin "with cryptographic inventories". The tools buyers compare LeapScore against lead with a cryptographic bill of materials (CBOM). Today the crypto walk sees every algorithm use, but its output survives only as capped evidence pointers and the PQC inventory counts (`add-pqc-readiness-score`). There is no machine-readable inventory that another tool, an auditor, or a later migration can consume. SEC-13 even rewards a CBOM's presence without being able to produce one.

## What Changes

- **CycloneDX CBOM output:** an opt-in file in CycloneDX 1.6 JSON with `cryptographic-asset` components. It is written by the CLI and the Action from the scan's fact records at seal time. It lists:
  - **algorithm assets**: primitive, parameter set or curve, NIST quantum security level where the standard defines one, crypto functions, and every occurrence as a file and line;
  - **certificate and key-material assets**: algorithm and key size only; no key bytes, no subject data;
  - **protocol assets** for TLS and SSH configuration with their groups;
  - **crypto library components**: package URL, locked version, and PQC path from the snapshot.
- **Inventory-only rules:** the rule pack also records strong primitives it does not grade today: AES-192/256, ChaCha20-Poly1305, SHA-384/512, SHA-3, HMAC, HKDF, PBKDF2, Argon2, scrypt and bcrypt. They are recorded as `info` findings so the inventory is not only a list of problems. They never enter any count, grade or evidence ordering.
- **Honest coverage metadata:** the CBOM states the rule-pack version, ecosystems covered and uncovered, what was not examined (runtime TLS, CDN/HSM, binaries), and whether a read budget truncated the walk.
- **Deterministic:** the same fact records yield a byte-identical CBOM.
  - `serialNumber` is a UUIDv5 of the score fingerprint.
  - The timestamp is the scan time, not the generation time.
- **Entry points:** CLI `--cbom <path>`; Action input `cbom` and output `cbom-path`.

## Capabilities

### New Capabilities
- `cbom-export`: the CycloneDX cryptographic bill of materials produced from a scan. Covers asset mapping, occurrences, library components, coverage disclosure, determinism and secrecy.

### Modified Capabilities
- `cryptographic-posture`: the rule pack records inventory-only findings for strong primitives, without affecting any grade.
- `workflow-scan`: the CLI and Action accept a CBOM path and report it as an output.

## Impact

- **Scanner:**
  - `src/scan/crypto/rules.ts` (info rules).
  - The SEC-12 fact record gains an uncapped `inventory` aggregate.
  - A new `src/scan/cbom.ts`, plus `bin/scan.ts` and the rebuilt `dist/`.
- **Tooling:** a vendored CycloneDX 1.6 JSON schema; `check:schemas` validates a fixture CBOM offline.
- **Action:** `action.yml`, `action/src/main.ts` and the rebuilt `action/dist`.
- **Score:** grades unchanged. The fingerprint moves with the rule-pack version, in the same release era as `add-pqc-readiness-score`.
- **Depends on:** `add-pqc-readiness-score` (standardization class, parameter set and use on findings).
- **Out of scope:**
  - CycloneDX XML.
  - SPDX.
  - Runtime discovery.
  - Embedding the CBOM in the envelope.
  - Hosted-service output.
