# Proposal

## Why

On 2026-12-02 the NSA issued "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956), urging National Security System owners and vendors to accelerate migration to post-quantum cryptography (PQC) now, 30 days ahead of the CNSA 2.0 acquisition gate (2027-01-01). No new deadline was set, but the existing milestones stand (non-CNSA 2.0 equipment phased out by 2030-12-31, full quantum resistance by 2031-12-31) and a 2026 executive order reportedly moved the federal completion target from 2035 to 2030. The LeapScore rubric has no indicator that sees cryptography at all: a repo built entirely on RSA/ECDH key exchange, MD5 password hashes, and hardcoded algorithm choices scores the same as one already shipping ML-KEM hybrids. Quantum-vulnerable and legacy crypto is exactly the kind of era-bound debt the rubric exists to surface, and the advisory makes it a procurement question rather than a research one.

> Source caveat: the advisory details above come from secondary reporting (CyberScoop, Quantum Computing Report, CSA research note) captured on 2026-12-05. The primary document was not verified: the maintainer skipped that check on 2026-12-05. No rubric text quotes its wording or dates. Scoring cites only the CNSA 2.0 algorithm list. See `docs/releases/1.1.0-nsa-source-note.md`.

## What Changes

- Add three standard indicators to the Security, Compliance & Vulnerability category (no new category, no change to category weights):
  - **SEC-11 Quantum-Vulnerable Asymmetric Cryptography** (Tier A, default `measured`) — classical-only key exchange and signatures (RSA, ECDSA/ECDH, DH/DSA, Ed25519/X25519) at call sites, in JWT algorithm choices, in TLS/SSH/IaC configuration, and in committed key/certificate material; credits ML-KEM/ML-DSA and hybrid key exchange where present.
  - **SEC-12 Weak & Legacy Cryptographic Primitives** (Tier B, default `estimated`, low confidence) — classically broken primitives (MD5/SHA-1 in security contexts, DES/3DES, RC4, ECB, RSA < 2048, static IVs) as Red; CNSA 2.0 non-compliant strength (AES-128, SHA-256, P-256) as Yellow.
  - **SEC-13 Crypto Agility & PQC Readiness** (Tier B, default `estimated`) — whether crypto libraries in use have a PQC path (from a vendored snapshot), how centralized crypto call sites are, whether algorithms are configuration-selected, and whether a CBOM exists.
- Add three clone/local-capable detectors (31 → 34 detectors; 25 → 28 on a local scan) and a vendored offline snapshot of crypto-library PQC support, refreshed through the existing snapshot tooling.
- Grow the canonical indicator catalog from 102 to 105 IDs and update every requirement that hardcodes the 102 count.
- **No new gate.** G9 ("quantum-vulnerable crypto on the core path") is explicitly deferred until false-positive rates are measured on the sample set.
- **BREAKING (score):** SEC-11/12/13 enter the frozen denominator for every applicable repo, so SEC category scores and headline scores move for existing targets; `score_fingerprint` changes via rubric version. Release notes must call this out and committed sample envelopes must be regenerated.
- Issue surfacing is unchanged in behavior: at most three new per-indicator tickets per target, using the existing token grammar and lifecycle.

## Capabilities

### New Capabilities
- `cryptographic-posture`: Static detection and grading of a target's cryptographic posture — quantum-vulnerable asymmetric crypto, weak/legacy primitives, and crypto agility/PQC readiness — including its honesty disclosures (runtime TLS, HSM/CDN-terminated crypto, and binaries are disclosed as unseen, never assumed clean).

### Modified Capabilities
- `offline-data-snapshots`: adds a vendored crypto-library PQC-support snapshot as a versioned score input.
- `documentation-structure`: canonical indicator count changes from 102 to 105.
- `open-source-release-materials`: README coverage statement changes to 105 indicators and the new detector counts.
- `report-rendering`: full-table consolidation iterates the registry's 105 IDs.
- `rubric-browser`: coverage disclosure uses the 105-row denominator.

## Impact

- **Rubric:** three new canonical files under `docs/rubric/indicators/04-security-compliance/`, charter table update, regenerated `rubric.json`, `apps/site/lib/generated/rubric.ts`, and `docs/rubric/sheets/*`.
- **Scanner:** three detectors in `apps/scanner/src/scan/detectors/`, a crypto rule pack alongside the existing secret rule pack, a new snapshot under `apps/scanner/src/scan/snapshots/`, registry wiring, rebuilt `dist/leapscore-scan.mjs`.
- **Tooling:** `refresh-snapshots` / `snapshot-data` learn the PQC snapshot; `check:documentation-structure` count; `check:dist` parity.
- **Presentation and release:** regenerated sample envelopes, README coverage line, rubric-browser counts, release notes flagging the score shift.
- **Out of scope:** runtime TLS probing, binary/HSM analysis, a new gate, a dedicated PQC category, per-finding (rather than per-indicator) tickets.
