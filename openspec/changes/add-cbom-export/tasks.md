# Tasks

## 1. Inventory-only findings

- [x] 1.1 Add `info` rules for AES-192/256, ChaCha20-Poly1305, SHA-384/512, SHA-3, HMAC, HKDF, PBKDF2, Argon2, scrypt and bcrypt across the covered ecosystems in `crypto/rules.ts`. Verify: `crypto-rules.test.ts` cases per primitive and ecosystem.
- [x] 1.2 Route `info` findings only into an uncapped `sec12.inventory` aggregate, and bump the rule-pack version. Verify: grade-parity test on all crypto fixtures and committed samples; `npm run check:schemas` passes with the SEC-12 §7 fact schema updated.
- [x] 1.3 Make SEC-13 `cbom_present` ignore CBOMs whose tools list names `leapscore-scan`. Verify: detector test with a LeapScore-generated and a third-party CBOM fixture.

## 2. CBOM builder

- [x] 2.1 Vendor the CycloneDX 1.6 JSON schema under `tooling/checks/vendor/cyclonedx-1.6/` with its upstream tag recorded, and validate a fixture CBOM in `check:schemas`, offline. Verify: `npm run check:schemas` passes, and an invalid fixture fails it.
- [x] 2.2 Implement `src/scan/cbom.ts`: algorithm, certificate/key-material and protocol assets, library components, complete occurrences, coverage metadata, and deterministic serial, timestamp and ordering (design D3–D6). Verify: unit tests for each scenario in `specs/cbom-export/spec.md`, a byte-identical double-render test, and a no-secret-bytes test on the PEM fixtures.

## 3. CLI and Action

- [x] 3.1 Add `--cbom <path>` to `bin/scan.ts` (usage, write after seal, written on gate trips). Verify: CLI tests for write, `--repo` mode and a gate trip.
- [x] 3.2 Add the Action `cbom` input and `cbom-path` output; rebuild `action/dist`. Verify: `action/src/main.test.ts` passes and `npm run check:dist` passes.
- [x] 3.3 Document the flag and the CycloneDX mapping table in `apps/scanner/README.md`. Verify: `npm run check:bin-wiring` passes.

## 4. Integration

- [x] 4.1 Rebuild `dist/leapscore-scan.mjs`, run `npm run release:gates`, and run `openspec validate add-cbom-export --strict`. Verify: all three exit 0.
