import type { ScanContext, RawFact } from '../detector';
import { ghErrorKind, filePointer, basisPointer, measuredFact, unknownFact, makeProvenance } from './common';
import { scanCrypto, DISCOUNTED, RULE_PACK_VERSION } from '../crypto';
import { SEC12_COVERED } from '../crypto/rules';
import { NOT_EXAMINED, NOT_EXAMINED_SHORT, severityFirst, walkNote } from '../crypto/disclosure';

const MAX_LISTED = 200;

/**
 * SEC-12 — weak and legacy cryptographic primitives (cryptographic-posture).
 * Red: MD5/SHA-1 in a security context, DES/3DES/RC4, ECB, RSA < 2048, static IVs.
 * Yellow: CNSA 2.0 strength (AES-128, SHA-256 in signatures/KDFs, P-256).
 * Always `estimated` / low (D6). Zero findings scores 3 only when the rule pack
 * covered every detected ecosystem; otherwise `unknown` naming the gap. Findings
 * carry kind/file/line/algorithm only — never IV, key, or digest literals.
 */
export type CnsaStrengthCounts = Record<string, { core: number; non_core: number; discounted: number }>;
export function cnsaStrength(fs: Array<{ algorithm: string; path_class: string }>): CnsaStrengthCounts {
  const out: CnsaStrengthCounts = {};
  for (const f of fs) {
    const e = (out[f.algorithm] ??= { core: 0, non_core: 0, discounted: 0 });
    if (f.path_class === 'core') e.core++; else if (DISCOUNTED.has(f.path_class as never)) e.discounted++; else e.non_core++;
  }
  return Object.fromEntries(Object.entries(out).sort((a, b) => a[0].localeCompare(b[0])));
}

export async function detectSec12(ctx: ScanContext, signal: AbortSignal): Promise<RawFact> {
  const started = Date.now();
  const scanP = scanCrypto(ctx, signal);
  try {
    const scan = await scanP;
    if (signal.aborted) return unknownFact('SEC-12', 'crypto-rules', started, 'run the crypto rule pack over the tree (the scan was aborted)');
    const weak = scan.findings.filter((f) => f.severity === 'red' || f.severity === 'yellow');
    const counted = weak.filter((f) => !DISCOUNTED.has(f.path_class));
    const red = counted.filter((f) => f.severity === 'red');
    const redCore = red.filter((f) => f.path_class === 'core');
    const yellow = counted.filter((f) => f.severity === 'yellow');
    const uncovered = scan.languages_detected.filter((l) => !SEC12_COVERED.has(l));
    // Counted findings lead (Red before Yellow, D1); discounted ones are listed after them.
    const ordered = [...severityFirst([...red, ...yellow]), ...severityFirst(weak.filter((f) => DISCOUNTED.has(f.path_class)))];

    const facts = {
      sec12: {
        findings: ordered.slice(0, MAX_LISTED).map((f) => ({ kind: f.weak, severity: f.severity, algorithm: f.algorithm, file: f.file, line: f.line, path_class: f.path_class, source_kind: f.kind })),
        findings_listed_truncated: ordered.length > MAX_LISTED,
        red_core: redCore.length,
        red_counted: red.length,
        yellow_counted: yellow.length,
        // Uncapped CNSA-strength tally for the PQC strength grade (add-pqc-readiness-score D2/D7); P-256 is graded as exposure, not here.
        cnsa_strength: cnsaStrength(weak.filter((f) => f.severity === 'yellow' && f.weak === 'cnsa-strength' && f.algorithm !== 'P-256')),
        // Uncapped inventory-only tally (add-cbom-export D5): strong primitives the pack does not grade. Never a count or grade input.
        inventory: cnsaStrength(scan.findings.filter((f) => f.kind === 'inventory')),
        discounted: weak.length - counted.length,
        suppressed: scan.suppressed,
        ecosystems_detected: scan.languages_detected,
        ecosystems_uncovered: uncovered,
        rule_pack_version: RULE_PACK_VERSION,
        files_scanned: scan.files_scanned,
        files_total: scan.files_total,
        truncated: scan.truncated,
        truncated_counted: scan.truncated_counted,
        not_examined: [...NOT_EXAMINED],
      },
    };
    const worst = ordered[0];
    const basis = `crypto-rules v${RULE_PACK_VERSION}: red=${red.length} (core ${redCore.length}) yellow=${yellow.length} suppressed=${scan.suppressed}${worst ? `; worst ${worst.weak}@${worst.file}:${worst.line}` : ''}; ${NOT_EXAMINED_SHORT}`;
    const pointers = [
      ...ordered.slice(0, 6).map((f) => filePointer(f.file, `${f.weak} ${f.algorithm} (${f.severity}, ${f.path_class})`, f.line)),
      basisPointer('crypto-rules', `${basis} — ${walkNote(scan)}`),
    ];

    if (weak.length === 0) {
      if (uncovered.length) {
        return unknownFact('SEC-12', 'crypto-rules', started,
          `no SEC-12 rules cover ${uncovered.join(', ')} — a weak-primitive review of those sources (or rule-pack coverage for them) is what it takes to grade this row; ${NOT_EXAMINED_SHORT}`,
          { facts: facts as unknown as Record<string, unknown>, pointers });
      }
      if (scan.truncated_counted) {
        return unknownFact('SEC-12', 'crypto-rules', started,
          `run the crypto rule pack over every core and non-core file (${walkNote(scan)}); ${NOT_EXAMINED_SHORT}`,
          { facts: facts as unknown as Record<string, unknown>, pointers });
      }
    }
    return measuredFact({
      detectorId: 'SEC-12',
      producer: 'crypto-rules',
      started,
      facts: facts as unknown as Record<string, unknown>,
      pointers,
      measurement: { status: 'estimated', confidence: 'low', ...(scan.truncated_counted ? { scopeLimited: true } : {}) },
      truncated: scan.truncated,
    });
  } catch (e) {
    return { detectorId: 'SEC-12', schemaVersion: '1.0.0', facts: {}, evidencePointers: [], provenance: makeProvenance('crypto-rules', started), truncated: true, error: ghErrorKind(e) };
  }
}
