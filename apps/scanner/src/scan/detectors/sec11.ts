import type { ScanContext, RawFact } from '../detector';
import { ghErrorKind, filePointer, basisPointer, measuredFact, unknownFact, makeProvenance } from './common';
import { scanCrypto, DISCOUNTED, RULE_PACK_VERSION } from '../crypto';
import { NOT_EXAMINED, NOT_EXAMINED_SHORT, coreFirst, severityFirst, algorithmTally, tallyText, walkNote } from '../crypto/disclosure';
import { liftHint } from '../limits';

const WHAT_IT_TAKES =
  `run the crypto rule pack over every core and non-core file (the read budget ended first); scan a narrower sub-tree, or ${liftHint('read-budget')}`;
const MAX_LISTED = 200;

/**
 * SEC-11 — quantum-vulnerable asymmetric cryptography (cryptographic-posture).
 * Records every classical-only asymmetric use (call sites, JWT algorithms,
 * TLS/SSH/IaC configuration, committed key material) with file, line, algorithm,
 * kind and path class; credits ML-KEM/ML-DSA/SLH-DSA/LMS/XMSS and hybrid groups.
 * Feeds no gate (D2). A tree with no findings is "none found in source", never
 * quantum-safe, and a truncated walk never yields the top grade.
 */
export async function detectSec11(ctx: ScanContext, signal: AbortSignal): Promise<RawFact> {
  const started = Date.now();
  // Register this detector's reader before any await (shared walk, D3).
  const scanP = scanCrypto(ctx, signal);
  try {
    const scan = await scanP;
    if (signal.aborted) return unknownFact('SEC-11', 'crypto-rules', started, WHAT_IT_TAKES);
    const vulnerable = scan.findings.filter((f) => f.severity === 'quantum');
    const opaque = scan.findings.filter((f) => f.kind === 'key-material' && f.algorithm === 'opaque');
    const pqc = scan.findings.filter((f) => f.severity === 'pqc');
    const counted = vulnerable.filter((f) => !DISCOUNTED.has(f.path_class));
    const core = counted.filter((f) => f.path_class === 'core');
    const ordered = severityFirst([...vulnerable, ...opaque]);
    const byAlgorithm = algorithmTally(vulnerable);
    const hybridKex = pqc.some((f) => /MLKEM|ML-KEM|sntrup|X-Wing|PQC-library/i.test(f.algorithm));

    const facts = {
      sec11: {
        findings: ordered.slice(0, MAX_LISTED).map((f) => ({
          algorithm: f.algorithm, kind: f.kind, file: f.file, line: f.line, path_class: f.path_class, ecosystem: f.ecosystem,
          ...(f.key_bits ? { key_bits: f.key_bits } : {}),
        })),
        findings_listed_truncated: ordered.length > MAX_LISTED,
        vulnerable_total: vulnerable.length,
        vulnerable_counted: counted.length,
        vulnerable_core: core.length,
        by_algorithm: byAlgorithm,
        pqc_adoption: coreFirst(pqc).slice(0, 50).map((f) => ({ algorithm: f.algorithm, kind: f.kind, file: f.file, line: f.line, path_class: f.path_class })),
        hybrid_kex: hybridKex,
        hybrid_components: pqc.filter((f) => f.kind === 'hybrid-component').length,
        key_material_opaque: opaque.length,
        rule_pack_version: RULE_PACK_VERSION,
        files_scanned: scan.files_scanned,
        files_total: scan.files_total,
        truncated: scan.truncated,
        truncated_counted: scan.truncated_counted,
        not_examined: [...NOT_EXAMINED],
      },
    };

    const coreTally = tallyText(algorithmTally(core));
    const where = core.length
      ? `${coreTally} on core (${core.slice(0, 3).map((f) => `${f.file}:${f.line}`).join(' ')}${core.length > 3 ? ' …' : ''})`
      : counted.length
        ? `${tallyText(algorithmTally(counted))} outside core paths`
        : vulnerable.length
          ? `${tallyText(byAlgorithm)} only in test/fixture/example/vendored paths`
          : 'no classical asymmetric use found in source';
    const evidence = `crypto-rules v${RULE_PACK_VERSION}: ${where}; hybrid KEX ${hybridKex ? 'present' : 'none'}; ${NOT_EXAMINED_SHORT}`;
    const pointers = [
      ...ordered.filter((f) => f.algorithm !== 'opaque').slice(0, 6).map((f) => filePointer(f.file, `${f.algorithm} (${f.kind}, ${f.path_class})`, f.line)),
      basisPointer('crypto-rules', `${evidence} — ${walkNote(scan)}`),
    ];

    // A clean result over a walk that missed counted files cannot be graded clean.
    if (counted.length === 0 && scan.truncated_counted) {
      return unknownFact('SEC-11', 'crypto-rules', started, `${WHAT_IT_TAKES} (${walkNote(scan)}; ${NOT_EXAMINED_SHORT})`, { facts: facts as unknown as Record<string, unknown>, pointers });
    }
    return measuredFact({
      detectorId: 'SEC-11',
      producer: 'crypto-rules',
      started,
      facts: facts as unknown as Record<string, unknown>,
      pointers,
      measurement: { status: 'measured', confidence: core.length ? 'low' : 'medium', ...(scan.truncated_counted ? { scopeLimited: true } : {}) },
      truncated: scan.truncated,
    });
  } catch (e) {
    return { detectorId: 'SEC-11', schemaVersion: '1.0.0', facts: {}, evidencePointers: [], provenance: makeProvenance('crypto-rules', started), truncated: true, error: ghErrorKind(e) };
  }
}
