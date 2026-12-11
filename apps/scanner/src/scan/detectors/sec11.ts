import type { ScanContext, RawFact } from '../detector';
import { ghErrorKind, filePointer, basisPointer, measuredFact, unknownFact, makeProvenance } from './common';
import { scanCrypto, DISCOUNTED, RULE_PACK_VERSION } from '../crypto';
import { NOT_EXAMINED, NOT_EXAMINED_SHORT, coreFirst, severityFirst, algorithmTally, tallyText, walkNote } from '../crypto/disclosure';
import { liftHint } from '../limits';

const WHAT_IT_TAKES =
  `run the crypto rule pack over every core and non-core file (the read budget ended first); scan a narrower sub-tree, or ${liftHint('read-budget')}`;
const MAX_LISTED = 200;

type UseCounts = { kex: number; sig: number; unclassified: number };
type PathCounts = { core: UseCounts; non_core: UseCounts; discounted: UseCounts };
const zero = (): UseCounts => ({ kex: 0, sig: 0, unclassified: 0 });

/** Uncapped aggregates over every classical-only finding (add-pqc-readiness-score D7): the listed findings are
 * capped at MAX_LISTED, so the PQC inventory and effort counts read these instead. */
export function byAlgorithmUse(vulnerable: Array<{ algorithm: string; use?: string; path_class: string }>): Record<string, PathCounts> {
  const out: Record<string, PathCounts> = {};
  for (const f of vulnerable) {
    const a = (out[f.algorithm] ??= { core: zero(), non_core: zero(), discounted: zero() });
    const bucket = f.path_class === 'core' ? a.core : DISCOUNTED.has(f.path_class as never) ? a.discounted : a.non_core;
    bucket[f.use === 'kex' || f.use === 'sig' ? f.use : 'unclassified']++;
  }
  return Object.fromEntries(Object.entries(out).sort((x, y) => x[0].localeCompare(y[0])));
}

export type PqcClassCount = { algorithm: string; std_class: string; param_set: string | null; core: number; counted: number; discounted: number };
/** Uncapped PQC adoption by algorithm, standardization class and parameter set (hybrid components are classical halves, not PQC uses). */
export function pqcByClass(pqc: Array<{ algorithm: string; kind: string; std_class?: string; param_set?: string | null; path_class: string }>): PqcClassCount[] {
  const m = new Map<string, PqcClassCount>();
  for (const f of pqc) {
    if (f.kind === 'hybrid-component') continue;
    const std = f.std_class ?? 'non-standard';
    const ps = f.param_set ?? null;
    const key = `${f.algorithm}\u0000${std}\u0000${ps ?? ''}`;
    const e = m.get(key) ?? { algorithm: f.algorithm, std_class: std, param_set: ps, core: 0, counted: 0, discounted: 0 };
    if (DISCOUNTED.has(f.path_class as never)) e.discounted++; else { e.counted++; if (f.path_class === 'core') e.core++; }
    m.set(key, e);
  }
  return [...m.values()].sort((a, b) => a.algorithm.localeCompare(b.algorithm) || a.std_class.localeCompare(b.std_class) || String(a.param_set).localeCompare(String(b.param_set)));
}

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
          ...(f.use ? { use: f.use } : {}),
          ...(f.key_bits ? { key_bits: f.key_bits } : {}),
        })),
        findings_listed_truncated: ordered.length > MAX_LISTED,
        vulnerable_total: vulnerable.length,
        vulnerable_counted: counted.length,
        vulnerable_core: core.length,
        by_algorithm: byAlgorithm,
        by_algorithm_use: byAlgorithmUse(vulnerable),
        pqc_by_class: pqcByClass(pqc),
        pqc_adoption: coreFirst(pqc).slice(0, 50).map((f) => ({
          algorithm: f.algorithm, kind: f.kind, file: f.file, line: f.line, path_class: f.path_class,
          ...(f.std_class ? { token: f.token, std_class: f.std_class, param_set: f.param_set ?? null } : {}),
        })),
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
