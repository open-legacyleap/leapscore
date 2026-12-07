/** crypto/disclosure.ts — shared disclosure for the crypto detectors
 * (cryptographic-posture: "Unseen crypto is disclosed, never assumed clean"). */
import type { CryptoFinding } from './index';
import { liftHint } from '../limits';

/** What static analysis did not examine — stated on every SEC-11/12/13 row. */
export const NOT_EXAMINED = ['runtime TLS negotiation', 'CDN/HSM-terminated crypto', 'compiled binaries'] as const;
export const NOT_EXAMINED_SHORT = 'not examined: runtime TLS, HSM/CDN, binaries';

const SEVERITY_RANK: Record<string, number> = { red: 0, yellow: 1, quantum: 2, pqc: 3, info: 4 };
const classRank = (c: string) => (c === 'core' ? 0 : c === 'non-core' ? 1 : 2);

/** Core-classified findings first, then by file and line (SEC-11/13 evidence ordering). */
export function coreFirst<T extends Pick<CryptoFinding, 'path_class' | 'file' | 'line'>>(fs: T[]): T[] {
  return [...fs].sort((a, b) => classRank(a.path_class) - classRank(b.path_class) || a.file.localeCompare(b.file) || a.line - b.line);
}

/** Severity-first comparator (improve-crypto-rule-accuracy D1): severity (red, yellow, quantum, pqc, info),
 * then path class (core, non-core, discounted), then file and line. */
export function bySeverityThenClass<T extends Pick<CryptoFinding, 'severity' | 'path_class' | 'file' | 'line'>>(a: T, b: T): number {
  return (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9)
    || classRank(a.path_class) - classRank(b.path_class)
    || a.file.localeCompare(b.file)
    || a.line - b.line;
}

/** Findings ordered by {@link bySeverityThenClass}. */
export function severityFirst<T extends Pick<CryptoFinding, 'severity' | 'path_class' | 'file' | 'line'>>(fs: T[]): T[] {
  return [...fs].sort(bySeverityThenClass);
}

/** `RSA×14 ECDH×3` — counts by algorithm, descending then by name. */
export function algorithmTally(fs: Array<Pick<CryptoFinding, 'algorithm'>>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of fs) out[f.algorithm] = (out[f.algorithm] ?? 0) + 1;
  return Object.fromEntries(Object.entries(out).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

export function tallyText(t: Record<string, number>): string {
  const parts = Object.entries(t).map(([a, n]) => `${a}×${n}`);
  return parts.length ? parts.join(' ') : 'none';
}

/** Coverage disclosure for the walk (files scanned / total, truncation). */
export function walkNote(s: { files_scanned: number; files_total: number; truncated: boolean; truncated_counted: boolean; files_skipped_large: number }): string {
  const trunc = s.truncated_counted ? `; read budget ended before every core/non-core file was read (scope-limited; ${liftHint('read-budget')})` : s.truncated ? '; read budget ended in test/fixture/vendored paths only' : '';
  const large = s.files_skipped_large ? `; ${s.files_skipped_large} file(s) > 1 MB skipped` : '';
  return `${s.files_scanned}/${s.files_total} candidate files read${trunc}${large}`;
}
