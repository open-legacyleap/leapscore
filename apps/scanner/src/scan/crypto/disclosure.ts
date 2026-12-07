/** crypto/disclosure.ts — shared disclosure for the crypto detectors
 * (cryptographic-posture: "Unseen crypto is disclosed, never assumed clean"). */
import type { CryptoFinding } from './index';
import { liftHint } from '../limits';

/** What static analysis did not examine — stated on every SEC-11/12/13 row. */
export const NOT_EXAMINED = ['runtime TLS negotiation', 'CDN/HSM-terminated crypto', 'compiled binaries'] as const;
export const NOT_EXAMINED_SHORT = 'not examined: runtime TLS, HSM/CDN, binaries';

/** Core-classified findings first, then by file and line (evidence ordering, D8). */
export function coreFirst<T extends Pick<CryptoFinding, 'path_class' | 'file' | 'line'>>(fs: T[]): T[] {
  const rank = (c: string) => (c === 'core' ? 0 : c === 'non-core' ? 1 : 2);
  return [...fs].sort((a, b) => rank(a.path_class) - rank(b.path_class) || a.file.localeCompare(b.file) || a.line - b.line);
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
