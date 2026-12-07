/** improve-crypto-rule-accuracy 9.1 — `report.sample` is a self-description marker only: it is outside
 * `score_fingerprint` and no score rendering reads it (design D13). */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { computeScoreFingerprint } from '../scoring/fingerprint';
import type { FactRecord } from '../facts';

const ROOT = join(import.meta.dirname ?? '.', '../../../../..');

const fact = { detectorId: 'SEC-12', schemaVersion: '1.0.0', facts: { sec12: { red_core: 1 } }, evidencePointers: [], provenance: { tool: 'crypto-rules', version: '1.1', flags: [], durationMs: 3 }, truncated: false } as unknown as FactRecord;
const base = { facts: [fact], rubricVersion: 'docs/rubric@tranche-a', engineVersion: '1.2.0', engineSha7: 'abc1234', snapshotVersions: { 'pqc-snapshot': 'pqc-x' }, strict: false, indicatorSet: ['SEC-12'], archetype: 'service' };

describe('report.sample and the score fingerprint', () => {
  it('toggling the marker leaves score_fingerprint unchanged', () => {
    const plain = computeScoreFingerprint(base);
    // The fingerprint reads a fixed set of scored inputs; an extra `sample` field on its input, true or false, is ignored.
    expect(computeScoreFingerprint({ ...base, sample: true } as typeof base)).toBe(plain);
    expect(computeScoreFingerprint({ ...base, sample: false } as typeof base)).toBe(plain);
    // Sanity: a scored input does move it.
    expect(computeScoreFingerprint({ ...base, engineVersion: '1.2.1' })).not.toBe(plain);
  });

  it('no score rendering reads report.sample: the only non-test readers are the badge refusal and the identity-card illustrative label', () => {
    const readers: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        if (['node_modules', 'dist', '.next', 'out', '.git', 'generated', 'samples'].includes(name)) continue;
        const p = join(dir, name);
        if (statSync(p).isDirectory()) { walk(p); continue; }
        if (!/\.(ts|tsx|mjs)$/.test(name) || /\.test\.|__tests__/.test(p)) continue;
        if (/\breport\??\.sample\b|\.sample\s*===|\bsample\s*:\s*(true|false)\b/.test(readFileSync(p, 'utf8'))) readers.push(relative(ROOT, p));
      }
    };
    for (const d of ['apps/scanner/src', 'apps/scanner/bin', 'apps/site/app', 'apps/site/lib', 'apps/site/components', 'packages']) {
      try { walk(join(ROOT, d)); } catch { /* absent */ }
    }
    // The card reads it only to print the "Illustrative sample" label; the badge refuses a marked envelope.
    expect(readers.sort()).toEqual(['apps/site/components/identity-card.tsx', 'packages/contracts/src/index.ts']);
  });
});
