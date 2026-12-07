/**
 * scan-limits disclosure: a non-bounded run records its limits in `meta`, the
 * fingerprint and the trace; a plain bounded run hashes and seals exactly as it
 * did before limits were selectable.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runLocalScan } from '../local';
import { sealScan } from '../scoring/seal';
import { computeScoreFingerprint } from '../scoring/fingerprint';
import { BOUNDED, RELAXED, canonicalLimits, makeScanLimits } from '../limits';
import type { ScanLimits } from '../limits';
import type { FactRecord } from '../facts';

let dir: string;
let facts: FactRecord[];
let snapshot: Record<string, unknown>;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'leapscore-limits-seal-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: { lodash: '4.17.20' } }));
  writeFileSync(join(dir, 'README.md'), '# fixture\n');
  writeFileSync(join(dir, 'index.js'), 'module.exports = 1;\n');
  for await (const ev of runLocalScan(dir, { strict: true, scannedCommitOverride: 'fixedsha' })) {
    if (ev.type === 'done') {
      facts = ev.facts as FactRecord[];
      snapshot = ev.snapshot as Record<string, unknown>;
    }
  }
}, 120_000);

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function seal(limits?: ScanLimits) {
  return sealScan({
    facts, snapshot, budgetMs: 0, startMs: Date.now(), trace: [],
    repoUrl: 'file://fixture', subjectSlug: 'fixture',
    env: { LEAPSCORE_SHA: 'fixedsha' },
    execImpl: () => { throw new Error('no consumer-tree git'); },
    strict: true,
    ...(limits ? { limits } : {}),
  });
}

describe('3.1 meta.limits', () => {
  it('is absent for plain bounded and for an unspecified profile', () => {
    expect(seal().meta.limits).toBeUndefined();
    expect(seal(BOUNDED).meta.limits).toBeUndefined();
  });

  it('records the profile and explicit overrides otherwise', () => {
    expect(seal(RELAXED).meta.limits).toEqual({ profile: 'relaxed', overrides: {} });
    const l = makeScanLimits('relaxed', { 'read-budget': 64 * 1024 * 1024, 'tree-depth': Infinity });
    expect(JSON.parse(JSON.stringify(seal(l).meta.limits))).toEqual({ profile: 'relaxed', overrides: { 'read-budget': 64 * 1024 * 1024, 'tree-depth': 'unlimited' } });
    expect(seal(makeScanLimits('bounded', { 'test-files': 100 })).meta.limits).toEqual({ profile: 'bounded', overrides: { 'test-files': 100 } });
  });
});

describe('3.2 fingerprint', () => {
  it('plain bounded hashes exactly as the payload without a limits input', () => {
    const base = {
      facts, rubricVersion: 'r', engineVersion: 'e', engineSha7: 'fixedsha', snapshotVersions: {},
      strict: true, indicatorSet: ['SEC-02'], archetype: 'a', scorePolicy: 'frozen',
    };
    expect(seal(BOUNDED).meta.score_fingerprint).toBe(seal().meta.score_fingerprint);
    expect(computeScoreFingerprint(base)).toBe(computeScoreFingerprint({ ...base, limits: undefined }));
    expect(computeScoreFingerprint(base)).not.toBe(computeScoreFingerprint({ ...base, limits: canonicalLimits(RELAXED) }));
  });

  it('relaxed differs from bounded over identical facts, and the era is unchanged', () => {
    const b = seal(BOUNDED).meta;
    const r = seal(RELAXED).meta;
    expect(r.score_fingerprint).not.toBe(b.score_fingerprint);
    expect(r.fingerprint_version).toBe(b.fingerprint_version);
    expect(r.fingerprint_version).toBe(3);
  });

  it('overrides are fingerprinted inputs', () => {
    const a = seal(makeScanLimits('relaxed', { 'read-budget': 64 * 1024 * 1024 })).meta.score_fingerprint;
    const b = seal(makeScanLimits('relaxed', { 'read-budget': 32 * 1024 * 1024 })).meta.score_fingerprint;
    expect(a).not.toBe(b);
  });
});

describe('3.3 trace', () => {
  async function limitsLabels(limits: ScanLimits): Promise<string[]> {
    const labels: string[] = [];
    for await (const ev of runLocalScan(dir, { strict: true, limits, scannedCommitOverride: 'fixedsha' })) {
      if (ev.type === 'trace' && ev.phase === 'budget' && String(ev.label).startsWith('Limits')) labels.push(String(ev.label));
    }
    return labels;
  }

  it('records the effective profile and overrides in the budget phase', async () => {
    expect(await limitsLabels(BOUNDED)).toEqual(['Limits — bounded']);
    expect(await limitsLabels(RELAXED)).toEqual(['Limits — relaxed']);
    expect(await limitsLabels(makeScanLimits('relaxed', { 'read-budget': 1024 }))).toEqual(['Limits — relaxed (read-budget=1024)']);
  }, 120_000);
});
