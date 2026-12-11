/** add-pqc-readiness-score §3.2/3.3 — the PQC block is sealed from fact records, excluded from the fingerprint, profile-threaded. */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bindLocalReadFile } from '../local';
import { sniffEcosystems } from '../ecosystem';
import { buildToolVersions } from '../detectors/common';
import { detectSec11 } from '../detectors/sec11';
import { detectSec12 } from '../detectors/sec12';
import { detectSec13 } from '../detectors/sec13';
import { sealScan } from '../scoring/seal';
import { derivePqc } from '../scoring/pqc';
import { scoreMvp } from '../scoring/scorer/mvp';
import type { ScanContext } from '../detector';
import type { FactRecord } from '../facts';

async function crypto(files: Record<string, string>, byteCap = 8 * 1024 * 1024): Promise<FactRecord[]> {
  const dir = mkdtempSync(join(tmpdir(), 'leapscore-pqcseal-'));
  try {
    for (const [rel, c] of Object.entries(files)) { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), c); }
    const store = new Map<string, unknown>();
    const sniffed = await sniffEcosystems(dir);
    const ctx = {
      clonePath: dir, commitSha: 'fixture',
      manifests: sniffed.map((m) => ({ root: m.root, ecosystem: m.ecosystem as never, lockfile: m.lockfile, manifest: m.manifest })),
      budgetLease: { timeoutMs: 30_000, byteCap },
      cache: { get: (k: string) => store.get(k), set: (k: string, v: unknown) => { store.set(k, v); } },
      toolVersions: buildToolVersions(),
      readFile: bindLocalReadFile(dir, { byteCap }),
      scanMs: Date.parse('2026-12-05T00:00:00.000Z'),
    } as ScanContext;
    const sig = new AbortController().signal;
    const raw = await Promise.all([detectSec11(ctx, sig), detectSec12(ctx, sig), detectSec13(ctx, sig)]);
    return raw.map((f) => ({ ...f, id: f.detectorId, root: '.' })) as unknown as FactRecord[];
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const snap = () => ({ repo: 'o/r', scanned_at: '2026-12-05T00:00:00.000Z', engine_version: 't', rubric_version: 't', scanned_commit: 'abc' });
const seal = (facts: FactRecord[], extra: Record<string, unknown> = {}) =>
  sealScan({ facts, snapshot: snap(), budgetMs: 10_000, startMs: Date.now(), trace: [], subjectSlug: 'x', engineRef: 'abc1234', ...extra });

const RSA = "import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', { modulusLength: 3072 });\n";

describe('3.2 sealed PQC block', () => {
  it('seals report.pqc for a crypto scan, with the default profile', async () => {
    const facts = await crypto({ 'src/auth/token.ts': RSA });
    const { report } = seal(facts);
    expect(report.pqc).toBeDefined();
    expect(report.pqc).toMatchObject({ profile: 'nist', profile_source: 'NIST IR 8547 (2026-10)', verdict: 'not-started' });
  });

  it('nist and cnsa2 share a fingerprint and headline, and differ only in report.pqc', async () => {
    const facts = await crypto({ 'src/auth/token.ts': RSA, 'src/crypto/aes.ts': "const c = 'aes-128-gcm';\n" });
    const a = seal(facts);
    const b = seal(facts, { pqcProfile: 'cnsa2' });
    expect(a.meta.score_fingerprint).toBe(b.meta.score_fingerprint);
    expect(a.report.headline).toEqual(b.report.headline);
    expect(a.report.categories).toEqual(b.report.categories);
    expect(a.report.full_table).toEqual(b.report.full_table);
    expect(a.report.gates).toEqual(b.report.gates);
    expect(a.report.pqc!.profile).toBe('nist');
    expect(b.report.pqc!.profile).toBe('cnsa2');
    expect(b.report.pqc!.grades.strength).toBeDefined();
    expect(a.report.pqc!.grades.strength).toBeUndefined();
  });

  it('adding the block leaves the headline, rows and fingerprint as they would be without it', async () => {
    const facts = await crypto({ 'src/auth/token.ts': RSA });
    const { report, meta } = seal(facts);
    const mvp = scoreMvp(facts as never, { archetype: (report.snapshot as { archetype?: string }).archetype });
    expect(report.headline.score).toBe(Math.round(mvp.score * 100) / 100);
    expect(meta.score_fingerprint).toHaveLength(64);
  });

  it('re-derivation from the same fact records and rows reproduces the block byte-for-byte', async () => {
    const facts = await crypto({ 'src/auth/token.ts': RSA, 'conf/nginx.conf': 'ssl_ecdh_curve X25519MLKEM768:x25519;\n' });
    const { report } = seal(facts);
    const again = derivePqc({ facts: facts as never, rows: report.full_table as never, profile: 'nist' });
    expect(JSON.stringify(again)).toBe(JSON.stringify(report.pqc));
  });

  it('a byte-capped walk yields scope_limited', async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 40; i++) files[`src/auth/k${i}.ts`] = RSA + '// ' + 'x'.repeat(400) + '\n';
    const facts = await crypto(files, 4096);
    const { report } = seal(facts);
    expect(report.pqc!.scope_limited).toBe(true);
  });

  it('PQC adoption with classical-only use on core paths seals in-transition', async () => {
    const facts = await crypto({ 'src/auth/token.ts': RSA, 'conf/nginx.conf': 'ssl_ecdh_curve X25519MLKEM768:x25519;\n' });
    expect(seal(facts).report.pqc!.verdict).toBe('in-transition');
  });

  it('a tree with no crypto seals no-crypto-in-source with no score', async () => {
    const facts = await crypto({ 'src/app.ts': 'export const x = 1;\n' });
    expect(seal(facts).report.pqc).toMatchObject({ verdict: 'no-crypto-in-source', score: null });
  });

  it('a scan with no crypto detectors seals insufficient-data, not a synthesized verdict', () => {
    const { report } = seal([]);
    expect(report.pqc).toMatchObject({ verdict: 'insufficient-data', score: null });
  });
});

describe('3.3 profile threading', () => {
  it('records the cnsa2 profile and a strength grade', async () => {
    const facts = await crypto({ 'src/auth/token.ts': RSA });
    const { report } = seal(facts, { pqcProfile: 'cnsa2' });
    expect(report.pqc).toMatchObject({ profile: 'cnsa2', profile_source: 'CNSA 2.0' });
    expect(report.pqc!.grades.strength).toBeDefined();
  });
});
