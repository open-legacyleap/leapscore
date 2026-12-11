/** add-pqc-readiness-score §1 — rule pack 1.2 facts: std_class, param_set, use, uncapped aggregates, grade parity. */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanText, type CryptoFinding } from '../crypto';
import { classifyPqc, pqcParamSet, RULE_PACK_VERSION } from '../crypto/rules';
import { bindLocalReadFile } from '../local';
import { sniffEcosystems } from '../ecosystem';
import { buildToolVersions } from '../detectors/common';
import { detectSec11, byAlgorithmUse, pqcByClass } from '../detectors/sec11';
import { detectSec12 } from '../detectors/sec12';
import { detectSec13 } from '../detectors/sec13';
import { scoreMvp } from '../scoring/scorer/mvp';
import type { ScanContext, RawFact } from '../detector';
import type { FactRecord } from '../facts';

function scanOne(family: Parameters<typeof scanText>[2], text: string, path = 'src/auth/x'): CryptoFinding[] {
  const out: CryptoFinding[] = [];
  scanText(path, 'core', family, text + '\n', (f) => out.push(f), () => {});
  return out;
}

describe('1.1 standardization class from the matched token', () => {
  it.each([
    ['X25519MLKEM768', 'fips'],
    ['ML-KEM-768', 'fips'],
    ['mlkem.GenerateKey1024', 'fips'],
    ['MlDsa65', 'fips'],
    ['SLH-DSA-SHA2-128s', 'fips'],
    ['XMSS', 'fips'],
    ['mlkem768x25519-sha256', 'fips'],
    ['X25519Kyber768Draft00', 'non-standard'],
    ['x25519_kyber768', 'non-standard'],
    ['Kyber768', 'non-standard'],
    ['Dilithium3', 'non-standard'],
    ['SPHINCS+', 'non-standard'],
    ['X-Wing', 'non-standard'],
    ['sntrup761x25519-sha512@openssh.com', 'non-standard'],
    ['Falcon-512', 'non-standard'],
    ['FN-DSA', 'non-standard'],
    ['HQC', 'non-standard'],
    ['liboqs', 'non-standard'],
  ])('%s → %s', (token, cls) => {
    expect(classifyPqc(token)).toBe(cls);
  });

  it('records the class, token and parameter set on emitted PQC findings', () => {
    const f = scanOne('go', 'k, _ := mlkem.GenerateKey1024()').find((x) => x.severity === 'pqc')!;
    expect(f).toMatchObject({ std_class: 'fips', param_set: 'ML-KEM-1024' });
    expect(f.token).toContain('mlkem');
  });

  it('classifies a draft hybrid group as adoption but non-standard', () => {
    const f = scanOne('tls-config', 'ssl_ecdh_curve X25519Kyber768Draft00:x25519;', 'conf/nginx.conf').filter((x) => x.severity === 'pqc');
    expect(f.length).toBeGreaterThan(0);
    expect(f.every((x) => x.std_class === 'non-standard')).toBe(true);
    expect(f.some((x) => x.severity === 'pqc')).toBe(true);
  });

  it('hybrid X25519MLKEM768 is standard', () => {
    const f = scanOne('tls-config', 'ssl_ecdh_curve X25519MLKEM768:x25519;', 'conf/nginx.conf').filter((x) => x.severity === 'pqc');
    expect(f.length).toBeGreaterThan(0);
    expect(f.every((x) => x.std_class === 'fips')).toBe(true);
  });
});

describe('1.2 parameter sets are read, never defaulted', () => {
  it.each([
    ['mlkem.GenerateKey1024', 'ML-KEM-1024'],
    ['ML-KEM-768', 'ML-KEM-768'],
    ['MLKEM1024', 'ML-KEM-1024'],
    ['mldsa87', 'ML-DSA-87'],
    ['ML_DSA_65', 'ML-DSA-65'],
    ['X25519MLKEM768', 'ML-KEM-768'],
    ['SLH-DSA-SHAKE-256f', 'SLH-DSA-SHAKE-256f'],
    ['ML-KEM', null],
    ['crypto/mlkem', null],
    ['Kyber768', null],
  ])('%s → %s', (token, ps) => {
    expect(pqcParamSet(token)).toBe(ps);
  });

  it('reads the parameter set of a certificate key from its OID-derived algorithm name', () => {
    expect(pqcParamSet('ML-DSA-65')).toBe('ML-DSA-65');
    expect(classifyPqc('ML-DSA-65')).toBe('fips');
  });
});

describe('1.3 declared use on classical rules', () => {
  const useOf = (family: Parameters<typeof scanText>[2], line: string, alg?: string) => scanOne(family, line, family === 'tls-config' ? 'conf/nginx.conf' : family === 'ssh-config' ? 'sshd_config' : 'src/auth/x').find((f) => f.severity === 'quantum' && (!alg || f.algorithm === alg))?.use;
  it('RS256 jwt-alg → sig', () => expect(scanOne('js', "const opts = { algorithm: 'RS256' };").find((f) => f.rule === 'jwt-asym-alg')?.use).toBe('sig'));
  it('KeyAgreement ECDH → kex', () => expect(useOf('java', 'KeyAgreement ka = KeyAgreement.getInstance("ECDH");')).toBe('kex'));
  it('Signature SHA256withRSA → sig', () => expect(useOf('java', 'Signature s = Signature.getInstance("SHA256withRSA");')).toBe('sig'));
  it('KeyPairGenerator RSA → unclassified', () => expect(useOf('java', 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");')).toBe('unclassified'));
  it('TLS groups → kex', () => expect(useOf('tls-config', 'ssl_ecdh_curve prime256v1;')).toBe('kex'));
  it('SSH KexAlgorithms → kex, HostKeyAlgorithms → sig', () => {
    expect(useOf('ssh-config', 'KexAlgorithms curve25519-sha256')).toBe('kex');
    expect(useOf('ssh-config', 'HostKeyAlgorithms ssh-rsa')).toBe('sig');
  });
  it('go ecdsa.Sign → sig, rsa.GenerateKey → unclassified', () => {
    expect(useOf('go', 'sig, _ := ecdsa.SignASN1(rand.Reader, k, h)')).toBe('sig');
    expect(useOf('go', 'k, _ := rsa.GenerateKey(rand.Reader, 3072)')).toBe('unclassified');
  });
  it('a hybrid component carries no use', () => {
    const f = scanOne('go', 'var _ = tls.X25519MLKEM768\nk, _ := ecdh.X25519().GenerateKey(r)');
    expect(f.filter((x) => x.kind === 'hybrid-component').every((x) => x.use === undefined)).toBe(true);
  });
  it('bumps the rule pack to 1.2', () => expect(RULE_PACK_VERSION).toBe('1.2'));
});

describe('1.3a uncapped aggregates', () => {
  it('byAlgorithmUse and pqcByClass tally every finding', () => {
    const v = Array.from({ length: 400 }, (_, i) => ({ algorithm: 'RSA', use: i % 2 ? 'sig' : undefined, path_class: i < 100 ? 'core' : i < 300 ? 'non-core' : 'test' }));
    const agg = byAlgorithmUse(v);
    const t = agg.RSA;
    const sum = (u: { kex: number; sig: number; unclassified: number }) => u.kex + u.sig + u.unclassified;
    expect(sum(t.core) + sum(t.non_core) + sum(t.discounted)).toBe(400);
    expect(sum(t.core)).toBe(100);
    const p = pqcByClass([
      { algorithm: 'ML-KEM', kind: 'pqc-use', std_class: 'fips', param_set: 'ML-KEM-768', path_class: 'core' },
      { algorithm: 'ML-KEM', kind: 'pqc-use', std_class: 'fips', param_set: 'ML-KEM-768', path_class: 'test' },
      { algorithm: 'X25519', kind: 'hybrid-component', path_class: 'core' },
    ]);
    expect(p).toEqual([{ algorithm: 'ML-KEM', std_class: 'fips', param_set: 'ML-KEM-768', core: 1, counted: 1, discounted: 1 }]);
  });

  it('SEC-11 reports full counts past MAX_LISTED', async () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 230; i++) files[`src/auth/k${i}.ts`] = "import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', { modulusLength: 3072 });\n";
    const dir = mkdtempSync(join(tmpdir(), 'leapscore-pqcfacts-'));
    try {
      for (const [rel, c] of Object.entries(files)) { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), c); }
      const ctx = await ctxFor(dir);
      const f = await detectSec11(ctx, new AbortController().signal);
      const s = (f.facts as Record<string, Record<string, unknown>>).sec11;
      expect((s.findings as unknown[]).length).toBe(200);
      const agg = s.by_algorithm_use as Record<string, { core: { kex: number; sig: number; unclassified: number } }>;
      const core = agg.RSA.core;
      expect(core.kex + core.sig + core.unclassified).toBe(Number(s.vulnerable_total));
      expect(Number(s.vulnerable_total)).toBeGreaterThanOrEqual(230);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

async function ctxFor(dir: string): Promise<ScanContext> {
  const store = new Map<string, unknown>();
  const sniffed = await sniffEcosystems(dir);
  return {
    clonePath: dir, commitSha: 'fixture',
    manifests: sniffed.map((m) => ({ root: m.root, ecosystem: m.ecosystem as never, lockfile: m.lockfile, manifest: m.manifest })),
    budgetLease: { timeoutMs: 30_000, byteCap: 64 * 1024 * 1024 },
    cache: { get: (k: string) => store.get(k), set: (k: string, v: unknown) => { store.set(k, v); } },
    toolVersions: buildToolVersions(),
    readFile: bindLocalReadFile(dir, { byteCap: 64 * 1024 * 1024 }),
    scanMs: Date.parse('2026-12-05T00:00:00.000Z'),
  } as ScanContext;
}

describe('1.5 grade parity on the crypto fixtures', () => {
  // Grades recorded with rule pack 1.1 for these inline fixtures; rule pack 1.2 adds facts only.
  const CASES: Array<{ name: string; files: Record<string, string>; grades: Record<string, number> }> = [
    { name: 'core RSA no PQC', files: { 'src/auth/token.ts': "import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', { modulusLength: 3072 });\n" }, grades: { 'SEC-11': 0 } },
    { name: 'non-core RSA', files: { 'scripts/build.ts': "import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', { modulusLength: 3072 });\n" }, grades: { 'SEC-11': 2 } },
    { name: 'hybrid tls', files: { 'conf/nginx.conf': 'ssl_ecdh_curve X25519MLKEM768:x25519;\n' }, grades: { 'SEC-11': 3 } },
    { name: 'draft hybrid tls', files: { 'conf/nginx.conf': 'ssl_ecdh_curve X25519Kyber768Draft00:x25519;\n' }, grades: { 'SEC-11': 3 } },
  ];
  it.each(CASES)('$name: SEC-11 grade unchanged', async ({ files, grades }) => {
    const dir = mkdtempSync(join(tmpdir(), 'leapscore-parity-'));
    try {
      for (const [rel, c] of Object.entries(files)) { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), c); }
      const ctx = await ctxFor(dir);
      const sig = new AbortController().signal;
      const facts: RawFact[] = await Promise.all([detectSec11(ctx, sig), detectSec12(ctx, sig), detectSec13(ctx, sig)]);
      const mvp = scoreMvp(facts as unknown as FactRecord[], { archetype: 'service' });
      const rows = new Map((mvp.rows as Array<{ id: string; score?: number }>).map((r) => [r.id, r.score]));
      for (const [id, g] of Object.entries(grades)) expect(rows.get(id)).toBe(g);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
