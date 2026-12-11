/** add-pqc-readiness-indicators §5 — SEC-11/12/13 detectors and score predicates
 * against the `cryptographic-posture` spec scenarios, plus 4.5's "a committed
 * private key is a SEC-11 finding but fires G1 only via SEC-02". */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { bindLocalReadFile } from '../local';
import { sniffEcosystems } from '../ecosystem';
import { buildToolVersions } from '../detectors/common';
import { detectSec11 } from '../detectors/sec11';
import { detectSec12 } from '../detectors/sec12';
import { detectSec13, isKnownCryptoLib } from '../detectors/sec13';
import { detectEcos02 } from '../detectors/ecos02';
import { lookupPqc, resolvePqc } from '../snapshots';
import { evaluateGates } from '../scoring/scorer/rollup';
import { scoreMvp } from '../scoring/scorer/mvp';
import type { ScanContext, RawFact } from '../detector';
import { validateFact, type FactRecord } from '../facts';

function dirWith(files: Record<string, string | Buffer>): string {
  const dir = mkdtempSync(join(tmpdir(), 'leapscore-cryptodet-'));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}

async function ctxFor(dir: string, byteCap = 8 * 1024 * 1024): Promise<ScanContext> {
  const store = new Map<string, unknown>();
  const sniffed = await sniffEcosystems(dir);
  return {
    clonePath: dir,
    commitSha: 'fixture',
    manifests: sniffed.map((m) => ({ root: m.root, ecosystem: m.ecosystem as never, lockfile: m.lockfile, manifest: m.manifest })),
    budgetLease: { timeoutMs: 30_000, byteCap },
    cache: { get: (k: string) => store.get(k), set: (k: string, v: unknown) => { store.set(k, v); } },
    toolVersions: buildToolVersions(),
    readFile: bindLocalReadFile(dir, { byteCap }),
    scanMs: Date.parse('2026-12-05T00:00:00.000Z'),
  } as ScanContext;
}

/** Run the requested crypto detectors concurrently on one context (shared walk). */
async function run(files: Record<string, string | Buffer>, ids: Array<'SEC-11' | 'SEC-12' | 'SEC-13'> = ['SEC-11', 'SEC-12', 'SEC-13']) {
  const dir = dirWith(files);
  try {
    const ctx = await ctxFor(dir);
    const signal = new AbortController().signal;
    const fns = { 'SEC-11': detectSec11, 'SEC-12': detectSec12, 'SEC-13': detectSec13 };
    const facts = await Promise.all(ids.map((id) => fns[id](ctx, signal)));
    return Object.fromEntries(ids.map((id, i) => [id, facts[i]])) as Record<string, RawFact>;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const inner = (f: RawFact, key: string) => (f.facts as Record<string, Record<string, unknown>>)[key];
const measurement = (f: RawFact) => (f as unknown as { measurement?: { status?: string; confidence?: string; scopeLimited?: boolean } }).measurement;
const pointers = (f: RawFact) => f.evidencePointers as Array<{ file?: string; detail?: string; line?: number }>;

function rowsFor(facts: RawFact[]) {
  const mvp = scoreMvp(facts as unknown as FactRecord[], { archetype: 'service' });
  return new Map((mvp.rows as Array<{ id: string; score?: number; status: string; reason?: string; unknown_measure_path?: string }>).map((r) => [r.id, r]));
}

const RSA_AUTH = `import { generateKeyPairSync } from 'node:crypto';\nexport function issuer() {\n  return generateKeyPairSync('rsa', { modulusLength: 3072 });\n}\n`;

describe('5.1 SEC-11 quantum-vulnerable asymmetric crypto', () => {
  it('RSA on a core auth path with no PQC anywhere scores 0, auth file first in evidence', async () => {
    const f = await run({ 'src/auth/token.ts': RSA_AUTH, 'src/report/render.ts': 'export const x = 1;\n' }, ['SEC-11']);
    const s11 = inner(f['SEC-11'], 'sec11');
    expect(s11.vulnerable_core).toBeGreaterThan(0);
    expect(pointers(f['SEC-11'])[0].file).toBe('src/auth/token.ts');
    expect(measurement(f['SEC-11'])?.status).toBe('measured');
    expect(f['SEC-11'].provenance.tool).toBe('crypto-rules');
    const row = rowsFor([f['SEC-11']]).get('SEC-11')!;
    expect(row.score).toBe(0);
    expect(row.status).toBe('measured');
  });

  it('vulnerable use only outside core paths scores 2 and says so', async () => {
    const f = await run({ 'scripts/build-assets.ts': RSA_AUTH.replace('issuer', 'devFixture') }, ['SEC-11']);
    const row = rowsFor([f['SEC-11']]).get('SEC-11')!;
    expect(row.score).toBe(2);
    expect(row.reason).toMatch(/outside core paths|non-core/);
  });

  it('core vulnerable use with PQC adopted elsewhere scores 1', async () => {
    const f = await run({
      'src/auth/token.ts': RSA_AUTH,
      'src/kem/session.ts': `import { ml_kem768 } from '@noble/post-quantum/ml-kem';\nexport const kp = ml_kem768.keygen();\n`,
    }, ['SEC-11']);
    expect((inner(f['SEC-11'], 'sec11').pqc_adoption as unknown[]).length).toBeGreaterThan(0);
    expect(rowsFor([f['SEC-11']]).get('SEC-11')!.score).toBe(1);
  });

  it('a tree with no findings scores 3 as "none found in source", disclosing what was not examined', async () => {
    const f = await run({ 'src/app.ts': 'export const add = (a: number, b: number) => a + b;\n' }, ['SEC-11']);
    const row = rowsFor([f['SEC-11']]).get('SEC-11')!;
    expect(row.score).toBe(3);
    expect(row.reason).toMatch(/none found in source/);
    expect(pointers(f['SEC-11']).some((p) => /runtime TLS/.test(p.detail ?? ''))).toBe(true);
  });

  it('findings only in test/vendored paths never score below 2', async () => {
    const f = await run({ 'test/auth.test.ts': RSA_AUTH, 'vendor/lib/rsa.ts': RSA_AUTH }, ['SEC-11']);
    const s11 = inner(f['SEC-11'], 'sec11');
    expect(s11.vulnerable_total).toBeGreaterThan(0);
    expect(s11.vulnerable_counted).toBe(0);
    expect(rowsFor([f['SEC-11']]).get('SEC-11')!.score).toBeGreaterThanOrEqual(2);
  });

  it('a clean result over a truncated walk is unknown, never 3', async () => {
    // Many large core files under a tiny byte cap → core files left unread.
    const big = 'export const pad = "' + 'a'.repeat(200_000) + '";\n';
    const files: Record<string, string> = {};
    for (let i = 0; i < 12; i++) files[`src/auth/mod${i}.ts`] = big;
    const dir = dirWith(files);
    try {
      const ctx = await ctxFor(dir, 300 * 1024);
      const f = await detectSec11(ctx, new AbortController().signal);
      expect(inner(f, 'sec11')?.truncated_counted ?? true).toBe(true);
      expect(rowsFor([f]).get('SEC-11')!.status).toBe('unknown');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('5.2 SEC-12 weak and legacy primitives', () => {
  it('MD5 hashing a password is a Red broken-hash on core → 0, sealed estimated/low with the rule-pack version', async () => {
    const f = await run({ 'src/auth/password.py': 'import hashlib\n\ndef hash_password(password):\n    return hashlib.md5(password.encode()).hexdigest()\n' }, ['SEC-12']);
    const s12 = inner(f['SEC-12'], 'sec12');
    expect((s12.findings as Array<{ kind: string; severity: string }>)[0]).toMatchObject({ kind: 'broken-hash', severity: 'red' });
    expect(measurement(f['SEC-12'])).toMatchObject({ status: 'estimated', confidence: 'low' });
    expect(pointers(f['SEC-12']).some((p) => /crypto-rules v1\.2/.test(p.detail ?? ''))).toBe(true);
    const row = rowsFor([f['SEC-12']]).get('SEC-12')!;
    expect(row.status).toBe('estimated');
    expect(row.score).toBe(0);
  });

  it('evidence leads with the most severe finding: a core Red outranks an earlier core Yellow (D1)', async () => {
    const f = await run({
      'a/CryptoUtil.java': 'class CryptoUtil {\n  void k(javax.crypto.KeyGenerator keyGen) { keyGen.init(128); }\n}\n',
      'b/HashingAssignment.java': 'class HashingAssignment {\n  byte[] h(String password) throws Exception {\n    return java.security.MessageDigest.getInstance("MD5").digest(password.getBytes());\n  }\n}\n',
    }, ['SEC-12']);
    const ps = pointers(f['SEC-12']);
    expect(ps[0].file).toBe('b/HashingAssignment.java');
    const basis = ps.find((p) => /crypto-rules v/.test(p.detail ?? ''))!;
    expect(basis.detail).toMatch(/worst broken-hash@b\/HashingAssignment\.java/);
  });

  it('AES-128 is a Yellow cnsa-strength finding, clamped to at most 2', async () => {
    const f = await run({ 'src/store/seal.py': 'from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nkey = os.urandom(16)\ncipher = Cipher(algorithms.AES128(key), modes.GCM(iv))\n' }, ['SEC-12']);
    const s12 = inner(f['SEC-12'], 'sec12');
    expect(s12.red_counted).toBe(0);
    expect(s12.yellow_counted).toBeGreaterThan(0);
    expect(rowsFor([f['SEC-12']]).get('SEC-12')!.score).toBe(2);
  });

  it('MD5 only inside a vendored directory is listed as vendored and not scored below 2', async () => {
    const f = await run({ 'vendor/legacy/auth.py': 'import hashlib\ndef check(password):\n    return hashlib.md5(password).hexdigest()\n', 'src/app.py': 'print(1)\n' }, ['SEC-12']);
    const s12 = inner(f['SEC-12'], 'sec12');
    expect((s12.findings as Array<{ path_class: string }>).every((x) => x.path_class === 'vendored')).toBe(true);
    expect(rowsFor([f['SEC-12']]).get('SEC-12')!.score).toBe(2);
  });

  it('no findings in a tree with an uncovered ecosystem is unknown naming that ecosystem', async () => {
    const f = await run({ 'src/main.c': 'int main(void) { return 0; }\n', 'src/app.py': 'print(1)\n' }, ['SEC-12']);
    const row = rowsFor([f['SEC-12']]).get('SEC-12')!;
    expect(row.status).toBe('unknown');
    expect(row.unknown_measure_path).toMatch(/\bc\b/);
  });

  it('no findings with every ecosystem covered scores 3', async () => {
    const f = await run({ 'src/app.py': 'print(1)\n' }, ['SEC-12']);
    expect(rowsFor([f['SEC-12']]).get('SEC-12')!.score).toBe(3);
  });
});

const NODE_FORGE_CALL = `import forge from 'node-forge';\nexport const kp = () => forge.pki.rsa.generateKeyPair({ bits: 2048 });\n`;

describe('5.3 SEC-13 crypto agility and PQC readiness', () => {
  it('a library below its PQC-capable version is upgrade-required with the snapshot minimum', async () => {
    const f = await run({
      'pyproject.toml': '[project]\nname = "svc"\nversion = "1.0.0"\ndependencies = ["cryptography==42.0.5"]\n',
      'src/app.py': 'print(1)\n',
    }, ['SEC-13']);
    const libs = inner(f['SEC-13'], 'sec13').libraries as Array<{ package: string; pqc_path: string; pqc_min_version: string | null }>;
    expect(libs.find((l) => l.package === 'cryptography')).toMatchObject({ pqc_path: 'upgrade-required', pqc_min_version: '49.0.0' });
    expect(inner(f['SEC-13'], 'sec13').snapshot_version).toMatch(/^pqc-/);
  });

  it('a crypto library absent from the snapshot is pqc_path unknown, never ready', async () => {
    const f = await run({ 'pyproject.toml': '[project]\nname = "svc"\nversion = "1.0.0"\ndependencies = ["Authlib==1.3.0"]\n', 'src/app.py': 'print(1)\n' }, ['SEC-13']);
    const libs = inner(f['SEC-13'], 'sec13').libraries as Array<{ package: string; pqc_path: string }>;
    expect(libs.find((l) => l.package.toLowerCase() === 'authlib')?.pqc_path).toBe('unknown');
    expect(rowsFor([f['SEC-13']]).get('SEC-13')!.score).toBeLessThan(3);
  });

  it('scattered direct calls across core paths on a library with no PQC path score 0, estimated', async () => {
    const files: Record<string, string> = {
      'package.json': JSON.stringify({ name: 'svc', version: '1.0.0', dependencies: { 'node-forge': '1.3.1' } }),
    };
    for (const m of ['auth', 'billing', 'payments', 'session', 'tokens', 'users', 'orders']) files[`src/${m}/keys.ts`] = NODE_FORGE_CALL;
    const f = await run(files, ['SEC-13']);
    const s13 = inner(f['SEC-13'], 'sec13');
    expect(s13.direct_call_files as number).toBeGreaterThanOrEqual(6);
    expect((s13.libraries as Array<{ package: string; pqc_path: string }>).find((l) => l.package === 'node-forge')?.pqc_path).toBe('none');
    const row = rowsFor([f['SEC-13']]).get('SEC-13')!;
    expect(row.status).toBe('estimated');
    expect(row.score).toBe(0);
  });

  it('records config-selected algorithms and CBOM presence', async () => {
    const f = await run({
      'bom.cdx.json': JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'cryptographic-asset', name: 'ML-KEM-768', cryptoProperties: { assetType: 'algorithm' } }] }),
      'src/app.py': 'print(1)\n',
    }, ['SEC-13']);
    const s13 = inner(f['SEC-13'], 'sec13');
    expect(s13.cbom_present).toBe(true);
    expect(s13.cbom_path).toBe('bom.cdx.json');
    expect(typeof s13.config_selected_algorithms).toBe('boolean');
  });
});

describe('6.1 hybrid components in SEC-11 facts (D7)', () => {
  const HYBRID = 'package agessh\n\nconst recipientType = "mlkem768x25519"\n\nfunc wrap() {\n\tk, _ := ecdh.X25519().GenerateKey(rand.Reader)\n\t_ = k\n}\n';
  it('credits X25519 as a hybrid component: not in vulnerable_counted, listed in pqc_adoption, counted in hybrid_components', async () => {
    const f = await run({ 'agessh/recipient.go': HYBRID }, ['SEC-11']);
    const s11 = inner(f['SEC-11'], 'sec11');
    expect(s11.vulnerable_counted).toBe(0);
    expect(s11.hybrid_components).toBe(1);
    expect(s11.hybrid_kex).toBe(true);
    expect(s11.pqc_adoption as unknown[]).toEqual(expect.arrayContaining([expect.objectContaining({ algorithm: 'X25519', kind: 'hybrid-component' })]));
    expect(rowsFor([f['SEC-11']]).get('SEC-11')!.score).toBe(3);
  });
});

describe('3.1 root requirements.txt without pyproject.toml (D4)', () => {
  const VAMPI = {
    'Dockerfile': 'FROM python:3.11\nCOPY . /app\nRUN pip install -r requirements.txt\n',
    'requirements.txt': 'connexion[swagger-ui]==2.14.2\nflask==2.2.2\nPyJWT==2.6.0\n',
    'app.py': 'print("hi")\n',
  };
  it('is discovered as a Python manifest: ECOS-02 finds a manifest and SEC-13 lists PyJWT', async () => {
    const dir = dirWith(VAMPI);
    try {
      const ctx = await ctxFor(dir);
      expect(ctx.manifests.map((m) => `${m.ecosystem}:${m.manifest}`)).toEqual(['py:requirements.txt']);
      const signal = new AbortController().signal;
      const ecos = await detectEcos02(ctx, signal);
      expect(JSON.stringify(ecos)).not.toMatch(/no dependency manifest/);
      const s13 = await detectSec13(await ctxFor(dir), signal);
      const libs = inner(s13, 'sec13').libraries as Array<{ package: string; version: string | null }>;
      expect(libs).toEqual([expect.objectContaining({ package: 'PyJWT', version: '2.6.0' })]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('a tree with pyproject.toml keeps pyproject as the manifest', async () => {
    const dir = dirWith({ 'pyproject.toml': '[project]\ndependencies = ["pyjwt==2.6.0"]\n', 'requirements.txt': 'pyjwt==2.6.0\n' });
    try {
      const ctx = await ctxFor(dir);
      expect(ctx.manifests.map((m) => m.manifest)).toEqual(['pyproject.toml']);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('3.4 runtime rows follow declared manifests (D10)', () => {
  const runtimeRows = (f: RawFact) => (inner(f, 'sec13').libraries as Array<{ package: string; kind: string; version: string | null }>).filter((l) => l.kind === 'runtime');
  const BROWSER_JS = "export async function digest(b) { return crypto.subtle.digest('SHA-256', b); }\n";
  it('a Maven fixture with browser JS and no package.json has no node row', async () => {
    const f = await run({
      'pom.xml': '<project><properties><maven.compiler.release>17</maven.compiler.release></properties></project>',
      'src/main/resources/static/js/app.js': BROWSER_JS,
    }, ['SEC-13']);
    expect(runtimeRows(f['SEC-13']).map((r) => r.package)).not.toContain('node');
  });
  it('package.json engines.node still yields a node row with the declared floor', async () => {
    const f = await run({
      'package.json': JSON.stringify({ name: 'x', engines: { node: '>=20.1' } }),
      'src/app.js': BROWSER_JS,
    }, ['SEC-13']);
    expect(runtimeRows(f['SEC-13'])).toEqual([expect.objectContaining({ package: 'node', version: '20.1' })]);
  });
});

describe('3.2 PEP 503 library names', () => {
  it('PyJWT and pyjwt resolve identically against KNOWN_CRYPTO_LIBS and the snapshot; py-jwt is a different distribution', () => {
    expect(isKnownCryptoLib('py', 'PyJWT')).toBe(true);
    expect(isKnownCryptoLib('py', 'pyjwt')).toBe(true);
    expect(isKnownCryptoLib('py', 'PY_JWT')).toBe(false);
    expect(isKnownCryptoLib('py', 'Python_Jose')).toBe(true);
    expect(isKnownCryptoLib('py', 'python.jose')).toBe(true);
    const a = resolvePqc('py', 'PyJWT', '2.6.0');
    const b = resolvePqc('py', 'pyjwt', '2.6.0');
    expect({ ...a, package: '' }).toEqual({ ...b, package: '' });
    expect(lookupPqc('py', 'PyJWT')).toEqual(lookupPqc('py', 'pyjwt'));
    expect(lookupPqc('py', 'py-jwt')).toBeNull();
  });
});

describe('4.5 committed private key: SEC-11 algorithm-only finding; G1 only via SEC-02', () => {
  it('the key is a SEC-11 key-material finding with no key bytes, and SEC-11 never proves G1', async () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const f = await run({ 'deploy/tls/server.key': pem }, ['SEC-11']);
    const finding = (inner(f['SEC-11'], 'sec11').findings as Array<Record<string, unknown>>).find((x) => x.file === 'deploy/tls/server.key');
    expect(finding).toMatchObject({ kind: 'key-material' });
    expect(String(finding!.algorithm)).toMatch(/^EC/);
    expect(JSON.stringify(f['SEC-11'])).not.toContain(pem.split('\n')[1].slice(0, 16));

    // SEC-11 alone: G1 has no SEC-02 fact → unevaluable, never proven by SEC-11.
    const g1Alone = evaluateGates([f['SEC-11'] as unknown as FactRecord]).find((g) => g.id === 'G1')!;
    expect(g1Alone.status).not.toBe('proven');
    expect(g1Alone.source_rows).toEqual(['SEC-02']);
    // With a SEC-02 tree finding for the same key, G1 proves — via SEC-02.
    const sec02 = { detectorId: 'SEC-02', schemaVersion: '1.0.0', facts: { sec02: { verified_live: 0, tree_findings: [{ rule: 'private-key', file: 'deploy/tls/server.key' }], history_only_findings: 0, history_scanned_full: true } }, evidencePointers: [], provenance: { tool: 'test', version: '1', flags: [], durationMs: 1 }, truncated: false } as unknown as FactRecord;
    const gates = evaluateGates([f['SEC-11'] as unknown as FactRecord, sec02]);
    const g1 = gates.find((g) => g.id === 'G1')!;
    expect(g1.status).toBe('proven');
    expect(g1.source_rows).toEqual(['SEC-02']);
    for (const g of gates) expect(g.source_rows.some((r) => /^SEC-1[123]$/.test(r))).toBe(false);
  });
});

describe('shared walk determinism', () => {
  it('SEC-11/12/13 facts are identical whether the three run together or one at a time', async () => {
    const files = { 'src/auth/token.ts': RSA_AUTH, 'src/auth/pw.py': 'import hashlib\ndef hp(password):\n    return hashlib.md5(password).hexdigest()\n', 'pyproject.toml': '[project]\nname = "svc"\nversion = "1.0.0"\ndependencies = ["cryptography==42.0.5"]\n' };
    const together = await run(files);
    for (const id of ['SEC-11', 'SEC-12', 'SEC-13'] as const) {
      const alone = await run(files, [id]);
      expect(alone[id].facts).toEqual(together[id].facts);
    }
  });
});

describe('detector contract: SEC-11/12/13 envelopes', () => {
  it('never carry score/status, validate, and name the crypto-rules producer', async () => {
    const f = await run({ 'src/auth/token.ts': RSA_AUTH, 'pyproject.toml': '[project]\nname = "svc"\nversion = "1.0.0"\ndependencies = ["cryptography==49.0.0"]\n' });
    for (const id of ['SEC-11', 'SEC-12', 'SEC-13'] as const) {
      const fact = f[id];
      expect((fact as unknown as Record<string, unknown>).score).toBeUndefined();
      expect((fact as unknown as Record<string, unknown>).status).toBeUndefined();
      expect((fact.facts as Record<string, unknown>).score).toBeUndefined();
      const rec = { ...fact, id, root: '/', scanId: 'test' } as unknown as Parameters<typeof validateFact>[0];
      expect(validateFact(rec).ok).toBe(true);
      expect(fact.provenance.tool).toBe('crypto-rules');
      expect(fact.evidencePointers.length).toBeGreaterThan(0);
    }
  });
});

describe('SEC-13 predicate: an undeclared runtime version is not "no PQC path"', () => {
  const fact = (libs: unknown[]) => ({ detectorId: 'SEC-13', schemaVersion: '1.0.0', facts: { sec13: { libraries: libs, direct_call_files: 12, direct_call_files_core: 6, config_selected_algorithms: false, cbom_present: false, snapshot_version: 'pqc-test', truncated_counted: false } }, evidencePointers: [], provenance: { tool: 'crypto-rules', version: '1.0', flags: [], durationMs: 1 }, truncated: false, measurement: { status: 'estimated', confidence: 'low' } }) as unknown as RawFact;
  it('scattered calls + node with no declared version → 1, not 0', () => {
    expect(rowsFor([fact([{ package: 'node', version: null, pqc_path: 'unknown', pqc_min_version: '24.7.0', kind: 'runtime' }])]).get('SEC-13')!.score).toBe(1);
  });
  it('scattered calls + a library absent from the snapshot → 0', () => {
    expect(rowsFor([fact([{ package: 'pyjwt', version: '2.8.0', pqc_path: 'unknown', pqc_min_version: null, kind: 'library' }])]).get('SEC-13')!.score).toBe(0);
  });
});

describe('4.1 SEC-13 absence earns no top grade (D11)', () => {
  const fact = (sec13: Record<string, unknown>) => ({ detectorId: 'SEC-13', schemaVersion: '1.0.0', facts: { sec13: { libraries: [], direct_call_files: 0, direct_call_files_core: 0, config_selected_algorithms: false, cbom_present: false, snapshot_version: 'pqc-test', truncated_counted: false, ...sec13 } }, evidencePointers: [], provenance: { tool: 'crypto-rules', version: '1.0', flags: [], durationMs: 1 }, truncated: false, measurement: { status: 'estimated', confidence: 'low' } }) as unknown as RawFact;
  it('the VAmPI shape (no calls, no libraries, config-selected true) scores 2 with the clause in the reason', () => {
    const row = rowsFor([fact({ config_selected_algorithms: true })]).get('SEC-13')!;
    expect(row.score).toBe(2);
    expect(row.reason).toMatch(/agility not demonstrable: no crypto call sites or libraries found in source/);
  });
  it('a runtime row alone does not count as a crypto library', () => {
    const row = rowsFor([fact({ config_selected_algorithms: true, libraries: [{ package: 'node', version: '24.7.0', pqc_path: 'ready', pqc_min_version: '24.7.0', kind: 'runtime' }] })]).get('SEC-13')!;
    expect(row.score).toBe(2);
  });
  it('a centralized, configurable, PQC-ready library still scores 3', () => {
    const row = rowsFor([fact({ config_selected_algorithms: true, direct_call_files: 1, direct_call_files_core: 1, libraries: [{ package: 'bcprov', version: '2.0', pqc_path: 'ready', pqc_min_version: '1.79', kind: 'library' }] })]).get('SEC-13')!;
    expect(row.score).toBe(3);
    expect(row.reason).not.toMatch(/not demonstrable/);
  });
  it('the detector basis states it when nothing was found', async () => {
    const f = await run({ 'src/app.py': 'print(1)\n' }, ['SEC-13']);
    expect(pointers(f['SEC-13']).some((p) => /agility not demonstrable/.test(p.detail ?? ''))).toBe(true);
  });
});

describe('8.1 rule-pack version in every crypto basis', () => {
  it('SEC-11, SEC-12 and SEC-13 bases print the rule-pack version v1.2', async () => {
    const f = await run({ 'src/app.py': 'print(1)\n' });
    for (const id of ['SEC-11', 'SEC-12', 'SEC-13']) {
      expect(pointers(f[id]).some((p) => /crypto-rules v1\.2/.test(p.detail ?? '')), id).toBe(true);
    }
  });
});
