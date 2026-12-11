/** add-cbom-export — inventory-only findings, the CycloneDX 1.6 CBOM builder and its offline validation
 * (specs: cbom-export, cryptographic-posture). */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { bindLocalReadFile } from '../local';
import { sniffEcosystems } from '../ecosystem';
import { buildToolVersions } from '../detectors/common';
import { detectSec11 } from '../detectors/sec11';
import { detectSec12 } from '../detectors/sec12';
import { detectSec13 } from '../detectors/sec13';
import { peekCryptoScan, scanText, type CryptoFinding } from '../crypto';
import { INVENTORY_RULES, isLeapscoreCbom } from '../crypto/rules';
import { buildCbom, renderCbom, cbomInputFrom, cbomSerialNumber } from '../cbom';
import { scoreMvp } from '../scoring/scorer/mvp';
import type { ScanContext, RawFact } from '../detector';
import type { FactRecord } from '../facts';
import { validateCycloneDx } from '../../../../../tooling/lib/cyclonedx';

function dirWith(files: Record<string, string | Buffer>): string {
  const dir = mkdtempSync(join(tmpdir(), 'leapscore-cbom-'));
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

/** Run SEC-11/12/13 on one context and return the facts plus the shared walk's result. */
async function scan(files: Record<string, string | Buffer>, byteCap?: number) {
  const dir = dirWith(files);
  try {
    const ctx = await ctxFor(dir, byteCap);
    const signal = new AbortController().signal;
    const facts = await Promise.all([detectSec11(ctx, signal), detectSec12(ctx, signal), detectSec13(ctx, signal)]);
    const cryptoScan = await peekCryptoScan(ctx)!;
    const records = facts.map((f, i) => ({ ...f, detectorId: ['SEC-11', 'SEC-12', 'SEC-13'][i] }));
    return { facts: records as unknown as RawFact[], cryptoScan };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const ENVELOPE = { report: { snapshot: { scanned_at: '2026-12-03T10:00:00.000Z', engine_version: '1.3.0' } }, meta: { score_fingerprint: 'f'.repeat(64), repo: 'acme-api', engine_version: '1.3.0' } };
const cbomOf = (s: Awaited<ReturnType<typeof scan>>) => buildCbom(cbomInputFrom(s.cryptoScan, s.facts, ENVELOPE));
type Component = { type: string; 'bom-ref': string; name: string; version?: string; purl?: string; properties?: Array<{ name: string; value: string }>; cryptoProperties?: { assetType: string; algorithmProperties?: Record<string, unknown>; protocolProperties?: { type: string; cryptoRefArray: string[] }; relatedCryptoMaterialProperties?: Record<string, unknown> }; evidence?: { occurrences: Array<{ location: string; line: number; additionalContext?: string }> } };
const comps = (cbom: Record<string, unknown>) => cbom.components as Component[];
const prop = (c: Component, name: string) => c.properties?.find((p) => p.name === name)?.value;

describe('1.1 inventory-only rules (cryptographic-posture)', () => {
  const lines: Record<string, Array<[string, string, string]>> = {
    js: [['AES-256', "crypto.createCipheriv('aes-256-gcm', key, iv);", 'src/a.js'], ['AES-192', "crypto.createCipheriv('aes-192-cbc', key, iv);", 'src/a.js'], ['ChaCha20-Poly1305', "crypto.createCipheriv('chacha20-poly1305', key, iv);", 'src/a.js'], ['SHA-384', "crypto.createHash('sha384')", 'src/a.js'], ['SHA-512', "crypto.createHash('sha512')", 'src/a.js'], ['HMAC', "crypto.createHmac('sha256', k)", 'src/a.js'], ['PBKDF2', 'crypto.pbkdf2Sync(pw, salt, 1, 32)', 'src/a.js'], ['scrypt', 'crypto.scryptSync(pw, salt, 32)', 'src/a.js']],
    py: [['AES-256', 'cipher = AES256(key)', 'a.py'], ['HKDF', 'kdf = HKDF(algorithm=h, length=32)', 'a.py'], ['PBKDF2', 'PBKDF2HMAC(algorithm=h)', 'a.py'], ['Argon2', 'from argon2 import PasswordHasher', 'a.py'], ['scrypt', 'Scrypt(salt=s, length=32)', 'a.py'], ['bcrypt', 'import bcrypt', 'a.py'], ['SHA-3', 'hashlib.sha3_256(b)', 'a.py']],
    java: [['AES-256', 'Cipher.getInstance("AES-256/GCM/NoPadding");', 'A.java'], ['SHA-512', 'MessageDigest.getInstance("SHA-512");', 'A.java'], ['SHA-3', 'MessageDigest.getInstance("SHA3-256");', 'A.java'], ['HMAC', 'Mac.getInstance("HmacSHA256");', 'A.java'], ['PBKDF2', 'SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");', 'A.java']],
    go: [['SHA-512', 'h := sha512.New()', 'a.go'], ['ChaCha20-Poly1305', 'aead, _ := chacha20poly1305.New(key)', 'a.go'], ['HKDF', 'r := hkdf.New(sha256.New, s, salt, info)', 'a.go'], ['bcrypt', 'bcrypt.GenerateFromPassword(p, 12)', 'a.go']],
    csharp: [['AES-256', 'var a = new Aes256Gcm(key);', 'A.cs'], ['HMAC', 'new HMACSHA256(key);', 'A.cs'], ['SHA-384', 'SHA384.Create();', 'A.cs']],
    ruby: [['HMAC', 'OpenSSL::HMAC.hexdigest("SHA256", k, d)', 'a.rb'], ['bcrypt', "require 'bcrypt'", 'a.rb']],
    php: [['HMAC', 'hash_hmac("sha256", $d, $k);', 'a.php'], ['Argon2', "password_hash($p, PASSWORD_ARGON2ID);", 'a.php']],
    rust: [['ChaCha20-Poly1305', 'use chacha20poly1305::ChaCha20Poly1305;', 'a.rs'], ['SHA-512', 'let h = Sha512::new();', 'a.rs']],
  };
  for (const [eco, rows] of Object.entries(lines)) {
    for (const [algorithm, line, file] of rows) {
      it(`${eco}: ${algorithm} is an inventory finding`, () => {
        const out: CryptoFinding[] = [];
        const family = ({ js: 'js', py: 'py', java: 'java', go: 'go', csharp: 'csharp', ruby: 'ruby', php: 'php', rust: 'rust' } as const)[eco as 'js'];
        scanText(file, 'core', family, `${line}\n`, (f) => out.push(f), () => {});
        const inv = out.filter((f) => f.kind === 'inventory');
        expect(inv.map((f) => f.algorithm)).toContain(algorithm);
        expect(inv.every((f) => f.severity === 'info')).toBe(true);
      });
    }
  }
  it('covers every primitive the spec names', () => {
    expect(new Set(INVENTORY_RULES.map((r) => r.algorithm))).toEqual(new Set(['AES-192', 'AES-256', 'ChaCha20-Poly1305', 'SHA-384', 'SHA-512', 'SHA-3', 'HMAC', 'HKDF', 'PBKDF2', 'Argon2', 'scrypt', 'bcrypt']));
  });
  it('is not applied to configuration files', () => {
    const out: CryptoFinding[] = [];
    scanText('nginx.conf', 'non-core', 'tls-config', 'ssl_ciphers AES256-GCM-SHA384;\n', (f) => out.push(f), () => {});
    expect(out.filter((f) => f.kind === 'inventory')).toEqual([]);
  });
});

describe('1.2 inventory findings never move a grade or a count', () => {
  const base = { 'package.json': '{"name":"x"}', 'src/auth.py': 'import hashlib\npw = hashlib.sha256(b)\n' };
  const withInv = { ...base, 'src/enc.js': "crypto.createCipheriv('aes-256-gcm', k, iv);\nargon2.hash(pw);\n" };
  const rowsFor = (facts: RawFact[]) => scoreMvp(facts as unknown as FactRecord[], { archetype: 'service' }).rows.map((r: { id: string; score?: number; status: string }) => [r.id, r.score, r.status]);
  it('SEC-11/12/13 rows are identical with and without AES-256 / Argon2', async () => {
    const a = await scan(base);
    const b = await scan(withInv);
    expect(rowsFor(b.facts)).toEqual(rowsFor(a.facts));
    const s12 = (s: typeof a) => (s.facts[1].facts as { sec12: Record<string, unknown> }).sec12;
    for (const k of ['findings', 'red_counted', 'yellow_counted', 'discounted', 'cnsa_strength']) expect(s12(b)[k]).toEqual(s12(a)[k]);
    expect(Object.keys(s12(b).inventory as object).sort()).toEqual(['AES-256', 'Argon2']);
    expect(s12(a).inventory).toEqual({});
  });
  it('the inventory aggregate is uncapped and tallies by path class', async () => {
    const files: Record<string, string> = { 'package.json': '{"name":"x"}' };
    for (let i = 0; i < 250; i++) files[`src/m${i}.js`] = "crypto.createCipheriv('aes-256-gcm', k, iv);\n";
    const s = await scan(files);
    const inv = (s.facts[1].facts as { sec12: { inventory: Record<string, { core: number; non_core: number }> } }).sec12.inventory;
    expect(inv['AES-256'].core + inv['AES-256'].non_core).toBe(250);
  });
});

describe('1.3 SEC-13 cbom_present ignores leapscore-generated CBOMs', () => {
  const doc = (toolName: string) => JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', metadata: { tools: { components: [{ type: 'application', name: toolName }] } }, components: [{ type: 'cryptographic-asset', name: 'RSA' }] });
  it('a committed leapscore-scan CBOM is excluded and named in the basis', async () => {
    const s = await scan({ 'package.json': '{"name":"x"}', 'cbom.cdx.json': doc('leapscore-scan') });
    const s13 = (s.facts[2].facts as { sec13: { cbom_present: boolean; cbom_excluded: string[] } }).sec13;
    expect(s13.cbom_present).toBe(false);
    expect(s13.cbom_excluded).toEqual(['cbom.cdx.json']);
    expect(JSON.stringify(s.facts[2].evidencePointers)).toContain('excluded leapscore-generated: cbom.cdx.json');
  });
  it('a third-party CBOM still counts', async () => {
    const s = await scan({ 'package.json': '{"name":"x"}', 'cbom.cdx.json': doc('cdxgen') });
    expect((s.facts[2].facts as { sec13: { cbom_present: boolean } }).sec13.cbom_present).toBe(true);
  });
  it('recognises the legacy array tools form and unparseable JSON that names the producer', () => {
    expect(isLeapscoreCbom(JSON.stringify({ metadata: { tools: [{ name: 'leapscore-scan' }] } }))).toBe(true);
    expect(isLeapscoreCbom('{"metadata":{"tools":{"components":[{"name":"leapscore-scan"}]}},')).toBe(true);
    expect(isLeapscoreCbom(doc('cdxgen'))).toBe(false);
  });
});

describe('2.2 CBOM builder (cbom-export)', () => {
  it('writes a document that validates offline against the vendored CycloneDX 1.6 schema', async () => {
    const s = await scan({
      'package.json': '{"name":"x","dependencies":{"jose":"5.2.0"}}',
      'src/Sign.java': 'Signature s = Signature.getInstance("SHA256withRSA");\nCipher c = Cipher.getInstance("AES-256/GCM/NoPadding");\nKEM k = KEM.getInstance("ML-KEM-768");\n',
      'conf/nginx.conf': 'ssl_ecdh_curve X25519MLKEM768:X25519;\n',
    });
    expect(validateCycloneDx(cbomOf(s))).toEqual([]);
  });

  it('rejects an invalid document (the validator is real)', () => {
    expect(validateCycloneDx({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 'one' }).length).toBeGreaterThan(0);
    expect(validateCycloneDx(JSON.parse(readFileSync(join(__dirname, 'fixtures', 'cbom.invalid.cdx.json'), 'utf8'))).length).toBeGreaterThan(0);
  });

  it('RSA signing at 40 call sites is one asset with 40 occurrences', async () => {
    const files: Record<string, string> = { 'package.json': '{"name":"x"}' };
    for (let i = 0; i < 40; i++) files[`src/sign${i}.java`] = 'Signature s = Signature.getInstance("SHA256withRSA");\n';
    const c = cbomOf(await scan(files));
    const rsa = comps(c).filter((x) => x['bom-ref'] === 'crypto/algorithm/rsa-sig');
    expect(rsa).toHaveLength(1);
    expect(rsa[0].cryptoProperties?.algorithmProperties?.primitive).toBe('signature');
    expect(rsa[0].evidence!.occurrences).toHaveLength(40);
    expect(rsa[0].evidence!.occurrences[0]).toMatchObject({ location: 'src/sign0.java', line: 1 });
    expect(rsa[0].evidence!.occurrences[0].additionalContext).toMatch(/^leapscore:path_class=/);
  });

  it('ML-KEM-768 records parameter set 768 and NIST security level 3; an unknown set records neither', async () => {
    const c = cbomOf(await scan({ 'package.json': '{"name":"x"}', 'src/A.java': 'KEM a = KEM.getInstance("ML-KEM-768");\n', 'src/B.java': 'KEM b = KEM.getInstance("ML-KEM");\n' }));
    const withSet = comps(c).find((x) => x['bom-ref'] === 'crypto/algorithm/ml-kem-768')!;
    expect(withSet.cryptoProperties!.algorithmProperties).toMatchObject({ primitive: 'kem', parameterSetIdentifier: '768', nistQuantumSecurityLevel: 3 });
    expect(prop(withSet, 'leapscore:std_class')).toBe('fips');
    const noSet = comps(c).find((x) => x['bom-ref'] === 'crypto/algorithm/ml-kem')!;
    expect(noSet.cryptoProperties!.algorithmProperties).toEqual({ primitive: 'kem' });
  });

  it('classical asymmetric algorithms carry quantum security level 0', async () => {
    const c = cbomOf(await scan({ 'package.json': '{"name":"x"}', 'src/A.java': 'Signature s = Signature.getInstance("SHA256withECDSA");\n' }));
    expect(comps(c).find((x) => x['bom-ref'] === 'crypto/algorithm/ecdsa-sig')!.cryptoProperties!.algorithmProperties!.nistQuantumSecurityLevel).toBe(0);
  });

  it('a committed private key is a key-material asset with algorithm and file only, and no key bytes appear', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pub = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const s = await scan({ 'package.json': '{"name":"x"}', 'certs/server.key': pem, 'certs/server.pub': pub });
    const text = renderCbom(cbomInputFrom(s.cryptoScan, s.facts, ENVELOPE));
    const body = (p: string) => p.split('\n').filter((l) => !l.startsWith('-----')).join('');
    expect(text).not.toContain(body(pem).slice(0, 40));
    expect(text).not.toContain(body(pub).slice(0, 40));
    const c = JSON.parse(text);
    const key = comps(c).find((x) => x.cryptoProperties?.assetType === 'related-crypto-material' && x.evidence!.occurrences[0].location === 'certs/server.key')!;
    expect(key.cryptoProperties!.relatedCryptoMaterialProperties).toMatchObject({ type: 'private-key', size: 2048, algorithmRef: expect.stringContaining('crypto/algorithm/rsa') });
    expect(validateCycloneDx(c)).toEqual([]);
  });

  it('a hybrid TLS group is a protocol asset referencing both algorithm assets and the configuring file', async () => {
    const c = cbomOf(await scan({ 'package.json': '{"name":"x"}', 'conf/nginx.conf': 'ssl_ecdh_curve X25519MLKEM768:X25519;\n' }));
    const tls = comps(c).find((x) => x.cryptoProperties?.assetType === 'protocol')!;
    expect(tls.cryptoProperties!.protocolProperties!.type).toBe('tls');
    expect(tls.cryptoProperties!.protocolProperties!.cryptoRefArray).toEqual(['crypto/algorithm/x25519-kex', 'crypto/algorithm/x25519mlkem768']);
    expect(tls.evidence!.occurrences[0]).toMatchObject({ location: 'conf/nginx.conf', line: 1 });
  });

  it('a recognised crypto library is a library component with purl, locked version and PQC path', async () => {
    const libs = [{ ecosystem: 'java', package: 'org.bouncycastle:bcprov-jdk18on', version: '1.76', pqc_path: 'upgrade-required', pqc_min_version: '1.79', kind: 'library' as const }];
    const s = await scan({ 'package.json': '{"name":"x"}' });
    const c = buildCbom({ ...cbomInputFrom(s.cryptoScan, s.facts, ENVELOPE), libraries: libs });
    const lib = comps(c).find((x) => x.type === 'library')!;
    expect(lib).toMatchObject({ name: 'org.bouncycastle:bcprov-jdk18on', version: '1.76', purl: 'pkg:maven/org.bouncycastle/bcprov-jdk18on@1.76' });
    expect(prop(lib, 'leapscore:pqc_path')).toBe('upgrade-required');
    expect(validateCycloneDx(c)).toEqual([]);
  });

  it('a truncated walk states the inventory is a lower bound and the metadata lists what was not examined', async () => {
    const files: Record<string, string> = { 'package.json': '{"name":"x"}' };
    for (let i = 0; i < 60; i++) files[`src/f${i}.java`] = `Signature s = Signature.getInstance("SHA256withRSA"); // ${'x'.repeat(2000)}\n`;
    const s = await scan(files, 20_000);
    expect(s.cryptoScan.truncated).toBe(true);
    const meta = cbomOf(s).metadata as { properties: Array<{ name: string; value: string }> };
    const get = (n: string) => meta.properties.find((p) => p.name === n)!.value;
    expect(get('leapscore:truncated')).toBe('true');
    expect(get('leapscore:inventory_note')).toMatch(/Lower bound/);
    expect(get('leapscore:not_examined')).toMatch(/runtime TLS negotiation/);
  });

  it('no findings: no cryptographic assets, an explicit not-"no cryptography" note, still valid', async () => {
    const c = cbomOf(await scan({ 'package.json': '{"name":"x"}', 'src/a.py': 'print(1)\n' }));
    expect(comps(c).filter((x) => x.type === 'cryptographic-asset')).toEqual([]);
    const note = (c.metadata as { properties: Array<{ name: string; value: string }> }).properties.find((p) => p.name === 'leapscore:inventory_note')!.value;
    expect(note).toMatch(/not evidence that no cryptography is used/);
    expect(validateCycloneDx(c)).toEqual([]);
  });

  it('is byte-identical across renders and names the producing tool; serial is a UUIDv5 of the fingerprint', async () => {
    const files = { 'package.json': '{"name":"x"}', 'src/A.java': 'Signature s = Signature.getInstance("SHA256withRSA");\n', 'src/B.java': 'Signature s = Signature.getInstance("SHA256withRSA");\n' };
    const a = renderCbom(cbomInputFrom((await scan(files)).cryptoScan, (await scan(files)).facts, ENVELOPE));
    const b = renderCbom(cbomInputFrom((await scan(files)).cryptoScan, (await scan(files)).facts, ENVELOPE));
    expect(a).toBe(b);
    const doc = JSON.parse(a);
    expect(doc.serialNumber).toBe(cbomSerialNumber('f'.repeat(64)));
    expect(doc.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(doc.metadata.timestamp).toBe('2026-12-03T10:00:00.000Z');
    expect(doc.metadata.tools.components[0]).toMatchObject({ name: 'leapscore-scan', version: '1.3.0' });
    expect(cbomSerialNumber('a')).not.toBe(cbomSerialNumber('b'));
  });

  it('building a CBOM does not touch the scan or the facts', async () => {
    const s = await scan({ 'package.json': '{"name":"x"}', 'src/A.java': 'Signature s = Signature.getInstance("SHA256withRSA");\n' });
    const before = JSON.stringify([s.facts, s.cryptoScan]);
    cbomOf(s);
    expect(JSON.stringify([s.facts, s.cryptoScan])).toBe(before);
  });
});
