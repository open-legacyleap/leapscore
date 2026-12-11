/** add-pqc-readiness-indicators §4 — the shared crypto rule pack
 * (4.1 one walk, 4.2 path classes, 4.3 ecosystem rules, 4.4 config/IaC/JWT,
 * 4.5 DER/PEM key material, 4.6 SEC-12 context + suppression). */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { scanCrypto, scanText, classifyPath, type CryptoScan, type CryptoFinding } from '../crypto';
import { readKeyMaterial } from '../crypto/der';
import { CONFIG_SELECTED } from '../crypto/rules';
import { bindLocalReadFile } from '../local';
import { buildToolVersions } from '../detectors/common';
import type { ScanContext } from '../detector';

const FIX = join(import.meta.dirname, 'fixtures', 'crypto');

function ctxFor(dir: string, store = new Map<string, unknown>(), readFile: ScanContext['readFile'] = bindLocalReadFile(dir, {})): ScanContext {
  return {
    clonePath: dir,
    commitSha: 'fixture',
    manifests: [],
    budgetLease: { timeoutMs: 30_000, byteCap: 8 * 1024 * 1024 },
    cache: { get: (k: string) => store.get(k), set: (k: string, v: unknown) => { store.set(k, v); } },
    toolVersions: buildToolVersions(),
    readFile,
    scanMs: Date.parse('2026-12-05T00:00:00.000Z'),
  };
}

async function scan(dir: string): Promise<CryptoScan> {
  return scanCrypto(ctxFor(dir));
}

const quantum = (s: CryptoScan) => s.findings.filter((f) => f.severity === 'quantum');
const pqc = (s: CryptoScan) => s.findings.filter((f) => f.severity === 'pqc');
const weak = (s: CryptoScan) => s.findings.filter((f) => f.severity === 'red' || f.severity === 'yellow');
const has = (fs: CryptoFinding[], p: Partial<CryptoFinding>) => fs.some((f) => Object.entries(p).every(([k, v]) => (f as Record<string, unknown>)[k] === v));

function dirWith(files: Record<string, string | Buffer>): string {
  const dir = mkdtempSync(join(tmpdir(), 'leapscore-crypto-'));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}

describe('4.2 path classification', () => {
  it.each([
    ['src/auth/jwt.ts', 'core'],
    ['src/main/java/com/acme/billing/InvoiceSigner.java', 'core'],
    ['app/services/TokenService.cs', 'core'],
    ['src/report/render.ts', 'non-core'],
    ['scripts/build.sh', 'non-core'],
    ['test/crypto.test.ts', 'test'],
    ['src/auth/jwt.test.ts', 'test'],
    ['internal/auth/sign_test.go', 'test'],
    ['src/test/java/com/acme/AuthTest.java', 'test'],
    ['Acme.Auth.Tests/TokenTests.cs', 'test'],
    ['tests/fixtures/keys/server.pem', 'fixture'],
    ['testdata/rsa.pem', 'fixture'],
    ['vendor/github.com/x/crypto/rsa.go', 'vendored'],
    ['third_party/openssl/ssl.c', 'vendored'],
    ['examples/tls/server.go', 'example'],
    ['docs/snippets/auth.py', 'example'],
    ['lib/insecurity.ts', 'core'],
    ['app/controllers/api/v1/users_controller.rb', 'core'],
    ['agessh/encrypted_keys.go', 'core'],
    ['lib/obscurity.ts', 'non-core'],
    ['src/appsecurity/util.ts', 'core'],
    ['src/weakpassword.go', 'core'],
    ['src/author.ts', 'non-core'],
  ])('%s → %s', (path, cls) => {
    expect(classifyPath(path)).toBe(cls);
  });
});

describe('4.3 per-ecosystem call-site, import and PQC rules', () => {
  it('Java: KeyPairGenerator RSA at file+line, ECDSA, ECDH; ML-KEM credited', async () => {
    const s = await scan(join(FIX, 'java/positive'));
    const file = 'src/main/java/com/acme/auth/TokenSigner.java';
    expect(has(quantum(s), { file, line: 7, algorithm: 'RSA', kind: 'call-site', path_class: 'core' })).toBe(true);
    expect(has(quantum(s), { algorithm: 'ECDSA' })).toBe(true);
    expect(has(quantum(s), { algorithm: 'ECDH' })).toBe(true);
    expect(has(pqc(s), { algorithm: 'ML-KEM', kind: 'pqc-use' })).toBe(true);
  });
  it.each(['js', 'py', 'go', 'csharp', 'ruby', 'php', 'rust'])('%s positive fixture yields classical findings', async (eco) => {
    const s = await scan(join(FIX, `${eco}/positive`));
    expect(quantum(s).length).toBeGreaterThan(0);
    expect(quantum(s).every((f) => f.ecosystem === eco || f.kind === 'jwt-alg')).toBe(true);
  });
  it.each(['js', 'py', 'go', 'csharp', 'rust'])('%s positive fixture credits PQC use', async (eco) => {
    const s = await scan(join(FIX, `${eco}/positive`));
    expect(pqc(s).length).toBeGreaterThan(0);
  });
  it.each(['java', 'js', 'py', 'go', 'csharp', 'ruby', 'php', 'rust'])('%s negative fixture yields no SEC-11/SEC-12 finding', async (eco) => {
    const s = await scan(join(FIX, `${eco}/negative`));
    expect(quantum(s)).toEqual([]);
    expect(weak(s)).toEqual([]);
  });
  it('comment-only lines never match', async () => {
    const dir = dirWith({ 'src/a.ts': "// generateKeyPairSync('rsa')\n/* createECDH('x') */\n * publicEncrypt(\n" });
    try { expect((await scan(dir)).findings).toEqual([]); } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('4.4 config, IaC and JWT rules', () => {
  it('nginx group list, SSH algorithm lists, KMS key spec and JWT alg are SEC-11 findings', async () => {
    const s = await scan(join(FIX, 'config/positive'));
    const q = quantum(s);
    expect(has(q, { file: 'deploy/nginx/site.conf', kind: 'tls-config', algorithm: 'ECDH' })).toBe(true);
    expect(has(q, { file: 'etc/ssh/sshd_config', kind: 'ssh-config', algorithm: 'RSA' })).toBe(true);
    expect(has(q, { file: 'etc/ssh/sshd_config', kind: 'ssh-config', algorithm: 'DH' })).toBe(true);
    expect(has(q, { file: 'infra/kms.tf', kind: 'iac-key-spec', algorithm: 'RSA' })).toBe(true);
    expect(has(q, { file: 'config/auth.yaml', kind: 'jwt-alg', algorithm: 'RSA' })).toBe(true);
    const w = weak(s);
    expect(has(w, { file: 'deploy/nginx/site.conf', weak: 'broken-cipher' })).toBe(true);
    expect(has(w, { file: 'etc/ssh/sshd_config', weak: 'broken-cipher' })).toBe(true);
    expect(has(w, { file: 'infra/kms.tf', weak: 'short-rsa', algorithm: 'RSA-1024' })).toBe(true);
  });
  it('a hybrid group credits the key-exchange path (spec: hybrid TLS group configured)', async () => {
    const s = await scan(join(FIX, 'config/hybrid'));
    expect(has(pqc(s), { file: 'deploy/nginx/site.conf', algorithm: 'X25519MLKEM768' })).toBe(true);
    expect(quantum(s).filter((f) => f.kind === 'tls-config')).toEqual([]);
    expect(quantum(s).filter((f) => f.kind === 'ssh-config')).toEqual([]);
    expect(has(pqc(s), { file: 'etc/ssh/sshd_config' })).toBe(true);
  });
  it('commented-out curves and symmetric KMS specs are not findings', async () => {
    const s = await scan(join(FIX, 'config/negative'));
    expect(s.findings).toEqual([]);
  });
});

describe('4.5 DER/PEM key material (algorithm and size only)', () => {
  it('EC P-256 certificate → ECDSA-P256 key-material, no key bytes in the finding', async () => {
    const s = await scan(join(FIX, 'keys'));
    const ec = s.findings.find((f) => f.file === 'ec-p256-cert.pem' && f.severity === 'quantum');
    expect(ec).toMatchObject({ algorithm: 'ECDSA-P256', kind: 'key-material' });
    const json = JSON.stringify(s);
    const pemBody = readFileSync(join(FIX, 'keys/ec-p256-cert.pem'), 'utf8').split('\n')[1];
    expect(json).not.toContain(pemBody.slice(0, 24));
    expect(has(weak(s), { file: 'ec-p256-cert.pem', algorithm: 'P-256' })).toBe(true);
  });
  it('RSA certificates (PEM and DER) carry the modulus size; a 1024-bit public key is short-rsa', async () => {
    const s = await scan(join(FIX, 'keys'));
    expect(has(s.findings, { file: 'rsa-2048-cert.pem', algorithm: 'RSA', key_bits: 2048 })).toBe(true);
    expect(has(s.findings, { file: 'rsa-2048-cert.der', algorithm: 'RSA', key_bits: 2048 })).toBe(true);
    expect(has(weak(s), { file: 'rsa-1024-public.pem', weak: 'short-rsa', algorithm: 'RSA-1024' })).toBe(true);
  });
  it('a private-key PEM produces an algorithm-only finding; keystores are opaque', async () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const dir = dirWith({ 'deploy/keys/signing.key': pem, 'deploy/keys/app.jks': Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2]) });
    try {
      const s = await scan(dir);
      const k = s.findings.find((f) => f.file === 'deploy/keys/signing.key');
      expect(k).toMatchObject({ algorithm: 'Ed25519', kind: 'key-material', severity: 'quantum' });
      expect(Object.keys(k!).sort()).toEqual(['algorithm', 'ecosystem', 'file', 'kind', 'line', 'path_class', 'rule', 'severity', 'use']);
      expect(JSON.stringify(s)).not.toContain(pem.split('\n')[1].slice(0, 16));
      expect(has(s.findings, { file: 'deploy/keys/app.jks', algorithm: 'opaque', severity: 'info' })).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it('PKCS#1 / PKCS#8 RSA private keys report modulus bits only', () => {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
    for (const type of ['pkcs1', 'pkcs8'] as const) {
      const pem = privateKey.export({ type, format: 'pem' }).toString();
      expect(readKeyMaterial('k.pem', Buffer.from(pem))).toEqual([{ algorithm: 'RSA', block: 'private-key', line: 1, pqc: false, key_bits: 1024 }]);
    }
  });
});

describe('4.6 SEC-12 context and suppression', () => {
  it('MD5 for a password is Red broken-hash; MD5 for an ETag / checksum / usedforsecurity=False is suppressed and counted', async () => {
    const pos = await scan(join(FIX, 'py/positive'));
    expect(has(weak(pos), { file: 'app/auth/login.py', weak: 'broken-hash', algorithm: 'MD5', severity: 'red' })).toBe(true);
    const neg = await scan(join(FIX, 'py/negative'));
    expect(weak(neg)).toEqual([]);
    expect(neg.suppressed).toBeGreaterThanOrEqual(2);
  });
  it('Python digest imported by name (D2): dvpwa shape is a Red broken-hash at the call line; a checksum use is not', async () => {
    const pos = await scan(join(FIX, 'py/positive'));
    expect(has(weak(pos), { file: 'app/dao/user.py', line: 5, weak: 'broken-hash', algorithm: 'MD5', severity: 'red', path_class: 'core' })).toBe(true);
    const neg = await scan(join(FIX, 'py/negative'));
    expect(weak(neg).filter((f) => f.file === 'app/files/checksum.py')).toEqual([]);
  });
  it('Python import binding covers aliases and sha1, and stays file-local', () => {
    const run = (text: string) => {
      const out: CryptoFinding[] = [];
      scanText('app/auth/x.py', 'core', 'py', text, (f) => out.push(f), () => {});
      return out.filter((f) => f.weak === 'broken-hash');
    };
    expect(run('from hashlib import md5 as h\nok = stored == h(password.encode()).hexdigest()\n')).toEqual([expect.objectContaining({ algorithm: 'MD5', line: 2 })]);
    expect(run('from hashlib import sha1, sha256\nsig = sha1(secret + msg).digest()\n')).toEqual([expect.objectContaining({ algorithm: 'SHA-1', line: 2 })]);
    expect(run('from Crypto.Hash import MD5 as M\ntoken = M.new(password).hexdigest()\n')).toEqual([expect.objectContaining({ algorithm: 'MD5', line: 2 })]);
    // No import of the name in this file: a local helper called md5() is not a digest finding.
    expect(run('def md5(x):\n    return x\npassword = md5(password)\n')).toEqual([]);
  });
  describe('use-scoped suppression and one-hop wrapper context (D3)', () => {
    const run = (path: string, family: Parameters<typeof scanText>[2], text: string) => {
      const out: CryptoFinding[] = [];
      let sup = 0;
      scanText(path, 'core', family, text, (f) => out.push(f), (n) => { sup += n; });
      return { found: out.filter((f) => f.weak === 'broken-hash'), suppressed: sup };
    };
    const MD5SUM = 'package user\n\nfunc Md5Sum(text string) string {\n\thasher := md5.New()\n\thasher.Write([]byte(text))\n\treturn hex.EncodeToString(hasher.Sum(nil))\n}\n';
    it('a function named Md5Sum no longer suppresses its own digest', () => {
      const r = run('user/user.go', 'go', MD5SUM);
      expect(r.suppressed).toBe(0);
      expect(r.found).toEqual([]);
    });
    it('govwa shape: a same-file call with a password makes the md5.New() line a Red finding, not suppressed', () => {
      const r = run('user/user.go', 'go', `${MD5SUM}\nfunc Login(w http.ResponseWriter, r *http.Request) {\n\tpass := Md5Sum(r.FormValue("password"))\n\t_ = pass\n}\n`);
      expect(r.found).toEqual([expect.objectContaining({ algorithm: 'MD5', line: 4, severity: 'red' })]);
      expect(r.suppressed).toBe(0);
    });
    it('a wrapper used only for checksums is suppressed and counted', () => {
      const r = run('dl/dl.go', 'go', 'package dl\n\nfunc fileChecksum(p string) string {\n\th := md5.New()\n\treturn hex.EncodeToString(h.Sum(nil))\n}\n\nfunc verify(p string) bool {\n\tdownloadChecksum := fileChecksum(p)\n\treturn downloadChecksum == want\n}\n');
      expect(r.found).toEqual([]);
      expect(r.suppressed).toBe(1);
    });
    it('a wrapper with no calls keeps the unchanged behaviour (no finding, not suppressed)', () => {
      const r = run('dl/dl.go', 'go', 'package dl\n\nfunc unusedHash(p string) string {\n\th := md5.New()\n\treturn hex.EncodeToString(h.Sum(nil))\n}\n');
      expect(r.found).toEqual([]);
      expect(r.suppressed).toBe(0);
    });
  });
  it('MD5 with no security identifier nearby is not a finding', async () => {
    const dir = dirWith({ 'src/util.py': 'import hashlib\n\n\ndef shard(name):\n    return hashlib.md5(name.encode()).hexdigest()[:2]\n' });
    try { expect(weak(await scan(dir))).toEqual([]); } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('Git object hashing is suppressed', async () => {
    const s = await scan(join(FIX, 'go/negative'));
    expect(weak(s)).toEqual([]);
  });
  it('AES-128-GCM is Yellow cnsa-strength, not Red', async () => {
    const dir = dirWith({ 'src/vault.ts': "import { createCipheriv, randomBytes } from 'node:crypto';\nexport const seal = (k: Buffer) => createCipheriv('aes-128-gcm', k, randomBytes(12));\n" });
    try {
      const s = await scan(dir);
      expect(weak(s)).toEqual([expect.objectContaining({ weak: 'cnsa-strength', severity: 'yellow', algorithm: 'AES-128' })]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('a static IV is named by file, line and kind without the bytes', async () => {
    const s = await scan(join(FIX, 'java/positive'));
    const iv = s.findings.find((f) => f.weak === 'static-iv');
    expect(iv).toMatchObject({ file: 'src/main/java/com/acme/auth/TokenSigner.java', line: 23, algorithm: 'IV' });
    expect(JSON.stringify(iv)).not.toMatch(/0,0,0/);
  });
  it('Java DES/ECB, the JCA "AES" default, and a sub-2048 RSA keygen are Red', async () => {
    const s = await scan(join(FIX, 'java/positive'));
    expect(has(weak(s), { weak: 'broken-cipher', algorithm: 'DES' })).toBe(true);
    expect(has(weak(s), { weak: 'ecb-mode' })).toBe(true);
    expect(has(weak(s), { weak: 'short-rsa', algorithm: 'RSA-1024' })).toBe(true);
  });
});

describe('4.1 one walk serves three callers', () => {
  it('SEC-11/12/13 callers share one cached walk, and every file is read exactly once', async () => {
    const dir = join(FIX, 'java/positive');
    const store = new Map<string, unknown>();
    const reads: string[] = [];
    const base = bindLocalReadFile(dir, {});
    const mkReader = () => async (p: string) => { reads.push(p); return base(p); };
    const [a, b, c] = [ctxFor(dir, store, mkReader()), ctxFor(dir, store, mkReader()), ctxFor(dir, store, mkReader())];
    const pa = scanCrypto(a);
    const pb = scanCrypto(b);
    const pc = scanCrypto(c);
    expect(pa).toBe(pb);
    expect(pb).toBe(pc);
    const s = await pa;
    expect(new Set(reads).size).toBe(reads.length);
    expect(s.files_scanned).toBe(reads.length);
  });
  it('pooled budgets: when the first reader is exhausted the walk continues on the next, core files first', async () => {
    const dir = join(FIX, 'java/positive');
    const store = new Map<string, unknown>();
    const quota = () => { throw new DOMException('byteCap exceeded', 'QuotaExceededError'); };
    const exhausted = async () => quota();
    const s = await (() => {
      const p = scanCrypto(ctxFor(dir, store, exhausted as never));
      scanCrypto(ctxFor(dir, store, bindLocalReadFile(dir, {})));
      return p;
    })();
    expect(s.readers_pooled).toBe(2);
    expect(s.truncated).toBe(false);
    expect(quantum(s).length).toBeGreaterThan(0);
  });
  it('a byte-cap hit is flagged; truncated_counted only when a core/non-core file went unread', async () => {
    const dir = dirWith({ 'src/auth/a.ts': "generateKeyPairSync('rsa')\n", 'test/b.test.ts': "generateKeyPairSync('ec')\n" });
    try {
      let n = 0;
      const base = bindLocalReadFile(dir, {});
      const oneFile = async (p: string) => { if (n++ >= 1) throw new DOMException('byteCap exceeded', 'QuotaExceededError'); return base(p); };
      const s = await scanCrypto(ctxFor(dir, new Map(), oneFile));
      expect(s.truncated).toBe(true);
      expect(s.truncated_counted).toBe(false); // only the discounted test file was dropped
      expect(has(s.findings, { file: 'src/auth/a.ts', algorithm: 'RSA' })).toBe(true);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('unreadable candidates are unseen, not clean', () => {
  it('a non-budget read error on a core file sets truncated_counted', async () => {
    const dir = dirWith({ 'src/auth/token.ts': 'export const x = 1;\n', 'test/a.test.ts': 'export const y = 1;\n' });
    try {
      const base = bindLocalReadFile(dir, {});
      const failing: ScanContext['readFile'] = async (p: string) => { if (p === 'src/auth/token.ts') throw new Error('EACCES'); return base(p); };
      const s = await scanCrypto(ctxFor(dir, new Map(), failing));
      expect(s.truncated).toBe(true);
      expect(s.truncated_counted).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('rule algorithm extraction (every alternation names its algorithm)', () => {
  const VOCAB = /^(RSA|ECDSA|ECDH|EC|DH|DSA|Ed25519|Ed448|X25519|X448|ML-KEM|ML-DSA|SLH-DSA|LMS\/XMSS|PQC-library|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|sntrup761x25519)$/;
  it.each([
    ['java', 'String a = SignatureAlgorithm.RS256.name();', 'RSA'],
    ['java', 'Algorithm alg = Algorithm.ECDSA256(pub, priv);', 'ECDSA'],
    ['py', 'k = Ed25519PrivateKey.generate()', 'Ed25519'],
    ['py', 'k = RSA.generate(2048)', 'RSA'],
    ['go', 'k, _ := ecdh.X25519().GenerateKey(rand.Reader)', 'X25519'],
    ['go', 'curve25519.X25519(priv, pub)', 'X25519'],
    ['rust', 'let kp = signature::Ed25519KeyPair::from_pkcs8(&doc)?;', 'Ed25519'],
    ['rust', 'let kp = EcdsaKeyPair::from_pkcs8(alg, &doc)?;', 'ECDSA'],
    ['php', '$kp = sodium_crypto_sign_keypair();', 'Ed25519'],
    ['php', '$kp = sodium_crypto_box_keypair();', 'X25519'],
    ['js', "import { ml_kem768 } from '@noble/post-quantum/ml-kem';", 'ML-KEM'],
    ['py', 'import oqs', 'PQC-library'],
    ['go', 'import "crypto/mlkem"', 'ML-KEM'],
    ['py', 'from cryptography.hazmat.primitives.asymmetric import mlkem', 'ML-KEM'],
    ['js', "new SignJWT(p).setProtectedHeader({ alg: 'EdDSA' })", 'Ed25519'],
    ['py', 'priv = mlkem.MLKEM768PrivateKey.generate()', 'ML-KEM'],
  ] as const)('%s: %s → %s', (family, line, alg) => {
    const out: CryptoFinding[] = [];
    scanText('src/x', 'non-core', family, `${line}\n`, (f) => out.push(f), () => {});
    const algs = out.filter((f) => f.severity === 'quantum' || f.severity === 'pqc').map((f) => f.algorithm);
    expect(algs).toContain(alg);
    for (const a of algs) expect(a).toMatch(VOCAB);
  });
});

describe('3.3 config-selected means the algorithm comes from config (D5)', () => {
  it.each([
    "alg = config.get('JWT_ALGORITHM')",
    "config.get('JWT_ALGORITHM')",
    'algorithm = os.environ["JWT_ALG"]',
    'os.environ["JWT_ALG"]',
    'const alg = process.env.JWT_ALG;',
    "signer = settings.SIGNING_ALGORITHM",
    '@Value("${jwt.algorithm}") private String algorithm;',
    'kem := viper.GetString("crypto.kem")',
    'jwt.encode(payload, key, algorithm=settings.JWT_ALG)',
    'String a = System.getenv("TLS_CIPHER");',
    "algorithm = ENV.fetch('SIGN_ALGORITHM')",
    "$alg = getenv('JWT_ALG');",
    'var alg = Configuration["Jwt:Algorithm"];',
  ])('positive: %s', (line) => {
    expect(CONFIG_SELECTED.test(line)).toBe(true);
  });
  it.each([
    "jwt.decode(t, app.config.get('SECRET_KEY'), algorithms=[\"HS256\"])",
    'key = os.environ["SIGNING_KEY"]',
    "token = jwt.encode(payload, config.SECRET, algorithm='HS256')",
    "headers.get('alg')",
    "hdr = jwt.get_unverified_header(token).get('alg')",
    'const k = process.env.ALGOLIA_KEY;',
    "settings.DEBUG = True",
    'if alg == config.mode:',
  ])('negative: %s', (line) => {
    expect(CONFIG_SELECTED.test(line)).toBe(false);
  });
});

describe('6 hybrid credit (D7, D8)', () => {
  const run = (path: string, family: Parameters<typeof scanText>[2], text: string) => {
    const out: CryptoFinding[] = [];
    scanText(path, 'core', family, text, (f) => out.push(f), () => {});
    return out;
  };
  const GO_HYBRID = 'package agessh\n\nimport (\n\t"crypto/ecdh"\n\t"crypto/rand"\n)\n\nconst recipientType = "mlkem768x25519"\n\nfunc wrap() {\n\tk, _ := ecdh.X25519().GenerateKey(rand.Reader)\n\t_ = k\n}\n';
  const GO_SIGN = 'func sign(priv ed25519.PrivateKey, m []byte) []byte {\n\tpub, _, _ := ed25519.GenerateKey(rand.Reader)\n\t_ = pub\n\treturn ed25519.Sign(priv, m)\n}\n';
  it('X25519 inside an mlkem768x25519 construction is a hybrid component, credited and not counted as vulnerable', () => {
    const out = run('agessh/recipient.go', 'go', GO_HYBRID);
    expect(out.filter((f) => f.severity === 'quantum' && f.algorithm === 'X25519')).toEqual([]);
    expect(has(out, { algorithm: 'X25519', severity: 'pqc', kind: 'hybrid-component', line: 11 })).toBe(true);
    expect(has(out, { kind: 'pqc-use', severity: 'pqc', algorithm: 'X25519MLKEM768', line: 8 })).toBe(true);
  });
  it('an Ed25519 signature in the same file is still counted', () => {
    const out = run('agessh/recipient.go', 'go', `${GO_HYBRID}\nimport "crypto/ed25519"\n\n${GO_SIGN}`);
    expect(out.some((f) => f.severity === 'quantum' && f.algorithm === 'Ed25519')).toBe(true);
    expect(out.some((f) => f.severity === 'quantum' && f.algorithm === 'X25519')).toBe(false);
  });
  it('a file with ML-KEM but no hybrid identifier still counts X25519', () => {
    const out = run('crypto/kem.go', 'go', 'package kem\n\nfunc gen() {\n\tk, _ := mlkem.GenerateKey768()\n\t_ = k\n\tx, _ := ecdh.X25519().GenerateKey(rand.Reader)\n\t_ = x\n}\n');
    expect(out.some((f) => f.severity === 'quantum' && f.algorithm === 'X25519')).toBe(true);
    expect(out.some((f) => f.kind === 'hybrid-component')).toBe(false);
  });
  it('code identifiers X-Wing and Kyber768X25519 are hybrid constructions too', () => {
    for (const ident of ['XWing', 'x-wing', 'Kyber768X25519']) {
      const out = run('src/kex.go', 'go', `// ${ident}\nvar scheme = "${ident}"\nvar k = ecdh.X25519()\n`);
      expect(out.some((f) => f.kind === 'hybrid-component' && f.algorithm === 'X25519'), ident).toBe(true);
    }
  });
  it('a compose file listing a hybrid group beside classical groups yields adoption only: no SEC-11 group and no SEC-12 P-256', async () => {
    const dir = dirWith({ 'postgresql/docker-compose.yml': 'services:\n  db:\n    environment:\n      DEFAULT_GROUPS: "x25519:x448:prime256v1:secp384r1:mlkem768:X25519MLKEM768"\n' });
    try {
      const s = await scan(dir);
      expect(has(pqc(s), { kind: 'pqc-use', algorithm: 'X25519MLKEM768' })).toBe(true);
      expect(quantum(s)).toEqual([]);
      expect(weak(s)).toEqual([]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('a classical-only P-256 line in the same family is still a Yellow finding', () => {
    expect(has(run('compose/docker-compose.yml', 'config', 'CURVE: prime256v1\n'), { severity: 'yellow', algorithm: 'P-256' })).toBe(true);
  });
  it('a Go source line listing a hybrid group beside CurveP256 text records adoption and no P-256 finding', () => {
    const out = run('srv/tls.go', 'go', 'var groups = []string{"X25519MLKEM768", "prime256v1"}\n');
    expect(out.some((f) => f.algorithm === 'P-256')).toBe(false);
    expect(has(out, { kind: 'pqc-use', algorithm: 'X25519MLKEM768' })).toBe(true);
  });
});

describe('6.1 precision-pass regressions', () => {
  const run = (family: Parameters<typeof scanText>[2], text: string) => {
    const out: CryptoFinding[] = [];
    scanText('src/x', 'non-core', family, `${text}\n`, (f) => out.push(f), () => {});
    return out;
  };
  it('GCMParameterSpec(BLOCK_SIZE, iv) with a variable IV is not a static IV; a constant IV still is', () => {
    expect(run('java', 'return new GCMParameterSpec(BLOCK_SIZE, iv);').some((f) => f.weak === 'static-iv')).toBe(false);
    expect(run('java', 'new IvParameterSpec(iv)').some((f) => f.weak === 'static-iv')).toBe(false);
    expect(run('java', 'new GCMParameterSpec(128, FIXED_IV)').some((f) => f.weak === 'static-iv')).toBe(true);
    expect(run('java', 'new IvParameterSpec(new byte[] { 0, 1, 2 })').some((f) => f.weak === 'static-iv')).toBe(true);
  });
  it('SHA-1 as the RSA-OAEP hash is suppressed and counted, not a Red broken-hash', () => {
    const out: CryptoFinding[] = [];
    let sup = 0;
    scanText('src/auth/kek.go', 'core', 'go', 'func unwrap(key *rsa.PrivateKey, jek []byte) ([]byte, error) {\n\treturn rsa.DecryptOAEP(sha1.New(), rand.Reader, key, jek, []byte{})\n}\n', (f) => out.push(f), (n) => { sup += n; });
    expect(out.some((f) => f.weak === 'broken-hash')).toBe(false);
    expect(sup).toBe(1);
  });
  it('HS256 / HmacSHA256 (a MAC) is not a SEC-12 SHA-256 signature finding; ES256 and SHA256withRSA are', () => {
    expect(run('js', "jwt.sign(p, secret, { algorithm: 'HS256' })").some((f) => f.weak === 'cnsa-strength')).toBe(false);
    expect(run('java', 'new SecretKeySpec(bytes, "HmacSHA256")').some((f) => f.weak === 'cnsa-strength')).toBe(false);
    expect(run('js', "jwt.sign(p, key, { algorithm: 'ES256' })").some((f) => f.weak === 'cnsa-strength')).toBe(true);
    expect(run('java', 'Signature.getInstance("SHA256withRSA")').some((f) => f.weak === 'cnsa-strength')).toBe(true);
  });
});
