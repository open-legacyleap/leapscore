/** apps/scanner/src/scan/cbom.ts — CycloneDX 1.6 cryptographic bill of materials (spec: cbom-export).
 *
 * A derived view of one scan's crypto walk: it reads the shared walk's findings (every occurrence, uncapped) and the
 * SEC-13 library resolution, and never feeds a score, a fact or the fingerprint (D1). Same input ⇒ byte-identical
 * output (D6): the serial number is a UUIDv5 of the score fingerprint, the timestamp is the scan time, and every list
 * is sorted. Assets carry algorithm, size, file and line only — never key bytes, certificate bodies or names (the walk
 * never records them). */
import { createHash } from 'node:crypto';
import type { CryptoFinding, CryptoScan } from './crypto';
import { RULE_PACK_VERSION, INVENTORY_PRIMITIVE } from './crypto/rules';
import { NOT_EXAMINED } from './crypto/disclosure';

export type CbomLibrary = { ecosystem: string; package: string; version: string | null; pqc_path: string; pqc_min_version: string | null; kind: 'library' | 'runtime' };

export type CbomInput = {
  scan: CryptoScan;
  libraries: CbomLibrary[];
  /** Languages present in the tree that the rule pack has no rules for (SEC-12 `ecosystems_uncovered`). */
  uncoveredEcosystems: string[];
  scoreFingerprint: string;
  scannedAt: string;
  engineVersion: string;
  snapshotVersion?: string;
  subject: string;
};

type Json = Record<string, unknown>;
type Occurrence = { location: string; line: number; path_class: string };
type Asset = {
  ref: string;
  name: string;
  primitive: string;
  paramSet?: string;
  curve?: string;
  level?: number;
  stdClass?: string;
  weak?: string;
  occ: Map<string, Occurrence>;
};

/** UUIDv5 (RFC 4122 §4.3) — name-based, SHA-1. The namespace is itself a UUIDv5 of the product domain. */
function uuidV5(name: string, namespace: Buffer): string {
  const h = createHash('sha1').update(namespace).update(name).digest();
  h[6] = (h[6] & 0x0f) | 0x50;
  h[8] = (h[8] & 0x3f) | 0x80;
  const x = h.subarray(0, 16).toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`;
}
const NAMESPACE_DNS = Buffer.from('6ba7b8109dad11d180b400c04fd430c8', 'hex');
const LEAPSCORE_NAMESPACE = Buffer.from(uuidV5('leapscore.dev', NAMESPACE_DNS).replace(/-/g, ''), 'hex');
export function cbomSerialNumber(scoreFingerprint: string): string {
  return `urn:uuid:${uuidV5(scoreFingerprint, LEAPSCORE_NAMESPACE)}`;
}

const slug = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');

/** Parameter-set identifier from a named set: `ML-KEM-768` → `768`, `SLH-DSA-SHA2-128s` → `SHA2-128s`. */
function paramId(paramSet: string): string {
  return paramSet.replace(/^(?:ML-KEM|ML-DSA|SLH-DSA)-/, '');
}

/** NIST post-quantum security category (IR 8547 / FIPS 203-205 parameter-set tables), only for a named parameter set. */
function pqcLevel(paramSet: string | null | undefined): number | undefined {
  if (!paramSet) return undefined;
  const levels: Record<string, number> = {
    'ML-KEM-512': 1, 'ML-KEM-768': 3, 'ML-KEM-1024': 5,
    'ML-DSA-44': 2, 'ML-DSA-65': 3, 'ML-DSA-87': 5,
  };
  if (levels[paramSet] != null) return levels[paramSet];
  const slh = /^SLH-DSA-\w+-(128|192|256)[sf]$/.exec(paramSet);
  return slh ? { 128: 1, 192: 3, 256: 5 }[Number(slh[1]) as 128 | 192 | 256] : undefined;
}

/** Symmetric / hash categories the standard defines: AES-192 → 3, AES-256 → 5, SHA-384 / SHA3-384 → 4. */
function symmetricLevel(algorithm: string): number | undefined {
  return ({ 'AES-128': 1, 'AES-192': 3, 'AES-256': 5, 'SHA-384': 4 } as Record<string, number>)[algorithm];
}

const PQC_SIG = /ML-DSA|SLH-DSA|LMS|XMSS|dilithium|sphincs|falcon|fn-dsa/i;
const HYBRID = /^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|sntrup761x25519|X-Wing)$/;
/** A hybrid group's classical key-exchange half, which a hybrid line never records as its own finding. */
const HYBRID_CLASSICAL: Record<string, string> = { X25519MLKEM768: 'X25519', SecP256r1MLKEM768: 'ECDH', SecP384r1MLKEM1024: 'ECDH', sntrup761x25519: 'X25519', 'X-Wing': 'X25519' };

function weakPrimitive(algorithm: string): string {
  if (/^(MD5|SHA-?1|SHA-?256)/i.test(algorithm)) return 'hash';
  if (/^RC4/i.test(algorithm)) return 'stream-cipher';
  if (/^(DES|3DES|TDES|AES|RC2|Blowfish)/i.test(algorithm)) return 'block-cipher';
  return 'unknown';
}

type Classified = { name: string; primitive: string; paramSet?: string; curve?: string; level?: number; stdClass?: string; weak?: string; key: string };

function classify(f: CryptoFinding): Classified {
  if (f.kind === 'inventory') {
    const level = symmetricLevel(f.algorithm);
    return { name: f.algorithm, primitive: INVENTORY_PRIMITIVE[f.algorithm] ?? 'unknown', ...(level != null ? { level } : {}), key: f.algorithm };
  }
  if (f.severity === 'pqc') {
    const ps = f.param_set ?? null;
    const primitive = HYBRID.test(f.algorithm) ? 'combiner' : PQC_SIG.test(f.algorithm) ? 'signature' : 'kem';
    const level = pqcLevel(ps);
    return {
      name: f.algorithm,
      primitive,
      ...(ps && primitive !== 'combiner' ? { paramSet: paramId(ps) } : {}),
      ...(level != null ? { level } : {}),
      ...(f.std_class ? { stdClass: f.std_class } : {}),
      key: `${f.algorithm}|${ps ?? ''}|${f.std_class ?? ''}`,
    };
  }
  if (f.severity === 'quantum') {
    const primitive = f.use === 'sig' ? 'signature' : f.use === 'kex' ? 'key-agree' : 'unknown';
    return { name: f.algorithm, primitive, ...(f.key_bits ? { paramSet: String(f.key_bits) } : {}), level: 0, key: `${f.algorithm}|${f.key_bits ?? ''}|${f.use ?? 'unclassified'}` };
  }
  // Weak / legacy primitives (red, yellow): inventoried like any other, with the weakness as a property.
  if (f.algorithm === 'P-256') return { name: 'ECDSA/ECDH', primitive: 'unknown', curve: 'secp256r1', level: 0, ...(f.weak ? { weak: f.weak } : {}), key: 'P-256' };
  return { name: f.algorithm, primitive: weakPrimitive(f.algorithm), ...(f.key_bits ? { paramSet: String(f.key_bits) } : {}), ...(f.weak ? { weak: f.weak } : {}), key: `${f.algorithm}|${f.key_bits ?? ''}|weak:${f.weak ?? ''}` };
}

function refFor(c: Classified, use: string | undefined): string {
  const parts = [slug(c.name), c.paramSet ? slug(c.paramSet) : c.curve ? slug(c.curve) : '', c.weak ? `weak-${slug(c.weak)}` : '', use === 'sig' ? 'sig' : use === 'kex' ? 'kex' : ''].filter(Boolean);
  return `crypto/algorithm/${parts.join('-')}`;
}

const CBOM_PURL: Record<string, (name: string, version: string | null) => string> = {
  js: (n, v) => `pkg:npm/${n.startsWith('@') ? `%40${n.slice(1)}` : n}${v ? `@${v}` : ''}`,
  py: (n, v) => `pkg:pypi/${n}${v ? `@${v}` : ''}`,
  java: (n, v) => { const [g, a] = n.split(':'); return `pkg:maven/${g}${a ? `/${a}` : ''}${v ? `@${v}` : ''}`; },
  go: (n, v) => `pkg:golang/${n}${v ? `@${v}` : ''}`,
  csharp: (n, v) => `pkg:nuget/${n}${v ? `@${v}` : ''}`,
  ruby: (n, v) => `pkg:gem/${n}${v ? `@${v}` : ''}`,
  php: (n, v) => `pkg:composer/${n}${v ? `@${v}` : ''}`,
  rust: (n, v) => `pkg:cargo/${n}${v ? `@${v}` : ''}`,
};

const byStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function buildCbom(input: CbomInput): Json {
  const { scan } = input;
  const assets = new Map<string, Asset>();
  const upsert = (c: Classified, use: string | undefined, f: CryptoFinding): Asset => {
    const ref = refFor(c, use);
    let a = assets.get(ref);
    if (!a) {
      a = { ref, name: c.name, primitive: c.primitive, paramSet: c.paramSet, curve: c.curve, level: c.level, stdClass: c.stdClass, weak: c.weak, occ: new Map() };
      assets.set(ref, a);
    }
    a.occ.set(`${f.file}\u0000${f.line}`, { location: f.file, line: f.line, path_class: f.path_class });
    return a;
  };

  type KeyMat = { ref: string; block: string; algorithmRef: string; size?: number; occ: Occurrence };
  const keyMaterial: KeyMat[] = [];
  const protocols = new Map<string, { type: 'tls' | 'ssh'; file: string; line: number; refs: Set<string>; path_class: string }>();

  for (const f of scan.findings) {
    const c = classify(f);
    const asset = upsert(c, f.kind === 'inventory' ? undefined : f.use, f);
    if (f.kind === 'key-material') {
      if (f.algorithm === 'opaque') {
        keyMaterial.push({ ref: `crypto/key/${slug(f.file)}-${f.line}`, block: f.rule.replace(/^key-material-/, ''), algorithmRef: '', occ: { location: f.file, line: f.line, path_class: f.path_class } });
      } else if (!/short-rsa|p256|dsa$/.test(f.rule)) {
        keyMaterial.push({ ref: `crypto/key/${slug(f.file)}-${f.line}`, block: f.rule.replace(/^key-material-/, ''), algorithmRef: asset.ref, ...(f.key_bits ? { size: f.key_bits } : {}), occ: { location: f.file, line: f.line, path_class: f.path_class } });
      }
      continue;
    }
    if (f.kind === 'tls-config' || f.kind === 'ssh-config' || (f.kind === 'pqc-use' && (f.ecosystem === 'tls-config' || f.ecosystem === 'ssh-config'))) {
      const type = f.ecosystem === 'ssh-config' ? 'ssh' : 'tls';
      const key = `${type}|${f.file}`;
      const p = protocols.get(key) ?? { type, file: f.file, line: f.line, refs: new Set<string>(), path_class: f.path_class };
      p.line = Math.min(p.line, f.line);
      p.refs.add(asset.ref);
      const classical = HYBRID_CLASSICAL[f.algorithm];
      if (classical && f.severity === 'pqc') {
        // The hybrid line records adoption only; its classical half is part of the same configuration.
        const half = upsert({ name: classical, primitive: 'key-agree', level: 0, key: classical }, 'kex', f);
        p.refs.add(half.ref);
      }
      protocols.set(key, p);
    }
  }

  const occurrences = (a: Asset): Json[] =>
    [...a.occ.values()].sort((x, y) => byStr(x.location, y.location) || x.line - y.line).map((o) => ({ location: o.location, line: o.line, additionalContext: `leapscore:path_class=${o.path_class}` }));

  const components: Json[] = [];
  for (const a of [...assets.values()].sort((x, y) => byStr(x.ref, y.ref))) {
    const algorithmProperties: Json = { primitive: a.primitive };
    if (a.paramSet) algorithmProperties.parameterSetIdentifier = a.paramSet;
    if (a.curve) algorithmProperties.curve = a.curve;
    if (a.level != null) algorithmProperties.nistQuantumSecurityLevel = a.level;
    const props: Json[] = [];
    if (a.stdClass) props.push({ name: 'leapscore:std_class', value: a.stdClass });
    if (a.weak) props.push({ name: 'leapscore:weakness', value: a.weak });
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': a.ref,
      name: a.name,
      cryptoProperties: { assetType: 'algorithm', algorithmProperties },
      ...(a.occ.size ? { evidence: { occurrences: occurrences(a) } } : {}),
      ...(props.length ? { properties: props } : {}),
    });
  }

  for (const k of keyMaterial.sort((x, y) => byStr(x.ref, y.ref))) {
    const isCert = k.block === 'certificate';
    const base = { type: 'cryptographic-asset', 'bom-ref': k.ref, evidence: { occurrences: [{ location: k.occ.location, line: k.occ.line, additionalContext: `leapscore:path_class=${k.occ.path_class}` }] } };
    if (isCert) {
      components.push({ ...base, name: 'certificate', cryptoProperties: { assetType: 'certificate', certificateProperties: { ...(k.algorithmRef ? { signatureAlgorithmRef: k.algorithmRef } : {}), certificateFormat: 'X.509' } } });
    } else {
      const type = k.block === 'private-key' ? 'private-key' : k.block === 'keystore' ? 'other' : 'public-key';
      components.push({ ...base, name: k.block, cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type, ...(k.size ? { size: k.size } : {}), ...(k.algorithmRef ? { algorithmRef: k.algorithmRef } : {}) } } });
    }
  }

  for (const p of [...protocols.values()].sort((x, y) => byStr(`${x.type}|${x.file}`, `${y.type}|${y.file}`))) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto/protocol/${p.type}/${slug(p.file)}`,
      name: p.type.toUpperCase(),
      cryptoProperties: { assetType: 'protocol', protocolProperties: { type: p.type, cryptoRefArray: [...p.refs].sort(byStr) } },
      evidence: { occurrences: [{ location: p.file, line: p.line, additionalContext: `leapscore:path_class=${p.path_class}` }] },
    });
  }

  const libs = input.libraries
    .map((l) => {
      const purl = l.kind === 'library' ? CBOM_PURL[l.ecosystem]?.(l.package, l.version) : undefined;
      return {
        type: l.kind === 'library' ? 'library' : 'platform',
        'bom-ref': `lib/${slug(l.ecosystem)}/${slug(l.package)}${l.version ? `@${l.version}` : ''}`,
        name: l.package,
        ...(l.version ? { version: l.version } : {}),
        ...(purl ? { purl } : {}),
        properties: [
          { name: 'leapscore:ecosystem', value: l.ecosystem },
          { name: 'leapscore:pqc_path', value: l.pqc_path },
          ...(l.pqc_min_version ? [{ name: 'leapscore:pqc_min_version', value: l.pqc_min_version }] : []),
        ],
      };
    })
    .sort((x, y) => byStr(String(x['bom-ref']), String(y['bom-ref'])));
  components.push(...libs);

  const covered = scan.languages_detected.filter((l) => !input.uncoveredEcosystems.includes(l));
  const properties: Json[] = [
    { name: 'leapscore:rule_pack_version', value: RULE_PACK_VERSION },
    { name: 'leapscore:ecosystems_covered', value: covered.join(',') },
    { name: 'leapscore:ecosystems_uncovered', value: input.uncoveredEcosystems.join(',') },
    { name: 'leapscore:not_examined', value: NOT_EXAMINED.join('; ') },
    { name: 'leapscore:files_scanned', value: `${scan.files_scanned}/${scan.files_total}` },
    { name: 'leapscore:truncated', value: String(scan.truncated) },
    ...(input.snapshotVersion ? [{ name: 'leapscore:pqc_snapshot_version', value: input.snapshotVersion }] : []),
    {
      name: 'leapscore:inventory_note',
      value: scan.truncated
        ? 'Lower bound: a read budget ended before every candidate file was read. This is not a complete inventory.'
        : 'Static analysis only: an empty or partial inventory is not evidence that no cryptography is used.',
    },
  ];

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: cbomSerialNumber(input.scoreFingerprint),
    version: 1,
    metadata: {
      timestamp: input.scannedAt,
      tools: { components: [{ type: 'application', name: 'leapscore-scan', version: input.engineVersion }] },
      component: { type: 'application', 'bom-ref': 'subject', name: input.subject },
      properties,
    },
    components,
  };
}

export function renderCbom(input: CbomInput): string {
  return `${JSON.stringify(buildCbom(input), null, 2)}\n`;
}

type FactLike = { detectorId?: string; facts?: Record<string, unknown> };

/** Assemble the builder input from the sealed run: the shared walk, the SEC-12/13 fact records (libraries,
 * uncovered ecosystems, snapshot version) and the sealed envelope's fingerprint, scan time and engine version. */
export function cbomInputFrom(scan: CryptoScan, facts: unknown[], envelope: { report: { snapshot: Record<string, unknown> }; meta: { score_fingerprint?: string; repo?: string; engine_version?: string } }): CbomInput {
  const find = (id: string) => (facts as FactLike[]).find((f) => f.detectorId === id)?.facts ?? {};
  const sec13 = (find('SEC-13').sec13 ?? {}) as { libraries?: CbomLibrary[]; snapshot_version?: string };
  const sec12 = (find('SEC-12').sec12 ?? {}) as { ecosystems_uncovered?: string[] };
  const snap = envelope.report.snapshot;
  return {
    scan,
    libraries: sec13.libraries ?? [],
    uncoveredEcosystems: sec12.ecosystems_uncovered ?? [],
    scoreFingerprint: String(envelope.meta.score_fingerprint ?? ''),
    scannedAt: String(snap.scanned_at ?? ''),
    engineVersion: String(envelope.meta.engine_version ?? snap.engine_version ?? ''),
    ...(sec13.snapshot_version ? { snapshotVersion: sec13.snapshot_version } : {}),
    subject: String(envelope.meta.repo ?? snap.repo ?? 'unknown'),
  };
}
