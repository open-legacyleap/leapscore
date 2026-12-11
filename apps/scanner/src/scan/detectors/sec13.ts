import type { ScanContext, RawFact } from '../detector';
import { ghErrorKind, filePointer, basisPointer, measuredFact, unknownFact, makeProvenance, readText } from './common';
import { scanCrypto, DISCOUNTED, RULE_PACK_VERSION } from '../crypto';
import { NOT_EXAMINED, NOT_EXAMINED_SHORT, walkNote } from '../crypto/disclosure';
import { scanDependencies, uniqueDirect, type DirectDep } from '../deps';
import { lookupPqc, resolvePqc, PQC_SNAPSHOT_VERSION, SNAPSHOT_REFRESH_HINT, type PqcResolution } from '../snapshots';
import { liftHint } from '../limits';

/** Crypto libraries the rule pack knows but the PQC snapshot may not list —
 * resolved as `unknown` (never ready) when absent from the snapshot. */
const KNOWN_CRYPTO_LIBS: Record<string, RegExp> = {
  js: /^(jose|node-jose|crypto-js|jsrsasign|openpgp|libsodium-wrappers|sodium-native|@peculiar\/webcrypto|@peculiar\/x509|pkijs)$/i,
  py: /^(pyjwt|python-jose|jwcrypto|pynacl|pyopenssl|paramiko|authlib|josepy)$/i,
  java: /^(org\.bouncycastle:.*|io\.jsonwebtoken:jjwt.*|com\.nimbusds:nimbus-jose-jwt|com\.auth0:java-jwt|com\.google\.crypto\.tink:tink.*|org\.conscrypt:.*)$/i,
  go: /^(golang\.org\/x\/crypto|github\.com\/golang-jwt\/jwt.*|github\.com\/lestrrat-go\/jwx.*|github\.com\/go-jose\/go-jose.*|gopkg\.in\/square\/go-jose.*)$/i,
  csharp: /^(System\.IdentityModel\.Tokens\.Jwt|Microsoft\.IdentityModel\.Tokens|Portable\.BouncyCastle|NSec\.Cryptography|Sodium\.Core|jose-jwt)$/i,
  ruby: /^(jwt|rbnacl|openssl|ed25519|json-jwt|jose)$/i,
  php: /^(firebase\/php-jwt|phpseclib\/phpseclib|paragonie\/sodium_compat|lcobucci\/jwt|web-token\/jwt-.*|defuse\/php-encryption)$/i,
  rust: /^(ring|aws-lc-rs|openssl|rustls|jsonwebtoken|josekit|ecdsa|k256|ed25519|x25519-dalek|ed25519-dalek|rsa|p256|p384|ml-kem|ml-dsa|oqs)$/i,
};

/** The name a library is matched under: PyPI names use PEP 503 normalisation (D4). */
export function libraryKey(ecosystem: string, name: string): string {
  return ecosystem === 'py' ? name.trim().toLowerCase().replace(/[-_.]+/g, '-') : name;
}

/** Whether a (ecosystem, name) pair is a crypto library the rule pack knows. Exported for tests. */
export function isKnownCryptoLib(ecosystem: string, name: string): boolean {
  return KNOWN_CRYPTO_LIBS[ecosystem]?.test(libraryKey(ecosystem, name)) ?? false;
}

const WRAPPER_PATH = /(^|[\/_.-])(crypto|cryptography|cipher|ciphers|encryption|encrypt|security|keys|kms|signer|signing|keystore|vault)([\/_.-]|$)/i;
const CENTRALIZED_MAX = 3;
const SCATTERED_MIN = 6;

export type Sec13Library = { ecosystem: string; package: string; version: string | null; pqc_path: PqcResolution['pqc_path']; pqc_min_version: string | null; kind: 'library' | 'runtime'; source?: string };

function nodeFloor(spec: string): string | null {
  const m = /(\d+(?:\.\d+){0,2})/.exec(spec.replace(/^v/i, ''));
  return m ? m[1] : null;
}

/** Toolchain versions a target declares — resolved against `kind: runtime` snapshot rows. */
async function resolveRuntimes(ctx: ScanContext, ecosystems: Set<string>): Promise<Sec13Library[]> {
  const out: Sec13Library[] = [];
  const add = (eco: string, pkg: string, version: string | null, source?: string) => {
    if (!lookupPqc(eco, pkg)) return;
    const r = resolvePqc(eco, pkg, version);
    out.push({ ecosystem: r.ecosystem, package: pkg, version, pqc_path: r.pqc_path, pqc_min_version: r.pqc_min_version, kind: 'runtime', ...(source ? { source } : {}) });
  };
  const manifests = (eco: string) => ctx.manifests.filter((m) => m.ecosystem === eco).map((m) => (m.root && m.root !== '.' ? `${m.root}/${m.manifest}` : m.manifest));

  if (ecosystems.has('go')) {
    let v: string | null = null; let src: string | undefined;
    for (const p of manifests('go')) {
      const t = await readText(ctx, p);
      const m = t && /^go\s+(\d+\.\d+)/m.exec(t);
      if (m) { v = m[1]; src = p; break; }
    }
    add('go', 'go-stdlib', v, src);
  }
  if (ecosystems.has('js')) {
    let v: string | null = null; let src: string | undefined;
    for (const p of manifests('js')) {
      const t = await readText(ctx, p);
      try {
        const engines = t ? (JSON.parse(t) as { engines?: { node?: string } }).engines : undefined;
        if (engines?.node) { v = nodeFloor(engines.node); src = `${p}#engines.node`; break; }
      } catch { /* unparseable manifest */ }
    }
    if (!v) {
      for (const p of ['.nvmrc', '.node-version']) {
        const t = await readText(ctx, p);
        if (t && nodeFloor(t.trim())) { v = nodeFloor(t.trim()); src = p; break; }
      }
    }
    add('js', 'node', v, src);
  }
  if (ecosystems.has('java')) {
    let v: string | null = null; let src: string | undefined;
    for (const p of manifests('java')) {
      const t = await readText(ctx, p);
      if (!t) continue;
      const m = /<(?:maven\.compiler\.release|maven\.compiler\.source|java\.version|release)>\s*(?:1\.)?(\d+)\s*</.exec(t)
        ?? /JavaLanguageVersion\.of\(\s*(\d+)\s*\)|sourceCompatibility\s*=\s*['"]?(?:JavaVersion\.VERSION_)?(?:1[._])?(\d+)/.exec(t);
      if (m) { v = m[1] ?? m[2]; src = p; break; }
    }
    add('java', 'jdk', v, src);
  }
  if (ecosystems.has('csharp')) {
    let v: string | null = null; let src: string | undefined;
    for (const p of manifests('csharp')) {
      const t = await readText(ctx, p);
      const m = t && /<TargetFrameworks?>\s*([^<]+)</.exec(t);
      if (!m) continue;
      const versions = m[1].split(';').map((x) => /^net(?:coreapp)?(\d+(?:\.\d+)?)$/.exec(x.trim())?.[1]).filter((x): x is string => !!x)
        .map((x) => (/^\d{2,3}$/.test(x) && !x.includes('.') && Number(x) > 9 ? `${x[0]}.${x.slice(1)}` : x)); // net48 → 4.8
      if (versions.length) { v = versions.sort((a, b) => Number(a) - Number(b))[0]; src = p; break; }
    }
    add('csharp', 'dotnet', v, src);
  }
  return out;
}

/**
 * SEC-13 — crypto agility & PQC readiness (cryptographic-posture). Joins the
 * shared crypto walk (direct-call files, config-selected algorithms, CBOM) with
 * the dependency scan resolved against the vendored PQC snapshot. A library
 * absent from the snapshot is `pqc_path: unknown`, never ready. `estimated`.
 */
export async function detectSec13(ctx: ScanContext, signal: AbortSignal): Promise<RawFact> {
  const started = Date.now();
  // SEC-13 keeps its own budget for manifest reads; it feeds the walk only when
  // it is the sole crypto detector requested.
  const scanP = scanCrypto(ctx, signal, { fallbackOnly: true });
  try {
    const scan = await scanP;
    if (signal.aborted) return unknownFact('SEC-13', 'crypto-rules', started, 'run the crypto walk and dependency scan (the scan was aborted)');
    const deps = await scanDependencies(ctx);
    const libraries: Sec13Library[] = [];
    for (const d of uniqueDirect(deps.direct) as DirectDep[]) {
      const listed = lookupPqc(d.ecosystem, d.name);
      if (listed?.kind === 'runtime') continue;
      if (!listed && !KNOWN_CRYPTO_LIBS[d.ecosystem]?.test(libraryKey(d.ecosystem, d.name))) continue;
      const r = resolvePqc(d.ecosystem, d.name, d.version);
      libraries.push({ ecosystem: r.ecosystem, package: d.name, version: d.version, pqc_path: r.pqc_path, pqc_min_version: r.pqc_min_version, kind: 'library', ...(d.file ? { source: d.file } : {}) });
    }
    const callFiles = scan.call_site_files.filter((f) => !DISCOUNTED.has(f.path_class));
    // A runtime row needs a declared manifest for that ecosystem (D10): browser JS in a Maven tree adds no `node` row.
    const declared = new Set(ctx.manifests.map((m) => String(m.ecosystem)));
    const runtimes = await resolveRuntimes(ctx, new Set(callFiles.map((f) => f.ecosystem).filter((e) => declared.has(e))));
    libraries.push(...runtimes);
    libraries.sort((a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.package.localeCompare(b.package));

    const coreCalls = callFiles.filter((f) => f.path_class === 'core');
    const wrappers = callFiles.filter((f) => WRAPPER_PATH.test(f.file)).map((f) => f.file);
    const configFiles = scan.config_selected_files.filter((f) => !DISCOUNTED.has(f.path_class));
    const facts = {
      sec13: {
        libraries,
        direct_call_files: callFiles.length,
        direct_call_files_core: coreCalls.length,
        direct_call_sample: callFiles.slice(0, 20).map((f) => f.file),
        wrapper_modules: wrappers.slice(0, 20),
        wrapper_modules_total: wrappers.length,
        config_selected_algorithms: configFiles.length > 0,
        config_selected_files: configFiles.slice(0, 10).map((f) => f.file),
        cbom_present: scan.cbom_path != null,
        cbom_path: scan.cbom_path,
        cbom_excluded: scan.cbom_excluded,
        snapshot_version: PQC_SNAPSHOT_VERSION,
        rule_pack_version: RULE_PACK_VERSION,
        centralized_max_files: CENTRALIZED_MAX,
        scattered_min_files: SCATTERED_MIN,
        manifest_read_budget_exhausted: deps.readBudgetExhausted,
        files_scanned: scan.files_scanned,
        files_total: scan.files_total,
        truncated: scan.truncated,
        truncated_counted: scan.truncated_counted,
        not_examined: [...NOT_EXAMINED],
      },
    };
    const libText = libraries.slice(0, 6).map((l) => `${l.package}@${l.version ?? '?'}=${l.pqc_path}`).join(' ') || 'none resolved';
    const notDemonstrable = callFiles.length === 0 && !libraries.some((l) => l.kind === 'library');
    const basis = `crypto-rules v${RULE_PACK_VERSION}+pqc-snapshot ${PQC_SNAPSHOT_VERSION}: ${callFiles.length} direct-call files (${coreCalls.length} core); libraries ${libText}; config-selected=${configFiles.length > 0}; CBOM=${scan.cbom_path != null}${scan.cbom_excluded.length ? ` (excluded leapscore-generated: ${scan.cbom_excluded.join(', ')})` : ''}${notDemonstrable ? '; agility not demonstrable: no crypto call sites or libraries found in source' : ''}; ${NOT_EXAMINED_SHORT}`;
    const unknownLibs = libraries.filter((l) => l.pqc_path === 'unknown');
    const pointers = [
      ...coreCalls.slice(0, 4).map((f) => filePointer(f.file, 'direct crypto primitive call (core)')),
      ...libraries.filter((l) => l.source).slice(0, 4).map((l) => filePointer(l.source!, `${l.package}@${l.version ?? '?'} pqc_path=${l.pqc_path}${l.pqc_min_version ? ` (min ${l.pqc_min_version})` : ''}`)),
      basisPointer('pqc-snapshot', `${basis} — ${walkNote(scan)}${unknownLibs.length ? `; ${unknownLibs.length} librar${unknownLibs.length === 1 ? 'y' : 'ies'} unknown to the snapshot — ${SNAPSHOT_REFRESH_HINT}` : ''}`),
    ];
    if (deps.readBudgetExhausted) {
      return unknownFact('SEC-13', 'crypto-rules', started, `manifest reads hit the per-detector read budget before every crypto library was resolved — scan a narrower sub-tree, or ${liftHint('read-budget')}, to measure it; ${NOT_EXAMINED_SHORT}`, { facts: facts as unknown as Record<string, unknown>, pointers });
    }
    return measuredFact({
      detectorId: 'SEC-13',
      producer: 'crypto-rules',
      started,
      facts: facts as unknown as Record<string, unknown>,
      pointers,
      measurement: { status: 'estimated', confidence: libraries.length > 0 && unknownLibs.length === 0 ? 'medium' : 'low', ...(scan.truncated_counted ? { scopeLimited: true } : {}) },
      truncated: scan.truncated,
    });
  } catch (e) {
    return { detectorId: 'SEC-13', schemaVersion: '1.0.0', facts: {}, evidencePointers: [], provenance: makeProvenance('crypto-rules', started), truncated: true, error: ghErrorKind(e) };
  }
}
