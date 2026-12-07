/** apps/scanner/src/scan/crypto/index.ts — the shared crypto walk
 * (add-pqc-readiness-indicators D3/D4/D5/D6).
 *
 * One sorted-tree walk serves SEC-11, SEC-12 and SEC-13. The first caller creates
 * the walk and every crypto detector of the same scan registers its own
 * byte-capped reader before the walk starts (they are invoked synchronously by
 * the orchestrator), so the walk reads through the pooled budgets of exactly the
 * crypto detectors that were requested — deterministic for a given indicator set,
 * and never another detector's budget. Files are read core → non-core →
 * discounted, so a byte-cap hit truncates test/vendored paths first; a truncation
 * that left a counted (core/non-core) file unread is disclosed as
 * `truncated_counted` and no detector awards its top grade over it.
 *
 * Facts carry algorithm, key size, file, line and class only — never key bytes,
 * certificate bodies, or literal IV/key values.
 */
import { stat } from 'node:fs/promises';
import { join } from 'node:path';
import type { ScanContext } from '../detector';
import { walkContextTree } from '../tree';
import { isReadBudgetError } from '../budget';
import { classifyPath, readPriority, DISCOUNTED, type PathClass } from './pathclass';
import { readKeyMaterial, KEY_MATERIAL_EXT, KEYSTORE_EXT } from './der';
import {
  RULE_PACK_VERSION, CRYPTO_RULES, familyOf, isCommentLine, rulesFor, HYBRID_GROUP, SECURITY_CONTEXT, NON_SECURITY_CONTEXT, RSA_NEAR,
  tlsGroupAlgorithms, tlsCipherKex, sshAlgorithms, CONFIG_SELECTED, CBOM_FILE, CBOM_CONTENT,
  type FileFamily, type Severity, type SourceKind, type WeakKind,
} from './rules';

export { RULE_PACK_VERSION } from './rules';
export { classifyPath, DISCOUNTED, type PathClass } from './pathclass';

export type CryptoFinding = {
  rule: string;
  kind: SourceKind;
  severity: Severity;
  weak?: WeakKind;
  algorithm: string;
  key_bits?: number;
  file: string;
  line: number;
  path_class: PathClass;
  /** File family (`java`, `js`, …, `tls-config`, `ssh-config`, `iac`, `config`, `key-material`). */
  ecosystem: string;
};

export type CryptoScan = {
  rule_pack_version: string;
  findings: CryptoFinding[];
  /** MD5/SHA-1 matches dropped by a documented non-security suppression. */
  suppressed: number;
  /** Distinct files carrying a direct crypto call (`call-site`), with class. */
  call_site_files: Array<{ file: string; path_class: PathClass; ecosystem: string }>;
  /** Files where an algorithm identifier is read from configuration / env. */
  config_selected_files: Array<{ file: string; path_class: PathClass }>;
  cbom_path: string | null;
  /** Source languages present outside vendored paths (SEC-12 coverage). */
  languages_detected: string[];
  /** Ecosystems that carry a call site (SEC-13 runtime resolution). */
  ecosystems_with_calls: string[];
  files_scanned: number;
  files_total: number;
  files_skipped_large: number;
  /** Any candidate left unread (budget, abort, read error). */
  truncated: boolean;
  /** A core/non-core candidate left unread — top grades are withheld. */
  truncated_counted: boolean;
  /** Number of pooled reader budgets the walk used. */
  readers_pooled: number;
};

const CACHE_KEY = 'crypto-scan:v1';
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TEXT_BYTES = 512 * 1024;
const BINARY_EXT = /\.(png|jpe?g|gif|webp|svg|ico|pdf|zip|gz|tgz|bz2|xz|7z|jar|war|ear|woff2?|ttf|eot|mp[34]|mov|avi|so|dylib|dll|exe|bin|class|o|a|lib|pyc|wasm|map|lock)$/i;
const LOCKFILE = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|Gemfile\.lock|poetry\.lock|composer\.lock|go\.sum|packages\.lock\.json|npm-shrinkwrap\.json)$/;

type Reader = ScanContext['readFile'];
type CacheEntry = { readers: Reader[]; fallback: Reader[]; promise: Promise<CryptoScan> | null };

/**
 * The shared crypto scan. Call it synchronously at the top of a detector (before
 * any `await`) so every crypto detector of the scan registers its reader first.
 *
 * `fallbackOnly`: the caller needs its own budget for other reads (SEC-13 reads
 * manifests), so its reader joins the walk only when no other crypto detector
 * registered one — decided once, at walk start, so it is deterministic for a
 * given indicator set and never races the caller's own reads.
 */
export function scanCrypto(ctx: ScanContext, signal?: AbortSignal, opts: { fallbackOnly?: boolean } = {}): Promise<CryptoScan> {
  let entry = ctx.cache.get(CACHE_KEY) as CacheEntry | undefined;
  if (!entry) {
    entry = { readers: [], fallback: [], promise: null };
    ctx.cache.set(CACHE_KEY, entry);
  }
  const e = entry;
  const list = opts.fallbackOnly ? e.fallback : e.readers;
  if (!list.includes(ctx.readFile)) list.push(ctx.readFile);
  if (!e.promise) {
    e.promise = (async () => {
      // Yield once so the remaining crypto detectors of this scan register.
      await null;
      return runWalk(ctx, e.readers.length ? e.readers : e.fallback, signal);
    })();
  }
  return e.promise;
}

function isCandidate(path: string): boolean {
  if (BINARY_EXT.test(path) && !KEYSTORE_EXT.test(path)) return false;
  if (LOCKFILE.test(path)) return false;
  if (/\.(md|markdown|rst|txt|adoc|html?|csv|log)$/i.test(path)) return false;
  if (KEY_MATERIAL_EXT.test(path) || KEYSTORE_EXT.test(path)) return true;
  if (CBOM_FILE.test(path)) return true;
  return familyOf(path).family != null;
}

async function runWalk(ctx: ScanContext, readers: Reader[], signal?: AbortSignal): Promise<CryptoScan> {
  const root = ctx.clonePath;
  let paths: string[] = [];
  try {
    paths = (await walkContextTree(ctx)).paths.filter((p) => !p.endsWith('/'));
  } catch {
    paths = [];
  }
  const languages = new Set<string>();
  for (const p of paths) {
    const lang = familyOf(p).language;
    if (lang && classifyPath(p) !== 'vendored') languages.add(lang);
  }
  const candidates = paths
    .filter(isCandidate)
    .map((p) => ({ path: p, cls: classifyPath(p) }))
    .sort((a, b) => readPriority(a.cls) - readPriority(b.cls) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const findings: CryptoFinding[] = [];
  const seen = new Set<string>();
  const callFiles = new Map<string, { file: string; path_class: PathClass; ecosystem: string }>();
  const configSelected = new Map<string, { file: string; path_class: PathClass }>();
  let suppressed = 0;
  let cbomPath: string | null = null;
  let filesScanned = 0;
  let skippedLarge = 0;
  let truncated = false;
  let truncatedCounted = false;
  let readerIdx = 0;
  const readersUsed = new Set<number>();

  const push = (f: CryptoFinding) => {
    const key = `${f.file}\u0000${f.line}\u0000${f.severity}\u0000${f.weak ?? ''}\u0000${f.algorithm}\u0000${f.kind}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  /** Read through the pooled budgets; `budget` when every pool is exhausted. */
  const read = async (path: string): Promise<Buffer | null | 'budget' | 'error'> => {
    while (readerIdx < readers.length) {
      try {
        readersUsed.add(readerIdx);
        return await readers[readerIdx](path);
      } catch (err) {
        if (isReadBudgetError(err)) { readerIdx++; continue; }
        return 'error';
      }
    }
    return 'budget';
  };

  for (let ci = 0; ci < candidates.length; ci++) {
    const { path, cls } = candidates[ci];
    if (signal?.aborted || readerIdx >= readers.length) {
      truncated = true;
      if (candidates.slice(ci).some((c) => !DISCOUNTED.has(c.cls))) truncatedCounted = true;
      break;
    }
    if (root) {
      try {
        const st = await stat(join(root, path));
        if (st.size > MAX_FILE_BYTES) { skippedLarge++; continue; }
      } catch { /* the reader decides */ }
    }
    const buf = await read(path);
    if (buf === 'budget') {
      truncated = true;
      if (candidates.slice(ci).some((c) => !DISCOUNTED.has(c.cls))) truncatedCounted = true;
      break;
    }
    if (buf === 'error') {
      // An unreadable candidate is unseen code, not clean code.
      truncated = true;
      if (!DISCOUNTED.has(cls)) truncatedCounted = true;
      continue;
    }
    if (!buf) continue;
    filesScanned++;

    // Committed key / certificate material (D4): algorithm + size only.
    if (KEY_MATERIAL_EXT.test(path) || KEYSTORE_EXT.test(path)) {
      for (const k of readKeyMaterial(path, buf)) {
        const base = { kind: 'key-material' as const, file: path, line: k.line, path_class: cls, ecosystem: 'key-material', ...(k.key_bits ? { key_bits: k.key_bits } : {}) };
        if (k.algorithm === 'opaque') { push({ ...base, rule: `key-material-${k.block}`, severity: 'info', algorithm: 'opaque' }); continue; }
        push({ ...base, rule: `key-material-${k.block}`, severity: k.pqc ? 'pqc' : 'quantum', algorithm: k.algorithm });
        if (k.algorithm === 'RSA' && k.key_bits && k.key_bits < 2048) push({ ...base, rule: 'key-material-short-rsa', severity: 'red', weak: 'short-rsa', algorithm: `RSA-${k.key_bits}` });
        if (/P256$/.test(k.algorithm)) push({ ...base, rule: 'key-material-p256', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'P-256' });
        if (k.algorithm === 'DSA') push({ ...base, rule: 'key-material-dsa', severity: 'red', weak: 'broken-cipher', algorithm: 'DSA' });
      }
      continue;
    }
    if (buf.subarray(0, 8192).includes(0)) continue; // binary
    const text = buf.subarray(0, MAX_TEXT_BYTES).toString('utf8');

    if (CBOM_FILE.test(path) && CBOM_CONTENT.test(text)) {
      if (!cbomPath) cbomPath = path;
      continue;
    }
    const family = familyOf(path).family;
    if (!family) continue;
    scanText(path, cls, family, text, push, (n) => { suppressed += n; }, callFiles, configSelected);
  }

  // A TLS config file that declares a hybrid/PQC group credits its key-exchange
  // path: its classical TLS findings are not counted (spec: hybrid credited).
  const hybridTlsFiles = new Set(findings.filter((f) => f.kind === 'pqc-use' && f.ecosystem === 'tls-config').map((f) => f.file));
  const kept = findings.filter((f) => !(f.kind === 'tls-config' && f.severity === 'quantum' && hybridTlsFiles.has(f.file)));
  kept.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.line - b.line || a.rule.localeCompare(b.rule) || a.algorithm.localeCompare(b.algorithm));

  const ecosystemsWithCalls = new Set<string>();
  for (const c of callFiles.values()) ecosystemsWithCalls.add(c.ecosystem);

  return {
    rule_pack_version: RULE_PACK_VERSION,
    findings: kept,
    suppressed,
    call_site_files: [...callFiles.values()].sort((a, b) => a.file.localeCompare(b.file)),
    config_selected_files: [...configSelected.values()].sort((a, b) => a.file.localeCompare(b.file)),
    cbom_path: cbomPath,
    languages_detected: [...languages].sort(),
    ecosystems_with_calls: [...ecosystemsWithCalls].sort(),
    files_scanned: filesScanned,
    files_total: candidates.length,
    files_skipped_large: skippedLarge,
    truncated,
    truncated_counted: truncatedCounted,
    readers_pooled: readersUsed.size,
  };
}

/** Apply the family's rules to one text file. Exported for unit tests. */
export function scanText(
  path: string,
  cls: PathClass,
  family: FileFamily,
  text: string,
  push: (f: CryptoFinding) => void,
  addSuppressed: (n: number) => void,
  callFiles?: Map<string, { file: string; path_class: PathClass; ecosystem: string }>,
  configSelected?: Map<string, { file: string; path_class: PathClass }>,
): void {
  const rules = rulesFor(family);
  const lines = text.split('\n');
  const isSource = family !== 'tls-config' && family !== 'ssh-config' && family !== 'iac' && family !== 'config';
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 2000 || isCommentLine(line, family)) continue;
    const base = { file: path, line: i + 1, path_class: cls, ecosystem: family };
    if (isSource && configSelected && !configSelected.has(path) && CONFIG_SELECTED.test(line)) configSelected.set(path, { file: path, path_class: cls });
    for (const rule of rules) {
      const m = rule.re.exec(line);
      if (!m) continue;
      if (rule.kind === 'call-site' && callFiles && !callFiles.has(path) && isSource) callFiles.set(path, { file: path, path_class: cls, ecosystem: family });
      if (rule.severity === 'info') continue;
      const window = lines.slice(Math.max(0, i - 2), i + 3).join('\n');
      if (rule.context === 'security') {
        if (NON_SECURITY_CONTEXT.test(window)) { addSuppressed(1); continue; }
        // SHA-1 as the RSA-OAEP hash/MGF (RFC 8017; mandated by RFC 7518 RSA-OAEP) is not a collision-dependent use.
        if (rule.weak === 'broken-hash' && /SHA-?1/i.test(String(rule.algorithm)) && /OAEP/i.test(line)) { addSuppressed(1); continue; }
        if (!SECURITY_CONTEXT.test(window)) continue;
      }
      if (rule.id === 'java-short-rsa' && !RSA_NEAR.test(window)) continue;
      const emit = (algorithm: string) => push({ ...base, rule: rule.id, kind: rule.kind, severity: rule.severity, ...(rule.weak ? { weak: rule.weak } : {}), algorithm });
      if (rule.id === 'tls-groups') {
        if (HYBRID_GROUP.test(m[1])) continue; // credited via tls-pqc
        for (const a of tlsGroupAlgorithms(m[1])) emit(a);
        continue;
      }
      if (rule.id === 'tls-ciphers-kex') {
        for (const a of tlsCipherKex(m[1])) emit(a);
        continue;
      }
      if (rule.id === 'ssh-algorithms') {
        const key = m[1].toLowerCase();
        const hybrid = /mlkem|sntrup/i.test(m[2]);
        for (const a of sshAlgorithms(m[2])) {
          // A KexAlgorithms line carrying a hybrid method credits its key exchange.
          if (key === 'kexalgorithms' && hybrid) continue;
          emit(a);
        }
        continue;
      }
      const alg = typeof rule.algorithm === 'string' ? rule.algorithm : rule.algorithm(m as RegExpExecArray);
      if (!alg) continue;
      emit(alg);
    }
  }
}

/** Rule ids by kind — the documented pack (for disclosure). */
export function ruleIds(): string[] {
  return CRYPTO_RULES.map((r) => r.id);
}
