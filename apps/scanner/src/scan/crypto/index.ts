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
  RULE_PACK_VERSION, CRYPTO_RULES, familyOf, isCommentLine, rulesFor, HYBRID_GROUP, HYBRID_CODE, HYBRID_KEX_COMPONENTS, HYBRID_LINE_EXEMPT, pqcAlg, SECURITY_CONTEXT, NON_SECURITY_CONTEXT, RSA_NEAR,
  tlsGroupAlgorithms, tlsCipherKex, sshAlgorithms, CONFIG_SELECTED, CBOM_FILE, CBOM_CONTENT, INVENTORY_RULES, isLeapscoreCbom,
  classifyPqc, pqcParamSet, ruleUse, sshUse, type StdClass, type AlgUse,
  type CryptoRule, type FileFamily, type Severity, type SourceKind, type WeakKind,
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
  /** Rule pack 1.2: classical findings (`severity: quantum`) declare how the algorithm is used. */
  use?: AlgUse;
  /** Rule pack 1.2: PQC findings keep the matched token and its standardization class and parameter set. */
  token?: string;
  std_class?: StdClass;
  param_set?: string | null;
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
  /** CBOMs produced by leapscore-scan itself: never counted as a CBOM present (add-cbom-export D7). */
  cbom_excluded: string[];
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
  const cbomExcluded: string[] = [];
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
        push({
          ...base, rule: `key-material-${k.block}`, severity: k.pqc ? 'pqc' : 'quantum', algorithm: k.algorithm,
          ...(k.pqc ? { token: k.algorithm, std_class: classifyPqc(k.algorithm), param_set: pqcParamSet(k.algorithm) } : { use: 'unclassified' as const }),
        });
        if (k.algorithm === 'RSA' && k.key_bits && k.key_bits < 2048) push({ ...base, rule: 'key-material-short-rsa', severity: 'red', weak: 'short-rsa', algorithm: `RSA-${k.key_bits}` });
        if (/P256$/.test(k.algorithm)) push({ ...base, rule: 'key-material-p256', severity: 'yellow', weak: 'cnsa-strength', algorithm: 'P-256' });
        if (k.algorithm === 'DSA') push({ ...base, rule: 'key-material-dsa', severity: 'red', weak: 'broken-cipher', algorithm: 'DSA' });
      }
      continue;
    }
    if (buf.subarray(0, 8192).includes(0)) continue; // binary
    const text = buf.subarray(0, MAX_TEXT_BYTES).toString('utf8');

    if (CBOM_FILE.test(path) && CBOM_CONTENT.test(text)) {
      if (isLeapscoreCbom(text)) cbomExcluded.push(path);
      else if (!cbomPath) cbomPath = path;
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
    cbom_excluded: cbomExcluded.sort(),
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
  const rules = [...rulesFor(family), ...importBoundRules(family, text)];
  const lines = text.split('\n');
  const isSource = family !== 'tls-config' && family !== 'ssh-config' && family !== 'iac' && family !== 'config';
  // A source file that names a recognised hybrid construction (`mlkem768x25519`, X-Wing, …) credits the classical
  // key-exchange component inside it (D7). File-level, because the identifier and the X25519 call sit on different
  // lines; signatures and other findings are never exempted.
  const hybridFile = isSource && lines.some((l) => l.length <= 2000 && !isCommentLine(l, family) && HYBRID_CODE.test(l));
  const emitFinding = push;
  push = (f) => {
    if (hybridFile && f.severity === 'quantum' && HYBRID_KEX_COMPONENTS.has(f.algorithm) && (f.kind === 'call-site' || f.kind === 'import')) {
      const { use: _use, ...rest } = f;
      emitFinding({ ...rest, severity: 'pqc', kind: 'hybrid-component' });
      return;
    }
    emitFinding(f);
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 2000 || isCommentLine(line, family)) continue;
    const base = { file: path, line: i + 1, path_class: cls, ecosystem: family };
    if (isSource && configSelected && !configSelected.has(path) && CONFIG_SELECTED.test(line)) configSelected.set(path, { file: path, path_class: cls });
    // A line that lists a hybrid or PQC group records adoption and counts no classical group on that line, in every
    // file family (D8). TLS and SSH files credit their own groups through `tls-pqc` / `ssh-pqc`.
    const hybridLine = HYBRID_GROUP.exec(line);
    if (hybridLine && family !== 'tls-config' && family !== 'ssh-config') {
      const re = isSource ? HYBRID_CODE : HYBRID_GROUP;
      const tokens = new Map<string, string>();
      for (const m of line.matchAll(new RegExp(re.source, 'gi'))) { const a = pqcAlg(m[0]); if (!tokens.has(a)) tokens.set(a, m[0]); }
      for (const [algorithm, token] of tokens) push({ ...base, rule: 'hybrid-group-line', kind: 'pqc-use', severity: 'pqc', algorithm, token, std_class: classifyPqc(token), param_set: pqcParamSet(token) });
    }
    if (isSource) {
      for (const inv of INVENTORY_RULES) {
        if (inv.re.test(line)) push({ ...base, rule: inv.id, kind: 'inventory', severity: 'info', algorithm: inv.algorithm, ...(inv.key_bits ? { key_bits: inv.key_bits } : {}) });
      }
    }
    for (const rule of rules) {
      if (hybridLine && HYBRID_LINE_EXEMPT.has(rule.id)) continue;
      const m = rule.re.exec(line);
      if (!m) continue;
      if (rule.kind === 'call-site' && callFiles && !callFiles.has(path) && isSource) callFiles.set(path, { file: path, path_class: cls, ecosystem: family });
      if (rule.severity === 'info') continue;
      const window = windowAround(lines, i);
      if (rule.context === 'security') {
        // Suppression is judged on the digest's use, not on the wrapper's own name (D3): `Md5Sum` must not suppress itself.
        const enclosing = enclosingDecl(lines, i, family);
        if (NON_SECURITY_CONTEXT.test(withoutName(window, enclosing?.name))) { addSuppressed(1); continue; }
        // SHA-1 as the RSA-OAEP hash/MGF (RFC 8017; mandated by RFC 7518 RSA-OAEP) is not a collision-dependent use.
        if (rule.weak === 'broken-hash' && /SHA-?1/i.test(String(rule.algorithm)) && /OAEP/i.test(line)) { addSuppressed(1); continue; }
        if (!SECURITY_CONTEXT.test(window)) {
          // One hop, one file: the wrapper's call sites supply the digest's context (D3).
          if (!enclosing) continue;
          const verdict = wrapperContext(lines, family, enclosing, i);
          if (verdict === 'suppressed') addSuppressed(1);
          if (verdict !== 'security') continue;
        }
      }
      if (rule.id === 'java-short-rsa' && !RSA_NEAR.test(window)) continue;
      const emit = (algorithm: string, use?: AlgUse) => push({
        ...base, rule: rule.id, kind: rule.kind, severity: rule.severity, ...(rule.weak ? { weak: rule.weak } : {}), algorithm,
        ...(rule.severity === 'quantum' ? { use: use ?? ruleUse(rule.id, m as RegExpExecArray) } : {}),
        ...(rule.severity === 'pqc' ? { token: m[0].trim(), std_class: classifyPqc(m[0]), param_set: pqcParamSet(m[0]) } : {}),
      });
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
          emit(a, sshUse(key));
        }
        continue;
      }
      const alg = typeof rule.algorithm === 'string' ? rule.algorithm : rule.algorithm(m as RegExpExecArray);
      if (!alg) continue;
      emit(alg);
    }
  }
}

/** The ±2-line context window around line `i`. */
function windowAround(lines: string[], i: number): string {
  return lines.slice(Math.max(0, i - 2), i + 3).join('\n');
}

function withoutName(text: string, name?: string): string {
  return name ? text.replace(new RegExp(`(?<![\\w$])${name.replace(/[$]/g, '\\$')}(?![\\w$])`, 'g'), ' ') : text;
}

const MODIFIERS = '(?:public|private|protected|internal|static|final|async|override|virtual|abstract|synchronized|suspend|open)';
/** Function/method declaration shapes per file family; group 1 is the declared name. */
const DECLARATION: Partial<Record<FileFamily, RegExp[]>> = {
  go: [/^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*[(\[]/],
  py: [/^\s*(?:async\s+)?def\s+(\w+)\s*\(/],
  ruby: [/^\s*def\s+(?:self\.)?(\w+[?!]?)/],
  js: [/^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(/, /^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>/, /^\s*(?:(?:public|private|protected|static|async)\s+)*(\w+)\s*\([^)]*\)\s*\{\s*$/],
  php: [/^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?(\w+)\s*\(/],
  rust: [/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)/],
  java: [new RegExp(`^\\s*(?:${MODIFIERS}\\s+)+(?:[\\w<>\\[\\],.?]+\\s+)+(\\w+)\\s*\\(`), /^\s*fun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(\w+)\s*\(/],
  csharp: [new RegExp(`^\\s*(?:${MODIFIERS}\\s+)+(?:[\\w<>\\[\\],.?]+\\s+)+(\\w+)\\s*\\(`)],
};
const NOT_A_NAME = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'function', 'using', 'lock', 'foreach']);

/** Nearest enclosing declaration within 20 lines above (and including) line `i`. */
function enclosingDecl(lines: string[], i: number, family: FileFamily): { name: string; line: number } | null {
  const res = DECLARATION[family];
  if (!res) return null;
  for (let k = i; k >= Math.max(0, i - 20); k--) {
    const l = lines[k];
    if (l.length > 2000 || isCommentLine(l, family)) continue;
    for (const re of res) {
      const m = re.exec(l);
      if (m && !NOT_A_NAME.has(m[1])) return { name: m[1], line: k };
    }
  }
  return null;
}

/** Judge a digest by the same-file calls of its enclosing wrapper (one hop, D3). */
function wrapperContext(lines: string[], family: FileFamily, wrapper: { name: string; line: number }, digestLine: number): 'security' | 'suppressed' | 'none' {
  const call = new RegExp(`(?<![\\w$])${wrapper.name.replace(/[$]/g, '\\$')}\\s*\\(`);
  let suppressed = false;
  for (let j = 0; j < lines.length; j++) {
    if (j === wrapper.line || lines[j].length > 2000 || isCommentLine(lines[j], family) || !call.test(lines[j])) continue;
    // A line inside the wrapper itself (recursion, or the digest line) is not a caller.
    if (j === digestLine) continue;
    const w = windowAround(lines, j);
    if (SECURITY_CONTEXT.test(w)) return 'security';
    if (NON_SECURITY_CONTEXT.test(withoutName(w, wrapper.name))) suppressed = true;
  }
  return suppressed ? 'suppressed' : 'none';
}

/** Per-file import binding (improve-crypto-rule-accuracy D2): a Python module that imports a weak digest
 * by name (`from hashlib import md5 [as h]`, `from Crypto.Hash import MD5`) gets file-local bare-call rules
 * with the same security-context gate as the qualified call. Other files are unaffected. */
function importBoundRules(family: FileFamily, text: string): CryptoRule[] {
  if (family !== 'py') return [];
  const out: CryptoRule[] = [];
  const add = (id: string, algorithm: string, name: string, bare: boolean) => {
    const n = name.replace(/[^\w]/g, '');
    if (!n) return;
    out.push({
      id, kind: 'call-site', ecosystem: 'py', severity: 'red', weak: 'broken-hash', context: 'security', algorithm,
      re: new RegExp(bare ? `(?<![\\w.])${n}\\(` : `(?<![\\w.])${n}\\.new\\(`),
      description: `${algorithm} digest imported by name`,
    });
  };
  const fromHashlib = /^[ \t]*from\s+hashlib\s+import\s+([^\n#]+)/gm;
  for (let m = fromHashlib.exec(text); m; m = fromHashlib.exec(text)) {
    for (const part of m[1].replace(/[()]/g, '').split(',')) {
      const mm = /^\s*(md5|sha1)(?:\s+as\s+(\w+))?\s*$/.exec(part);
      if (mm) add(`py-import-${mm[1]}`, mm[1] === 'md5' ? 'MD5' : 'SHA-1', mm[2] ?? mm[1], true);
    }
  }
  const fromCrypto = /^[ \t]*from\s+Crypto\.Hash\s+import\s+([^\n#]+)/gm;
  for (let m = fromCrypto.exec(text); m; m = fromCrypto.exec(text)) {
    for (const part of m[1].replace(/[()]/g, '').split(',')) {
      const mm = /^\s*(MD5|SHA1?)\s+as\s+(\w+)\s*$/.exec(part);
      if (mm) add(`py-import-${mm[1].toLowerCase()}`, mm[1] === 'MD5' ? 'MD5' : 'SHA-1', mm[2], false);
    }
  }
  return out;
}

/** The shared walk's result for this scan if one ran, else null (never starts a walk). The CBOM builder reads it
 * after the detectors settle (add-cbom-export D1). */
export function peekCryptoScan(ctx: Pick<ScanContext, 'cache'>): Promise<CryptoScan> | null {
  const entry = ctx.cache.get(CACHE_KEY) as CacheEntry | undefined;
  return entry?.promise ?? null;
}

/** Rule ids by kind — the documented pack (for disclosure). */
export function ruleIds(): string[] {
  return CRYPTO_RULES.map((r) => r.id);
}
