/** engine/limits.ts — run-time scan limits profiles (scan-limits capability).
 *
 * Every coverage limit a scan applies comes from one resolved `ScanLimits`
 * value. `bounded` holds the historical constants exactly; `relaxed` lifts
 * every aggregate coverage budget. Per-file safety caps, relevance filters and
 * rubric thresholds are deliberately NOT here: they never vary by profile, so
 * an override cannot name them.
 *
 * "No limit" is `Infinity`, so every `used > cap` check in the scan stays as
 * written and an unbounded value is explicit rather than an absent option. */

export const LIMITS_PROFILES = ['relaxed', 'bounded'] as const;
export type LimitsProfile = (typeof LIMITS_PROFILES)[number];

/** Override keys (closed list) → ScanLimits field and value kind. */
export const LIMIT_KEYS = {
  'read-budget': { field: 'readBudget', kind: 'bytes' },
  'identity-budget': { field: 'identityBudget', kind: 'bytes' },
  'clone-budget': { field: 'cloneBudget', kind: 'bytes' },
  'sample-files': { field: 'sampleFiles', kind: 'count' },
  'tree-depth': { field: 'treeDepth', kind: 'count' },
  'secrets-files': { field: 'secretsFiles', kind: 'count' },
  'secrets-commits': { field: 'secretsCommits', kind: 'count' },
  'source-files': { field: 'sourceFiles', kind: 'count' },
  'test-files': { field: 'testFiles', kind: 'count' },
  'churn-commits': { field: 'churnCommits', kind: 'count' },
  killer: { field: 'killerMs', kind: 'duration' },
} as const;
export type LimitKey = keyof typeof LIMIT_KEYS;

/** Fixed per-file caps and filters: named so a mistaken override gets a precise refusal. */
const NOT_COVERAGE_LIMITS = new Set([
  'max-file-bytes', 'large-file', 'file-bytes', 'text-bytes', 'line-length', 'long-lines',
  'pem-blocks', 'key-material', 'skip-dirs', 'skip-files', 'per-file',
]);

export type LimitValues = {
  /** Detector tree-read budget, partitioned per detector (deterministic-scoring 1.3). */
  readBudget: number;
  /** Identity pass read allocation (report-identity D2). */
  identityBudget: number;
  /** Shared scan reader cap: the remote clone reader, or the working-tree reader locally. */
  cloneBudget: number;
  /** Slow-detector first-N sample bound. */
  sampleFiles: number;
  /** Canonical tree walk depth. */
  treeDepth: number;
  secretsFiles: number;
  secretsCommits: number;
  sourceFiles: number;
  testFiles: number;
  churnCommits: number;
  /** Wall-clock run-failure killer. */
  killerMs: number;
};

export type ScanLimits = Readonly<LimitValues & {
  profile: LimitsProfile;
  /** Explicit overrides only, in normalized units (bytes / count / ms). */
  overrides: Readonly<Partial<Record<LimitKey, number>>>;
}>;

const MB = 1024 * 1024;

/** Historical constants — `bounded` must reproduce them exactly. */
export const BOUNDED_VALUES: Readonly<LimitValues> = Object.freeze({
  readBudget: 4 * MB,
  identityBudget: 2 * MB,
  cloneBudget: 4 * MB,
  sampleFiles: 500,
  treeDepth: 12,
  secretsFiles: 600,
  secretsCommits: 200,
  sourceFiles: 400,
  testFiles: 80,
  churnCommits: 4000,
  killerMs: 240_000,
});

export const RELAXED_VALUES: Readonly<LimitValues> = Object.freeze({
  readBudget: Infinity,
  identityBudget: Infinity,
  cloneBudget: Infinity,
  sampleFiles: Infinity,
  treeDepth: Infinity,
  secretsFiles: Infinity,
  secretsCommits: Infinity,
  sourceFiles: Infinity,
  testFiles: Infinity,
  churnCommits: Infinity,
  killerMs: 30 * 60_000,
});

const PROFILE_VALUES: Record<LimitsProfile, Readonly<LimitValues>> = {
  bounded: BOUNDED_VALUES,
  relaxed: RELAXED_VALUES,
};

export function makeScanLimits(profile: LimitsProfile, overrides: Partial<Record<LimitKey, number>> = {}): ScanLimits {
  const values: LimitValues = { ...PROFILE_VALUES[profile] };
  const sorted: Partial<Record<LimitKey, number>> = {};
  for (const key of (Object.keys(overrides) as LimitKey[]).sort()) {
    const v = overrides[key];
    if (v === undefined) continue;
    (values as Record<string, number>)[LIMIT_KEYS[key].field] = v;
    sorted[key] = v;
  }
  return Object.freeze({ ...values, profile, overrides: Object.freeze(sorted) });
}

export const BOUNDED: ScanLimits = makeScanLimits('bounded');
export const RELAXED: ScanLimits = makeScanLimits('relaxed');

/** The limits a scan context runs under; contexts built without limits are bounded. */
export function limitsOf(ctx: { limits?: ScanLimits } | undefined): ScanLimits {
  return ctx?.limits ?? BOUNDED;
}

export class LimitsUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LimitsUsageError';
  }
}

const VALID_KEYS_HINT = `valid limits: ${Object.keys(LIMIT_KEYS).join(', ')}`;

function isUnlimited(raw: string): boolean {
  const s = raw.trim().toLowerCase();
  return s === 'unlimited' || s === 'none' || s === 'inf';
}

const BYTE_UNITS: Record<string, number> = { '': 1, b: 1, k: 1024, kb: 1024, m: MB, mb: MB, g: 1024 * MB, gb: 1024 * MB };
const DURATION_UNITS: Record<string, number> = { '': 1, ms: 1, s: 1000, m: 60_000, min: 60_000, h: 3_600_000 };

/** Parse one override value into normalized units. */
export function parseLimitValue(key: LimitKey, raw: string): number {
  const kind = LIMIT_KEYS[key].kind;
  if (isUnlimited(raw)) {
    if (kind === 'duration') throw new LimitsUsageError(`--limit ${key}: the killer cannot be unlimited; give a duration such as 30m`);
    return Infinity;
  }
  const m = /^\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*$/i.exec(raw);
  const units = kind === 'bytes' ? BYTE_UNITS : kind === 'duration' ? DURATION_UNITS : { '': 1 };
  const unit = m?.[2]?.toLowerCase() ?? '';
  if (!m || !(unit in units)) {
    const want = kind === 'bytes' ? 'a size such as 64MB' : kind === 'duration' ? 'a duration such as 30m' : 'a whole number';
    throw new LimitsUsageError(`--limit ${key}=${raw}: expected ${want} or "unlimited"`);
  }
  if (kind === 'count' && !Number.isInteger(Number(m[1]))) {
    throw new LimitsUsageError(`--limit ${key}=${raw}: expected a whole number or "unlimited"`);
  }
  const n = Math.round(Number(m[1]) * units[unit]);
  if (!Number.isFinite(n) || n <= 0) throw new LimitsUsageError(`--limit ${key}=${raw}: value must be positive`);
  return n;
}

/** Parse `name=value` pairs; refuses unknown keys and non-coverage caps by name. */
export function parseLimitOverrides(pairs: string[]): Partial<Record<LimitKey, number>> {
  const out: Partial<Record<LimitKey, number>> = {};
  for (const pair of pairs) {
    const eq = pair.indexOf('=');
    if (eq <= 0) throw new LimitsUsageError(`--limit ${pair}: expected <name>=<value>; ${VALID_KEYS_HINT}`);
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1);
    if (NOT_COVERAGE_LIMITS.has(name)) {
      throw new LimitsUsageError(`--limit ${name}: per-file safety caps and relevance filters are not coverage limits and cannot be overridden; ${VALID_KEYS_HINT}`);
    }
    if (!(name in LIMIT_KEYS)) throw new LimitsUsageError(`--limit ${name}: unknown limit; ${VALID_KEYS_HINT}`);
    out[name as LimitKey] = parseLimitValue(name as LimitKey, value);
  }
  return out;
}

export function parseProfile(raw: string): LimitsProfile {
  const p = raw.trim().toLowerCase();
  if ((LIMITS_PROFILES as readonly string[]).includes(p)) return p as LimitsProfile;
  throw new LimitsUsageError(`--limits ${raw}: unknown profile; valid profiles: ${LIMITS_PROFILES.join(', ')}`);
}

/** Parse `LEAPSCORE_LIMITS`: `<profile>[,<name>=<value>...]` or just overrides. */
export function parseLimitsEnv(raw: string | undefined): { profile?: LimitsProfile; overrides: string[] } {
  if (raw == null || raw.trim() === '') return { overrides: [] };
  const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
  let profile: LimitsProfile | undefined;
  const overrides: string[] = [];
  for (const part of parts) {
    if (part.includes('=')) overrides.push(part);
    else if (profile === undefined) profile = parseProfile(part);
    else throw new LimitsUsageError(`LEAPSCORE_LIMITS: more than one profile given (${raw})`);
  }
  return { profile, overrides };
}

export type EntryPoint = 'cli' | 'action' | 'hosted';

/** Default profile per entry point (scan-limits: entry-point defaults). */
export function defaultProfileFor(entryPoint: EntryPoint): LimitsProfile {
  return entryPoint === 'hosted' ? 'bounded' : 'relaxed';
}

/** Resolve the effective limits once, before any read.
 * Precedence: flag > `LEAPSCORE_LIMITS` > entry-point default. Overrides from the
 * environment apply first; flag overrides replace them key by key.
 * `LEAPSCORE_KILLER_MS` keeps its historical precedence over the killer. */
export function resolveScanLimits(input: {
  flag?: string;
  overrides?: string[];
  env?: Record<string, string | undefined>;
  entryPoint: EntryPoint;
}): ScanLimits {
  const env = input.env ?? {};
  const fromEnv = parseLimitsEnv(env.LEAPSCORE_LIMITS);
  const profile = input.flag != null ? parseProfile(input.flag) : (fromEnv.profile ?? defaultProfileFor(input.entryPoint));
  const overrides = { ...parseLimitOverrides(fromEnv.overrides), ...parseLimitOverrides(input.overrides ?? []) };
  const killerEnv = env.LEAPSCORE_KILLER_MS;
  if (killerEnv != null && killerEnv !== '') {
    const n = Number(killerEnv);
    if (Number.isFinite(n) && n > 0) overrides.killer = n;
  }
  return makeScanLimits(profile, overrides);
}

/** Overrides that can change a sealed result. The killer is excluded: a run it
 * stops never seals, so its value cannot change any sealed fact — keeping it out
 * of `meta` and the fingerprint means `LEAPSCORE_KILLER_MS` never moves a hash. */
function resultOverrides(limits: ScanLimits): Array<[string, number]> {
  return Object.entries(limits.overrides).filter(([k]) => k !== 'killer') as Array<[string, number]>;
}

/** True for plain `bounded` with no result-affecting overrides — the historical
 * behaviour, which is omitted from the fingerprint and from `meta`. */
export function isPlainBounded(limits: ScanLimits | undefined): boolean {
  return limits == null || (limits.profile === 'bounded' && resultOverrides(limits).length === 0);
}

/** Canonical string for the fingerprint payload: profile plus sorted overrides,
 * values normalized; never resolved numbers (so `Infinity` never serialises). */
export function canonicalLimits(limits: ScanLimits): string {
  const parts: string[] = [limits.profile];
  for (const [k, v] of resultOverrides(limits)) parts.push(`${k}=${v === Infinity ? 'unlimited' : v}`);
  return parts.join(',');
}

/** The `meta.limits` shape: profile + explicit overrides, JSON-safe. */
export type LimitsMeta = { profile: LimitsProfile; overrides: Record<string, number | 'unlimited'> };

export function limitsMeta(limits: ScanLimits): LimitsMeta {
  const overrides: Record<string, number | 'unlimited'> = {};
  for (const [k, v] of resultOverrides(limits)) overrides[k] = v === Infinity ? 'unlimited' : v;
  return { profile: limits.profile, overrides };
}

/** Human trace label for the budget phase: every override, the killer included. */
export function describeLimits(limits: ScanLimits): string {
  const o = Object.entries(limits.overrides).map(([k, v]) => `${k}=${v === Infinity ? 'unlimited' : v}`);
  return `Limits — ${limits.profile}${o.length ? ` (${o.join(', ')})` : ''}`;
}

/** What-it-takes remedy naming the profile or override that would lift `key`. */
export function liftHint(key: LimitKey): string {
  return `re-run with --limits relaxed, or raise it with --limit ${key}=<value>`;
}
