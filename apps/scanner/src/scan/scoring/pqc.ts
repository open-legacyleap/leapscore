/** apps/scanner/src/scan/scoring/pqc.ts — PQC readiness derivation (add-pqc-readiness-score).
 *
 * A derived-and-excluded block (like `identity` / `next_band_path`): computed once at seal time from the
 * fingerprinted SEC-11/12/13 fact records, the sealed row grades and the selected profile. It never feeds the
 * headline, a gate, a row or the fingerprint. Weights, ranks, status strings and profile sources are read from
 * the compiled `model/config.md` §6 (rubric.json `pqc`); the only constant owned here is the cap, which is
 * resolved from the public band vocabulary (`BAND_FLOORS.high − 1`).
 */
import {
  BAND_FLOORS,
  DEFAULT_PQC_PROFILE,
  PQC_PROFILES,
  PQC_VERDICT_RANK,
  isPqcRankedVerdict,
  pqcProfileLabel,
  pqcSummaryLine,
  type PqcRankedVerdict,
  type PqcEffort,
  type PqcInventoryEntry,
  type PqcProfile,
  type PqcReadiness,
  type PqcUseCounts,
  type PqcVerdict,
  type RowScore,
} from '@leapscore/contracts';
import rubricData from './rubric.json' with { type: 'json' };
import { isCategory5 } from '../crypto/rules';

type PqcConfig = {
  profiles: Array<{ id: string; source: string; grades: string[]; standard_rule: string }>;
  weights: Record<string, number>;
  status: Record<string, Record<string, { status: string; reference: string }>>;
};
const CONFIG = (rubricData as unknown as { pqc: PqcConfig }).pqc;

type Facts = Record<string, unknown>;
type FactLike = { detectorId?: string; facts?: unknown; measurement?: { confidence?: string; status?: string } };
type RowLike = { id: string; status: string; score?: number };

export type PqcInput = {
  facts: FactLike[];
  rows: RowLike[];
  profile?: PqcProfile;
};

type PathCounts = { core: PqcUseCounts; non_core: PqcUseCounts; discounted: PqcUseCounts };
type PqcClass = { algorithm: string; std_class: string; param_set: string | null; core?: number; counted: number; discounted: number };

const ZERO = (): PqcUseCounts => ({ kex: 0, sig: 0, unclassified: 0 });
const sumUse = (u: PqcUseCounts) => u.kex + u.sig + u.unclassified;
const add = (a: PqcUseCounts, b: PqcUseCounts): PqcUseCounts => ({ kex: a.kex + b.kex, sig: a.sig + b.sig, unclassified: a.unclassified + b.unclassified });

export function isPqcProfile(v: string): v is PqcProfile {
  return (PQC_PROFILES as readonly string[]).includes(v);
}

/** The cap on the score when the exposure grade is 0: one below the High band floor of the public vocabulary. */
export function exposureCap(): number {
  return BAND_FLOORS.high - 1;
}

function inner(rec: FactLike | undefined, key: string): Facts | undefined {
  const f = rec?.facts as Record<string, Facts> | undefined;
  return f && typeof f === 'object' ? f[key] : undefined;
}

/** SEC-11 §8 score predicates, re-applied to the SEC-11 facts. Non-standard PQC still counts as adoption: it gives
 * real post-quantum protection, and its status is handled by the verdict. Equals the sealed SEC-11 grade today. */
export function exposureGrade(f: Facts): RowScore {
  const counted = Number(f.vulnerable_counted ?? 0);
  const core = Number(f.vulnerable_core ?? 0);
  const adoption = ((f.pqc_adoption as unknown[]) ?? []).length > 0;
  const hybrid = (f.hybrid_kex as boolean) ?? false;
  if (counted === 0) return (f.truncated_counted as boolean) ? 2 : 3;
  if (core === 0) return 2;
  return adoption || hybrid ? 1 : 0;
}

const HYBRID = /^(?:X25519|SecP\d+r1)MLKEM/i;

/** Which status row a PQC inventory entry reads. */
function pqcStatusKey(e: { algorithm: string; std_class: string }): string {
  if (e.std_class !== 'fips') return 'non-standard';
  if (HYBRID.test(e.algorithm)) return 'hybrid';
  return e.algorithm;
}

function classicalKey(algorithm: string): string {
  return /^ECDSA-/.test(algorithm) ? 'ECDSA' : /^RSA-\d+$/.test(algorithm) ? 'RSA' : algorithm;
}

function pqcUse(algorithm: string): 'kex' | 'sig' {
  return /ML-KEM|MLKEM|X-Wing|sntrup|kyber/i.test(algorithm) ? 'kex' : 'sig';
}

function statusFor(profile: PqcProfile, key: string): { status: string; reference: string } {
  const row = CONFIG.status[profile]?.[key];
  if (row) return row;
  const src = CONFIG.profiles.find((p) => p.id === profile)?.source ?? profile;
  return { status: 'no status recorded for this algorithm under the profile', reference: src };
}

/** Whether a PQC use is standard under the profile: the rule pack's class, plus under `cnsa2` a visible Category 5 parameter set. */
function standardUnder(profile: PqcProfile, e: PqcClass): boolean {
  if (e.std_class !== 'fips') return false;
  if (profile === 'cnsa2') return isCategory5(e.param_set);
  return true;
}

function roundHalfUp(x: number): number {
  return Math.floor(x + 0.5 + 1e-9);
}

const ZERO_EFFORT: PqcEffort = {
  classical_core: { kex: 0, sig: 0, unclassified: 0, total: 0 },
  classical_counted: 0,
  call_site_files: 0,
  call_site_files_core: 0,
  libraries: { ready: 0, upgrade_required: 0, none: 0, unknown: 0 },
  non_standard_pqc_uses: 0,
  wrapper_modules: 0,
  config_selected_algorithms: false,
  cbom_present: false,
};

/** Derive the sealed PQC block. Pure: same fact records, rows and profile → byte-identical block. */
export function derivePqc(input: PqcInput): PqcReadiness {
  const profile = input.profile ?? DEFAULT_PQC_PROFILE;
  const profileDef = CONFIG.profiles.find((p) => p.id === profile)!;
  const rec = (id: string) => input.facts.find((f) => f.detectorId === id);
  const row = (id: string) => input.rows.find((r) => r.id === id);
  const s11 = inner(rec('SEC-11'), 'sec11') ?? {};
  const s12 = inner(rec('SEC-12'), 'sec12') ?? {};
  const s13 = inner(rec('SEC-13'), 'sec13') ?? {};
  const graded = (id: string) => ['measured', 'estimated'].includes(row(id)?.status ?? '') && inner(rec(id), id.replace('-', '').toLowerCase()) != null;
  const useStrength = profileDef.grades.includes('strength');

  // ── inventory and effort (complete aggregates, never the capped listings) ──
  const byUse = (s11.by_algorithm_use as Record<string, PathCounts> | undefined) ?? {};
  const pqcClasses = ((s11.pqc_by_class as PqcClass[] | undefined) ?? []);
  const cnsa = (s12.cnsa_strength as Record<string, { core: number; non_core: number; discounted: number }> | undefined) ?? {};
  const notes: string[] = [];

  const inventory: PqcInventoryEntry[] = [];
  let classicalCore = ZERO();
  let classicalCounted = 0;
  for (const [algorithm, pc] of Object.entries(byUse)) {
    const counted = add(pc.core, pc.non_core);
    classicalCore = add(classicalCore, pc.core);
    classicalCounted += sumUse(counted);
    const st = statusFor(profile, classicalKey(algorithm));
    inventory.push({ algorithm, family: 'classical', std_class: null, param_set: null, standard: null, uses: counted, core: sumUse(pc.core), counted: sumUse(counted), discounted: sumUse(pc.discounted), status: st.status, reference: st.reference });
  }
  inventory.sort((a, b) => b.counted - a.counted || b.discounted - a.discounted || a.algorithm.localeCompare(b.algorithm));

  let nonStandardPqc = 0;
  let pqcBelowCat5Core = 0;
  let pqcBelowCat5 = 0;
  const pqcEntries: PqcInventoryEntry[] = [];
  for (const e of pqcClasses) {
    const standard = standardUnder(profile, e);
    const st = statusFor(profile, pqcStatusKey(e));
    const uses = ZERO();
    uses[pqcUse(e.algorithm)] = e.counted;
    if (e.std_class !== 'fips') nonStandardPqc += e.counted + e.discounted;
    if (useStrength && e.std_class === 'fips' && !standard) {
      pqcBelowCat5 += e.counted;
      pqcBelowCat5Core += e.core ?? 0;
      notes.push(e.param_set ? `${e.algorithm} ${e.param_set} is below Category 5, which CNSA 2.0 requires` : `${e.algorithm}: no parameter set is visible in source, so Category 5 could not be confirmed`);
    }
    pqcEntries.push({ algorithm: e.algorithm, family: 'pqc', std_class: e.std_class as 'fips' | 'non-standard', param_set: e.param_set, standard, uses, core: e.core ?? 0, counted: e.counted, discounted: e.discounted, status: st.status, reference: st.reference });
  }
  pqcEntries.sort((a, b) => b.counted - a.counted || a.algorithm.localeCompare(b.algorithm) || String(a.param_set).localeCompare(String(b.param_set)));
  inventory.push(...pqcEntries);

  let strengthCore = 0;
  let strengthCounted = 0;
  if (useStrength) {
    for (const [algorithm, c] of Object.entries(cnsa)) {
      const st = statusFor(profile, algorithm);
      strengthCore += c.core;
      strengthCounted += c.core + c.non_core;
      inventory.push({ algorithm, family: 'symmetric', std_class: null, param_set: null, standard: null, uses: { kex: 0, sig: 0, unclassified: c.core + c.non_core }, core: c.core, counted: c.core + c.non_core, discounted: c.discounted, status: st.status, reference: st.reference });
    }
  }
  const strengthDiscounted = useStrength ? Object.values(cnsa).reduce((n, c) => n + c.discounted, 0) : 0;

  const libs = (s13.libraries as Array<{ pqc_path?: string }> | undefined) ?? [];
  const libTally = { ready: 0, upgrade_required: 0, none: 0, unknown: 0 };
  for (const l of libs) {
    if (l.pqc_path === 'ready') libTally.ready++;
    else if (l.pqc_path === 'upgrade-required') libTally.upgrade_required++;
    else if (l.pqc_path === 'none') libTally.none++;
    else libTally.unknown++;
  }
  const effort: PqcEffort = rec('SEC-11') || rec('SEC-13')
    ? {
        classical_core: { ...classicalCore, total: sumUse(classicalCore) },
        classical_counted: classicalCounted,
        call_site_files: Number(s13.direct_call_files ?? 0),
        call_site_files_core: Number(s13.direct_call_files_core ?? 0),
        libraries: libTally,
        non_standard_pqc_uses: nonStandardPqc,
        wrapper_modules: Number(s13.wrapper_modules_total ?? ((s13.wrapper_modules as unknown[] | undefined) ?? []).length),
        config_selected_algorithms: (s13.config_selected_algorithms as boolean) ?? false,
        cbom_present: (s13.cbom_present as boolean) ?? false,
      }
    : { ...ZERO_EFFORT };

  const detected = ((s12.ecosystems_detected as string[] | undefined) ?? []);
  const uncovered = ((s12.ecosystems_uncovered as string[] | undefined) ?? []);
  const notExamined = ((s11.not_examined as string[] | undefined) ?? []).slice();
  const scopeLimited = [s11, s13, ...(useStrength ? [s12] : [])].some((f) => f.truncated_counted === true);
  const measConf = (id: string) => rec(id)?.measurement?.confidence ?? 'low';
  const confidence: 'low' | 'medium' = [measConf('SEC-11'), measConf('SEC-13'), ...(useStrength ? [measConf('SEC-12')] : [])].includes('low') ? 'low' : 'medium';

  const base = {
    profile,
    profile_source: profileDef.source,
    confidence,
    scope_limited: scopeLimited,
    inventory,
    effort,
    not_examined: notExamined,
    uncovered_ecosystems: uncovered,
    notes: [...new Set(notes)],
  };
  const unscored = (verdict: PqcVerdict, grades: PqcReadiness['grades'] = {}): PqcReadiness => ({ ...base, score: null, uncapped_score: null, capped: false, cap_reason: null, verdict, grades });

  // D4.1 — insufficient data takes precedence over every other verdict.
  const coverageGap = detected.length > 0 && detected.every((e) => uncovered.includes(e));
  if (!graded('SEC-11') || !graded('SEC-13') || coverageGap) {
    const grades: PqcReadiness['grades'] = {};
    if (graded('SEC-11')) grades.exposure = exposureGrade(s11);
    if (graded('SEC-13')) grades.agility = row('SEC-13')!.score as RowScore;
    return unscored('insufficient-data', grades);
  }

  const exposure = exposureGrade(s11);
  const agility = row('SEC-13')!.score as RowScore;
  const grades: PqcReadiness['grades'] = { exposure, agility };
  let strength: RowScore | undefined;
  if (useStrength) {
    const core = strengthCore + pqcBelowCat5Core;
    const counted = strengthCounted + pqcBelowCat5;
    const any = counted + strengthDiscounted;
    strength = core > 0 ? 1 : any > 0 ? 2 : 3;
    grades.strength = strength;
  }

  const adoption = ((s11.pqc_adoption as unknown[]) ?? []).length > 0;
  const noClassical = Number(s11.vulnerable_counted ?? 0) === 0;
  const allStandard = pqcClasses.every((e) => standardUnder(profile, e));

  // Score: weighted mean of the profile's grades, scaled to 0–100, with the exposure cap.
  const gradeOf = (g: string): number => (g === 'exposure' ? exposure : g === 'agility' ? agility : strength ?? 3);
  const totalWeight = profileDef.grades.reduce((n, g) => n + (CONFIG.weights[g] ?? 0), 0);
  const weighted = profileDef.grades.reduce((n, g) => n + (CONFIG.weights[g] ?? 0) * gradeOf(g), 0);
  const uncapped = roundHalfUp((100 * weighted) / (3 * totalWeight));
  const cap = exposureCap();
  const capped = exposure === 0 && uncapped > cap;
  const score = capped ? cap : uncapped;
  const scored = (verdict: PqcVerdict): PqcReadiness => ({
    ...base, score, uncapped_score: uncapped, capped, grades, verdict,
    cap_reason: capped ? 'classical-only asymmetric cryptography on core paths with no post-quantum use anywhere; agility cannot lift the score above the High band floor' : null,
  });

  // D4.2 — nothing PQC-relevant in source.
  if (!adoption && noClassical) {
    if (useStrength && strength !== undefined && strength < 3) return scored('migration-owed');
    return unscored('no-crypto-in-source', grades);
  }
  // D4.3 — PQC adoption present.
  if (adoption) {
    const safe = exposure === 3 && allStandard && (!useStrength || strength === 3);
    return scored(safe ? 'quantum-safe' : 'in-transition');
  }
  // D4.4 — no adoption, classical-only use counted.
  return scored(exposure === 0 && agility <= 1 ? 'not-started' : 'migration-owed');
}

export { pqcProfileLabel, pqcSummaryLine };

export type PqcGateOutcome = { tripped: boolean; state: string; warning?: string; message?: string };

/** The opt-in verdict gate (pqc-readiness): trips when the sealed verdict ranks below the minimum. An unranked verdict
 * passes with a warning, and trips under strict mode. Evaluated after seal; never alters the block or the headline. */
export function evaluatePqcGate(pqc: Pick<PqcReadiness, 'verdict'>, opts: { minVerdict?: PqcRankedVerdict; strict?: boolean }): PqcGateOutcome {
  if (!opts.minVerdict) return { tripped: false, state: '' };
  const min = opts.minVerdict;
  if (isPqcRankedVerdict(pqc.verdict)) {
    const tripped = PQC_VERDICT_RANK[pqc.verdict] < PQC_VERDICT_RANK[min];
    return {
      tripped,
      state: ` gate:${tripped ? 'trip' : 'pass'}(pqc-min-verdict ${min})`,
      ...(tripped ? { message: `pqc gate trip: verdict ${pqc.verdict} ranks below --pqc-min-verdict ${min}` } : {}),
    };
  }
  if (opts.strict) {
    return {
      tripped: true,
      state: ` gate:trip(pqc-min-verdict ${min}, ${pqc.verdict} unranked, --pqc-strict)`,
      message: `pqc gate trip: verdict ${pqc.verdict} is unranked and --pqc-strict is set (--pqc-min-verdict ${min})`,
    };
  }
  return {
    tripped: false,
    state: ` gate:pass(pqc-min-verdict ${min}, ${pqc.verdict} unranked)`,
    warning: `pqc gate: verdict ${pqc.verdict} is unranked, so --pqc-min-verdict ${min} cannot be compared and the gate passes; add --pqc-strict to fail on an unranked verdict`,
  };
}
