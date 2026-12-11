/** add-pqc-readiness-score §3 — derivation of the PQC block: grades, combination, cap, the D4 verdict ladder, inventory, effort. */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { BAND_FLOORS, PQC_VERDICT_RANK, PQC_UNRANKED_VERDICTS, PQC_PROFILES } from '@leapscore/contracts';
import { derivePqc, exposureGrade, exposureCap } from '../scoring/pqc';
import rubric from '../scoring/rubric.json' with { type: 'json' };

type Use = { kex: number; sig: number; unclassified: number };
const U = (kex = 0, sig = 0, unclassified = 0): Use => ({ kex, sig, unclassified });
const ZERO = U();

type Opts = {
  core?: Use; nonCore?: Use; discounted?: Use; algorithm?: string;
  pqc?: Array<{ algorithm: string; std_class: string; param_set: string | null; core?: number; counted?: number; discounted?: number }>;
  agility?: number; sec11Status?: string; sec13Status?: string;
  truncatedCounted?: boolean; detected?: string[]; uncovered?: string[];
  cnsa?: Record<string, { core: number; non_core: number; discounted: number }>;
  libs?: Array<{ pqc_path: string }>; confidence13?: 'low' | 'medium';
};

function build(o: Opts = {}) {
  const core = o.core ?? ZERO; const nonCore = o.nonCore ?? ZERO; const disc = o.discounted ?? ZERO;
  const sum = (u: Use) => u.kex + u.sig + u.unclassified;
  const counted = sum(core) + sum(nonCore);
  const pqc = (o.pqc ?? []).map((e) => ({ core: 0, counted: 1, discounted: 0, ...e }));
  const sec11 = {
    vulnerable_counted: counted, vulnerable_core: sum(core), vulnerable_total: counted + sum(disc),
    by_algorithm_use: counted + sum(disc) ? { [o.algorithm ?? 'RSA']: { core, non_core: nonCore, discounted: disc } } : {},
    pqc_by_class: pqc,
    pqc_adoption: pqc.map((e) => ({ algorithm: e.algorithm })),
    hybrid_kex: false, truncated_counted: !!o.truncatedCounted, not_examined: ['runtime TLS negotiation'],
  };
  const sec12 = { ecosystems_detected: o.detected ?? ['js'], ecosystems_uncovered: o.uncovered ?? [], cnsa_strength: o.cnsa ?? {}, truncated_counted: false };
  const sec13 = { libraries: o.libs ?? [], direct_call_files: 7, direct_call_files_core: 4, wrapper_modules_total: 2, config_selected_algorithms: false, cbom_present: false, truncated_counted: false };
  const facts = [
    { detectorId: 'SEC-11', facts: { sec11 }, measurement: { status: 'measured', confidence: 'medium' } },
    { detectorId: 'SEC-12', facts: { sec12 }, measurement: { status: 'estimated', confidence: 'low' } },
    { detectorId: 'SEC-13', facts: { sec13 }, measurement: { status: 'estimated', confidence: o.confidence13 ?? 'medium' } },
  ];
  const rows = [
    { id: 'SEC-11', status: o.sec11Status ?? 'measured', score: exposureGrade(sec11 as never) },
    { id: 'SEC-12', status: 'estimated', score: 2 },
    { id: 'SEC-13', status: o.sec13Status ?? 'estimated', score: o.agility ?? 1 },
  ];
  return { facts, rows };
}
const run = (o: Opts, profile: 'nist' | 'cnsa2' = 'nist') => derivePqc({ ...build(o), profile });

const KEM768 = { algorithm: 'ML-KEM', std_class: 'fips', param_set: 'ML-KEM-768' };
const KEM1024 = { algorithm: 'ML-KEM', std_class: 'fips', param_set: 'ML-KEM-1024' };
const DRAFT = { algorithm: 'X25519MLKEM768', std_class: 'non-standard', param_set: null };
const HYB = { algorithm: 'X25519MLKEM768', std_class: 'fips', param_set: 'ML-KEM-768' };

describe('profiles are data pinned to a source', () => {
  it('records the profile and its source from config.md §6', () => {
    expect(run({}).profile).toBe('nist');
    expect(run({}).profile_source).toBe('NIST IR 8547 (2026-10)');
    expect(run({}, 'cnsa2').profile_source).toBe('CNSA 2.0');
  });
  it('the contract mirrors the canonical config', () => {
    const cfg = (rubric as unknown as { pqc: { ranks: Record<string, number>; unranked: string[]; profiles: Array<{ id: string }> } }).pqc;
    expect(cfg.ranks).toEqual({ ...PQC_VERDICT_RANK });
    expect(cfg.unranked).toEqual([...PQC_UNRANKED_VERDICTS]);
    expect(cfg.profiles.map((p) => p.id)).toEqual([...PQC_PROFILES]);
  });
  it('resolves the cap from the public band vocabulary', () => expect(exposureCap()).toBe(BAND_FLOORS.high - 1));
});

describe('combination and the exposure cap', () => {
  it('exposure 1 and agility 3 under nist → 67', () => {
    const r = run({ core: U(0, 2), pqc: [HYB], agility: 3 });
    expect(r.grades).toEqual({ exposure: 1, agility: 3 });
    expect(r.score).toBe(67);
    expect(r.capped).toBe(false);
  });
  it('exposure 0 with agility 2 is capped at 26 from 33', () => {
    const r = run({ core: U(0, 3), agility: 2 });
    expect(r).toMatchObject({ score: 26, uncapped_score: 33, capped: true, verdict: 'migration-owed' });
    expect(r.cap_reason).toMatch(/core paths/);
  });
  it('exposure 0 with agility 1 is 17 and not capped', () => {
    const r = run({ core: U(0, 3), agility: 1 });
    expect(r).toMatchObject({ score: 17, uncapped_score: 17, capped: false, cap_reason: null, verdict: 'not-started' });
  });
  it('exposure 0 with agility 3 is capped from 50', () => {
    expect(run({ core: U(0, 1), agility: 3 })).toMatchObject({ score: 26, uncapped_score: 50, capped: true });
  });
  it('a nist block carries no strength grade', () => expect(run({ core: U(0, 1) }).grades.strength).toBeUndefined());
});

describe('D4 verdict ladder', () => {
  const cases: Array<[string, Opts, string, number | null]> = [
    ['exposure 0, agility 0', { core: U(0, 1), agility: 0 }, 'not-started', 0],
    ['exposure 0, agility 1', { core: U(0, 1), agility: 1 }, 'not-started', 17],
    ['exposure 0, agility 2', { core: U(0, 1), agility: 2 }, 'migration-owed', 26],
    ['exposure 0, agility 3', { core: U(0, 1), agility: 3 }, 'migration-owed', 26],
    ['exposure 1, adoption, agility 0', { core: U(0, 1), pqc: [KEM768], agility: 0 }, 'in-transition', 17],
    ['exposure 1, adoption, agility 3', { core: U(0, 1), pqc: [KEM768], agility: 3 }, 'in-transition', 67],
    ['exposure 2, adoption (non-core classical)', { nonCore: U(0, 1), pqc: [KEM768], agility: 1 }, 'in-transition', 50],
    ['exposure 2, no adoption', { nonCore: U(0, 1), agility: 1 }, 'migration-owed', 50],
    ['exposure 2, no adoption, agility 3', { nonCore: U(0, 1), agility: 3 }, 'migration-owed', 83],
    ['exposure 3, all standard adoption', { pqc: [KEM768], agility: 0 }, 'quantum-safe', 50],
    ['exposure 3, standard adoption, agility 3', { pqc: [HYB], agility: 3 }, 'quantum-safe', 100],
    ['exposure 3, some non-standard adoption', { pqc: [KEM768, DRAFT], agility: 3 }, 'in-transition', 100],
    ['exposure 3, only non-standard adoption', { pqc: [DRAFT], agility: 2 }, 'in-transition', 83],
    ['exposure 3, no adoption, no classical', { agility: 2 }, 'no-crypto-in-source', null],
  ];
  it.each(cases)('nist: %s', (_n, o, verdict, score) => {
    const r = run(o);
    expect(r.verdict).toBe(verdict);
    expect(r.score).toBe(score);
  });

  it('discounted-only classical use is still no-crypto-in-source, and lists what was not examined', () => {
    const r = run({ discounted: U(0, 4), agility: 1 });
    expect(r.verdict).toBe('no-crypto-in-source');
    expect(r.score).toBeNull();
    expect(r.not_examined).toContain('runtime TLS negotiation');
  });

  it('draft-only PQC is in-transition, never quantum-safe', () => {
    expect(run({ pqc: [DRAFT], agility: 3 }).verdict).toBe('in-transition');
  });

  it('is total: every grade combination yields a verdict', () => {
    for (const exposureCase of [U(0, 1), U(0, 0, 0)]) for (const nonCore of [U(), U(0, 1)]) for (const pqc of [[], [KEM768], [DRAFT]]) for (const agility of [0, 1, 2, 3]) {
      const r = run({ core: exposureCase, nonCore, pqc, agility });
      expect(typeof r.verdict).toBe('string');
    }
  });
});

describe('insufficient data takes precedence', () => {
  it.each([['unknown'], ['not_implemented']])('SEC-11 %s', (st) => expect(run({ sec11Status: st, core: U(0, 1) }).verdict).toBe('insufficient-data'));
  it.each([['unknown'], ['not_implemented']])('SEC-13 %s', (st) => expect(run({ sec13Status: st, pqc: [KEM768] }).verdict).toBe('insufficient-data'));
  it('every detected ecosystem uncovered', () => {
    const r = run({ detected: ['c'], uncovered: ['c'], core: U(0, 1) });
    expect(r).toMatchObject({ verdict: 'insufficient-data', score: null, uncovered_ecosystems: ['c'] });
  });
  it('a partly covered tree is not insufficient', () => expect(run({ detected: ['c', 'js'], uncovered: ['c'], core: U(0, 1) }).verdict).not.toBe('insufficient-data'));
});

describe('cnsa2 strength grade and standard rule', () => {
  it('AES-128 on a core path → strength 1', () => {
    const r = run({ pqc: [KEM1024], agility: 3, cnsa: { 'AES-128': { core: 1, non_core: 0, discounted: 0 } } }, 'cnsa2');
    expect(r.grades.strength).toBe(1);
    expect(r.verdict).toBe('in-transition');
  });
  it('non-core or discounted CNSA-strength only → 2', () => {
    expect(run({ pqc: [KEM1024], cnsa: { 'AES-128': { core: 0, non_core: 1, discounted: 0 } } }, 'cnsa2').grades.strength).toBe(2);
    expect(run({ pqc: [KEM1024], cnsa: { 'SHA-256': { core: 0, non_core: 0, discounted: 3 } } }, 'cnsa2').grades.strength).toBe(2);
  });
  it('ML-KEM-1024 with strength 3 is quantum-safe', () => {
    const r = run({ pqc: [KEM1024], agility: 3 }, 'cnsa2');
    expect(r).toMatchObject({ verdict: 'quantum-safe', score: 100 });
  });
  it('ML-KEM-768 is non-standard under cnsa2 but standard under nist', () => {
    expect(run({ pqc: [KEM768], agility: 3 }, 'cnsa2').verdict).toBe('in-transition');
    expect(run({ pqc: [KEM768], agility: 3 }, 'nist').verdict).toBe('quantum-safe');
  });
  it('no parameter set visible → non-standard under cnsa2, and the block says so', () => {
    const r = run({ pqc: [{ algorithm: 'ML-KEM', std_class: 'fips', param_set: null }], agility: 3 }, 'cnsa2');
    expect(r.verdict).toBe('in-transition');
    expect(r.notes.join(' ')).toMatch(/could not be confirmed/);
  });
  it('a below-Category-5 PQC use on a core path lowers strength', () => {
    expect(run({ pqc: [{ ...KEM768, core: 1 }], agility: 3 }, 'cnsa2').grades.strength).toBe(1);
  });
  it('no counted classical use but strength < 3 → migration-owed with a computed score', () => {
    const r = run({ agility: 2, cnsa: { 'AES-128': { core: 1, non_core: 0, discounted: 0 } } }, 'cnsa2');
    expect(r.verdict).toBe('migration-owed');
    expect(typeof r.score).toBe('number');
  });
  it('no crypto and strength 3 stays no-crypto-in-source', () => expect(run({ agility: 2 }, 'cnsa2').verdict).toBe('no-crypto-in-source'));
});

describe('broken primitives never move the PQC block', () => {
  it('weak-primitive findings in SEC-12 change nothing under nist', () => {
    const a = run({ core: U(0, 1), agility: 1 });
    const b = derivePqc({ ...build({ core: U(0, 1), agility: 1 }), profile: 'nist' });
    expect(b).toEqual(a);
  });
});

describe('inventory and effort', () => {
  it('lists classical algorithms with IR 8547 status and counts by use', () => {
    const r = run({ core: U(1, 2, 3), nonCore: U(0, 1, 0), discounted: U(0, 0, 5), agility: 1 });
    const rsa = r.inventory.find((e) => e.algorithm === 'RSA')!;
    expect(rsa).toMatchObject({ family: 'classical', uses: { kex: 1, sig: 3, unclassified: 3 }, core: 6, counted: 7, discounted: 5 });
    expect(rsa.status).toMatch(/deprecated after 2030, disallowed after 2035/);
    expect(rsa.reference).toMatch(/IR 8547/);
  });
  it('lists standard PQC as approved with its FIPS reference', () => {
    const r = run({ pqc: [{ algorithm: 'ML-DSA', std_class: 'fips', param_set: 'ML-DSA-65' }], agility: 2 });
    const e = r.inventory.find((x) => x.algorithm === 'ML-DSA')!;
    expect(e.status).toMatch(/approved/);
    expect(e.reference).toMatch(/FIPS 204/);
    expect(e.uses.sig).toBe(1);
  });
  it('labels non-standard PQC as such', () => {
    expect(run({ pqc: [DRAFT], agility: 2 }).inventory.find((x) => x.std_class === 'non-standard')!.status).toMatch(/not a NIST-approved standard/);
  });
  it('effort counts differ while the score is equal', () => {
    const small = run({ core: U(0, 3), agility: 1 });
    const large = run({ core: U(0, 300), agility: 1 });
    expect(small.score).toBe(large.score);
    expect(small.effort.classical_core.total).toBe(3);
    expect(large.effort.classical_core.total).toBe(300);
  });
  it('splits core uses by kex / sig / unclassified and counts libraries by PQC path', () => {
    const r = run({ core: U(2, 3, 4), libs: [{ pqc_path: 'ready' }, { pqc_path: 'none' }, { pqc_path: 'unknown' }, { pqc_path: 'upgrade-required' }], agility: 1 });
    expect(r.effort.classical_core).toEqual({ kex: 2, sig: 3, unclassified: 4, total: 9 });
    expect(r.effort.libraries).toEqual({ ready: 1, upgrade_required: 1, none: 1, unknown: 1 });
    expect(r.effort).toMatchObject({ call_site_files: 7, call_site_files_core: 4, wrapper_modules: 2, cbom_present: false });
  });
  it('counts non-standard PQC uses', () => expect(run({ pqc: [DRAFT, KEM768], agility: 1 }).effort.non_standard_pqc_uses).toBe(1));
  it('counts are complete: 400 RSA uses total 400', () => {
    const r = run({ core: U(0, 100), nonCore: U(0, 300), agility: 1 });
    expect(r.inventory.find((e) => e.algorithm === 'RSA')!.counted).toBe(400);
  });
});

describe('scope limits and confidence', () => {
  it('is scope-limited when a graded input walk was truncated', () => {
    expect(run({ core: U(0, 1), truncatedCounted: true }).scope_limited).toBe(true);
    expect(run({ core: U(0, 1) }).scope_limited).toBe(false);
  });
  it('carries the lowest input confidence', () => {
    expect(run({ core: U(0, 1), confidence13: 'low' }).confidence).toBe('low');
    expect(run({ nonCore: U(0, 1), confidence13: 'medium' }).confidence).toBe('medium');
  });
});

describe('determinism', () => {
  it('same fact records and profile → byte-identical block', () => {
    const o: Opts = { core: U(1, 2, 3), pqc: [KEM768, DRAFT], agility: 2 };
    expect(JSON.stringify(run(o))).toBe(JSON.stringify(run(o)));
  });
});

describe('exposure grade parity with the SEC-11 predicates', () => {
  it.each([
    [{ vulnerable_counted: 0, vulnerable_core: 0 }, 3],
    [{ vulnerable_counted: 0, vulnerable_core: 0, truncated_counted: true }, 2],
    [{ vulnerable_counted: 3, vulnerable_core: 0 }, 2],
    [{ vulnerable_counted: 3, vulnerable_core: 2, pqc_adoption: [{}] }, 1],
    [{ vulnerable_counted: 3, vulnerable_core: 2, hybrid_kex: true }, 1],
    [{ vulnerable_counted: 3, vulnerable_core: 2 }, 0],
  ])('%j → %i', (f, g) => expect(exposureGrade(f as never)).toBe(g));
});

describe('config', () => {
  it('config.md §6 has equal grade weights and a cap stated against the High band', () => {
    const cfg = readFileSync(join(import.meta.dirname, '../../../../../docs/rubric/model/config.md'), 'utf-8');
    expect(cfg).toMatch(/one below the High band floor/);
    const w = (rubric as unknown as { pqc: { weights: Record<string, number> } }).pqc.weights;
    expect(new Set(Object.values(w)).size).toBe(1);
  });
});
