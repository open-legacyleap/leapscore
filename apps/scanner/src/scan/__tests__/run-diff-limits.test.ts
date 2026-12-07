/**
 * run-diff × scan-limits: a limits-profile difference is classified, never
 * refused; rows truncated by a limit in either run are coverage changes, and
 * rows truncated in neither compare as if the profiles matched.
 */
import { describe, it, expect } from 'vitest';
import { computeDelta, ratchetOutcome } from '../diff';
import { makeEnvelope, row } from './helpers/diff-fixtures';

const RELAXED = { profile: 'relaxed' as const, overrides: {} };
const TOOL = { tool: 't', toolVersion: '1' };

describe('4.1 limits as a comparability input', () => {
  it('bounded vs relaxed is comparable-with-coverage-change and names the limits difference', () => {
    const base = makeEnvelope({ requested: ['ARCH-01'], rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const cur = makeEnvelope({ requested: ['ARCH-01'], limits: RELAXED, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const delta = computeDelta(base, cur);
    expect(delta.verdict.status).toBe('comparable-with-coverage-change');
    const limits = delta.verdict.inputs.find((i) => i.name === 'limits')!;
    expect(limits.matched).toBe(false);
    expect(limits.detail).toBe('bounded vs relaxed');
    expect(delta.headline!.attribution_notes.join(' ')).toContain('different coverage limits');
  });

  it('a historical baseline without the field reads as bounded, not as a missing input', () => {
    const base = makeEnvelope({ requested: ['ARCH-01'], rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const cur = makeEnvelope({ requested: ['ARCH-01'], limits: { profile: 'bounded', overrides: {} }, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const delta = computeDelta(base, cur);
    expect(delta.verdict.status).toBe('comparable');
    expect(delta.verdict.inputs.find((i) => i.name === 'limits')!.matched).toBe(true);
  });

  it('identical profiles stay comparable', () => {
    const base = makeEnvelope({ requested: ['ARCH-01'], limits: RELAXED, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const cur = makeEnvelope({ requested: ['ARCH-01'], limits: RELAXED, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    expect(computeDelta(base, cur).verdict.status).toBe('comparable');
  });

  it('overrides are part of the compared limits', () => {
    const base = makeEnvelope({ requested: ['ARCH-01'], limits: { profile: 'relaxed', overrides: { 'read-budget': 1024 } }, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const cur = makeEnvelope({ requested: ['ARCH-01'], limits: RELAXED, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const delta = computeDelta(base, cur);
    expect(delta.verdict.status).toBe('comparable-with-coverage-change');
    expect(delta.verdict.inputs.find((i) => i.name === 'limits')!.detail).toBe('relaxed,read-budget=1024 vs relaxed');
  });
});

describe('4.2 truncation-dependent rows across profiles', () => {
  const weights = { ARCH: 50, SEC: 50 };

  it('a truncated lower bound that moved under a different budget is coverage-change and does not trip a ratchet', () => {
    const base = makeEnvelope({
      weights, requested: ['ARCH-01', 'SEC-12'],
      rows: [row('ARCH-01', 'measured', 2, TOOL), row('SEC-12', 'estimated', 3, { ...TOOL, category: 'SEC', truncated: true })],
    });
    const cur = makeEnvelope({
      weights, requested: ['ARCH-01', 'SEC-12'], limits: RELAXED,
      rows: [row('ARCH-01', 'measured', 2, TOOL), row('SEC-12', 'estimated', 1, { ...TOOL, category: 'SEC' })],
    });
    const delta = computeDelta(base, cur);
    const sec12 = delta.rows.find((r) => r.row === 'SEC-12')!;
    expect(sec12.kind).toBe('coverage-change');
    expect(delta.headline!.code_attributable).toBe(0);
    expect(delta.headline!.coverage_attributable).toBeLessThan(0);
    expect(ratchetOutcome(delta, 0).tripped).toBe(false);
  });

  it('an untruncated row that dropped across profiles is scored-change and trips the ratchet', () => {
    const base = makeEnvelope({ requested: ['ARCH-01'], rows: [row('ARCH-01', 'measured', 3, TOOL)] });
    const cur = makeEnvelope({ requested: ['ARCH-01'], limits: RELAXED, rows: [row('ARCH-01', 'measured', 1, TOOL)] });
    const delta = computeDelta(base, cur);
    expect(delta.rows.find((r) => r.row === 'ARCH-01')!.kind).toBe('scored-change');
    expect(delta.headline!.code_attributable).toBeLessThan(0);
    expect(ratchetOutcome(delta, 0).tripped).toBe(true);
  });

  it('with matching profiles a truncated row that moved stays scored-change', () => {
    const base = makeEnvelope({ requested: ['SEC-12'], rows: [row('SEC-12', 'estimated', 3, { ...TOOL, truncated: true })] });
    const cur = makeEnvelope({ requested: ['SEC-12'], rows: [row('SEC-12', 'estimated', 2, { ...TOOL, truncated: true })] });
    expect(computeDelta(base, cur).rows.find((r) => r.row === 'SEC-12')!.kind).toBe('scored-change');
  });

  it('a producer bump still takes precedence over the limits classification', () => {
    const base = makeEnvelope({ requested: ['SEC-12'], rows: [row('SEC-12', 'estimated', 3, { tool: 't', toolVersion: '1', truncated: true })] });
    const cur = makeEnvelope({ requested: ['SEC-12'], limits: RELAXED, rows: [row('SEC-12', 'estimated', 1, { tool: 't', toolVersion: '2' })] });
    expect(computeDelta(base, cur).rows.find((r) => r.row === 'SEC-12')!.kind).toBe('model-change');
  });
});

describe('4.3 decomposition holds for a bounded-vs-relaxed pair', () => {
  it('parts sum to the movement within rounding', () => {
    const weights = { ARCH: 40, SEC: 30, TEST: 30 };
    const base = makeEnvelope({
      weights, requested: ['ARCH-01', 'SEC-12', 'TEST-03'],
      rows: [
        row('ARCH-01', 'measured', 1, TOOL),
        row('SEC-12', 'estimated', 3, { ...TOOL, category: 'SEC', truncated: true }),
        row('TEST-03', 'unknown', undefined, { ...TOOL, category: 'TEST' }),
      ],
    });
    const cur = makeEnvelope({
      weights, requested: ['ARCH-01', 'SEC-12', 'TEST-03'], limits: RELAXED,
      rows: [
        row('ARCH-01', 'measured', 2, TOOL),
        row('SEC-12', 'estimated', 1, { ...TOOL, category: 'SEC' }),
        row('TEST-03', 'estimated', 2, { ...TOOL, category: 'TEST' }),
      ],
    });
    const h = computeDelta(base, cur).headline!;
    expect(Math.abs(h.code_attributable + h.coverage_attributable + h.model_attributable + h.unattributable - h.movement)).toBeLessThanOrEqual(0.01);
    expect(h.code_attributable).toBeGreaterThan(0);
  });
});
