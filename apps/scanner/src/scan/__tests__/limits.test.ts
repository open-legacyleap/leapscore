import { describe, it, expect } from 'vitest';
import {
  BOUNDED,
  BOUNDED_VALUES,
  RELAXED,
  LimitsUsageError,
  canonicalLimits,
  isPlainBounded,
  limitsMeta,
  parseLimitOverrides,
  parseLimitsEnv,
  resolveScanLimits,
} from '../limits';
import { DETECTOR_TREE_BYTE_BUDGET, IDENTITY_READ_ALLOCATION, KILLER_TIMEOUT_MS } from '../budget';

describe('scan limits: profiles', () => {
  it('bounded reproduces the historical constants exactly', () => {
    expect(BOUNDED_VALUES).toEqual({
      readBudget: 4 * 1024 * 1024,
      identityBudget: 2 * 1024 * 1024,
      cloneBudget: 4 * 1024 * 1024,
      sampleFiles: 500,
      treeDepth: 12,
      secretsFiles: 600,
      secretsCommits: 200,
      sourceFiles: 400,
      testFiles: 80,
      churnCommits: 4000,
      killerMs: 240_000,
    });
    expect(BOUNDED.readBudget).toBe(DETECTOR_TREE_BYTE_BUDGET);
    expect(BOUNDED.identityBudget).toBe(IDENTITY_READ_ALLOCATION);
    expect(BOUNDED.killerMs).toBe(KILLER_TIMEOUT_MS);
  });

  it('relaxed lifts every aggregate coverage limit and keeps a long killer', () => {
    for (const k of ['readBudget', 'identityBudget', 'cloneBudget', 'sampleFiles', 'treeDepth', 'secretsFiles', 'secretsCommits', 'sourceFiles', 'testFiles', 'churnCommits'] as const) {
      expect(RELAXED[k]).toBe(Infinity);
    }
    expect(RELAXED.killerMs).toBeGreaterThanOrEqual(30 * 60_000);
  });
});

describe('scan limits: precedence', () => {
  it('entry-point defaults: cli/action relaxed, hosted bounded', () => {
    expect(resolveScanLimits({ entryPoint: 'cli' }).profile).toBe('relaxed');
    expect(resolveScanLimits({ entryPoint: 'action' }).profile).toBe('relaxed');
    expect(resolveScanLimits({ entryPoint: 'hosted' }).profile).toBe('bounded');
  });

  it('env overrides the default, flag overrides env', () => {
    expect(resolveScanLimits({ entryPoint: 'cli', env: { LEAPSCORE_LIMITS: 'bounded' } }).profile).toBe('bounded');
    expect(resolveScanLimits({ entryPoint: 'hosted', env: { LEAPSCORE_LIMITS: 'relaxed' } }).profile).toBe('relaxed');
    expect(resolveScanLimits({ entryPoint: 'cli', flag: 'bounded', env: { LEAPSCORE_LIMITS: 'relaxed' } }).profile).toBe('bounded');
  });

  it('env overrides apply, flag overrides replace them key by key', () => {
    const l = resolveScanLimits({
      entryPoint: 'cli',
      env: { LEAPSCORE_LIMITS: 'bounded,read-budget=8MB,test-files=100' },
      overrides: ['read-budget=64MB'],
    });
    expect(l.profile).toBe('bounded');
    expect(l.readBudget).toBe(64 * 1024 * 1024);
    expect(l.testFiles).toBe(100);
    expect(l.sourceFiles).toBe(400);
  });

  it('an override changes only the limit it names', () => {
    const l = resolveScanLimits({ entryPoint: 'cli', flag: 'relaxed', overrides: ['read-budget=64MB'] });
    expect(l.readBudget).toBe(64 * 1024 * 1024);
    expect(l.identityBudget).toBe(Infinity);
    expect(l.secretsFiles).toBe(Infinity);
  });

  it('LEAPSCORE_KILLER_MS keeps precedence over the killer', () => {
    expect(resolveScanLimits({ entryPoint: 'cli', env: { LEAPSCORE_KILLER_MS: '5000' } }).killerMs).toBe(5000);
    expect(resolveScanLimits({ entryPoint: 'cli', overrides: ['killer=10m'], env: { LEAPSCORE_KILLER_MS: '5000' } }).killerMs).toBe(5000);
    expect(resolveScanLimits({ entryPoint: 'cli', overrides: ['killer=10m'] }).killerMs).toBe(600_000);
  });
});

describe('scan limits: parsing', () => {
  it('normalizes sizes, counts, durations and unlimited', () => {
    expect(parseLimitOverrides(['read-budget=512KB', 'tree-depth=20', 'killer=90s', 'source-files=unlimited'])).toEqual({
      'read-budget': 512 * 1024,
      'tree-depth': 20,
      killer: 90_000,
      'source-files': Infinity,
    });
    expect(parseLimitOverrides(['clone-budget=1048576'])['clone-budget']).toBe(1024 * 1024);
  });

  it('refuses an unknown profile', () => {
    expect(() => resolveScanLimits({ entryPoint: 'cli', flag: 'generous' })).toThrow(LimitsUsageError);
    expect(() => resolveScanLimits({ entryPoint: 'cli', flag: 'generous' })).toThrow(/relaxed, bounded/);
    expect(() => parseLimitsEnv('generous')).toThrow(LimitsUsageError);
  });

  it('refuses an unknown key and a safety cap by name', () => {
    expect(() => parseLimitOverrides(['bogus=1'])).toThrow(/unknown limit/);
    expect(() => parseLimitOverrides(['max-file-bytes=10MB'])).toThrow(/not coverage limits/);
    expect(() => parseLimitOverrides(['read-budget'])).toThrow(/<name>=<value>/);
  });

  it('refuses malformed values', () => {
    expect(() => parseLimitOverrides(['read-budget=lots'])).toThrow(LimitsUsageError);
    expect(() => parseLimitOverrides(['test-files=1.5'])).toThrow(/whole number/);
    expect(() => parseLimitOverrides(['test-files=0'])).toThrow(/positive/);
    expect(() => parseLimitOverrides(['killer=unlimited'])).toThrow(/cannot be unlimited/);
  });
});

describe('scan limits: disclosure', () => {
  it('plain bounded is the historical default', () => {
    expect(isPlainBounded(undefined)).toBe(true);
    expect(isPlainBounded(BOUNDED)).toBe(true);
    expect(isPlainBounded(RELAXED)).toBe(false);
    expect(isPlainBounded(resolveScanLimits({ entryPoint: 'hosted', overrides: ['test-files=100'] }))).toBe(false);
  });

  it('canonical string and meta are JSON-safe and key-sorted', () => {
    const l = resolveScanLimits({ entryPoint: 'cli', flag: 'bounded', overrides: ['tree-depth=unlimited', 'read-budget=8MB'] });
    expect(canonicalLimits(l)).toBe(`bounded,read-budget=${8 * 1024 * 1024},tree-depth=unlimited`);
    expect(JSON.parse(JSON.stringify(limitsMeta(l)))).toEqual({ profile: 'bounded', overrides: { 'read-budget': 8 * 1024 * 1024, 'tree-depth': 'unlimited' } });
    expect(canonicalLimits(RELAXED)).toBe('relaxed');
  });
});

describe('scan limits: remedies', () => {
  it('the shared read-budget note names the lifting flags', async () => {
    const { readBudgetNote } = await import('../detectors/common');
    const note = readBudgetNote(3, 9, 'test files');
    expect(note).toContain('3 of 9 test files');
    expect(note).toContain('--limits relaxed');
    expect(note).toContain('--limit read-budget=<value>');
  });
});

describe('scan limits: the killer is not a result input', () => {
  it('a killer override neither leaves plain bounded nor enters meta or the canonical string', () => {
    const l = resolveScanLimits({ entryPoint: 'hosted', env: { LEAPSCORE_KILLER_MS: '5000' } });
    expect(l.killerMs).toBe(5000);
    expect(isPlainBounded(l)).toBe(true);
    expect(canonicalLimits(l)).toBe('bounded');
    expect(limitsMeta(l)).toEqual({ profile: 'bounded', overrides: {} });
  });
});
