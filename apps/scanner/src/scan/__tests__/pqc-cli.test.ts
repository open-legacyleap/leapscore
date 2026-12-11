/** add-pqc-readiness-score §4 — CLI flags, stdout line and the opt-in verdict gate. */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main, parseArgs, parsePqcProfile, parsePqcMinVerdict, USAGE } from '../../../bin/scan';

vi.mock('../orchestrator', async (orig) => {
  const real = await orig<typeof import('../orchestrator')>();
  return {
    ...real,
    runUnifiedScan: vi.fn(async function* () {
      yield { type: 'refused', reason: 'not_found', detail: 'mock: no network in tests' };
    }),
  };
});

const RSA = "import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', { modulusLength: 3072 });\n";

function project(files: Record<string, string>): { dir: string; out: string } {
  const root = mkdtempSync(join(tmpdir(), 'leapscore-pqccli-'));
  const dir = join(root, 'app');
  for (const [rel, c] of Object.entries(files)) { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), c); }
  return { dir, out: join(root, 'out') };
}

async function run(argv: string[]) {
  const out: string[] = []; const err: string[] = [];
  const code = await main(argv, { env: {}, stdout: (s) => out.push(s), stderr: (s) => err.push(s) });
  return { code, out, err, text: out.join('\n'), errText: err.join('\n') };
}

describe('4.1 flag parsing and refusals', () => {
  it('parses the three flags in both forms', () => {
    expect(parseArgs(['--pqc-profile', 'cnsa2', '--pqc-min-verdict', 'in-transition', '--pqc-strict'])).toMatchObject({ pqcProfile: 'cnsa2', pqcMinVerdict: 'in-transition', pqcStrict: true });
    expect(parseArgs(['--pqc-profile=nist', '--pqc-min-verdict=not-started'])).toMatchObject({ pqcProfile: 'nist', pqcMinVerdict: 'not-started' });
  });
  it('defaults to nist and validates', () => {
    expect(parsePqcProfile(undefined)).toBe('nist');
    expect(() => parsePqcProfile('fips')).toThrow(/nist\|cnsa2/);
    expect(parsePqcMinVerdict(undefined)).toBeUndefined();
    expect(() => parsePqcMinVerdict('no-crypto-in-source')).toThrow(/quantum-safe\|in-transition\|migration-owed\|not-started/);
  });
  it('documents the flags', () => {
    for (const f of ['--pqc-profile', '--pqc-min-verdict', '--pqc-strict']) expect(USAGE).toContain(f);
  });

  it('an unknown profile exits 2 naming the accepted profiles and writes no report', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    const r = await run([p.dir, '--out', p.out, '--pqc-profile', 'fips']);
    expect(r.code).toBe(2);
    expect(r.errText).toMatch(/nist\|cnsa2/);
    expect(existsSync(join(p.out, 'report.json'))).toBe(false);
  });
  it('--pqc-strict without --pqc-min-verdict exits 2 naming the missing flag, and writes no report', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    const r = await run([p.dir, '--out', p.out, '--pqc-strict']);
    expect(r.code).toBe(2);
    expect(r.errText).toMatch(/--pqc-min-verdict/);
    expect(existsSync(join(p.out, 'report.json'))).toBe(false);
  });
  it('an unranked verdict is not a valid minimum', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    expect((await run([p.dir, '--out', p.out, '--pqc-min-verdict', 'insufficient-data'])).code).toBe(2);
  });
});

describe('4.2/4.3 stdout line and the verdict gate', () => {
  it('prints the PQC line after the sealed-run line', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    const r = await run([p.dir, '--out', p.out]);
    expect(r.code).toBe(0);
    expect(r.out[0]).toMatch(/gates:/);
    expect(r.out).toContain('PQC: not-started (17/100, NIST)');
    expect(r.out.indexOf('PQC: not-started (17/100, NIST)')).toBeGreaterThan(0);
    const env = JSON.parse(readFileSync(join(p.out, 'report.json'), 'utf8'));
    expect(env.report.pqc).toMatchObject({ profile: 'nist', verdict: 'not-started', score: 17 });
  });

  it('records the selected profile', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    const r = await run([p.dir, '--out', p.out, '--pqc-profile', 'cnsa2']);
    expect(r.text).toMatch(/PQC: .*CNSA 2\.0\)/);
    expect(JSON.parse(readFileSync(join(p.out, 'report.json'), 'utf8')).report.pqc.profile).toBe('cnsa2');
  });

  it('trips with exit 3 below the minimum, still writes all three files, and names both verdicts', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    const r = await run([p.dir, '--out', p.out, '--pqc-min-verdict', 'in-transition']);
    expect(r.code).toBe(3);
    for (const f of ['report.json', 'report.html', 'report.md']) expect(existsSync(join(p.out, f))).toBe(true);
    expect(r.text).toMatch(/PQC: not-started .*gate:trip\(pqc-min-verdict in-transition\)/);
    expect(r.errText).toMatch(/not-started.*in-transition/);
  });

  it('passes at or above the minimum', async () => {
    const p = project({ 'src/auth/token.ts': RSA });
    const r = await run([p.dir, '--out', p.out, '--pqc-min-verdict', 'not-started']);
    expect(r.code).toBe(0);
    expect(r.text).toMatch(/gate:pass\(pqc-min-verdict not-started\)/);
  });

  it('an unranked verdict passes with a warning', async () => {
    const p = project({ 'src/app.ts': 'export const x = 1;\n' });
    const r = await run([p.dir, '--out', p.out, '--pqc-min-verdict', 'in-transition']);
    expect(r.code).toBe(0);
    expect(r.text).toMatch(/PQC: no-crypto-in-source \(unscored, NIST\)/);
    expect(r.errText).toMatch(/no-crypto-in-source is unranked/);
  });

  it('an unranked verdict trips under --pqc-strict', async () => {
    const p = project({ 'src/app.ts': 'export const x = 1;\n' });
    const r = await run([p.dir, '--out', p.out, '--pqc-min-verdict', 'in-transition', '--pqc-strict']);
    expect(r.code).toBe(3);
    expect(existsSync(join(p.out, 'report.json'))).toBe(true);
  });

  it('the gate does not change the headline or fingerprint', async () => {
    const a = project({ 'src/auth/token.ts': RSA });
    const b = project({ 'src/auth/token.ts': RSA });
    await run([a.dir, '--out', a.out, '--engine-ref', 'abc1234']);
    await run([b.dir, '--out', b.out, '--engine-ref', 'abc1234', '--pqc-min-verdict', 'quantum-safe', '--pqc-profile', 'cnsa2']);
    const ea = JSON.parse(readFileSync(join(a.out, 'report.json'), 'utf8'));
    const eb = JSON.parse(readFileSync(join(b.out, 'report.json'), 'utf8'));
    expect(eb.report.headline).toEqual(ea.report.headline);
    expect(eb.meta.score_fingerprint).toBe(ea.meta.score_fingerprint);
  });
});

describe('--repo accepts --pqc-strict (it is not the offline --strict)', () => {
  it('reaches the scan instead of refusing the flag combination', async () => {
    const r = await run(['--repo', 'a/b', '--out', join(tmpdir(), 'never-pqc'), '--pqc-min-verdict', 'in-transition', '--pqc-strict']);
    expect(r.errText).not.toMatch(/--strict/);
    expect(r.errText).toMatch(/refused \(not_found\)/);
  });
  it('still rejects the offline --strict with --repo', async () => {
    const r = await run(['--repo', 'a/b', '--strict', '--out', join(tmpdir(), 'never-pqc')]);
    expect(r.code).toBe(2);
  });
});
