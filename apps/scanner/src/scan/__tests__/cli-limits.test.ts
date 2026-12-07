/** scan-limits × CLI: `--limits`, `--limit`, `LEAPSCORE_LIMITS`, and the relaxed default. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main, EXIT_USAGE, parseArgs } from '../../../bin/scan';

const dirs: string[] = [];
let target: string;

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(d);
  return d;
}

beforeAll(() => {
  target = tmp('leapscore-cli-limits-');
  writeFileSync(join(target, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0' }));
  writeFileSync(join(target, 'index.js'), 'module.exports = 1;\n');
});

afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

async function run(args: string[], env: Record<string, string> = {}): Promise<{ code: number; out: string; err: string; dir: string }> {
  const dir = join(tmp('leapscore-cli-limits-out-'), 'out');
  const out: string[] = [];
  const err: string[] = [];
  const code = await main(['scan', target, '--strict', '--out', dir, ...args], {
    env: { LEAPSCORE_SHA: 'fixedsha', ...env },
    stdout: (s) => out.push(s),
    stderr: (s) => err.push(s),
  });
  return { code, out: out.join('\n'), err: err.join('\n'), dir };
}

function meta(dir: string): { limits?: unknown; score_fingerprint?: string } {
  return JSON.parse(readFileSync(join(dir, 'report.json'), 'utf8')).meta;
}

describe('5.1 flags parse and refuse before any work', () => {
  it('parses both flag spellings and repeated overrides', () => {
    const a = parseArgs(['scan', '.', '--limits', 'bounded', '--limit', 'read-budget=8MB', '--limit=tree-depth=20']);
    expect(a.limits).toBe('bounded');
    expect(a.limitOverrides).toEqual(['read-budget=8MB', 'tree-depth=20']);
    expect(parseArgs(['scan', '.', '--limits=relaxed']).limits).toBe('relaxed');
  });

  it('an unknown profile exits 2, names the valid profiles, and writes no report', async () => {
    const r = await run(['--limits', 'generous']);
    expect(r.code).toBe(EXIT_USAGE);
    expect(r.err).toContain('valid profiles: relaxed, bounded');
    expect(existsSync(r.dir)).toBe(false);
  });

  it('an unknown key, or a safety cap, exits 2 and writes no report', async () => {
    const bogus = await run(['--limit', 'bogus=1']);
    expect(bogus.code).toBe(EXIT_USAGE);
    expect(bogus.err).toContain('unknown limit');
    expect(existsSync(bogus.dir)).toBe(false);
    const cap = await run(['--limit', 'max-file-bytes=10MB']);
    expect(cap.code).toBe(EXIT_USAGE);
    expect(cap.err).toContain('not coverage limits');
    expect(existsSync(cap.dir)).toBe(false);
  });

  it('a malformed LEAPSCORE_LIMITS is a usage error too', async () => {
    const r = await run([], { LEAPSCORE_LIMITS: 'generous' });
    expect(r.code).toBe(EXIT_USAGE);
    expect(existsSync(r.dir)).toBe(false);
  });
});

describe('5.4 the CLI defaults to relaxed', () => {
  it('a default run records relaxed in the envelope', async () => {
    const r = await run([]);
    expect(r.code).toBe(0);
    expect(meta(r.dir).limits).toEqual({ profile: 'relaxed', overrides: {} });
  }, 120_000);

  it('--limits bounded and LEAPSCORE_LIMITS=bounded seal plain bounded (no field) with the same fingerprint', async () => {
    const flag = await run(['--limits', 'bounded']);
    const env = await run([], { LEAPSCORE_LIMITS: 'bounded' });
    expect(flag.code).toBe(0);
    expect(meta(flag.dir).limits).toBeUndefined();
    expect(meta(env.dir).limits).toBeUndefined();
    expect(meta(flag.dir).score_fingerprint).toBe(meta(env.dir).score_fingerprint);
  }, 120_000);

  it('overrides are recorded in the envelope', async () => {
    const r = await run(['--limits', 'bounded', '--limit', 'test-files=100']);
    expect(meta(r.dir).limits).toEqual({ profile: 'bounded', overrides: { 'test-files': 100 } });
  }, 120_000);
});
