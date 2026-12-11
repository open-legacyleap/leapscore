/** add-cbom-export §3 — `--cbom` in local-path and `--repo` modes, gate trips, refusal (spec: workflow-scan). */
import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main, parseArgs, USAGE } from '../../../bin/scan';
import { validateCycloneDx } from '../../../../../tooling/lib/cyclonedx';

const fixture = vi.hoisted(() => ({ dir: '' }));
vi.mock('../orchestrator', async (orig) => {
  const real = await orig<typeof import('../orchestrator')>();
  const { runLocalScan } = await import('../local');
  // The remote lane's contract is the same event stream; run the real local walk so the CBOM path is real.
  return { ...real, runUnifiedScan: vi.fn(async function* () { yield* runLocalScan(fixture.dir); }) };
});

function project(): { dir: string; out: string } {
  const root = mkdtempSync(join(tmpdir(), 'leapscore-cbomcli-'));
  const dir = join(root, 'app');
  const files: Record<string, string> = {
    'package.json': '{"name":"app","version":"1.0.0"}',
    'src/Sign.java': 'Signature s = Signature.getInstance("SHA256withRSA");\nCipher c = Cipher.getInstance("AES-256/GCM/NoPadding");\n',
  };
  for (const [rel, c] of Object.entries(files)) { mkdirSync(join(dir, rel, '..'), { recursive: true }); writeFileSync(join(dir, rel), c); }
  fixture.dir = dir;
  return { dir, out: join(root, 'out') };
}

async function run(argv: string[]) {
  const out: string[] = []; const err: string[] = [];
  const code = await main(argv, { env: {}, stdout: (s) => out.push(s), stderr: (s) => err.push(s) });
  return { code, out, err, errText: err.join('\n') };
}

describe('--cbom flag', () => {
  it('parses both forms and appears in the usage', () => {
    expect(parseArgs(['scan', '.', '--out', 'o', '--cbom', 'c.json']).cbom).toBe('c.json');
    expect(parseArgs(['scan', '.', '--out', 'o', '--cbom=c.json']).cbom).toBe('c.json');
    expect(USAGE).toContain('--cbom <path>');
  });
  it('an empty value is a usage error', async () => {
    const r = await run(['scan', '.', '--out', join(tmpdir(), 'never-cbom'), '--cbom', '']);
    expect(r.code).toBe(2);
    expect(r.errText).toMatch(/missing value for --cbom/);
  });
});

describe('local-path mode', () => {
  it('writes a valid CBOM beside the reports and leaves the sealed envelope untouched', async () => {
    const p = project();
    try {
      const plain = await run(['scan', p.dir, '--out', join(p.out, 'a'), '--strict']);
      const withCbom = await run(['scan', p.dir, '--out', join(p.out, 'b'), '--strict', '--cbom', join(p.out, 'b', 'cbom.cdx.json')]);
      expect(plain.code).toBe(0);
      expect(withCbom.code).toBe(0);
      const doc = JSON.parse(readFileSync(join(p.out, 'b', 'cbom.cdx.json'), 'utf8'));
      expect(validateCycloneDx(doc)).toEqual([]);
      expect(doc.components.some((c: { 'bom-ref': string }) => c['bom-ref'] === 'crypto/algorithm/rsa-sig')).toBe(true);
      const fp = (d: string) => JSON.parse(readFileSync(join(p.out, d, 'report.json'), 'utf8')).meta.score_fingerprint;
      expect(fp('b')).toBe(fp('a'));
      expect(doc.serialNumber).toMatch(/^urn:uuid:/);
      for (const f of ['report.json', 'report.html', 'report.md']) expect(existsSync(join(p.out, 'b', f))).toBe(true);
    } finally { rmSync(join(p.dir, '..'), { recursive: true, force: true }); }
  });

  it('a tripped gate exits 3 and still leaves the CBOM', async () => {
    const p = project();
    try {
      const r = await run(['scan', p.dir, '--out', p.out, '--strict', '--fail-under', '100', '--cbom', join(p.out, 'cbom.cdx.json')]);
      expect(r.code).toBe(3);
      expect(existsSync(join(p.out, 'cbom.cdx.json'))).toBe(true);
    } finally { rmSync(join(p.dir, '..'), { recursive: true, force: true }); }
  });
});

describe('--repo mode', () => {
  it('writes the CBOM from the remote lane', async () => {
    const p = project();
    try {
      const r = await run(['--repo', 'acme/app', '--out', p.out, '--cbom', join(p.out, 'cbom.cdx.json')]);
      expect(r.code).toBe(0);
      const doc = JSON.parse(readFileSync(join(p.out, 'cbom.cdx.json'), 'utf8'));
      expect(validateCycloneDx(doc)).toEqual([]);
      expect(doc.components.length).toBeGreaterThan(0);
    } finally { rmSync(join(p.dir, '..'), { recursive: true, force: true }); }
  });
});
