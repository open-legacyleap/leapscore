/**
 * scan-limits: the profile decides how much of a target a scan reads.
 * `bounded` keeps today's per-detector byte partition, so a large target is
 * truncated; `relaxed` lifts every aggregate coverage budget while per-file
 * safety caps and relevance filters still hold.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bindLocalReadFile, runLocalScan } from '../local';
import { scanCrypto } from '../crypto';
import type { ScanContext } from '../detector';
import { BOUNDED, RELAXED, makeScanLimits } from '../limits';
import type { ScanLimits } from '../limits';
import type { FactRecord } from '../facts';

let dir: string;

/** ~2 MB of short-line JS with weak hashes: well past the bounded crypto pool
 * (a few 256 KB detector partitions), well under any per-file cap. */
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'leapscore-limits-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'big', version: '1.0.0' }));
  mkdirSync(join(dir, 'src'));
  const line = "const h = require('crypto').createHash('md5').update(String(Math.random())).digest('hex');\n";
  const body = line.repeat(Math.ceil(30_000 / line.length));
  for (let i = 0; i < 70; i++) writeFileSync(join(dir, 'src', `mod${String(i).padStart(3, '0')}.js`), body);
  // Relevance filter + per-file cap probes.
  mkdirSync(join(dir, 'node_modules', 'dep'), { recursive: true });
  writeFileSync(join(dir, 'node_modules', 'dep', 'index.js'), line);
  writeFileSync(join(dir, 'src', 'generated.js'), `// generated\n${'x'.repeat(5 * 1024 * 1024)}\n`);
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

async function scan(limits: ScanLimits): Promise<FactRecord[]> {
  let facts: FactRecord[] = [];
  for await (const ev of runLocalScan(dir, { strict: true, limits, scannedCommitOverride: 'fixedsha' })) {
    if (ev.type === 'done') facts = ev.facts as FactRecord[];
  }
  return facts;
}

function sec12(facts: FactRecord[]): Record<string, unknown> {
  const f = facts.find((x) => x.detectorId === 'SEC-12');
  expect(f).toBeDefined();
  return (f as unknown as { facts: { sec12: Record<string, unknown> } }).facts.sec12;
}

describe('scan-limits profiles over a large target', () => {
  it('bounded truncates the crypto walk at the partitioned read budget', async () => {
    const facts = await scan(BOUNDED);
    const f = sec12(facts);
    expect(f.truncated).toBe(true);
    expect(f.truncated_counted).toBe(true);
    // The disclosure names the profile and the override that would lift the limit.
    const row = JSON.stringify(facts.find((x) => x.detectorId === 'SEC-12'));
    expect(row).toContain('--limits relaxed');
    expect(row).toContain('--limit read-budget=');
  }, 120_000);

  it('relaxed reads the whole target with no coverage-limit truncation', async () => {
    const f = sec12(await scan(RELAXED));
    expect(f.truncated).toBe(false);
    expect(f.truncated_counted).toBe(false);
    // Every source file is read; only the 5 MB generated file is left, by the per-file cap.
    expect(f.files_scanned).toBe((f.files_total as number) - 1);
  }, 120_000);

  it('relaxed keeps the per-file safety cap and the relevance filter', async () => {
    const store = new Map<string, unknown>();
    const ctx = {
      clonePath: dir,
      commitSha: 'fixedsha',
      manifests: [],
      budgetLease: { timeoutMs: 60_000, byteCap: Infinity },
      cache: { get: (k: string) => store.get(k), set: (k: string, v: unknown) => { store.set(k, v); } },
      toolVersions: new Map(),
      readFile: bindLocalReadFile(dir, { byteCap: RELAXED.readBudget }),
      limits: RELAXED,
    } as unknown as ScanContext;
    const scan = await scanCrypto(ctx);
    expect(scan.files_skipped_large).toBeGreaterThanOrEqual(1);
    expect(scan.truncated).toBe(false);
    expect(scan.files_scanned).toBe(scan.files_total - scan.files_skipped_large);
    const files = scan.call_site_files.map((c) => c.file);
    expect(files).toContain('src/mod000.js');
    expect(files.some((f) => f.startsWith('node_modules/'))).toBe(false);
  }, 120_000);

  it('a killer trip under relaxed still fails the run with no headline', async () => {
    const events: Array<{ type: string; reason?: unknown }> = [];
    for await (const ev of runLocalScan(dir, { strict: true, limits: makeScanLimits('relaxed', { killer: 1 }), scannedCommitOverride: 'fixedsha' })) {
      events.push(ev as never);
    }
    const failure = events.find((e) => e.type === 'run-failure');
    expect(failure?.reason).toBe('budget-exceeded');
    expect(events.some((e) => e.type === 'done')).toBe(false);
  }, 120_000);
});
