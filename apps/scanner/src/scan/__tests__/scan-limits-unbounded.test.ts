/** scan-limits: an unbounded limit is `Infinity`, and every check must treat it as "no limit". */
import { afterAll, describe, expect, it, vi } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const gitLogPatch = vi.fn();
vi.mock('../git', async (orig) => ({ ...(await orig<typeof import('../git')>()), gitLogPatch: (...a: unknown[]) => gitLogPatch(...a) }));

const { computeSampleN, partitionByteCap } = await import('../budget');
const { walkSortedTree } = await import('../tree');
const { bindLocalReadFilePartitioned } = await import('../local');
const { scanSecrets } = await import('../secrets');
const { BOUNDED, RELAXED } = await import('../limits');

const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
function tmp(): string { const d = mkdtempSync(join(tmpdir(), 'leapscore-unb-')); dirs.push(d); return d; }

describe('Infinity is "no limit"', () => {
  it('partitions an unbounded budget into unbounded detector caps', () => {
    expect(partitionByteCap(Infinity, 28)).toBe(Infinity);
    expect(partitionByteCap(4 * 1024 * 1024, 28)).toBe(256 * 1024);
  });

  it('an unbounded sample bound means a full walk', () => {
    expect(computeSampleN(1_000_000, { maxFiles: Infinity })).toBeUndefined();
    expect(computeSampleN(1200, { maxFiles: BOUNDED.sampleFiles })).toBe(500);
  });

  it('an unbounded tree depth walks past the bounded depth', async () => {
    const root = tmp();
    const deep = join(root, ...Array.from({ length: 15 }, (_, i) => `d${i}`));
    mkdirSync(deep, { recursive: true });
    writeFileSync(join(deep, 'leaf.js'), '1;\n');
    expect((await walkSortedTree(root, { maxDepth: BOUNDED.treeDepth })).paths.some((p) => p.endsWith('leaf.js'))).toBe(false);
    expect((await walkSortedTree(root, { maxDepth: RELAXED.treeDepth })).paths.some((p) => p.endsWith('leaf.js'))).toBe(true);
  });

  it('an unbounded detector reader never throws a budget error', async () => {
    const root = tmp();
    writeFileSync(join(root, 'big.txt'), 'x'.repeat(2 * 1024 * 1024));
    const p = bindLocalReadFilePartitioned(root, { byteCap: Infinity });
    const read = p.forDetector(partitionByteCap(p.totalCap, 28));
    for (let i = 0; i < 4; i++) expect((await read('big.txt'))?.length).toBe(2 * 1024 * 1024);
  });
});

describe('secrets history under relaxed (design D7)', () => {
  function ctxFor(root: string) {
    return {
      clonePath: root, commitSha: 'x', manifests: [], budgetLease: { timeoutMs: 1, byteCap: Infinity },
      cache: { get: () => undefined, set: () => {} }, toolVersions: new Map(),
      readFile: async () => null, limits: RELAXED,
    } as never;
  }

  it('asks git for unlimited history first', async () => {
    gitLogPatch.mockReset().mockResolvedValue({ patch: '', commits: 3, truncated: false });
    const s = await scanSecrets(ctxFor(tmp()));
    expect(gitLogPatch).toHaveBeenCalledTimes(1);
    expect(gitLogPatch.mock.calls[0][1].maxCommits).toBe(Infinity);
    expect(s.history_scanned_full).toBe(true);
  });

  it('falls back to the bounded depth and discloses partial history when unlimited fails', async () => {
    gitLogPatch.mockReset()
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ patch: '', commits: 200, truncated: false });
    const s = await scanSecrets(ctxFor(tmp()));
    expect(gitLogPatch).toHaveBeenCalledTimes(2);
    expect(gitLogPatch.mock.calls[1][1].maxCommits).toBe(BOUNDED.secretsCommits);
    expect(s.history_scanned).toBe(true);
    expect(s.history_scanned_full).toBe(false);
  });

  it('reports no history when the target is not a git repo', async () => {
    gitLogPatch.mockReset().mockResolvedValue(null);
    const s = await scanSecrets(ctxFor(tmp()));
    expect(s.history_scanned).toBe(false);
  });
});
