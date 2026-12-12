/** add-sarif-export §1 — the SARIF builder: schema validity, rules, levels, occurrences, fingerprints, omissions, determinism. */
import { describe, it, expect } from 'vitest';
import { buildSarif, renderSarif, sarifLevel, rubricUri } from '../sarif';
import type { CryptoFinding, CryptoScan } from '../crypto';
import { validateSarif } from '../../../../../tooling/lib/sarif';

const finding = (o: Partial<CryptoFinding>): CryptoFinding => ({
  rule: 'r', kind: 'call-site', severity: 'quantum', algorithm: 'RSA', file: 'src/a.java', line: 3, path_class: 'core', ecosystem: 'java', ...o,
});
const scanOf = (findings: CryptoFinding[]): CryptoScan => ({ rule_pack_version: '1.3', findings } as unknown as CryptoScan);

type Row = Record<string, unknown>;
const row = (id: string, o: Row = {}): Row => ({
  id, name: `${id} name`, category_id: id.split('-')[0], status: 'measured', score: 0, reason: `${id} reason`, effort: '⚡',
  remediation: { quick_win: 'do the quick thing', structural: 'do the big thing', gold_standard: 'g', effort: '⚡' }, ...o,
});
const envelope = (rows: Row[]) => ({
  meta: { runId: 'run-1', score_fingerprint: 'fp-1', engine_version: '1.3.0' },
  report: { categories: [{ indicator_rows: rows }] },
}) as never;
const build = (rows: Row[], scan?: CryptoScan) => buildSarif({ envelope: envelope(rows), scan, engineVersion: '1.3.0' }) as { runs: Array<Record<string, any>> };
const run = (rows: Row[], scan?: CryptoScan) => build(rows, scan).runs[0]!;

describe('sarif document', () => {
  it('validates offline against the vendored SARIF 2.1.0 schema and names the tool', () => {
    const doc = buildSarif({ envelope: envelope([row('SEC-11')]), scan: scanOf([finding({})]), engineVersion: '1.3.0' });
    expect(validateSarif(doc)).toEqual([]);
    const r = (doc as any).runs[0];
    expect(r.tool.driver.name).toBe('leapscore-scan');
    expect(r.tool.driver.version).toBe('1.3.0');
    expect(r.properties['leapscore:score_fingerprint']).toBe('fp-1');
    expect(r.properties['leapscore:run_id']).toBe('run-1');
  });
  it('an invalid log fails the validator', () => {
    expect(validateSarif({ version: '2.1.0', runs: [{ tool: {} }] }).length).toBeGreaterThan(0);
  });
});

describe('rules', () => {
  it('one rule per indicator with results: name, help text and a rubric helpUri', () => {
    const r = run([row('SEC-11', { name: 'Quantum-Vulnerable Asymmetric Cryptography' }), row('SEC-12')], scanOf([finding({}), finding({ line: 9 })]));
    expect(r.tool.driver.rules.map((x: any) => x.id)).toEqual(['SEC-11']);
    const rule = r.tool.driver.rules[0];
    expect(rule.helpUri).toBe(rubricUri('SEC-11'));
    expect(rule.helpUri).toMatch(/\/rubric\/\d\d\/SEC-11$/);
    expect(rule.help.text).toContain('do the quick thing');
    expect(rule.help.text).toContain('do the big thing');
  });
});

describe('results', () => {
  it('SEC-11 emits one result per finding from the walk (not capped), SEC-12 only weak findings', () => {
    const many = Array.from({ length: 40 }, (_, i) => finding({ file: `src/f${i}.java`, line: i + 1 }));
    const r = run([row('SEC-11'), row('SEC-12')], scanOf([...many, finding({ severity: 'red', weak: 'broken', algorithm: 'MD5', file: 'src/h.java' })]));
    expect(r.results.filter((x: any) => x.ruleId === 'SEC-11')).toHaveLength(40);
    expect(r.results.filter((x: any) => x.ruleId === 'SEC-12')).toHaveLength(1);
  });
  it('a row scoring 3 and unknown / n.a. / not-implemented rows produce no result', () => {
    const r = run([row('ECOS-01', { score: 3, evidence: { pointers: [{ file: 'pom.xml' }] } }), ...['unknown', 'not_applicable', 'not_implemented'].map((s, i) => row(`API-0${i + 1}`, { status: s, score: undefined, evidence: { pointers: [{ file: 'x.yml' }] } }))]);
    expect(r.results).toEqual([]);
    expect(r.properties['leapscore:coverage']).toMatchObject({ measured: 1, unknown: 1, not_applicable: 1, not_implemented: 1 });
  });
  it('other rows use their evidence pointers that name a file', () => {
    const r = run([row('ECOS-01', { evidence: { pointers: [{ file: 'pom.xml', detail: 'Java 8' }, { file: 'package.json#engines', detail: 'node 12' }] } })]);
    const uris = r.results.map((x: any) => x.locations[0].physicalLocation.artifactLocation.uri);
    expect(uris).toEqual(['package.json', 'pom.xml']);
    expect(r.results[0].message.text).toContain('engines');
  });
  it('a start line is set when known and omitted otherwise', () => {
    const r = run([row('SEC-11')], scanOf([finding({ line: 22 })]));
    expect(r.results[0].locations[0].physicalLocation.region.startLine).toBe(22);
    const p = run([row('ECOS-01', { evidence: { pointers: [{ file: 'pom.xml' }] } })]);
    expect(p.results[0].locations[0].physicalLocation.region).toBeUndefined();
  });
});

describe('levels (design D2)', () => {
  it('follows grade, status and path class', () => {
    expect(sarifLevel(0, 'measured', 'core')).toBe('error');
    expect(sarifLevel(0, 'estimated', 'core')).toBe('warning');
    expect(sarifLevel(1, 'measured', 'non-core')).toBe('warning');
    expect(sarifLevel(2, 'measured', 'core')).toBe('note');
    for (const pc of ['test', 'fixture', 'example', 'vendored']) expect(sarifLevel(0, 'measured', pc)).toBe('note');
  });
  it('an estimated grade-0 row is a warning with status and grade properties; a vendored finding is a note', () => {
    const r = run([row('SEC-12', { status: 'estimated' }), row('SEC-11')], scanOf([
      finding({ severity: 'red', weak: 'broken', algorithm: 'MD5', file: 'src/h.java' }),
      finding({ file: 'vendor/lib.js', path_class: 'vendored' }),
    ]));
    const sec12 = r.results.find((x: any) => x.ruleId === 'SEC-12');
    expect(sec12.level).toBe('warning');
    expect(sec12.properties).toMatchObject({ status: 'estimated', grade: 0 });
    expect(r.results.find((x: any) => x.ruleId === 'SEC-11').level).toBe('note');
  });
});

describe('partialFingerprints', () => {
  it('survives line drift and differs by file, kind and algorithm', () => {
    const fp = (f: Partial<CryptoFinding>) => run([row('SEC-11')], scanOf([finding(f)])).results[0].partialFingerprints['leapscore/v1'];
    expect(fp({ line: 22 })).toBe(fp({ line: 30 }));
    expect(fp({ file: 'src/b.java' })).not.toBe(fp({}));
    expect(fp({ algorithm: 'ECDSA' })).not.toBe(fp({}));
  });
});

describe('honest omissions', () => {
  it('rows without a file location are listed in the run properties, not emitted; directories and manifest markers are not locations', () => {
    const r = run([
      row('VEL-01', { score: 1, evidence: { pointers: [{ detail: 'sampled 100 commits' }] } }),
      row('DOCS-09', { evidence: { pointers: [{ file: '.github/workflows' }] } }),
      row('ECOS-05', { evidence: { pointers: [{ file: 'manifest:java' }] } }),
    ]);
    expect(r.results).toEqual([]);
    expect(r.properties['leapscore:unlocated_rows'].map((u: any) => [u.id, u.grade])).toEqual([['DOCS-09', 0], ['ECOS-05', 0], ['VEL-01', 1]]);
  });
  it('without a crypto walk SEC-11 falls back to its sealed pointers', () => {
    const r = run([row('SEC-11', { evidence: { pointers: [{ file: 'src/a.java', line: 5, detail: 'RSA' }] } })]);
    expect(r.results).toHaveLength(1);
    expect(r.properties['leapscore:complete_occurrence_rows']).toBe(0);
  });
});

describe('determinism', () => {
  it('byte-identical for the same input, with no time, host or duration', () => {
    const input = { envelope: envelope([row('SEC-12'), row('SEC-11'), row('ECOS-01', { evidence: { pointers: [{ file: 'pom.xml' }] } })]), scan: scanOf([finding({ file: 'b.java' }), finding({ file: 'a.java' })]), engineVersion: '1.3.0' };
    const a = renderSarif(input);
    expect(renderSarif({ ...input, scan: scanOf([finding({ file: 'a.java' }), finding({ file: 'b.java' })]) })).toBe(a);
    expect(a).not.toMatch(/timestamp|duration|machine|hostname/i);
  });
});
