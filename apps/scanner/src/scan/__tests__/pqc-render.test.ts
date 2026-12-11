/** add-pqc-readiness-score §5.1 — the PQC section in report.md and report.html. */
import { describe, it, expect } from 'vitest';
import type { PqcReadiness } from '@leapscore/contracts';
import { renderHtml, renderMarkdown, type RenderInput } from '../render';

const base: RenderInput = {
  score: 41, tier: 'High', repo: 'o/r', repoSha: 'abcdef1234', runId: 'o-r-abc-1', scannedAt: '2026-12-05T00:00:00.000Z', status: 'complete',
  coverage: { measured: 10, estimated: 3, unknown: 2 }, gates: [], topBlockers: [{ row: 'SEC-12', name: 'Weak primitives', points_lost: 1, weight_pp: '1.00pp', summary: 's' }], categories: [],
};

const effort = (over: Partial<PqcReadiness['effort']> = {}): PqcReadiness['effort'] => ({
  classical_core: { kex: 2, sig: 3, unclassified: 4, total: 9 }, classical_counted: 11, call_site_files: 7, call_site_files_core: 4,
  libraries: { ready: 1, upgrade_required: 0, none: 1, unknown: 0 }, non_standard_pqc_uses: 0, wrapper_modules: 1, config_selected_algorithms: false, cbom_present: false, ...over,
});

const scored: PqcReadiness = {
  profile: 'nist', profile_source: 'NIST IR 8547 (2026-10)', score: 26, uncapped_score: 33, capped: true,
  cap_reason: 'classical-only asymmetric cryptography on core paths with no post-quantum use anywhere', verdict: 'migration-owed',
  grades: { exposure: 0, agility: 2 }, confidence: 'low', scope_limited: false,
  inventory: [
    { algorithm: 'RSA', family: 'classical', std_class: null, param_set: null, standard: null, uses: { kex: 1, sig: 3, unclassified: 3 }, core: 6, counted: 7, discounted: 0, status: 'deprecated after 2030, disallowed after 2035', reference: 'IR 8547 Tables 2, 4' },
    { algorithm: 'ECDH', family: 'classical', std_class: null, param_set: null, standard: null, uses: { kex: 2, sig: 0, unclassified: 0 }, core: 2, counted: 2, discounted: 0, status: 'deprecated after 2030, disallowed after 2035', reference: 'IR 8547 Table 4' },
  ],
  effort: effort(), not_examined: ['runtime TLS negotiation', 'compiled binaries'], uncovered_ecosystems: [], notes: [],
};
const noCrypto: PqcReadiness = { ...scored, score: null, uncapped_score: null, capped: false, cap_reason: null, verdict: 'no-crypto-in-source', inventory: [], effort: effort({ classical_core: { kex: 0, sig: 0, unclassified: 0, total: 0 }, classical_counted: 0, call_site_files: 0, call_site_files_core: 0, libraries: { ready: 0, upgrade_required: 0, none: 0, unknown: 0 } }) };

describe('5.1 PQC section in Markdown', () => {
  it('scored and capped: score, verdict, source, cap statement naming the uncapped score', () => {
    const md = renderMarkdown({ ...base, pqc: scored });
    expect(md).toContain('## PQC readiness');
    expect(md).toContain('migration-owed · 26/100');
    expect(md).toContain('NIST IR 8547 (2026-10)');
    expect(md).toMatch(/capped at 26 \(it would be 33 otherwise\)/);
    expect(md).toContain('exposure 0/3 · agility 2/3');
  });
  it('inventory table has one row per algorithm with IR 8547 status and per-use counts', () => {
    const md = renderMarkdown({ ...base, pqc: scored });
    expect(md).toContain('| Algorithm | Status under NIST IR 8547 (2026-10) | Key exchange | Signature | Unclassified |');
    expect(md).toContain('| RSA | deprecated after 2030, disallowed after 2035 (IR 8547 Tables 2, 4) | 1 | 3 | 3 |');
    expect(md).toContain('| ECDH | deprecated after 2030, disallowed after 2035 (IR 8547 Table 4) | 2 | 0 | 0 |');
  });
  it('effort in plain-language lines', () => {
    const md = renderMarkdown({ ...base, pqc: scored });
    expect(md).toContain('- Classical-only uses on core paths: 9 (key exchange 2, signature 3, unclassified 4); 11 across all counted paths.');
    expect(md).toContain('- Files with direct crypto calls: 7 (4 on core paths).');
    expect(md).toContain('- Crypto libraries by PQC path: 1 ready, 0 need an upgrade, 1 have no PQC release, 0 unknown.');
    expect(md).toContain('- Agility: 1 wrapper module; algorithms are not selected by configuration; a CBOM is absent.');
  });
  it('says "at least" when the walk was scope-limited', () => {
    const md = renderMarkdown({ ...base, pqc: { ...scored, scope_limited: true } });
    expect(md).toContain('at least 9 (key exchange');
    expect(md).toContain('counts are a lower bound');
  });
  it('lists what was not examined', () => {
    expect(renderMarkdown({ ...base, pqc: scored })).toContain('_Not examined: runtime TLS negotiation, compiled binaries._');
  });
  it('unscored: verdict and not-examined list, no number, and never "quantum-safe"', () => {
    const md = renderMarkdown({ ...base, pqc: noCrypto });
    expect(md).toContain('no-crypto-in-source · unscored');
    expect(md).not.toMatch(/\/100 ·/);
    expect(md).not.toMatch(/quantum-safe|post-quantum ready/i);
    expect(md).toContain('Not examined: runtime TLS negotiation');
  });
  it('sits after the headline and before the top risks', () => {
    const md = renderMarkdown({ ...base, pqc: scored });
    expect(md.indexOf('# LeapScore')).toBeLessThan(md.indexOf('## PQC readiness'));
    expect(md.indexOf('## PQC readiness')).toBeLessThan(md.indexOf('## Top 5 risks'));
  });
  it('an envelope with no PQC block renders no section and no fabricated verdict', () => {
    const md = renderMarkdown(base);
    expect(md).not.toMatch(/PQC/);
  });
});

describe('5.1 PQC section in HTML', () => {
  it('renders the same section, in order, offline', () => {
    const html = renderHtml({ ...base, pqc: scored });
    expect(html).toContain('<h2>PQC readiness</h2>');
    expect(html).toContain('migration-owed · 26/100');
    expect(html).toMatch(/capped at 26 \(it would be 33 otherwise\)/);
    expect(html).toContain('<td>RSA</td><td>deprecated after 2030, disallowed after 2035');
    expect(html.indexOf('<h1>')).toBeLessThan(html.indexOf('PQC readiness'));
    expect(html.indexOf('PQC readiness')).toBeLessThan(html.indexOf('<h2>Top risks</h2>'));
    expect(html).not.toMatch(/<script|<link|@import|src=/i);
  });
  it('escapes block text', () => {
    const html = renderHtml({ ...base, pqc: { ...scored, notes: ['<b>x</b>'] } });
    expect(html).toContain('&lt;b&gt;x&lt;/b&gt;');
    expect(html).not.toContain('<b>x</b>');
  });
  it('unscored renders no number', () => {
    const html = renderHtml({ ...base, pqc: noCrypto });
    expect(html).toContain('no-crypto-in-source · unscored');
    expect(html).not.toMatch(/quantum-safe|post-quantum ready/i);
  });
  it('absent block renders no section', () => expect(renderHtml(base)).not.toMatch(/PQC/));
});
