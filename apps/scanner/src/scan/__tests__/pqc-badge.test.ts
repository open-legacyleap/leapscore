/** apps/scanner/src/scan/__tests__/pqc-badge.test.ts — PQC readiness badge SVG + snippet (spec: pqc-badge). */
import { describe, it, expect } from 'vitest';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { pqcBadgeViewModel, CONTRACT_VERSION, BAND_PALETTE } from '@leapscore/contracts';
import { renderPqcBadgeSvg, renderBadgeSnippet } from '../badge';

function envelope(pqc: Record<string, unknown>) {
  return {
    contractVersion: CONTRACT_VERSION,
    meta: { runId: 'acme__api__a3f9c1__20261203T100000Z' },
    report: {
      status: 'complete',
      snapshot: { scanned_at: '2026-12-03T10:00:00Z' },
      pqc: { profile: 'nist', profile_source: 'NIST IR 8547 (2026-10)', ...pqc },
    },
    trace: [],
  };
}

const CASES: Array<[string, Record<string, unknown>]> = [
  ['pqc-badge.not-started.svg', { verdict: 'not-started', score: 17 }],
  ['pqc-badge.in-transition.svg', { verdict: 'in-transition', score: 67 }],
  ['pqc-badge.no-crypto.svg', { verdict: 'no-crypto-in-source', score: null }],
];

describe('PQC badge golden SVGs', () => {
  for (const [file, pqc] of CASES) {
    it(`matches ${file}`, () => {
      const svg = renderPqcBadgeSvg(pqcBadgeViewModel(envelope(pqc)));
      const path = join(__dirname, 'fixtures', file);
      if (!existsSync(path) && process.env.UPDATE_GOLDEN === '1') writeFileSync(path, svg, 'utf8');
      expect(svg).toBe(readFileSync(path, 'utf8'));
    });
  }

  it('carries the constant label, role=img and the accessible sentence', () => {
    const vm = pqcBadgeViewModel(envelope({ verdict: 'in-transition', score: 67 }));
    const svg = renderPqcBadgeSvg(vm);
    expect(svg).toContain('>PQC readiness</text>');
    expect(svg).toContain('role="img"');
    expect(svg).toContain(`aria-label="${vm.accessibleName}"`);
  });

  it('tints the claim from the band palette and leaves unranked claims neutral', () => {
    expect(renderPqcBadgeSvg(pqcBadgeViewModel(envelope({ verdict: 'not-started', score: 17 })))).toContain(BAND_PALETTE.Critical);
    const unranked = renderPqcBadgeSvg(pqcBadgeViewModel(envelope({ verdict: 'no-crypto-in-source', score: null })));
    for (const hex of Object.values(BAND_PALETTE)) expect(unranked).not.toContain(hex);
  });

  it('is self-contained and deterministic', () => {
    const vm = pqcBadgeViewModel(envelope({ verdict: 'in-transition', score: 67 }));
    const a = renderPqcBadgeSvg(vm);
    expect(renderPqcBadgeSvg(pqcBadgeViewModel(envelope({ verdict: 'in-transition', score: 67 })))).toBe(a);
    expect(a).not.toMatch(/href|<script|<style|url\(|@import|<image/i);
  });
});

describe('PQC badge snippet', () => {
  it('uses the accessible sentence as alt text and carries no campaign parameters', () => {
    const vm = pqcBadgeViewModel(envelope({ verdict: 'in-transition', score: 67 }));
    const s = renderBadgeSnippet(vm, { svgPath: 'pqc-badge.svg' });
    for (const text of [s.markdown, s.html]) {
      expect(text).toContain('Post-quantum readiness: in-transition, 67 of 100, NIST IR 8547 (2026-10), measured December 2026.');
      expect(text).not.toMatch(/utm_|campaign/i);
    }
    expect(s.markdown).toBe(`![${vm.accessibleName}](pqc-badge.svg)`);
  });
});
