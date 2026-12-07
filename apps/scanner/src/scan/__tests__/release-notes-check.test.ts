import { describe, expect, it } from 'vitest';
import { checkNotes, normalizeVersion } from '../../../../../tooling/scripts/release-notes-check.js';

const good = `# LeapScore 9.9.9 — release notes

**Headline: SEC grades move.** Details.

## Score impact

Scores and every score_fingerprint change on the first scan.
`;

const items = (text: string) => checkNotes(text).map((p) => p.item);

describe('release-notes-check', () => {
  it('passes compliant notes', () => {
    expect(checkNotes(good)).toEqual([]);
  });
  it('accepts an explicit no-scoring-change statement', () => {
    const text = good.replace(/Scores and every[^\n]*/, 'No scoring change in this release.');
    expect(checkNotes(text)).toEqual([]);
  });
  it('accepts movement language in the headline when there is no section', () => {
    const text = '# T\n\n**Headline: SEC-11 grades move.** More.\n';
    expect(checkNotes(text)).toEqual([]);
  });
  it('flags a draft blockquote', () => {
    expect(items(good.replace('\n**Headline', '\n> Draft, 1 Jan.\n\n**Headline'))).toEqual(['draft']);
  });
  it('flags a (draft) title', () => {
    expect(items(good.replace('release notes', 'release notes (draft)'))).toEqual(['draft']);
  });
  it('flags a missing headline', () => {
    expect(items(good.replace('**Headline: SEC grades move.** ', ''))).toEqual(['headline']);
  });
  it('flags a missing title heading', () => {
    expect(items(good.replace(/^# [^\n]*\n/, ''))).toEqual(['heading']);
  });
  it('flags a score-impact section that says nothing', () => {
    expect(items(good.replace(/Scores and every[^\n]*/, 'Nothing to see.').replace('SEC grades move', 'Fixes'))).toEqual(['score-impact']);
  });
  it('flags a missing score-impact statement', () => {
    expect(items('# T\n\n**Headline: Fixes.** Text.\n')).toEqual(['score-impact']);
  });
  it('normalizes a leading v', () => {
    expect(normalizeVersion('v1.2.3')).toBe('1.2.3');
    expect(normalizeVersion('1.2.3')).toBe('1.2.3');
  });
});
