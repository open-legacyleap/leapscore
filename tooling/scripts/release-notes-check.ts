#!/usr/bin/env tsx
/**
 * tooling/scripts/release-notes-check.ts — every release has written, non-draft notes
 * (release-publication, design D2/D3).
 *
 * Structural checks only; prose quality stays with review. For the version under check,
 * `docs/releases/<version>.md` must:
 *   1. exist;
 *   2. not be marked draft (a blockquote beginning `> Draft`, or a title ending `(draft)`);
 *   3. open with a first heading and carry a bold `**Headline:` line;
 *   4. state score impact: a `## Score impact` section containing movement language
 *      (score/grade/fingerprint ... move/change/shift) or `No scoring change`, or a
 *      sentence anywhere that says so.
 *
 * Usage:
 *   tsx tooling/scripts/release-notes-check.ts [X.Y.Z|vX.Y.Z]
 * With no argument the version is read from apps/scanner/package.json, the same default the
 * release dry run uses. Failures name the notes path and the missing item.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = join(import.meta.dirname ?? '.', '../..');

export type NotesProblem = { item: string; message: string };

const DRAFT_BLOCKQUOTE = /^>\s*draft\b/im;
const DRAFT_TITLE = /^#\s+.*\(draft\)\s*$/im;
const FIRST_HEADING = /^#\s+\S/m;
const HEADLINE = /^\*\*Headline:/m;
const NO_CHANGE = /\bno\s+scoring\s+change\b/i;
const MOVEMENT = /\b(scores?|grades?|fingerprints?|score_fingerprint)\b[^.\n]*\b(move|moves|moved|change|changes|changed|shift|shifts|shifted|differ|differs)\b|\b(move|moves|moved|change|changes|changed|shift|shifts|shifted)\b[^.\n]*\b(scores?|grades?|fingerprints?|score_fingerprint)\b/i;

/** Body of the `## Score impact` section, or undefined when the heading is absent. */
function scoreImpactSection(text: string): string | undefined {
  const match = /^##\s+score impact\s*$/im.exec(text);
  if (!match) return undefined;
  const rest = text.slice(match.index + match[0].length);
  const next = /^#{1,2}\s/m.exec(rest);
  return next ? rest.slice(0, next.index) : rest;
}

export function checkNotes(text: string): NotesProblem[] {
  const problems: NotesProblem[] = [];
  if (DRAFT_BLOCKQUOTE.test(text) || DRAFT_TITLE.test(text)) {
    problems.push({ item: 'draft', message: 'the notes are still a draft (remove the "> Draft" banner or "(draft)" title suffix)' });
  }
  if (!FIRST_HEADING.test(text)) {
    problems.push({ item: 'heading', message: 'the notes have no title heading (a first "# " line)' });
  }
  if (!HEADLINE.test(text)) {
    problems.push({ item: 'headline', message: 'the notes have no headline (a bold "**Headline: ..." line)' });
  }
  const section = scoreImpactSection(text);
  const stated = section !== undefined ? NO_CHANGE.test(section) || MOVEMENT.test(section) : NO_CHANGE.test(text) || MOVEMENT.test(text);
  if (!stated) {
    problems.push({
      item: 'score-impact',
      message:
        'the notes do not state score impact (add a "## Score impact" section saying whether scores or ' +
        'score_fingerprint values move, or "No scoring change")',
    });
  }
  return problems;
}

export function notesPath(version: string): string {
  return join(ROOT, 'docs/releases', `${version}.md`);
}

export function normalizeVersion(ref: string): string {
  return ref.startsWith('v') ? ref.slice(1) : ref;
}

function main(): void {
  const ref = process.argv.slice(2).find((arg) => !arg.startsWith('--'));
  const version = normalizeVersion(
    ref ?? (JSON.parse(readFileSync(join(ROOT, 'apps/scanner/package.json'), 'utf-8')) as { version: string }).version,
  );
  const path = notesPath(version);
  const shown = `docs/releases/${version}.md`;
  if (!existsSync(path)) {
    console.error(`release-notes-check: missing release notes for ${version} — expected ${shown}`);
    process.exit(1);
  }
  const problems = checkNotes(readFileSync(path, 'utf-8'));
  if (problems.length) {
    for (const p of problems) console.error(`release-notes-check: ${shown}: ${p.message}`);
    process.exit(1);
  }
  console.log(`release-notes-check: ${shown} ok`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
