/** tooling/checks/assessment-destination.ts — the report CTA's destination is the canonical legacyleap.ai page (assessment-destination) */
// Every assessment link points at the contract's single ASSESSMENT_BASE_URL, and that
// constant must equal the canonical destination. Offline: no network probing.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(import.meta.dirname ?? '.', '../..');
const CONTRACTS = join(ROOT, 'packages/contracts/src/index.ts');
const CANONICAL = 'https://www.legacyleap.ai/legacy-codebase-assessment';

const violations: string[] = [];

const DEFINITION = /export const ASSESSMENT_BASE_URL\s*=/g;
const VALUE = /export const ASSESSMENT_BASE_URL\s*=\s*"([^"]+)"/;

const source = readFileSync(CONTRACTS, 'utf-8');
const definitions = source.match(DEFINITION)?.length ?? 0;
const match = source.match(VALUE);
if (definitions === 0 || !match) {
  violations.push('packages/contracts/src/index.ts: no ASSESSMENT_BASE_URL constant — every report CTA would have no destination');
} else if (definitions > 1) {
  violations.push(`packages/contracts/src/index.ts: ASSESSMENT_BASE_URL defined ${definitions} times — it must be defined exactly once`);
}

if (match) {
  let url: URL | null = null;
  try {
    url = new URL(match[1]);
  } catch {
    violations.push(`ASSESSMENT_BASE_URL ${JSON.stringify(match[1])} is not a parseable URL`);
  }
  if (url && url.protocol !== 'https:') {
    violations.push(`ASSESSMENT_BASE_URL ${JSON.stringify(match[1])} is not an https URL`);
  }
  if (match[1] !== CANONICAL) {
    violations.push(`ASSESSMENT_BASE_URL ${JSON.stringify(match[1])} does not equal the canonical destination ${CANONICAL}`);
  }
}

// The destination is defined once: no other module may define or hard-code it.
for (const dir of ['apps/site', 'apps/scanner/src', 'apps/scanner/bin'].map((d) => join(ROOT, d))) {
  if (!existsSync(dir)) continue;
  for (const entry of readdirSync(dir, { recursive: true })) {
    const path = join(dir, String(entry));
    if (path.includes('node_modules') || path.includes(`${join('apps/site', '.next')}`) || path.includes(`${join('apps/site', 'out')}`)) continue;
    if (!/\.(ts|tsx)$/.test(path) || path.includes('.test.')) continue;
    const text = readFileSync(path, 'utf-8');
    if (text.match(DEFINITION) || text.includes(CANONICAL)) {
      violations.push(`${path.slice(ROOT.length + 1)}: second definition of the assessment destination — the contract owns it`);
    }
  }
}

if (violations.length) {
  console.error('assessment-destination violations:\n' + violations.map((v) => `  - ${v}`).join('\n'));
  process.exit(1);
}
console.log(`assessment-destination: ok (${CANONICAL}; one contract base URL)`);
