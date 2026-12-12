/** apps/scanner/src/scan/sarif.ts — SARIF 2.1.0 log of a sealed scan (spec: sarif-export).
 *
 * A derived view: it reads the sealed rows and the shared crypto walk, and never feeds a score, a fact or the
 * fingerprint. Same input ⇒ byte-identical output (D6): no time, host or duration; rules, results and properties are
 * sorted. A row scoring 3 yields nothing; `unknown` / `not_applicable` / `not_implemented` rows yield nothing; a row
 * with no file location is disclosed in the run properties, never given an invented location (D4). */
import { createHash } from 'node:crypto';
import { SITE_BASE_URL } from '@leapscore/contracts';
import type { ReportEnvelope, IndicatorRow } from '@leapscore/contracts';
import rubricData from './scoring/rubric.json' with { type: 'json' };
import { classifyPath, DISCOUNTED, type CryptoFinding, type CryptoScan } from './crypto';

type Json = Record<string, unknown>;
type Level = 'error' | 'warning' | 'note';

/** One located occurrence a row contributes: provider output (design D1). */
export type SarifOccurrence = { uri: string; line?: number; detail: string; kind: string; pathClass: string };

const CATEGORY_ORDER: string[] = (rubricData as { categories: Array<{ id: string }> }).categories.map((c) => c.id);
const rubricName = (id: string): string | undefined => (rubricData as { indicators: Array<{ id: string; name: string }> }).indicators.find((i) => i.id === id)?.name;

/** The row's rubric page, composed like the site's `indicatorHref` (`/rubric/<NN>/<ID>`). */
export function rubricUri(id: string): string {
  const code = id.split('-')[0] ?? '';
  const idx = CATEGORY_ORDER.indexOf(code);
  return `${SITE_BASE_URL}/rubric/${String(idx + 1).padStart(2, '0')}/${id.toUpperCase()}`;
}

const byStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const norm = (p: string): string => p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');

/** Design D2. Estimated rows never exceed `warning`; a discounted path is always `note`. */
export function sarifLevel(grade: number, status: string, pathClass: string): Level {
  if (DISCOUNTED.has(pathClass as never)) return 'note';
  if (grade === 0) return status === 'estimated' ? 'warning' : 'error';
  if (grade === 1) return 'warning';
  return 'note';
}

const fromFinding = (f: CryptoFinding): SarifOccurrence => ({
  uri: norm(f.file),
  line: f.line,
  detail: f.weak ? `${f.weak} ${f.algorithm}` : f.algorithm,
  kind: f.kind,
  pathClass: f.path_class,
});

/** Complete providers: SEC-11 and SEC-12 list every finding from the uncapped walk (D1). */
const COMPLETE_PROVIDERS: Record<string, (scan: CryptoScan) => SarifOccurrence[]> = {
  'SEC-11': (scan) => scan.findings.filter((f) => f.severity === 'quantum' || (f.kind === 'key-material' && f.algorithm === 'opaque')).map(fromFinding),
  'SEC-12': (scan) => scan.findings.filter((f) => f.severity === 'red' || f.severity === 'yellow').map(fromFinding),
};

const EXTENSIONLESS = /^(Dockerfile|Containerfile|Makefile|Jenkinsfile|Gemfile|Rakefile|Procfile|Vagrantfile|CODEOWNERS|LICENSE|NOTICE|OWNERS)$/;

/** A pointer is a location only when it names a file: a path with an extension (or a well-known extensionless name),
 * or any path with a line. Directories (`.github/workflows` as the place a missing workflow would be), `manifest:<eco>`
 * markers and other absence evidence are not locations — they go to the unlocated rows (D4). A `#fragment`
 * (`package.json#engines`) addresses a place inside a real file, so the file stays and the fragment moves to the detail. */
function pointerFile(file: string, line: number | undefined): { uri: string; fragment?: string } | null {
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(file)) return null;
  const [path, fragment] = file.split('#', 2) as [string, string | undefined];
  const uri = norm(path);
  if (!uri || uri.endsWith('/')) return null;
  const base = uri.split('/').pop() ?? '';
  if (!(line != null && line > 0) && !/\.[A-Za-z0-9]+$/.test(base) && !EXTENSIONLESS.test(base)) return null;
  return { uri, ...(fragment ? { fragment } : {}) };
}

function fromPointers(row: IndicatorRow): SarifOccurrence[] {
  const out: SarifOccurrence[] = [];
  for (const p of row.evidence?.pointers ?? []) {
    if (!p.file) continue;
    const loc = pointerFile(p.file, p.line);
    if (!loc) continue;
    const uri = loc.uri;
    const detail = loc.fragment ? `${loc.fragment}${p.detail ? `: ${p.detail}` : ''}` : p.detail;
    out.push({ uri, ...(p.line != null && p.line > 0 ? { line: p.line } : {}), detail: detail ?? row.name, kind: 'pointer', pathClass: classifyPath(uri) });
  }
  return out;
}

function fingerprint(ruleId: string, o: SarifOccurrence): string {
  return createHash('sha256').update([ruleId, o.uri, o.kind, o.detail].join('\u0000')).digest('hex');
}

export type SarifInput = {
  envelope: ReportEnvelope;
  /** The shared crypto walk, when one ran; without it SEC-11/12 fall back to their sealed pointers. */
  scan?: CryptoScan;
  engineVersion: string;
};

export function buildSarif(input: SarifInput): Json {
  const { envelope, scan } = input;
  const report = envelope.report as unknown as { categories: Array<{ indicator_rows: IndicatorRow[] }>; headline?: { score?: number | null; tier?: string }; coverage?: Json };
  const rows = report.categories.flatMap((c) => c.indicator_rows).sort((a, b) => byStr(a.id, b.id));

  const rules = new Map<string, Json>();
  const results: Json[] = [];
  const unlocated: Array<{ id: string; grade: number; reason: string }> = [];
  const seen = new Set<string>();
  const coverage = { measured: 0, estimated: 0, unknown: 0, not_applicable: 0, not_implemented: 0 };
  let complete = 0;

  for (const row of rows) {
    coverage[row.status as keyof typeof coverage] = (coverage[row.status as keyof typeof coverage] ?? 0) + 1;
    if (row.status !== 'measured' && row.status !== 'estimated') continue;
    const grade = row.score;
    if (grade == null || grade >= 3) continue;

    const provider = scan ? COMPLETE_PROVIDERS[row.id] : undefined;
    const occurrences = provider ? provider(scan!) : fromPointers(row);
    if (provider) complete++;
    if (occurrences.length === 0) {
      unlocated.push({ id: row.id, grade, reason: row.reason ?? '' });
      continue;
    }

    if (!rules.has(row.id)) {
      const rem = row.remediation;
      rules.set(row.id, {
        id: row.id,
        name: rubricName(row.id) ?? row.name,
        shortDescription: { text: rubricName(row.id) ?? row.name },
        ...(rem ? { help: { text: `Quick win: ${rem.quick_win}\nStructural fix: ${rem.structural}`, markdown: `**Quick win:** ${rem.quick_win}\n\n**Structural fix:** ${rem.structural}` } } : {}),
        helpUri: rubricUri(row.id),
      });
    }

    for (const o of occurrences) {
      const fp = fingerprint(row.id, o);
      // Two occurrences with one identity and one line are one alert; same identity on another line stays distinct.
      const dedupe = `${fp}|${o.line ?? 0}`;
      if (seen.has(dedupe)) continue;
      seen.add(dedupe);
      results.push({
        ruleId: row.id,
        level: sarifLevel(grade, row.status, o.pathClass),
        message: { text: `${row.name}: ${o.detail}${o.pathClass !== 'core' && o.pathClass !== 'non-core' ? ` (${o.pathClass} path)` : ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: o.uri, uriBaseId: '%SRCROOT%' }, ...(o.line ? { region: { startLine: o.line } } : {}) } }],
        partialFingerprints: { 'leapscore/v1': fp },
        properties: { status: row.status, grade, path_class: o.pathClass },
      });
    }
  }

  results.sort((a, b) => {
    const la = (a.locations as Json[])[0]!.physicalLocation as { artifactLocation: { uri: string }; region?: { startLine: number } };
    const lb = (b.locations as Json[])[0]!.physicalLocation as typeof la;
    return byStr(a.ruleId as string, b.ruleId as string) || byStr(la.artifactLocation.uri, lb.artifactLocation.uri) || (la.region?.startLine ?? 0) - (lb.region?.startLine ?? 0) || byStr(String(a.message && (a.message as Json).text), String(b.message && (b.message as Json).text));
  });
  unlocated.sort((a, b) => byStr(a.id, b.id));

  const meta = envelope.meta as unknown as { score_fingerprint?: string; runId?: string };
  const sortedRules = [...rules.values()].sort((a, b) => byStr(a.id as string, b.id as string));
  return {
    $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'leapscore-scan',
            version: input.engineVersion,
            informationUri: SITE_BASE_URL,
            rules: sortedRules,
          },
        },
        results,
        properties: {
          'leapscore:score_fingerprint': meta.score_fingerprint ?? '',
          'leapscore:run_id': meta.runId ?? '',
          'leapscore:coverage': coverage,
          'leapscore:complete_occurrence_rows': complete,
          'leapscore:unlocated_rows': unlocated,
          'leapscore:note': 'Results are the located occurrences of rows scoring below 3. Rows without a file location are listed in unlocated_rows; unknown, not-applicable and not-implemented rows produce no result.',
        },
      },
    ],
  };
}

export function renderSarif(input: SarifInput): string {
  return `${JSON.stringify(buildSarif(input), null, 2)}\n`;
}
