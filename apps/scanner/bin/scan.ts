#!/usr/bin/env tsx
/** apps/scanner/bin/scan.ts — thin workflow CLI over runUnifiedScan/runLocalScan + sealScan (spec: workflow-scan, scan-local)
 *  Shebang rule: keep the plain `env tsx` form — the package declares `bin`, so npm links
 *  this file into node_modules/.bin, where `npm run`/`npx`/package-internal installs put
 *  node_modules/.bin (and tsx) on PATH before invoking it. `env -S` breaks that path. */
import { mkdir, writeFile, readFile } from 'node:fs/promises';
import { stat } from 'node:fs/promises';
import { resolve, basename, dirname } from 'node:path';
import { runUnifiedScan } from '../src/scan/orchestrator';
import { runLocalScan } from '../src/scan/local';
import { resolveScanLimits, type ScanLimits } from '../src/scan/limits';
import { sealScan, CONTRACT_VERSION, localSlugFromPath, formatStdout } from '../src/scan/scoring/seal';
import { isPqcProfile, evaluatePqcGate, pqcSummaryLine } from '../src/scan/scoring/pqc';
import { renderHtml, renderMarkdown } from '../src/scan/render';
import { renderCbom, cbomInputFrom } from '../src/scan/cbom';
import { renderSarif } from '../src/scan/sarif';
import type { CryptoScan } from '../src/scan/crypto';
import { renderBadgeSvg, renderPqcBadgeSvg, renderBadgeSnippet } from '../src/scan/badge';
import { computeDelta, formatDeltaLine, ratchetOutcome, type RatchetOutcome } from '../src/scan/diff';
import {
  assertContractVersion,
  BAND_FLOORS,
  DEFAULT_PQC_PROFILE,
  PQC_PROFILES,
  PQC_VERDICT_RANK,
  isPqcRankedVerdict,
  bandThresholdFor,
  badgeViewModel,
  pqcBadgeViewModel,
  type PqcBadgeViewModel,
  isDeltaDocument,
  type BadgeViewModel,
  type DeltaDocument,
  type NextBandPath,
  type PqcProfile,
  type PqcRankedVerdict,
  type PqcReadiness,
  type ReportEnvelope,
  type ReportIdentity,
} from '@leapscore/contracts';

export const USAGE = `leapscore-scan [scan] [<path> | --repo <owner/repo>] --out <dir> [--strict] [--fail-under <0-100> | --fail-under-band <critical|high|moderate|low>] [--baseline <report.json> [--ratchet[=<tolerance-pp>]]] [--badge <path>] [--pqc-badge <path>] [--cbom <path>] [--sarif <path>] [--sha <sha>] [--engine-ref <sha>] [--score-policy frozen|legacy] [--pqc-profile nist|cnsa2] [--pqc-min-verdict <verdict> [--pqc-strict]] [--limits relaxed|bounded] [--limit <name>=<value>]...

  scan <path>             Local directory scan (default entry): no clone, no GH-API, 28 local detectors
  --repo <owner/repo>     Remote scan subject as owner/repo (no https:// prefix, no .git suffix)
  --sha <sha>             Reserved — any non-empty value is rejected (pinning not yet supported)
  --out <dir>             Report directory: writes report.json + report.html + report.md (all three, every sealed run)
  --strict                Zero-socket mode: any network attempt aborts (vendored snapshots only). Conflicts with --repo.
  --fail-under <0-100>    Exit 3 when the sealed score is below <n> (files are still written)
  --fail-under-band <b>   Band-native gate: exit 3 below the named band's floor (critical|high|moderate|low).
                          Mutually exclusive with --fail-under in one invocation.
  --baseline <report.json>
                          Compare against a previously sealed report: writes report.delta.json beside the sealed
                          trio and prints one delta summary line after the sealed-run line. The sealed files are
                          byte-identical to an unbaselined run.
  --ratchet[=<tolerance-pp>]
                          Gate on the code-attributable part of the delta (default tolerance 0pp): exit 3 when it
                          falls beyond tolerance, exit 2 when the comparison is incomparable — a gate that cannot
                          evaluate never passes. Requires --baseline.
  --badge <path>          Write a self-contained score badge SVG at <path> plus its embed snippet
                          (<name>.snippet.md) beside it. Derived from the sealed envelope only: no change to the
                          report trio or the score fingerprint. Refuses fixtures and delta documents.
  --pqc-badge <path>      Write a self-contained PQC readiness badge SVG at <path> plus its embed snippet
                          (<name>.snippet.md). Derived from report.pqc only. A refusal (no PQC block, sample) is
                          reported on stderr and does not change the exit code.
  --cbom <path>           Write a CycloneDX 1.6 cryptographic bill of materials (JSON) at <path>: every algorithm, key
                          material, protocol and crypto library the crypto walk saw, with file and line. Derived from
                          the scan only: no change to the report or score fingerprint. Written even when a gate trips.
  --sarif <path>          Write a SARIF 2.1.0 log (JSON) at <path>: one result per located occurrence of every row
                          scoring below 3 (every SEC-11/SEC-12 finding; other rows from their evidence pointers).
                          Rows with no file location are listed in the run properties, never invented. Derived from
                          the scan only: no change to the report or score fingerprint. Written even when a gate trips.
  --engine-ref <sha>      Pinned engine ref for meta.engineSha7 identity (else LEAPSCORE_SHA/git/unknown)
  --score-policy <p>      Headline policy: frozen (default; unknowns disclosed as unscored) or legacy (renormalized reference as headline, one-release escape hatch)
  --pqc-profile <p>       PQC readiness standard: nist (default; NIST IR 8547) or cnsa2 (CNSA 2.0). Changes only the PQC
                          block: the headline, rows and score fingerprint are identical under either profile.
  --pqc-min-verdict <v>   Exit 3 when the sealed PQC verdict ranks below <v> (quantum-safe|in-transition|migration-owed|
                          not-started). An unranked verdict (no-crypto-in-source, insufficient-data) passes with a warning.
  --pqc-strict            Make an unranked PQC verdict trip --pqc-min-verdict too. Requires --pqc-min-verdict. Not the
                          offline --strict flag: allowed with --repo and not part of the fingerprint.
  --limits <profile>      Coverage limits: relaxed (default; no aggregate read/count budgets, 30 min killer) or
                          bounded (the fixed budgets, 240s killer). Env: LEAPSCORE_LIMITS=<profile>[,<name>=<value>...].
                          A non-bounded profile is recorded in meta.limits and joins the score fingerprint.
  --limit <name>=<value>  Override one coverage limit on top of the profile (repeatable): read-budget, identity-budget,
                          clone-budget (sizes, e.g. 64MB), sample-files, tree-depth, secrets-files, secrets-commits,
                          source-files, test-files, churn-commits (counts), killer (duration, e.g. 30m); "unlimited"
                          lifts a size or count. Per-file safety caps and path filters are not overridable.
  --help                  Print this usage

  Exits: 0 pass · 1 crash · 2 usage-or-refused · 3 threshold trip (--fail-under / --fail-under-band / --pqc-min-verdict) or ratchet trip (--ratchet)
  Stdout: one line — score/band, gates, coverage, threshold state, compact next-band path clause when the
  sealed report carries a path, then the band-specific next step with the tracked assessment URL once (final token).
  With --baseline, one additional delta summary line follows the sealed-run line. A PQC line follows them:
  "PQC: <verdict> (<score>/100 | unscored, <standard>)", plus the gate state when --pqc-min-verdict is set.

  Issue surfacing moved to the standalone app: use \`surface --from <dir>/report.json --repo <owner/repo>\`
  (apps/surface) instead of the removed --surface / --surface-from flags.`;

export const SURFACE_MOVED_HINT = `issue surfacing moved out of leapscore-scan: use \`surface --from <envelope.json> --repo <owner/repo>\` (apps/surface) instead of --surface / --surface-from`;

export const EXIT_OK = 0;
export const EXIT_CRASH = 1;
export const EXIT_USAGE = 2;
export const EXIT_THRESHOLD = 3;

export type ParsedArgs = {
  path?: string;
  repo?: string;
  sha?: string;
  out?: string;
  engineRef?: string;
  strict?: boolean;
  failUnder?: string;
  failUnderBand?: string;
  baseline?: string;
  /** `true` for a bare `--ratchet` (tolerance 0), or the raw tolerance text. */
  ratchet?: true | string;
  /** Output path for the score badge SVG; unset = no badge written. */
  badge?: string;
  /** Output path for the PQC readiness badge SVG; unset = none written. */
  pqcBadge?: string;
  /** Output path for the CycloneDX CBOM; unset = none written. */
  cbom?: string;
  sarif?: string;
  scorePolicy?: string;
  /** `--pqc-profile`, `--pqc-min-verdict`, `--pqc-strict` (pqc-readiness). */
  pqcProfile?: string;
  pqcMinVerdict?: string;
  pqcStrict?: boolean;
  /** `--limits <profile>` (scan-limits). */
  limits?: string;
  /** Repeatable `--limit <name>=<value>` overrides, in order. */
  limitOverrides?: string[];
  surface?: boolean;
  surfaceFrom?: string;
  repoA?: string;
  runUrl?: string;
  help?: boolean;
};

export function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = {};
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--strict') out.strict = true;
    else if (a === '--surface') out.surface = true;
    else if (a === '--repo') out.repo = argv[++i];
    else if (a === '--sha') out.sha = argv[++i];
    else if (a === '--out') out.out = argv[++i];
    else if (a === '--engine-ref') out.engineRef = argv[++i];
    else if (a === '--fail-under') out.failUnder = argv[++i];
    else if (a === '--fail-under-band') out.failUnderBand = argv[++i];
    else if (a === '--baseline') out.baseline = argv[++i];
    // Bare `--ratchet` means tolerance 0; an adjacent numeric token (a tolerance
    // never starts with a path separator or a flag) is consumed as the value.
    else if (a === '--ratchet') {
      const next = argv[i + 1];
      if (next != null && /^\d+(\.\d+)?$/.test(next)) {
        out.ratchet = next;
        i++;
      } else {
        out.ratchet = true;
      }
    } else if (a.startsWith('--ratchet=')) out.ratchet = a.slice('--ratchet='.length);
    else if (a === '--badge') out.badge = argv[++i] ?? '';
    else if (a === '--pqc-badge') out.pqcBadge = argv[++i] ?? '';
    else if (a === '--cbom') out.cbom = argv[++i] ?? '';
    else if (a === '--sarif') out.sarif = argv[++i] ?? '';
    else if (a === '--score-policy') out.scorePolicy = argv[++i];
    else if (a === '--pqc-profile') out.pqcProfile = argv[++i] ?? '';
    else if (a === '--pqc-min-verdict') out.pqcMinVerdict = argv[++i] ?? '';
    else if (a === '--pqc-strict') out.pqcStrict = true;
    else if (a === '--limits') out.limits = argv[++i] ?? '';
    else if (a === '--limit') (out.limitOverrides ??= []).push(argv[++i] ?? '');
    else if (a.startsWith('--limits=')) out.limits = a.slice('--limits='.length);
    else if (a.startsWith('--limit=')) (out.limitOverrides ??= []).push(a.slice('--limit='.length));
    else if (a === '--surface-from') out.surfaceFrom = argv[++i];
    else if (a === '--repo-a') out.repoA = argv[++i];
    else if (a === '--run-url') out.runUrl = argv[++i];
    else if (a.startsWith('--repo=')) out.repo = a.slice('--repo='.length);
    else if (a.startsWith('--sha=')) out.sha = a.slice('--sha='.length);
    else if (a.startsWith('--out=')) out.out = a.slice('--out='.length);
    else if (a.startsWith('--engine-ref=')) out.engineRef = a.slice('--engine-ref='.length);
    else if (a.startsWith('--fail-under=')) out.failUnder = a.slice('--fail-under='.length);
    else if (a.startsWith('--fail-under-band=')) out.failUnderBand = a.slice('--fail-under-band='.length);
    else if (a.startsWith('--baseline=')) out.baseline = a.slice('--baseline='.length);
    else if (a.startsWith('--badge=')) out.badge = a.slice('--badge='.length);
    else if (a.startsWith('--pqc-badge=')) out.pqcBadge = a.slice('--pqc-badge='.length);
    else if (a.startsWith('--cbom=')) out.cbom = a.slice('--cbom='.length);
    else if (a.startsWith('--sarif=')) out.sarif = a.slice('--sarif='.length);
    else if (a.startsWith('--score-policy=')) out.scorePolicy = a.slice('--score-policy='.length);
    else if (a.startsWith('--pqc-profile=')) out.pqcProfile = a.slice('--pqc-profile='.length);
    else if (a.startsWith('--pqc-min-verdict=')) out.pqcMinVerdict = a.slice('--pqc-min-verdict='.length);
    else if (a.startsWith('--surface-from=')) out.surfaceFrom = a.slice('--surface-from='.length);
    else if (a.startsWith('--repo-a=')) out.repoA = a.slice('--repo-a='.length);
    else if (a.startsWith('--run-url=')) out.runUrl = a.slice('--run-url='.length);
    else if (a.startsWith('--strict=')) throw new Error(`unknown flag ${a}\n${USAGE}`);
    else if (a.startsWith('--')) throw new Error(`unknown flag ${a}\n${USAGE}`);
    else positionals.push(a);
  }
  // Optional `scan` verb + optional <path> positional.
  const rest = positionals[0] === 'scan' ? positionals.slice(1) : positionals;
  if (rest.length > 1) throw new Error(`unexpected argument ${JSON.stringify(rest[1])}\n${USAGE}`);
  if (rest.length === 1) out.path = rest[0];
  return out;
}

export function parseFailUnder(raw: string | undefined): number | undefined {
  if (raw == null) return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 100) {
    throw new Error(`invalid --fail-under ${JSON.stringify(raw)}: expected a number 0-100\n${USAGE}`);
  }
  return n;
}

/** Band-native threshold: only the public band vocabulary is accepted, and the
 *  name resolves to its contract floor (band-path D4) — no second table. */
export function parseFailUnderBand(raw: string | undefined): string | undefined {
  if (raw == null || raw.trim() === '') return undefined;
  const name = raw.trim().toLowerCase();
  if (bandThresholdFor(name) === undefined) {
    throw new Error(`invalid --fail-under-band ${JSON.stringify(raw)}: expected critical|high|moderate|low\n${USAGE}`);
  }
  return name;
}

/** `--pqc-profile`: only the profiles the shared contract names (pqc-readiness). */
export function parsePqcProfile(raw: string | undefined): PqcProfile {
  if (raw == null) return DEFAULT_PQC_PROFILE;
  if (isPqcProfile(raw)) return raw;
  throw new Error(`invalid --pqc-profile ${JSON.stringify(raw)}: expected ${PQC_PROFILES.join('|')}\n${USAGE}`);
}

/** `--pqc-min-verdict`: a ranked verdict only — an unranked verdict has no rank to compare against. */
export function parsePqcMinVerdict(raw: string | undefined): PqcRankedVerdict | undefined {
  if (raw == null) return undefined;
  if (isPqcRankedVerdict(raw)) return raw;
  throw new Error(`invalid --pqc-min-verdict ${JSON.stringify(raw)}: expected ${Object.keys(PQC_VERDICT_RANK).join('|')}\n${USAGE}`);
}

export type ScorePolicy = 'frozen' | 'legacy';

export function parseScorePolicy(raw: string | undefined): ScorePolicy {
  if (raw == null || raw === '') return 'frozen';
  if (raw === 'frozen' || raw === 'legacy') return raw;
  throw new Error(`invalid --score-policy ${JSON.stringify(raw)}: expected frozen|legacy\n${USAGE}`);
}

/** `--badge` takes an output path. An empty value (bare flag, `--badge=`) is a
 *  usage error rather than "no badge": silently dropping the artifact the caller
 *  asked for is the failure mode this flag exists to avoid. */
export function parseBadgePath(raw: string | undefined): string | undefined {
  if (raw == null) return undefined;
  if (raw.trim() === '') {
    throw new Error(`missing value for --badge <path>: expected an output path for the badge SVG\n${USAGE}`);
  }
  return raw;
}

/** Snippet written beside the badge SVG: `badge.svg` → `badge.snippet.md`. */
export function badgeSnippetPath(badgePath: string): string {
  return `${badgePath.replace(/\.svg$/i, '')}.snippet.md`;
}

export type PqcBadgeWriteResult =
  | { ok: true; svgPath: string; snippetPath: string; viewModel: PqcBadgeViewModel }
  | { ok: false; detail: string };

/** Write the PQC readiness badge and its snippet from a sealed envelope. Same rules as the score badge: a derived
 * view, nothing else touched, and a refusal (no `report.pqc`, sample, delta) writes no file (pqc-badge). */
export async function writePqcBadgeArtifacts(envelope: unknown, badgePath: string): Promise<PqcBadgeWriteResult> {
  let viewModel: PqcBadgeViewModel;
  try {
    viewModel = pqcBadgeViewModel(envelope);
  } catch (e) {
    return { ok: false, detail: e instanceof Error ? e.message : String(e) };
  }
  const svg = renderPqcBadgeSvg(viewModel);
  const snippet = renderBadgeSnippet(viewModel, { svgPath: badgePath });
  await mkdir(dirname(resolve(badgePath)), { recursive: true });
  await writeFile(badgePath, svg, 'utf8');
  const snippetPath = badgeSnippetPath(badgePath);
  await writeFile(snippetPath, `${snippet.markdown}\n\n${snippet.html}\n`, 'utf8');
  return { ok: true, svgPath: badgePath, snippetPath, viewModel };
}

export type BadgeWriteResult =
  | { ok: true; svgPath: string; snippetPath: string; viewModel: BadgeViewModel }
  | { ok: false; detail: string };

/**
 * Write the badge SVG and its embed snippet from a sealed envelope. The badge
 * is a derived view: this writes two new files and touches nothing else. A
 * fixture or delta envelope is refused with the reason and no file is written
 * (score-badge D10) — never an empty or fabricated artifact.
 */
export async function writeBadgeArtifacts(envelope: unknown, badgePath: string): Promise<BadgeWriteResult> {
  let viewModel: BadgeViewModel;
  try {
    viewModel = badgeViewModel(envelope);
  } catch (e) {
    return { ok: false, detail: e instanceof Error ? e.message : String(e) };
  }
  const svg = renderBadgeSvg(viewModel);
  const snippet = renderBadgeSnippet(viewModel, { svgPath: badgePath });
  await mkdir(dirname(resolve(badgePath)), { recursive: true });
  await writeFile(badgePath, svg, 'utf8');
  const snippetPath = badgeSnippetPath(badgePath);
  await writeFile(snippetPath, `${snippet.markdown}\n\n${snippet.html}\n`, 'utf8');
  return { ok: true, svgPath: badgePath, snippetPath, viewModel };
}

/** Ratchet tolerance in headline points: bare `--ratchet` is 0 (design D7 —
 *  the default is zero and is configurable), a supplied value must be a
 *  non-negative finite number. */
export function parseRatchetTolerance(raw: true | string | undefined): number | undefined {
  if (raw == null) return undefined;
  if (raw === true) return 0;
  const n = Number(raw);
  if (raw.trim() === '' || !Number.isFinite(n) || n < 0) {
    throw new Error(`invalid --ratchet ${JSON.stringify(raw)}: expected a non-negative tolerance in points, e.g. --ratchet or --ratchet=2.5\n${USAGE}`);
  }
  return n;
}

export type BaselineLoadResult =
  | { ok: true; envelope: ReportEnvelope }
  | { ok: false; detail: string };

/** A baseline is a previously sealed envelope on disk. A delta document is
 *  explicitly refused rather than half-read (design D9 / run-diff: the delta is
 *  never an envelope); a readable JSON that is neither is refused too. */
export function validateBaselineDocument(raw: unknown, label = 'baseline'): BaselineLoadResult {
  if (isDeltaDocument(raw)) {
    return { ok: false, detail: `${label} is a run-diff delta document, not a sealed report — pass the report.json envelope it was derived from` };
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, detail: `${label} is not a sealed report envelope (expected a JSON object)` };
  }
  const env = raw as Partial<ReportEnvelope>;
  if (!env.meta || typeof env.meta !== 'object' || !env.report || typeof env.report !== 'object') {
    return { ok: false, detail: `${label} is not a sealed report envelope (missing meta or report)` };
  }
  if (typeof env.meta.runId !== 'string' || !env.meta.runId) {
    return { ok: false, detail: `${label} is not a sealed report envelope (meta.runId missing)` };
  }
  try {
    assertContractVersion(env as ReportEnvelope);
  } catch (e) {
    return { ok: false, detail: `${label}: ${e instanceof Error ? e.message : String(e)}` };
  }
  return { ok: true, envelope: env as ReportEnvelope };
}

/** Read + validate the baseline before any scan work starts: an unreadable,
 *  missing, or non-envelope file is a usage-or-refused exit with no report
 *  written (scan-local: unreadable baseline is refused before work). */
export async function loadBaselineEnvelope(
  path: string,
  readFileImpl: (p: string, enc: 'utf8') => Promise<string> = readFile,
): Promise<BaselineLoadResult> {
  let text: string;
  try {
    text = await readFileImpl(path, 'utf8');
  } catch (e) {
    const detail = (e instanceof Error ? e.message : String(e)).slice(0, 200);
    return { ok: false, detail: `cannot read baseline ${path}: ${detail}` };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    const detail = (e instanceof Error ? e.message : String(e)).slice(0, 200);
    return { ok: false, detail: `baseline ${path} is not valid JSON: ${detail}` };
  }
  return validateBaselineDocument(raw, `baseline ${path}`);
}

export function validateRepo(raw: string | undefined): string {
  if (!raw || !raw.trim()) throw new Error(`missing --repo (expected owner/repo, e.g. vercel/next.js)\n${USAGE}`);
  const v = raw.trim();
  if (/^https?:\/\//i.test(v) || /^github\.com\//i.test(v)) {
    throw new Error(`invalid --repo ${JSON.stringify(v)}: expected owner/repo without https:// prefix (e.g. vercel/next.js)`);
  }
  if (/\.git$/i.test(v)) {
    throw new Error(`invalid --repo ${JSON.stringify(v)}: expected owner/repo without .git suffix (e.g. vercel/next.js)`);
  }
  if (!/^[\w.-]+\/[\w.-]+$/.test(v)) {
    throw new Error(`invalid --repo ${JSON.stringify(v)}: expected owner/repo (e.g. vercel/next.js)`);
  }
  return v;
}

/** Post-seal threshold evaluation (scan-local): numeric or band floor, the
 * band name resolving through the contract vocabulary (band-path D4), and
 * either gate failing closed on a suppressed headline — no stated score never
 * passes. D6 makes the two gates mutually exclusive, so at most one is set. */
export function gateOutcome(
  score: number,
  opts: { failUnder?: number; failUnderBand?: string; suppressed?: boolean },
): { tripped: boolean; thresholdState: string } {
  const numericTrip = opts.failUnder != null && (!!opts.suppressed || score < opts.failUnder);
  const bandFloor = opts.failUnderBand != null ? bandThresholdFor(opts.failUnderBand) : undefined;
  const bandTrip = opts.failUnderBand != null && (!!opts.suppressed || score < (bandFloor ?? Number.POSITIVE_INFINITY));
  const thresholdState = opts.failUnder != null
    ? ` threshold:${numericTrip ? 'trip' : 'pass'}(fail-under ${opts.failUnder})`
    : opts.failUnderBand != null
      ? ` threshold:${bandTrip ? 'trip' : 'pass'}(fail-under-band ${opts.failUnderBand})`
      : '';
  return { tripped: numericTrip || bandTrip, thresholdState };
}

/** Refused reasons that map to exit 2 (unsupported input / honest refusal). Everything else refused → crash (1). */
const EXIT2_REASONS = new Set([
  'not_found',
  'private_requires_app',
  'rate-limited',
  'unsupported_host',
  'invalid_url',
  'missing_repo',
  'bad_path',
  'strict_conflict',
]);

export function exitCodeForReason(reason: string): number {
  return EXIT2_REASONS.has(reason) ? 2 : 1;
}

export function refusalHint(reason: string): string {
  if (reason === 'private_requires_app') {
    return 'private repo — provide a PAT/App token with contents:read on the target (e.g. LEAPSCORE_TOKEN); GITHUB_TOKEN from another repo cannot read private repos';
  }
  if (reason === 'not_found') {
    return 'repo not found or invisible to the token (private repos need a PAT/App token with contents:read)';
  }
  if (reason === 'rate-limited') return 'GitHub rate limit exhausted — retry later or provide a token with more quota';
  if (reason === 'bad_path') return 'provide an existing local directory to scan';
  if (reason === 'strict_conflict') return '--strict scans a local path only; drop --repo or drop --strict';
  return '';
}

export type MainOpts = {
  env?: NodeJS.ProcessEnv;
  stdout?: (s: string) => void;
  stderr?: (s: string) => void;
};

export async function main(argv: string[], opts: MainOpts = {}): Promise<number> {
  const env = opts.env ?? process.env;
  const stdout = opts.stdout ?? ((s: string) => process.stdout.write(s + '\n'));
  const stderr = opts.stderr ?? ((s: string) => process.stderr.write(s + '\n'));

  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  if (args.help) {
    stdout(USAGE);
    return EXIT_OK;
  }
  // --surface / --surface-from were removed: surfacing lives in apps/surface now.
  if (args.surfaceFrom || args.surface) {
    stderr(SURFACE_MOVED_HINT);
    return EXIT_USAGE;
  }
  // --strict + --repo is a usage error rejected before any work.
  if (args.strict && args.repo != null) {
    stderr(`refused (strict_conflict): --strict cannot be combined with --repo — ${refusalHint('strict_conflict')}`);
    return EXIT_USAGE;
  }
  if (args.sha != null && args.sha !== '') {
    stderr(`--sha pinning not yet supported (got ${JSON.stringify(args.sha)}); re-run without --sha to scan default-branch HEAD`);
    return EXIT_USAGE;
  }
  let failUnder: number | undefined;
  try {
    failUnder = parseFailUnder(args.failUnder);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  let failUnderBand: string | undefined;
  try {
    failUnderBand = parseFailUnderBand(args.failUnderBand);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  // D6: the two gates are mutually exclusive in one invocation — refused as a
  // usage error before any work begins (no scan, no report files).
  if (failUnder != null && failUnderBand != null) {
    stderr(`--fail-under and --fail-under-band conflict: set one gate per invocation (the conjunction is just the stricter floor)\n${USAGE}`);
    return EXIT_USAGE;
  }
  let scorePolicy: ScorePolicy;
  try {
    scorePolicy = parseScorePolicy(args.scorePolicy);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  // PQC readiness flags (pqc-readiness): validated before any work, like every other flag.
  let pqcProfile: PqcProfile;
  let pqcMinVerdict: PqcRankedVerdict | undefined;
  try {
    pqcProfile = parsePqcProfile(args.pqcProfile);
    pqcMinVerdict = parsePqcMinVerdict(args.pqcMinVerdict);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  if (args.pqcStrict && pqcMinVerdict == null) {
    stderr(`--pqc-strict requires --pqc-min-verdict <verdict>: there is no PQC gate to make strict\n${USAGE}`);
    return EXIT_USAGE;
  }
  // Coverage limits (scan-limits): resolved once, before any work; an unknown
  // profile, key, or value is a usage error that writes nothing.
  let limits: ScanLimits;
  try {
    limits = resolveScanLimits({ flag: args.limits, overrides: args.limitOverrides, env, entryPoint: 'cli' });
  } catch (e) {
    stderr(`${e instanceof Error ? e.message : String(e)}\n${USAGE}`);
    return EXIT_USAGE;
  }
  let badgePath: string | undefined;
  let pqcBadgePath: string | undefined;
  let cbomPath: string | undefined;
  let sarifPath: string | undefined;
  try {
    badgePath = parseBadgePath(args.badge);
    if (args.pqcBadge != null && args.pqcBadge.trim() === '') {
      throw new Error(`missing value for --pqc-badge <path>: expected an output path for the PQC badge SVG\n${USAGE}`);
    }
    pqcBadgePath = args.pqcBadge;
    if (args.cbom != null && args.cbom.trim() === '') {
      throw new Error(`missing value for --cbom <path>: expected an output path for the CycloneDX CBOM\n${USAGE}`);
    }
    cbomPath = args.cbom;
    if (args.sarif != null && args.sarif.trim() === '') {
      throw new Error(`missing value for --sarif <path>: expected an output path for the SARIF log\n${USAGE}`);
    }
    sarifPath = args.sarif;
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  // The ratchet is a delta gate: without a baseline there is no comparison to
  // gate, so the combination is a usage error before any work.
  if (args.ratchet != null && args.baseline == null) {
    stderr(`--ratchet requires --baseline <report.json>: there is no delta to gate without a comparison\n${USAGE}`);
    return EXIT_USAGE;
  }
  let ratchet: number | undefined;
  try {
    ratchet = parseRatchetTolerance(args.ratchet);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return EXIT_USAGE;
  }
  // Read + validate the baseline before any scan work: a missing, unreadable, or
  // non-envelope file refuses here and writes nothing (scan-local).
  let baseline: ReportEnvelope | undefined;
  if (args.baseline != null) {
    const loaded = await loadBaselineEnvelope(args.baseline);
    if (!loaded.ok) {
      stderr(`refused (baseline): ${loaded.detail}`);
      return EXIT_USAGE;
    }
    baseline = loaded.envelope;
  }
  if (!args.out) {
    stderr(`missing --out <dir>\n${USAGE}`);
    return EXIT_USAGE;
  }
  const outDir = args.out;

  const useLocal = args.path != null || args.repo == null;
  if (useLocal && !args.path) {
    stderr(`missing scan <path> or --repo <owner/repo>\n${USAGE}`);
    return EXIT_USAGE;
  }

  const startMs = Date.now();
  const trace: Array<{ ts: number; elapsedMs: number; label: string; type?: string }> = [];

  if (useLocal) {
    return await runLocalMain(args.path!, { env, stdout, stderr, outDir, startMs, trace, failUnder, failUnderBand, scorePolicy, pqcProfile, pqcMinVerdict, pqcStrict: !!args.pqcStrict, limits, strict: !!args.strict, engineRef: args.engineRef, baseline, ratchet, badge: badgePath, pqcBadge: pqcBadgePath, cbom: cbomPath, sarif: sarifPath });
  }
  const repo = validateRepoSafe(args.repo, stderr);
  if (!repo) return EXIT_USAGE;
  return await runRemoteMain(repo, { env, stdout, stderr, outDir, startMs, trace, failUnder, failUnderBand, scorePolicy, pqcProfile, pqcMinVerdict, pqcStrict: !!args.pqcStrict, limits, engineRef: args.engineRef, baseline, ratchet, badge: badgePath, pqcBadge: pqcBadgePath, cbom: cbomPath, sarif: sarifPath });
}

function validateRepoSafe(raw: string | undefined, stderr: (s: string) => void): string | null {
  try {
    return validateRepo(raw);
  } catch (e) {
    stderr(e instanceof Error ? e.message : String(e));
    return null;
  }
}

type RunOpts = {
  env: NodeJS.ProcessEnv;
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  outDir: string;
  startMs: number;
  trace: Array<{ ts: number; elapsedMs: number; label: string; type?: string }>;
  failUnder: number | undefined;
  /** Public band name (critical|high|moderate|low); mutex with failUnder. */
  failUnderBand: string | undefined;
  scorePolicy: ScorePolicy;
  /** PQC readiness profile and opt-in verdict gate (pqc-readiness). */
  pqcProfile?: PqcProfile;
  pqcMinVerdict?: PqcRankedVerdict;
  pqcStrict?: boolean;
  /** Effective coverage limits (scan-limits), resolved by `main` before any
   * work. Absent (direct callers) means plain `bounded`. */
  limits?: ScanLimits;
  engineRef?: string;
  /** Parsed + validated baseline envelope; absent for an unbaselined run. */
  baseline?: ReportEnvelope;
  /** Ratchet tolerance in points; defined only when --baseline --ratchet was set. */
  ratchet?: number;
  /** Output path for the badge SVG; unset = no badge written. */
  badge?: string;
  /** Output path for the PQC badge SVG; unset = none written. */
  pqcBadge?: string;
  /** Output path for the CycloneDX CBOM; unset = none written. */
  cbom?: string;
  sarif?: string;
  /** The shared crypto walk's result and the sealed facts, for the CBOM (set by the run, not the caller). */
  cryptoScan?: CryptoScan | null;
  facts?: unknown[];
};

async function runLocalMain(
  targetPath: string,
  o: RunOpts & { strict: boolean },
): Promise<number> {
  const absPath = resolve(targetPath);
  try {
    const st = await stat(absPath);
    if (!st.isDirectory()) {
      o.stderr(`refused (bad_path): not a directory: ${targetPath} — ${refusalHint('bad_path')}`);
      return EXIT_USAGE;
    }
  } catch {
    o.stderr(`refused (bad_path): path does not exist: ${targetPath} — ${refusalHint('bad_path')}`);
    return EXIT_USAGE;
  }

  o.trace.push({ ts: 0, elapsedMs: 0, label: `Starting local scan — ${basename(absPath)}`, type: 'start' });
  let budgetMs = 0;
  let facts: unknown[] = [];
  let snapshot: Record<string, unknown> | null = null;
  let identity: RenderInput['identity'] | undefined;
  let scanId: string | undefined;
  let cryptoScan: CryptoScan | null | undefined;
  try {
    // LEAPSCORE_KILLER_MS is folded into the resolved limits' killer.
    const gen = runLocalScan(absPath, { strict: o.strict, limits: o.limits });
    for await (const evt of gen) {
      if (evt.type === 'meta') {
        budgetMs = (evt.budgetMs as number) ?? 0;
        o.trace.push({ ts: Date.now() - o.startMs, elapsedMs: Date.now() - o.startMs, label: (evt.milestone as string) ?? `Budget ${Math.ceil(budgetMs / 1000)}s`, type: 'meta' });
      } else if (evt.type === 'progress') {
        const m = evt.milestone as string | undefined;
        if (m) o.trace.push({ ts: Date.now() - o.startMs, elapsedMs: Date.now() - o.startMs, label: m, type: 'progress' });
      } else if (evt.type === 'trace') {
        o.trace.push({
          ts: (evt.elapsedMs as number) ?? Date.now() - o.startMs,
          elapsedMs: (evt.elapsedMs as number) ?? Date.now() - o.startMs,
          label: (evt.label as string) ?? '',
          type: 'trace',
        });
      } else if (evt.type === 'run-failure') {
        // Killer timeout (4.1): run failure — no headline, no report files, exit 1.
        const reason = String((evt.reason as string) ?? 'budget-exceeded');
        const detail = String((evt.detail as string) ?? '').slice(0, 300);
        o.stderr(`crash (${reason}): ${detail}`);
        return EXIT_CRASH;
      } else if (evt.type === 'refused') {
        const reason = String((evt.reason as string) ?? 'crash');
        const detail = String((evt.detail as string) ?? '').slice(0, 500);
        const hint = refusalHint(reason);
        o.stderr(`refused (${reason}): ${detail}${hint ? ` — ${hint}` : ''}`);
        return exitCodeForReason(reason);
      } else if (evt.type === 'done') {
        facts = (evt.facts as unknown[]) ?? [];
        snapshot = evt.snapshot as Record<string, unknown>;
        identity = (evt as { identity?: RenderInput['identity'] }).identity;
        scanId = evt.id as string | undefined;
        cryptoScan = (evt as { cryptoScan?: CryptoScan | null }).cryptoScan;
        break;
      }
    }
  } catch (e) {
    o.stderr(`crash: ${(e instanceof Error ? e.message : String(e)).slice(0, 500)}`);
    return EXIT_CRASH;
  }

  if (!snapshot) {
    o.stderr('crash: scan ended without facts');
    return EXIT_CRASH;
  }

  const sorted = [...facts].sort((a, b) => String((a as { detectorId?: string }).detectorId ?? '').localeCompare(String((b as { detectorId?: string }).detectorId ?? '')));
  const sealed = sealScan({
    facts: sorted as never,
    snapshot: snapshot as Record<string, unknown>,
    budgetMs,
    startMs: o.startMs,
    trace: o.trace as never,
    identity,
    engineRef: o.engineRef,
    env: o.env as NodeJS.ProcessEnv,
    // 2.3: engine identity from release metadata (--engine-ref / LEAPSCORE_SHA),
    // never `git rev-parse` in the caller's working tree.
    execImpl: () => { throw new Error('no consumer-tree git'); },
    scanId,
    repo: basename(absPath),
    subjectSlug: localSlugFromPath(basename(absPath)),
    // Name-only: a local report must never publish the machine path (scan-local).
    repoUrl: `file://${basename(absPath)}`,
    strict: o.strict,
    scorePolicy: o.scorePolicy,
    pqcProfile: o.pqcProfile,
    limits: o.limits,
  });

  o.cryptoScan = cryptoScan;
  o.facts = sorted;
  return await writeReportsAndExit(sealed, o);
}

async function runRemoteMain(repo: string, o: RunOpts): Promise<number> {
  const token = o.env.GH_TOKEN ?? o.env.GITHUB_TOKEN;
  const repoUrl = `https://github.com/${repo}`;
  o.trace.push({ ts: 0, elapsedMs: 0, label: `Starting scan — ${repo}`, type: 'start' });

  let budgetMs = 0;
  let facts: never[] | unknown[] = [];
  let snapshot: unknown = null;
  let identity: RenderInput['identity'] | undefined;
  let scanId: string | undefined;
  let cryptoScan: CryptoScan | null | undefined;
  try {
    // LEAPSCORE_KILLER_MS is folded into the resolved limits' killer.
    const gen = runUnifiedScan(repoUrl, { ...(token ? { token } : {}), limits: o.limits });
    for await (const evt of gen) {
      if (evt.type === 'meta') {
        budgetMs = evt.budgetMs ?? 0;
        o.trace.push({ ts: Date.now() - o.startMs, elapsedMs: Date.now() - o.startMs, label: (evt as { milestone?: string }).milestone ?? `Budget ${Math.ceil(budgetMs / 1000)}s`, type: 'meta' });
      } else if (evt.type === 'progress') {
        const m = (evt as { milestone?: string }).milestone;
        if (m) o.trace.push({ ts: Date.now() - o.startMs, elapsedMs: Date.now() - o.startMs, label: m, type: 'progress' });
      } else if (evt.type === 'trace') {
        o.trace.push({
          ts: (evt.elapsedMs as number) ?? Date.now() - o.startMs,
          elapsedMs: (evt.elapsedMs as number) ?? Date.now() - o.startMs,
          label: (evt.label as string) ?? '',
          type: 'trace',
        });
      } else if (evt.type === 'run-failure') {
        // Killer timeout (4.1): run failure — no headline, no report files, exit 1.
        const reason = String((evt as { reason?: string }).reason ?? 'budget-exceeded');
        const detail = String((evt as { detail?: string }).detail ?? '').slice(0, 300);
        o.stderr(`crash (${reason}): ${detail}`);
        return EXIT_CRASH;
      } else if (evt.type === 'refused') {
        const reason = String((evt as { reason?: string }).reason ?? 'crash');
        const detail = String((evt as { detail?: string }).detail ?? '').slice(0, 500);
        const hint = refusalHint(reason);
        o.stderr(`refused (${reason}): ${detail}${hint ? ` — ${hint}` : ''}`);
        return exitCodeForReason(reason);
      } else if (evt.type === 'done') {
        facts = (evt.facts as unknown[]) ?? [];
        snapshot = evt.snapshot ?? null;
        identity = (evt as { identity?: RenderInput['identity'] }).identity;
        scanId = evt.id as string | undefined;
        cryptoScan = (evt as { cryptoScan?: CryptoScan | null }).cryptoScan;
        break;
      }
    }
  } catch (e) {
    o.stderr(`crash: ${(e instanceof Error ? e.message : String(e)).slice(0, 500)}`);
    return EXIT_CRASH;
  }

  if (!snapshot) {
    o.stderr('crash: scan ended without facts');
    return EXIT_CRASH;
  }

  const sorted = [...facts].sort((a, b) => String((a as { detectorId?: string }).detectorId ?? '').localeCompare(String((b as { detectorId?: string }).detectorId ?? '')));
  const sealed = sealScan({
    facts: sorted as never,
    snapshot: snapshot as Record<string, unknown>,
    budgetMs,
    startMs: o.startMs,
    trace: o.trace as never,
    identity,
    engineRef: o.engineRef,
    env: o.env as NodeJS.ProcessEnv,
    // 2.3: engine identity from release metadata (--engine-ref / LEAPSCORE_SHA),
    // never `git rev-parse` in the caller's working tree.
    execImpl: () => { throw new Error('no consumer-tree git'); },
    scanId,
    repo,
    strict: false,
    scorePolicy: o.scorePolicy,
    pqcProfile: o.pqcProfile,
    limits: o.limits,
  });

  o.cryptoScan = cryptoScan;
  o.facts = sorted;
  return await writeReportsAndExit(sealed, o);
}

export async function writeReportsAndExit(
  sealed: {
    report: unknown;
    meta: { runId: string; score: number; tier: string };
    traceToPersist: unknown;
    stdoutLine: string;
  },
  o: RunOpts,
): Promise<number> {
  const report = sealed.report as {
    headline: { score: number; tier: string; suppressed?: boolean; verdict?: string; gate_capped?: boolean; uncapped_tier?: string; capped_by_gates?: string[] };
    gates: unknown[];
    coverage: { measured: number; estimated: number; unknown: number };
    top_blockers: Array<{ row: string; name: string; points_lost: number; weight_pp: string; summary: string; evidence_file?: string; rule?: string }>;
    next_band_path?: NextBandPath;
    identity?: ReportIdentity;
    pqc?: PqcReadiness;
    categories: Array<{ id: string; name: string; category_score: number | null; weight: number; applicable: number }>;
    snapshot: { repo?: string; scanned_commit?: string; scanned_at?: string };
    status: string;
  };
  const suppressed = report.headline.suppressed === true;
  const meta = sealed.meta as { repo: string; repoSha: string; runId: string; score: number; tier: string; tier_legacy?: string; status: string };
  const renderInput = {
    score: report.headline.score,
    suppressed,
    fingerprint: (sealed.meta as { score_fingerprint?: string }).score_fingerprint,
    tier: report.headline.tier,
    tierLegacy: meta.tier_legacy,
    repo: meta.repo,
    repoSha: meta.repoSha,
    runId: meta.runId,
    scannedAt: String(report.snapshot?.scanned_at ?? ''),
    status: String(report.status ?? ''),
    coverage: report.coverage,
    gates: (report.gates ?? []) as RenderInput['gates'],
    topBlockers: (report.top_blockers ?? []) as RenderInput['topBlockers'],
    nextBandPath: report.next_band_path,
    identity: report.identity,
    pqc: report.pqc,
    gateCapped: report.headline.gate_capped === true,
    uncappedTier: report.headline.uncapped_tier,
    cappedByGates: report.headline.capped_by_gates,
    categories: (report.categories ?? []) as RenderInput['categories'],
  };
  await mkdir(o.outDir, { recursive: true });
  const envelope = { report: sealed.report, meta: sealed.meta, trace: sealed.traceToPersist, contractVersion: CONTRACT_VERSION };
  await writeFile(`${o.outDir}/report.json`, JSON.stringify(envelope, null, 2), 'utf8');
  await writeFile(`${o.outDir}/report.html`, renderHtml(renderInput), 'utf8');
  await writeFile(`${o.outDir}/report.md`, renderMarkdown(renderInput), 'utf8');

  // Baseline comparison (scan-local: baselined run adds a document and a summary
  // line). The delta is derived from the sealed envelope and never alters the
  // three sealed files above; design D5 writes it beside them as report.delta.json.
  let delta: DeltaDocument | undefined;
  let ratchet: RatchetOutcome | undefined;
  if (o.baseline) {
    delta = computeDelta(o.baseline, envelope as ReportEnvelope);
    if (o.ratchet != null) ratchet = ratchetOutcome(delta, o.ratchet);
    await writeFile(`${o.outDir}/report.delta.json`, JSON.stringify(delta, null, 2), 'utf8');
  }

  // Score badge (score-badge): a derived view written beside the trio. It reads
  // the sealed envelope only, so the three files above and the fingerprint are
  // untouched. A fixture or delta envelope is refused with the reason and no
  // badge file — never an empty artifact.
  if (o.badge) {
    const badge = await writeBadgeArtifacts(envelope as ReportEnvelope, o.badge);
    if (!badge.ok) {
      o.stderr(`refused (badge): ${badge.detail}`);
      return EXIT_USAGE;
    }
  }

  // PQC badge (pqc-badge): a refusal is reported, never fatal — the exit code stays what the scan and gates decide.
  if (o.pqcBadge) {
    const pqcBadge = await writePqcBadgeArtifacts(envelope as ReportEnvelope, o.pqcBadge);
    if (!pqcBadge.ok) o.stderr(`refused (pqc badge): ${pqcBadge.detail}`);
  }

  // CBOM (cbom-export): a derived artifact from the shared crypto walk. Written before the gates are evaluated, so
  // a tripped gate still leaves it; a refusal is reported and never changes the exit code.
  if (o.cbom) {
    if (!o.cryptoScan) {
      o.stderr('refused (cbom): no crypto scan ran for this run (SEC-11, SEC-12 and SEC-13 were not part of it), so there is no inventory to write');
    } else {
      await mkdir(dirname(resolve(o.cbom)), { recursive: true });
      await writeFile(o.cbom, renderCbom(cbomInputFrom(o.cryptoScan, o.facts ?? [], envelope as never)), 'utf8');
    }
  }

  // SARIF (sarif-export): a derived artifact; written before the gates, so a trip still leaves it. Unlike the CBOM it
  // needs no crypto walk: without one, every row falls back to its sealed evidence pointers.
  if (o.sarif) {
    await mkdir(dirname(resolve(o.sarif)), { recursive: true });
    const meta = (envelope as { meta: { engine_version?: string } }).meta;
    await writeFile(o.sarif, renderSarif({ envelope: envelope as ReportEnvelope, scan: o.cryptoScan ?? undefined, engineVersion: String(meta.engine_version ?? '') }), 'utf8');
  }

  const threshold = o.failUnder;
  const bandName = o.failUnderBand;
  // Post-seal gate evaluation (band-path D4/D6): the band floor resolves through
  // the contract vocabulary and either gate fails closed on a suppressed
  // headline. The two gates are mutually exclusive, so at most one is set here.
  const { tripped, thresholdState } = gateOutcome(report.headline.score, {
    failUnder: threshold,
    failUnderBand: bandName,
    suppressed,
  });
  // Single stdout line, composed by the one composer: status fields (score/band,
  // gates, coverage, threshold state), the compact next-band path clause when
  // the sealed report carries one, then the band next-step sentence with the
  // tracked assessment URL as the final token, appearing exactly once. A delta
  // summary line follows it without touching that line's composition.
  o.stdout(formatStdout(report, { thresholdState }));
  if (delta) o.stdout(formatDeltaLine(delta, ratchet ? { ratchetState: ratchet.state } : {}));
  // PQC line + opt-in verdict gate (pqc-readiness): read from the sealed block, evaluated after seal. The report
  // files above are already written, so a trip never costs the artifacts.
  const pqcGate = report.pqc ? evaluatePqcGate(report.pqc, { minVerdict: o.pqcMinVerdict, strict: o.pqcStrict }) : { tripped: false, state: '' };
  if (report.pqc) o.stdout(`${pqcSummaryLine(report.pqc)}${pqcGate.state}`);
  if (pqcGate.warning) o.stderr(pqcGate.warning);
  if (pqcGate.tripped && pqcGate.message) o.stderr(pqcGate.message);
  if (tripped) {
    if (bandName != null) {
      const bandFloor = bandThresholdFor(bandName);
      o.stderr(suppressed
        ? `threshold trip: headline suppressed (insufficient signal) < --fail-under-band ${bandName} (floor ${bandFloor})`
        : `threshold trip: score ${report.headline.score} < --fail-under-band ${bandName} (floor ${bandFloor})`);
    } else {
      o.stderr(suppressed ? `threshold trip: headline suppressed (insufficient signal) < --fail-under ${threshold}` : `threshold trip: score ${report.headline.score} < --fail-under ${threshold}`);
    }
    return EXIT_THRESHOLD;
  }
  // Ratchet gate semantics (run-diff): trip only on a code-attributable
  // regression beyond tolerance; an incomparable comparison refuses with a
  // usage-or-refused exit naming the cause rather than passing. The threshold
  // gate above keeps an unbaselined-parity exit when it already tripped.
  if (pqcGate.tripped) return EXIT_THRESHOLD;
  if (ratchet) {
    if (ratchet.refused) {
      o.stderr(ratchet.message);
      return EXIT_USAGE;
    }
    if (ratchet.tripped) {
      o.stderr(ratchet.message);
      return EXIT_THRESHOLD;
    }
  }
  return EXIT_OK;
}

type RenderInput = {
  gates: Array<{ id: string; name: string; status: string; note: string }>;
  topBlockers: Array<{ row: string; name: string; points_lost: number; weight_pp: string; summary: string; evidence_file?: string; rule?: string }>;
  categories: Array<{ id: string; name: string; category_score: number | null; weight: number; applicable: number }>;
  identity?: ReportIdentity;
};

const invokedDirectly = (() => {
  try {
    const entry = process.argv[1] ?? '';
    // The bundle runs this module as its main entry: the executable is node itself and
    // argv[1] is the .mjs artifact (the npm bin shim execs `node <bundle>`), so the
    // release artifact must match on the bundle file name, not on the interpreter.
    return entry.endsWith('/bin/scan.ts') || entry.endsWith('\\bin\\scan.ts') || entry.endsWith('/bin/scan.js') || entry.endsWith('leapscore-scan') || entry.endsWith('leapscore-scan.mjs');
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      process.stderr.write(`crash: ${(e instanceof Error ? e.message : String(e)).slice(0, 500)}\n`);
      process.exit(1);
    },
  );
}
