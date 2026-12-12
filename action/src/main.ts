/** action/src/main.ts — checkout-first thin wrapper around `scan <path>` (spec: workflow-scan) */
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as core from '@actions/core';
import * as exec from '@actions/exec';
import { bandThresholdFor, isPqcRankedVerdict, pqcGateTripped, pqcSummaryLine } from '@leapscore/contracts';

export const EXIT_OK = 0;
export const EXIT_CRASH = 1;
export const EXIT_USAGE = 2;
export const EXIT_THRESHOLD = 3;

export type ActionInputs = {
  path: string;
  failUnder?: string;
  /** Public band name (critical|high|moderate|low); mutex with failUnder. */
  failUnderBand?: string;
  strict: boolean;
  outDir: string;
  engineRef?: string;
  /** Path to a previously sealed report.json to compare against; unset = no delta. */
  baseline?: string;
  /** Ratchet gate request: 'true' (tolerance 0), a tolerance number, or unset/'false'. */
  ratchet?: string;
  /** Output path for the score badge SVG; unset = no badge written. */
  badge?: string;
  /** Output path for the PQC readiness badge SVG; unset = none written. */
  pqcBadge?: string;
  /** Output path for the CycloneDX CBOM; unset = none written. */
  cbom?: string;
  /** Output path for the SARIF 2.1.0 log; unset = none written. The Action never uploads it (no `security-events: write`). */
  sarif?: string;
  /** Coverage limits (scan-limits): `<profile>[,<name>=<value>...]`, same grammar
   * as LEAPSCORE_LIMITS; unset = the CLI default (relaxed). */
  limits?: string;
  /** PQC readiness (pqc-readiness): standard profile, opt-in verdict gate and its strict mode. */
  pqcProfile?: string;
  pqcMinVerdict?: string;
  pqcStrict?: boolean;
};

export function readInputs(getInput: (name: string) => string = core.getInput): ActionInputs {
  return {
    path: getInput('path') || '.',
    failUnder: getInput('fail_under') || undefined,
    failUnderBand: getInput('fail_under_band') || undefined,
    strict: (getInput('strict') || 'false').toLowerCase() === 'true',
    outDir: getInput('out_dir') || 'leapscore-report',
    engineRef: getInput('engine_ref') || undefined,
    baseline: getInput('baseline') || undefined,
    ratchet: getInput('ratchet') || undefined,
    badge: getInput('badge') || undefined,
    pqcBadge: getInput('pqc_badge') || undefined,
    cbom: getInput('cbom') || undefined,
    sarif: getInput('sarif') || undefined,
    limits: getInput('limits') || undefined,
    pqcProfile: getInput('pqc_profile') || undefined,
    pqcMinVerdict: getInput('pqc_min_verdict') || undefined,
    pqcStrict: (getInput('pqc_strict') || 'false').toLowerCase() === 'true',
  };
}

/** Ratchet input → CLI flag text. '' and 'false' mean no gate; 'true' is a bare
 *  `--ratchet` (tolerance 0); a number is the `--ratchet=<n>` tolerance form. */
export function ratchetFlag(raw: string | undefined): string | undefined {
  if (raw == null) return undefined;
  const v = raw.trim();
  if (v === '' || v.toLowerCase() === 'false') return undefined;
  if (v.toLowerCase() === 'true') return '--ratchet';
  return `--ratchet=${v}`;
}

/** The requested ratchet tolerance in points; undefined when no gate is set. */
export function ratchetTolerance(raw: string | undefined): number | undefined {
  const flag = ratchetFlag(raw);
  if (flag == null) return undefined;
  return flag === '--ratchet' ? 0 : Number(flag.slice('--ratchet='.length));
}

/** The dist directory holding the committed scanner bundle. Source-run layout has this
 *  file in action/src (bundle in action/dist); the built wrapper lives in action/dist
 *  beside the bundle. */
export function scannerCliDir(filePath: string = fileURLToPath(import.meta.url)): string {
  const dir = dirname(filePath);
  return basename(dir) === 'dist' ? dir : join(dirname(dir), 'dist');
}

/** Where the scanner bundle lives: LEAPSCORE_CLI override (air-gapped operator bundle)
 *  → `leapscore-scan.mjs` beside the wrapper (the committed action/dist layout).
 *  A missing artifact still resolves the canonical path so the refusal names it. */
export function resolveScannerCli(
  env: NodeJS.ProcessEnv = process.env,
  here: string = scannerCliDir(),
): string {
  const override = env.LEAPSCORE_CLI?.trim();
  if (override) return resolve(override);
  // A source-run caller (action/src) resolves to the committed bundle in action/dist.
  const base = basename(here) === 'src' ? join(dirname(here), 'dist') : here;
  return join(base, 'leapscore-scan.mjs');
}

/** The artifact must exist and be non-empty for the runner's node to execute it. */
function cliReadable(cli: string): boolean {
  try {
    return existsSync(cli) && readFileSync(cli).length > 0;
  } catch {
    return false;
  }
}

/** Translate the `limits` input into CLI flags, unchanged in meaning: a bare
 * token is the profile (`--limits`), a `name=value` token an override
 * (`--limit`). Validation stays in the CLI, which refuses bad values with exit 2. */
export function limitsFlags(raw: string | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  const flags: string[] = [];
  for (const part of raw.split(',').map((s) => s.trim()).filter(Boolean)) {
    if (part.includes('=')) flags.push('--limit', part);
    else flags.push('--limits', part);
  }
  return flags;
}

/** Build the `scan <path>` argv. `--strict` + `--repo` can never occur: this wrapper never passes `--repo`. */
export function buildScanArgs(inputs: ActionInputs, scanBin: string): { cmd: string; args: string[] } {
  const args = [scanBin, 'scan', inputs.path, '--out', inputs.outDir];
  if (inputs.strict) args.push('--strict');
  if (inputs.failUnder) args.push('--fail-under', inputs.failUnder);
  if (inputs.failUnderBand) args.push('--fail-under-band', inputs.failUnderBand);
  if (inputs.engineRef) args.push('--engine-ref', inputs.engineRef);
  if (inputs.baseline) args.push('--baseline', inputs.baseline);
  const ratchet = ratchetFlag(inputs.ratchet);
  if (ratchet) args.push(ratchet);
  if (inputs.badge) args.push('--badge', inputs.badge);
  if (inputs.pqcBadge) args.push('--pqc-badge', inputs.pqcBadge);
  if (inputs.cbom) args.push('--cbom', inputs.cbom);
  if (inputs.sarif) args.push('--sarif', inputs.sarif);
  // PQC flags pass through unchanged; validation (unknown profile, strict without a threshold) stays in the CLI, exit 2.
  if (inputs.pqcProfile) args.push('--pqc-profile', inputs.pqcProfile);
  if (inputs.pqcMinVerdict) args.push('--pqc-min-verdict', inputs.pqcMinVerdict);
  if (inputs.pqcStrict) args.push('--pqc-strict');
  args.push(...limitsFlags(inputs.limits));
  // The committed artifact runs on the runner's own node: no npx, no tsx, no registry.
  return { cmd: process.execPath, args };
}

export function reportJsonPath(outDir: string): string {
  return join(outDir, 'report.json');
}

/** The derived comparison artifact, summarized for Action messaging. */
export type DeltaSummary = {
  status?: string;
  cause?: string;
  codeAttributable?: number;
  movement?: number;
};

export function readDelta(outDir: string): DeltaSummary | undefined {
  try {
    const p = join(outDir, 'report.delta.json');
    if (!existsSync(p)) return undefined;
    const doc = JSON.parse(readFileSync(p, 'utf8'));
    return {
      status: doc?.verdict?.status,
      cause: doc?.verdict?.cause,
      codeAttributable: doc?.headline?.code_attributable,
      movement: doc?.headline?.movement,
    };
  } catch {
    return undefined;
  }
}

export function readScore(outDir: string): { score?: number; tier?: string } {
  try {
    const p = reportJsonPath(outDir);
    if (!existsSync(p)) return {};
    const env = JSON.parse(readFileSync(p, 'utf8'));
    return { score: env?.meta?.score ?? env?.report?.headline?.score, tier: env?.meta?.tier ?? env?.report?.headline?.tier };
  } catch {
    return {};
  }
}

/** The sealed PQC block's verdict, score and summary line, for outputs and the job summary. */
export function readPqc(outDir: string): { verdict?: string; score?: number | null; line?: string } {
  try {
    const p = reportJsonPath(outDir);
    if (!existsSync(p)) return {};
    const pqc = JSON.parse(readFileSync(p, 'utf8'))?.report?.pqc;
    if (!pqc || typeof pqc.verdict !== 'string') return {};
    return { verdict: pqc.verdict, score: pqc.score ?? null, line: pqcSummaryLine(pqc) };
  } catch {
    return {};
  }
}

/** Map the scanner exit code to Action messaging. Threshold trips and refusals fail the step; crashes fail louder.
 *  With a ratchet gate set, exit 3 is read from the delta as a ratchet trip (or
 *  falls back to the threshold message) and exit 2 names the blocking cause so
 *  the job summary says why the comparison was refused. */
export function handleExitCode(
  code: number,
  inputs: ActionInputs,
  deps: {
    setFailed: (msg: string) => void;
    setOutput: (name: string, value: string) => void;
    stdoutLine?: string;
    summary?: (md: string) => void;
  } = { setFailed: core.setFailed, setOutput: core.setOutput },
): void {
  const { score, tier } = readScore(inputs.outDir);
  deps.setOutput('exit-code', String(code));
  if (score != null) deps.setOutput('score', String(score));
  if (tier != null) deps.setOutput('tier', String(tier));
  if (inputs.badge) deps.setOutput('badge-path', inputs.badge);
  // The CBOM is written even when a gate trips, so the output is set whenever the file exists.
  if (inputs.cbom && existsSync(inputs.cbom)) deps.setOutput('cbom-path', inputs.cbom);
  if (inputs.sarif && existsSync(inputs.sarif)) deps.setOutput('sarif-path', inputs.sarif);
  // A refused PQC badge writes no file, so the output is set only for a badge that exists.
  if (inputs.pqcBadge && existsSync(inputs.pqcBadge)) deps.setOutput('pqc-badge-path', inputs.pqcBadge);
  const pqc = readPqc(inputs.outDir);
  if (pqc.verdict != null) {
    deps.setOutput('pqc-verdict', pqc.verdict);
    if (pqc.score != null) deps.setOutput('pqc-score', String(pqc.score));
    // One PQC line in the job summary, composed from the sealed block (pqc-readiness).
    if (pqc.line) deps.summary?.(`**${pqc.line}**\n`);
  }
  if (code === EXIT_OK) return;
  const pqcTripped = pqc.verdict != null && pqcGateTripped(pqc.verdict, inputs.pqcMinVerdict, inputs.pqcStrict);
  const delta = inputs.baseline != null || inputs.ratchet != null ? readDelta(inputs.outDir) : undefined;
  if (code === EXIT_THRESHOLD) {
    const tolerance = ratchetTolerance(inputs.ratchet);
    if (
      tolerance != null &&
      delta != null &&
      delta.status !== 'incomparable' &&
      typeof delta.codeAttributable === 'number' &&
      delta.codeAttributable < -tolerance
    ) {
      deps.setFailed(`LeapScore ratchet trip: code-attributable movement ${delta.codeAttributable}pp is beyond the ${tolerance}pp tolerance${deps.stdoutLine ? ` — ${deps.stdoutLine}` : ''}`);
      deps.summary?.(`## LeapScore ratchet trip\nCode-attributable movement **${delta.codeAttributable}pp** is beyond the **${tolerance}pp** tolerance. The step fails; the report artifacts are kept.\n`);
      return;
    }
    if (pqcTripped) {
      const scoreTripped = score != null && (
        (inputs.failUnder != null && score < Number(inputs.failUnder)) ||
        (inputs.failUnderBand != null && score < (bandThresholdFor(inputs.failUnderBand) ?? Number.POSITIVE_INFINITY))
      );
      const unranked = pqc.verdict != null && !isPqcRankedVerdict(pqc.verdict);
      deps.setFailed(
        `LeapScore PQC gate trip: verdict ${pqc.verdict} ${unranked ? 'is unranked and pqc_strict is set' : `ranks below pqc_min_verdict ${inputs.pqcMinVerdict}`}`
        + `${unranked ? ` (pqc_min_verdict ${inputs.pqcMinVerdict})` : ''}`
        + `${scoreTripped ? ` — the score gate also tripped (score ${score}, tier ${tier ?? '?'})` : ''}`
        + `${deps.stdoutLine ? ` — ${deps.stdoutLine}` : ''}`,
      );
      return;
    }
    const gate = inputs.failUnderBand != null ? `fail_under_band ${inputs.failUnderBand}` : `fail_under ${inputs.failUnder}`;
    deps.setFailed(`LeapScore threshold trip: score ${score ?? '?'} < ${gate} (tier ${tier ?? '?'})${deps.stdoutLine ? ` — ${deps.stdoutLine}` : ''}`);
    return;
  }
  if (code === EXIT_USAGE) {
    if (inputs.ratchet != null && delta?.cause) {
      deps.setFailed(`LeapScore ratchet refused (exit 2): the comparison is incomparable (${delta.cause}) — the gate cannot evaluate, so it refuses instead of reporting a result`);
      deps.summary?.(`## LeapScore delta refused\nComparison is incomparable: **${delta.cause}**. No result was evaluated; the report artifacts are kept.\n`);
      return;
    }
    deps.setFailed(`LeapScore refused/usage error (exit 2)${deps.stdoutLine ? ` — ${deps.stdoutLine}` : ''} — fix the workflow invocation (bad path, --strict conflict, or unsupported input)`);
    return;
  }
  deps.setFailed(`LeapScore crashed (exit ${code}) — retry or inspect scanner logs`);
}

export async function run(
  deps: {
    getInput?: (name: string) => string;
    setFailed?: (msg: string) => void;
    setOutput?: (name: string, value: string) => void;
    execImpl?: (cmd: string, args: string[]) => Promise<number>;
    summary?: (md: string) => void;
  } = {},
): Promise<void> {
  const inputs = readInputs(deps.getInput);
  const setFailed = deps.setFailed ?? core.setFailed;
  const setOutput = deps.setOutput ?? core.setOutput;
  const scanBin = resolveScannerCli();
  if (!cliReadable(scanBin)) {
    // Exit-2 semantics (usage-or-refused) with the artifact named; never a fallback.
    setOutput('exit-code', String(EXIT_USAGE));
    setFailed(
      `LeapScore refused (exit 2): scanner artifact ${scanBin} is missing or not executable (LEAPSCORE_CLI points at nothing?) — fix the artifact path; the action does not fall back`,
    );
    return;
  }
  const { cmd, args } = buildScanArgs(inputs, scanBin);
  core.info(`LeapScore: ${cmd} ${args.join(' ')}`);
  let code: number;
  try {
    code = deps.execImpl
      ? await deps.execImpl(cmd, args)
      : await exec.exec(cmd, args, { ignoreReturnCode: true });
  } catch (e) {
    setFailed(`LeapScore failed to launch scanner: ${e instanceof Error ? e.message : String(e)}`);
    return;
  }
  handleExitCode(code, inputs, {
    setFailed,
    setOutput,
    // Ratchet refusals and trips carry a job-summary explanation of why no pass
    // was reported (workflow-scan: incomparable refuses in the job summary).
    summary: deps.summary ?? ((md) => {
      void core.summary.addRaw(md).write();
    }),
  });
}

const invokedDirectly = (() => {
  try {
    const entry = process.argv[1] ?? '';
    return entry.endsWith('main.js') || entry.endsWith('main.ts') || entry.endsWith('index.js');
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  run().catch((e) => core.setFailed(`LeapScore action error: ${e instanceof Error ? e.message : String(e)}`));
}
