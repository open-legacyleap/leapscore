/** tooling/lib/sarif.ts — offline SARIF 2.1.0 validation against the vendored schema (sarif-export).
 * Shared by `check:schemas` and the scanner's SARIF tests, so the log the CLI writes and the log the gate validates
 * are judged by one validator. No network: the schema is committed (draft-04, so ajv 6's draft-04 meta-schema). */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import Ajv from 'ajv';

const VENDOR = join(import.meta.dirname ?? __dirname, '../checks/vendor/sarif-2.1.0');
const requireFromHere = createRequire(import.meta.url ?? __filename);

let validator: (((doc: unknown) => boolean) & { errors?: Array<{ dataPath: string; message?: string }> | null }) | null = null;

/** Validation errors for a SARIF 2.1.0 JSON document; empty when it validates. */
export function validateSarif(doc: unknown): string[] {
  if (!validator) {
    const ajv = new Ajv({ schemaId: 'auto', unknownFormats: 'ignore', logger: false });
    ajv.addMetaSchema(requireFromHere('ajv/lib/refs/json-schema-draft-04.json'));
    validator = ajv.compile(JSON.parse(readFileSync(join(VENDOR, 'sarif-schema-2.1.0.json'), 'utf-8'))) as unknown as typeof validator;
  }
  validator!(doc);
  return (validator!.errors ?? []).map((e) => `${e.dataPath || '/'} ${e.message ?? 'invalid'}`);
}
