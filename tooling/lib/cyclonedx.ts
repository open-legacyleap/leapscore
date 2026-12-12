/** tooling/lib/cyclonedx.ts — offline CycloneDX 1.6 validation against the vendored schema (cbom-export).
 * Shared by `check:schemas` and the scanner's CBOM tests, so the document the CLI writes and the document the
 * gate validates are judged by one validator. No network: the three schema files are committed. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import Ajv from 'ajv';

const VENDOR = join(import.meta.dirname ?? __dirname, '../checks/vendor/cyclonedx-1.6');
const load = (name: string): Record<string, unknown> => JSON.parse(readFileSync(join(VENDOR, name), 'utf-8'));

let validator: ((doc: unknown) => boolean) & { errors?: Array<{ dataPath: string; message?: string }> | null } | null = null;

/** Validation errors for a CycloneDX 1.6 JSON document; empty when it validates. */
export function validateCycloneDx(doc: unknown): string[] {
  if (!validator) {
    // The schema is draft-07; its `format` keywords (iri-reference, idn-email, …) are annotations here.
    const ajv = new Ajv({ unknownFormats: 'ignore', schemaId: 'auto', logger: false });
    ajv.addSchema(load('spdx.schema.json'));
    ajv.addSchema(load('jsf-0.82.schema.json'));
    validator = ajv.compile(load('bom-1.6.schema.json')) as unknown as typeof validator;
  }
  validator!(doc);
  return (validator!.errors ?? []).map((e) => `${e.dataPath || '/'} ${e.message ?? 'invalid'}`);
}
