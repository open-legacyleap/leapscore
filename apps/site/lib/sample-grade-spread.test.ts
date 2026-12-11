/** improve-crypto-rule-accuracy 9.3 — the committed sample set demonstrates the cryptographic-posture
 * indicators (sample-reports: "The sample set demonstrates the cryptographic-posture indicators"). */
import { describe, expect, it } from "vitest";

import { listSamples } from "@/lib/samples";

type Row = { id: string; score?: number | null; status?: string };

function rowsOf(report: { categories?: Array<{ indicator_rows?: Row[] }> }, id: string): Row | undefined {
  for (const c of report.categories ?? []) {
    const row = (c.indicator_rows ?? []).find((r) => r.id === id);
    if (row) return row;
  }
  return undefined;
}

const graded = (r: Row | undefined): r is Row & { score: number } =>
  !!r && typeof r.score === "number" && r.status !== "unknown";

function gradesOf(id: string): { slug: string; row: Row | undefined }[] {
  return listSamples().map((s) => ({ slug: s.slug, row: rowsOf(s.envelope.report as never, id) }));
}

describe("the sample set demonstrates the cryptographic-posture indicators", () => {
  it("SEC-12 appears at every grade from 0 to 3, all graded", () => {
    const rows = gradesOf("SEC-12");
    const scored = rows.filter((r) => graded(r.row));
    const seen = new Set(scored.map((r) => (r.row as { score: number }).score));
    for (const g of [0, 1, 2, 3]) expect(seen, `SEC-12 grade ${g} (have ${[...seen].sort()})`).toContain(g);
  });

  it("SEC-11 appears at grade 0, grade 3 and at least one of 1 or 2, all graded", () => {
    const rows = gradesOf("SEC-11");
    const seen = new Set(rows.filter((r) => graded(r.row)).map((r) => (r.row as { score: number }).score));
    expect(seen, `SEC-11 grades ${[...seen].sort()}`).toContain(0);
    expect(seen).toContain(3);
    expect(seen.has(1) || seen.has(2)).toBe(true);
  });

  it("every sample's SEC-11 and SEC-12 rows are graded, not unknown", () => {
    for (const id of ["SEC-11", "SEC-12"]) {
      for (const { slug, row } of gradesOf(id)) expect(graded(row), `${slug} ${id} must be graded`).toBe(true);
    }
  });

  it("SEC-13 is not a single grade across the set", () => {
    const seen = new Set(gradesOf("SEC-13").filter((r) => graded(r.row)).map((r) => (r.row as { score: number }).score));
    expect(seen.size, `SEC-13 grades ${[...seen].sort()}`).toBeGreaterThan(1);
  });
});

describe("the sample set demonstrates the PQC readiness verdicts", () => {
  const verdicts = () =>
    listSamples().map((s) => ({ slug: s.slug, pqc: (s.envelope.report as { pqc?: { verdict: string; score: number | null } }).pqc }));

  it("every sample carries a sealed pqc block", () => {
    for (const { slug, pqc } of verdicts()) expect(pqc, `${slug} pqc`).toBeDefined();
  });

  it("spans not-started, in-transition and no-crypto-in-source", () => {
    const seen = new Set(verdicts().map((v) => v.pqc?.verdict));
    for (const v of ["not-started", "in-transition", "no-crypto-in-source"]) expect(seen, `verdicts ${[...seen]}`).toContain(v);
  });

  it("an unranked verdict states no score; a ranked one states one", () => {
    for (const { slug, pqc } of verdicts()) {
      const unranked = pqc?.verdict === "no-crypto-in-source" || pqc?.verdict === "insufficient-data";
      expect(pqc?.score === null, `${slug} score`).toBe(unranked);
    }
  });
});

