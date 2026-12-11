import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

import type { PqcReadiness } from "@leapscore/contracts";
import { PqcSection } from "@/components/pqc-section";
import { ReportView } from "@/components/report-view";
import sampleEnvelope from "@/lib/samples/maven-multi-module.json";
import type { Report } from "@/lib/types";

const uses = { kex: 0, sig: 0, unclassified: 0 };
const base: PqcReadiness = {
  profile: "nist",
  profile_source: "NIST IR 8547 (2026-10)",
  score: 17,
  uncapped_score: 17,
  capped: false,
  cap_reason: null,
  verdict: "not-started",
  grades: { exposure: 1, agility: 0 },
  confidence: "low",
  scope_limited: false,
  inventory: [
    { algorithm: "RSA", family: "classical", std_class: null, param_set: null, standard: null, uses: { ...uses, sig: 3 }, core: 3, counted: 3, discounted: 0, status: "deprecated 2030", reference: "NIST IR 8547" },
  ],
  effort: {
    classical_core: { ...uses, sig: 3, total: 3 },
    classical_counted: 3,
    call_site_files: 2,
    call_site_files_core: 2,
    libraries: { ready: 0, upgrade_required: 1, none: 0, unknown: 0 },
    non_standard_pqc_uses: 0,
    wrapper_modules: 0,
    config_selected_algorithms: false,
    cbom_present: false,
  },
  not_examined: ["runtime TLS"],
  uncovered_ecosystems: [],
  notes: [],
};

describe("site PQC section", () => {
  it("renders verdict, score, profile and the collapsible inventory and effort", () => {
    const html = renderToStaticMarkup(<PqcSection pqc={base} defaultOpen />);
    expect(html).toContain("not-started · 17/100");
    expect(html).toContain("NIST IR 8547 (2026-10)");
    expect(html).toContain("Cryptographic inventory (1)");
    expect(html).toContain("Migration effort");
    expect(html).toContain("RSA");
    expect(html).toContain("Classical-only uses on core paths");
  });

  it("states the cap when the exposure cap binds", () => {
    const html = renderToStaticMarkup(
      <PqcSection pqc={{ ...base, score: 26, uncapped_score: 61, capped: true, cap_reason: "exposure grade 0", grades: { exposure: 0, agility: 3 } }} />,
    );
    expect(html).toContain("capped at 26");
    expect(html).toContain("61");
  });

  it("renders an unscored verdict without a number", () => {
    const html = renderToStaticMarkup(
      <PqcSection pqc={{ ...base, verdict: "no-crypto-in-source", score: null, uncapped_score: null, grades: {}, inventory: [] }} />,
    );
    expect(html).toContain("no-crypto-in-source · unscored");
    expect(html).not.toContain("/100");
    expect(html).toContain("not examined");
  });

  it("renders nothing when the report carries no pqc block", () => {
    expect(renderToStaticMarkup(<PqcSection pqc={undefined} />)).toBe("");
    const report = (sampleEnvelope as unknown as { report: Report }).report;
    const html = renderToStaticMarkup(<ReportView report={{ ...report, pqc: undefined }} title="t" />);
    expect(html).not.toContain("PQC readiness");
  });
});
