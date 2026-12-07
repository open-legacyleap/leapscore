import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

import { bandPathBlock, type NextBandPath } from "@leapscore/contracts";
import { BandPath } from "@/components/band-path";
import { ReportView } from "@/components/report-view";
import sampleEnvelope from "@/lib/samples/maven-multi-module.json";
import type { Report } from "@/lib/types";

const fixture = (sampleEnvelope as unknown as { report: Report }).report;
const fixturePath = fixture.next_band_path as NextBandPath;
const fixtureBlock = bandPathBlock(fixturePath, {
  tier: fixture.headline.tier,
  score: fixture.headline.score,
});

describe("site next-band path block", () => {
  it("renders the persisted run's destination, distance, classes, arrival, and unreached count", () => {
    expect(fixturePath.destination).toBe("High");
    expect(fixturePath.threshold).toBe(27);
    expect(fixturePath.points_needed).toBe(16.1);

    const html = renderToStaticMarkup(
      <BandPath path={fixturePath} tier={fixture.headline.tier} score={fixture.headline.score} defaultOpen />,
    );

    // destination and distance, straight from the shared block model
    expect(html).toContain(fixtureBlock.heading);
    expect(html).toContain(fixtureBlock.statement);
    expect(html).toContain("Reach High — 16.1pp needed (band floor 27, sealed 10.9).");

    // each class's tag, verification framing, totals, cumulative arrival, and its steps
    expect(fixtureBlock.classes.length).toBeGreaterThan(0);
    for (const c of fixtureBlock.classes) {
      expect(html).toContain(c.tag);
      expect(html).toContain(c.verify);
      expect(html).toContain(`${c.total} · cumulative ${c.cumulative}`);
      expect(html).toContain(c.arrival);
      for (const s of c.steps) {
        expect(html).toContain(`href="#row-${s.row}"`);
        expect(html).toContain(s.pp);
        expect(html).toContain(s.verify);
      }
    }
    // honest arrival is rendered, not smoothed: the sprint and quarter classes
    // stay short of High, the structural class crosses only combined with them,
    // so no shortfall is stated (sealed path: arrival not-reached/not-reached/combined)
    expect(fixturePath.classes.map((c) => c.arrival)).toEqual(["not-reached", "not-reached", "combined"]);
    expect(fixtureBlock.classes.slice(0, 2).every((c) => c.arrival === "These rows stay short of High")).toBe(true);
    expect(fixtureBlock.classes[2].arrival).not.toBe("These rows stay short of High");
    expect(fixtureBlock.shortfall).toBeNull();
    // No surface borrows the retired calendar vocabulary.
    expect(html).not.toMatch(/Sprint|Quarter|Structural/);

    // unreached-row disclosure and the stated assumption
    expect(html).toContain(fixtureBlock.unreached as string);
    expect(html).toContain(
      `${fixturePath.unreached_rows} rows could not be reached by this path (unknown or not implemented).`,
    );
    expect(html).toContain(fixtureBlock.assumption);
  });

  it("renders collapsed by default: summary only, no classes or steps", () => {
    const html = renderToStaticMarkup(<ReportView report={fixture} title="Sample report" />);
    expect(html).toContain(fixtureBlock.heading);
    expect(html).toContain("Reach High — 16.1pp needed (band floor 27, sealed 10.9).");
    expect(html).not.toContain(fixtureBlock.assumption);
    for (const c of fixtureBlock.classes) {
      for (const st of c.steps) expect(html).not.toContain(`href="#row-${st.row}"`);
    }
  });

  it("renders steps only from the persisted run's graded rows", () => {
    const graded = new Set(
      (fixture.full_table ?? [])
        .filter(
          (r) =>
            (r.status === "measured" || r.status === "estimated") &&
            typeof r.score === "number" &&
            r.score >= 0 &&
            r.score <= 2,
        )
        .map((r) => r.id),
    );
    const steps = fixturePath.classes.flatMap((c) => c.steps);
    expect(steps.length).toBeGreaterThan(0);
    for (const s of steps) expect(graded.has(s.row)).toBe(true);

    const html = renderToStaticMarkup(
      <BandPath path={fixturePath} tier={fixture.headline.tier} score={fixture.headline.score} defaultOpen />,
    );
    const hrefs = [...html.matchAll(/href="#row-([A-Z]+-\d+)"/g)].map((m) => m[1]);
    expect(hrefs).toHaveLength(steps.length);
    expect(new Set(hrefs)).toEqual(new Set(steps.map((s) => s.row)));
  });

  it("positions the block after the top risks and before the per-deduction detail", () => {
    const html = renderToStaticMarkup(<ReportView report={fixture} title="Sample report" />);
    const risks = html.indexOf("Top restore-levers");
    const block = html.indexOf(fixtureBlock.heading);
    const detail = html.indexOf("Category scorecard");
    expect(risks).toBeGreaterThan(-1);
    expect(block).toBeGreaterThan(risks);
    expect(block).toBeLessThan(detail);
  });

  it("renders a terminal path as a statement with no destination or steps", () => {
    const terminal: NextBandPath = {
      destination: null,
      threshold: null,
      points_needed: null,
      classes: [],
      unreached_rows: 3,
      terminal: true,
    };
    const html = renderToStaticMarkup(<BandPath path={terminal} tier="Low" score={85} defaultOpen />);
    expect(html).toContain("Already at the highest band (Low) — no next band to reach.");
    expect(html).not.toContain("Reach ");
    expect(html).not.toContain("<li");
    expect(html).toContain("3 rows could not be reached by this path (unknown or not implemented).");
  });

  it("renders the shortfall explicitly when no class reaches the destination", () => {
    const stunted: NextBandPath = {
      destination: "Moderate",
      threshold: 53,
      points_needed: 5,
      classes: [
        { class: "sprint", pp: 2, cumulative_pp: 2, arrival: "not-reached", steps: [
          { row: "SEC-01", name: "Auth", recoverable_pp: 2, effort: "⚡ ≤30 min" },
        ] },
      ],
      unreached_rows: 4,
      terminal: false,
    };
    const html = renderToStaticMarkup(<BandPath path={stunted} tier="High" score={48} defaultOpen />);
    const block = bandPathBlock(stunted, { tier: "High", score: 48 });
    expect(block.shortfall).not.toBeNull();
    expect(html).toContain(block.shortfall as string);
    expect(html).toContain("3pp short, and 4 rows this path could not reach would have to be graded first");
    expect(html).toContain("These rows stay short of Moderate");
  });

  it("renders no block at all when the report carries no path", () => {
    expect(renderToStaticMarkup(<BandPath path={undefined} tier={fixture.headline.tier} score={fixture.headline.score} />)).toBe("");
    const noPath: Report = { ...fixture, next_band_path: undefined };
    const html = renderToStaticMarkup(<ReportView report={noPath} title="Sample report" />);
    expect(html).not.toContain(fixtureBlock.heading);
    expect(html).toContain("Top restore-levers");
  });
});
