import { describe, it, expect } from "vitest";
import {
  EMPTY_EXPANSION,
  expandRow,
  parseRowHash,
  setCategoryOpen,
  type RowIndex,
} from "@/lib/report-expansion";

const index: RowIndex = new Map([
  ["SEC-05", "SEC"],
  ["DATA-02", "DATA"],
]);

describe("report expansion", () => {
  it("parses row fragments and ignores others", () => {
    expect(parseRowHash("#row-DATA-02")).toBe("DATA-02");
    expect(parseRowHash("#other")).toBeNull();
    expect(parseRowHash("")).toBeNull();
  });

  it("opens the category and row for a known row; repeats are idempotent", () => {
    const once = expandRow(EMPTY_EXPANSION, index, "SEC-05");
    expect(once).toEqual({ categories: ["SEC"], rows: ["SEC-05"] });
    expect(expandRow(once, index, "SEC-05")).toBe(once);
  });

  it("ignores an unknown row without changing state", () => {
    expect(expandRow(EMPTY_EXPANSION, index, "ZZZ-99")).toBe(EMPTY_EXPANSION);
  });

  it("keeps several categories open and toggles them independently", () => {
    let s = setCategoryOpen(EMPTY_EXPANSION, "SEC", true);
    s = setCategoryOpen(s, "DATA", true);
    expect(s.categories).toEqual(["SEC", "DATA"]);
    s = setCategoryOpen(s, "SEC", false);
    expect(s.categories).toEqual(["DATA"]);
  });
});
