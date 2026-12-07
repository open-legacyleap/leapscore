import { describe, it, expect } from "vitest";
import { effectiveLimits, limitsKey, type ContractMeta } from "./index";

describe("limits comparability input (report-envelope)", () => {
  it("reads an envelope without the field as plain bounded", () => {
    expect(effectiveLimits({} as Partial<ContractMeta>)).toEqual({ profile: "bounded", overrides: {} });
    expect(effectiveLimits(undefined)).toEqual({ profile: "bounded", overrides: {} });
  });

  it("returns the recorded limits when present", () => {
    const limits = { profile: "relaxed" as const, overrides: { "read-budget": 1024 } };
    expect(effectiveLimits({ limits })).toBe(limits);
  });

  it("keys limits canonically, independent of override order", () => {
    expect(limitsKey({ profile: "bounded", overrides: {} })).toBe("bounded");
    expect(limitsKey({ profile: "relaxed", overrides: { "tree-depth": "unlimited", "read-budget": 8 } }))
      .toBe(limitsKey({ profile: "relaxed", overrides: { "read-budget": 8, "tree-depth": "unlimited" } }));
    expect(limitsKey({ profile: "relaxed", overrides: {} })).not.toBe(limitsKey({ profile: "bounded", overrides: {} }));
  });
});
