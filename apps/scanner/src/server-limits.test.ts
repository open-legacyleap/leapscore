/** scan-limits × hosted service: limits come from the operator's environment only. */
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { AddressInfo } from "node:net";
import type { ScanLimits } from "./scan/limits";

const seen: Array<ScanLimits | undefined> = [];
vi.mock("./scan/orchestrator.js", async (orig) => ({
  ...(await orig<typeof import("./scan/orchestrator.js")>()),
  // Record the limits the server hands the engine, then end the scan at once.
  runUnifiedScan: async function* (_url: string, opts: { limits?: ScanLimits } = {}) {
    seen.push(opts.limits);
    yield { type: "run-failure", reason: "budget-exceeded", detail: "test stop" };
  },
}));

const { createServer, resolveServerLimits } = await import("./server");
let clientSeq = 0;

async function scanOnce(server: ReturnType<typeof createServer>, query: string, headers: Record<string, string> = {}): Promise<void> {
  await new Promise<void>((r) => server.listen(0, r));
  try {
    const { port } = server.address() as AddressInfo;
    // A distinct client per request so admission control never refuses the probe.
    const client = `10.0.0.${++clientSeq}`;
    const res = await fetch(`http://127.0.0.1:${port}/scan?${query}`, { headers: { "x-forwarded-for": client, ...headers } });
    await res.text();
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

beforeEach(() => {
  seen.length = 0;
});

describe("hosted limits are operator-only", () => {
  it("defaults to bounded with no LEAPSCORE_LIMITS", () => {
    expect(resolveServerLimits({}).profile).toBe("bounded");
    expect(resolveServerLimits({ LEAPSCORE_LIMITS: "relaxed" }).profile).toBe("relaxed");
    expect(() => resolveServerLimits({ LEAPSCORE_LIMITS: "generous" })).toThrow();
  });

  it("a request carrying limits parameters still runs under the operator profile", async () => {
    const server = createServer({ limits: resolveServerLimits({}) });
    await scanOnce(server, "repo=acme/app&limits=relaxed&limit=read-budget%3Dunlimited", { "x-leapscore-limits": "relaxed" });
    expect(seen).toHaveLength(1);
    expect(seen[0]?.profile).toBe("bounded");
    expect(seen[0]?.overrides).toEqual({});
  });

  it("an operator-configured profile is what every scan gets", async () => {
    const server = createServer({ limits: resolveServerLimits({ LEAPSCORE_LIMITS: "relaxed" }) });
    await scanOnce(server, "repo=acme/other&limits=bounded");
    expect(seen[0]?.profile).toBe("relaxed");
  });
});
