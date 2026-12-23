import { afterEach, describe, expect, it, vi } from "vitest";
import { accountNote, canRoute, groupTraffic, needsAttention, runway, usageCredits } from "./runway";
import { loadConsolePrincipals } from "./api";
import type { AccountStats, PoolStats } from "./types";

const seat = {
  type: "codex", status: "healthy", secondary_window_available: true,
  secondary_window_used_pct: 90, secondary_reset_minutes: 5040, secondary_window_minutes: 10080,
} as AccountStats;

it("flags Astra without taking the account out of service for other models", () => {
  const ready = {...seat, secondary_window_used_pct: 12};
  const flagged = {...ready, astra_flag: {since: "2026-12-17T19:00:00Z", next_check: "2026-12-17T20:00:00Z"}};
  expect(needsAttention(ready)).toBe(false);
  expect(needsAttention(flagged)).toBe(true);
  expect(canRoute(flagged)).toBe(true);
});

describe("provider demand", () => {
  const pool = {
    generated_at: "2026-10-06T13:48:00+02:00",
    accounts: [seat, seat, {...seat, type: "claude", status: "cooldown"}],
  } as PoolStats;
  it("orders by demand, fills missing hours and keeps idle accounts", () => {
    const {groups} = groupTraffic({...pool, provider_requests: {
      claude: {"2026-10-06T11": 6, "2026-10-05T12": 2, "2026-10-05T11": 400},
      grok: {"2026-10-06T10": 2},
    }});
    expect(groups.map(g => [g.type, g.count, g.ready, g.share])).toEqual([
      ["claude", 8, 0, .8], ["grok", 2, 0, .2], ["codex", 0, 2, 0],
    ]);
    expect(groups[0].hourly).toEqual([2, ...Array(22).fill(0), 6]);
  });
  it("includes unmapped traffic in both the pool chart and the denominator", () => {
    const {groups, hourly} = groupTraffic({...pool, provider_requests: {
      codex: {"2026-10-06T11": 3}, future: {"2026-10-06T11": 1},
    }});
    expect(hourly[23]).toBe(4);
    expect(groups[0].share).toBe(.75);
  });
  it("keeps missing readings distinct from idle providers and includes traffic after removal", () => {
    const {groups} = groupTraffic({...pool, accounts: [{...seat, inflight: 0}, {...seat, type: "claude"}],
      provider_requests: {grok: {"2026-10-06T11": 2}}, provider_tokens: {grok: 300}});
    expect(groups.find(g => g.type === "grok")).toMatchObject({tokens: 300, ready: 0, inflight: null});
    expect(groups.find(g => g.type === "codex")).toMatchObject({tokens: 0, inflight: 0});
    expect(groups.find(g => g.type === "claude")).toMatchObject({inflight: null});
    expect(groupTraffic(pool).groups[0].tokens).toBeNull();
  });
  it("distinguishes unavailable history from zero requests", () => {
    expect(groupTraffic(pool).groups[0].count).toBeNull();
    expect(groupTraffic({...pool, provider_requests: {}}).groups[0]).toMatchObject({count: 0, share: null});
  });
});

describe("secondary routing cutoff", () => {
  it("does not predict a stop based on plan usage for credit-backed seats", () => {
    const funded = { ...seat, credits_available: true, credits_balance: 12345.6789, credits_as_of: "2026-12-23T14:08:59Z" };
    expect(runway(funded)).toMatchObject({stage: "credits", limit: null});
    const full = { ...funded, credit_backed: true, secondary_window_used_pct: 100 };
    expect(runway(full)).toMatchObject({stage: "credits", used: 100, limit: null});
    expect(accountNote(full)).toBe("Credit-backed · 12,345.68 credits");
    expect(needsAttention(full)).toBe(false);
    expect(runway({...full, status: "cooldown"}).stage).toBe("paused");
    expect(runway({...full, status: "cooldown", credits_available: false}).stage).toBe("blocked");
    expect(usageCredits(seat)).toBe("Not reported");
    expect(usageCredits({...funded, credits_balance: undefined})).toBe("0");
    expect(usageCredits({...funded, credits_balance: 0.0001})).toBe("<0.01");
    expect(usageCredits({...funded, credits_unlimited: true})).toBe("Unlimited");
  });
  it("estimates the 99% exclusion, not literal depletion", () => {
    expect(runway(seat)).toMatchObject({stage: "risk", limit: 504, reset: 5040});
    expect(runway({...seat, secondary_window_used_pct: 20})).toMatchObject({stage: "clear", limit: null});
  });
  it("does not forecast a paused seat or assume a cooldown means exhaustion", () => {
    expect(runway({...seat, status: "cooldown"})).toMatchObject({stage: "paused", limit: null});
    expect(runway({...seat, status: "cooldown", secondary_window_used_pct: 99}).stage).toBe("blocked");
  });
  it.each([{secondary_window_available: false}, {secondary_window_minutes: 0},
    {secondary_reset_minutes: 0}, {secondary_reset_minutes: 10070}, {secondary_window_used_pct: 0}])(
    "withholds estimates with missing or insufficient evidence: %o", changes => {
      expect(runway({...seat, ...changes})).toMatchObject({stage: "unknown", limit: null});
    });
});

describe("provider ranking", () => {
  afterEach(() => vi.unstubAllGlobals());
  it("never shows all-provider numbers as a provider breakdown", async () => {
    const fetcher = vi.fn(async () => Response.json({principals: [], hours: 24}));
    vi.stubGlobal("fetch", fetcher);
    await expect(loadConsolePrincipals(24, "claude")).rejects.toThrow("Provider breakdown unavailable");
    expect(fetcher).toHaveBeenCalledWith("/api/console/principals?hours=24&provider=claude", expect.anything());
    await expect(loadConsolePrincipals(24)).resolves.toMatchObject({principals: []});
  });
});
