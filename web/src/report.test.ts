import { describe, expect, it } from "vitest";
import { demand, failureCauses, ledger, periods, resetHistory, seatReviews } from "./report";
import type { FailureInsight, QuotaWasteAccount, QuotaWasteCandidate, SignalAnalytics } from "./types";

const day = (date: string) => ({
  date,
  daily_api_value: 150,
  daily_subscription_cost: 10,
  matched_api_value: 110,
  daily_tokens: 350,
  priced_subscriptions: 1,
  unpriced_subscriptions: 1,
  provider_api_value: {},
  cumulative_api_value: 1500,
  cumulative_subscription_spend: 250,
});

describe("pool spending", () => {
  it("subtracts elapsed cost from matched usage only, not all API value or upfront charges", () => {
    expect(ledger([day("2026-12-01"), day("2026-12-02")])).toEqual({
      api: 300,
      matched: 220,
      burn: 700,
      spend: 20,
      gap: 200,
      partial: true,
    });
    expect(ledger([{ ...day("2026-12-01"), matched_api_value: 3 }]).gap).toBe(-7);
  });
  it("distinguishes a zero invoice from unknown pricing", () => {
    const free = { ...day("2026-12-01"), daily_subscription_cost: 0 };
    expect(ledger([free]).gap).toBe(110);
    expect(ledger([{ ...free, priced_subscriptions: 0, matched_api_value: 0 }])).toMatchObject({
      spend: null,
      gap: null,
    });
    expect(ledger([{ ...free, matched_api_value: undefined, daily_tokens: undefined }])).toMatchObject({
      spend: null,
      burn: null,
      gap: null,
    });
  });
  it("keeps Sunday with the previous UTC week across the year boundary", () => {
    const days = ["2026-12-31", "2027-01-01", "2027-01-03", "2027-01-04"].map(day);
    expect(periods(days, "Week").map((g) => g.length)).toEqual([1, 3]);
    expect(periods(days, "Month").map((g) => g.length)).toEqual([3, 1]);
    expect(periods(days, "Day")[0][0].date).toBe("2027-01-04");
  });
});

it("compares complete hours with idle buckets and excludes the live hour", () => {
  const sample = (hour: string, account_type: string, request_count: number) => ({
    hour,
    account_type,
    request_count,
    input_tokens: 10,
    output_tokens: 2,
    cached_tokens: 8,
    billable_tokens: 5,
  });
  const signal = {
    generated_at: "2026-12-03T11:37:00Z",
    hourly: [
      sample("2026-12-03T11", "codex", 100),
      sample("2026-12-03T09", "claude", 3),
      sample("2026-12-03T09", "codex", 5),
      sample("2026-12-01T11", "codex", 1),
    ],
  } as SignalAnalytics;
  const data = demand(signal, 24, "codex", "Requests");
  expect(data.current.slice(-2)).toEqual([5, 0]);
  expect(data.prior?.[0]).toBe(1);
  expect(data.groups.map((g) => g.current)).toEqual([5, 3]);
  expect(demand(signal, 24, "", "Throughput").peak).toBe(32);
  expect(demand(signal, 168, "", "Billable tokens")).toMatchObject({ prior: null, peak: 10 });
});

it("groups related attempt signatures without treating every retry as terminal", () => {
  const sample = {
    provider: "codex",
    error_domain: "http",
    error_class: "auth",
    error_code: "401",
    outcome: "attempt_failed",
    attempts: 7,
  } as FailureInsight;
  const causes = failureCauses([
    sample,
    { ...sample, outcome: "terminal_failure", attempts: 2 },
    { ...sample, provider: "claude" },
  ]);
  expect(causes.map((c) => [c.total, c.terminal])).toEqual([
    [9, 2],
    [7, 0],
  ]);
});

it("preserves a zero reset bound and never treats an open window as a loss", () => {
  const w = { kind: "scheduled", key: "secondary", remaining_fraction: 0.96 };
  const a = {
    windows: [
      w,
      { ...w, closed_window_count: 1, last_closed_at: "2026-11-30T00:00Z", last_closed_unused_percent: 0 },
    ],
  } as QuotaWasteAccount;
  const history = resetHistory([a], "secondary");
  expect(history).toHaveLength(1);
  expect(history[0].mean).toBe(0);
  expect(history[0].recent[0].unused_percent).toBe(0);
  expect(resetHistory([a], "primary")).toHaveLength(0);
});

it("collapses alternative removals and does not report stale or missing load as safe", () => {
  const seat = {
    provider: "codex",
    plan: "pro",
    projected_peak_load: 0.8,
    eligibility: "modelled_safe",
  } as QuotaWasteCandidate;
  const seats = [seat, { ...seat, seat_id: "second" }];
  expect(seatReviews(seats, false)).toMatchObject([{ load: 0.8, fits: true }]);
  expect(seatReviews(seats, true)).toMatchObject([{ load: undefined, fits: false }]);
  expect(seatReviews([seat, { ...seat, projected_peak_load: undefined }], false)[0].fits).toBe(false);
  expect(seatReviews([seat, { ...seat, plan: "team" }], false)).toHaveLength(2);
});

it("can rule out but never approve a cut from incomplete peak readings", () => {
  const group = (peak: number) =>
    seatReviews([{ plan: "team", observed_peak: peak }, { plan: "team" }] as QuotaWasteCandidate[], false)[0];
  expect(group(0.93)).toMatchObject({ floor: 0.93, load: undefined, fits: false });
  expect(group(0.15)).toMatchObject({ floor: 0.15, load: undefined, fits: false });
});
