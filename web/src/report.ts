import { tokenThroughput } from "./throughput";
import type { FailureInsight, QuotaWasteAccount, QuotaWasteCandidate, SignalAnalytics } from "./types";

export type Metric = "Requests" | "Billable tokens" | "Throughput";
export const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);
export const hour = 3_600_000;
export const number = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format;
export const money = new Intl.NumberFormat("en-US", {
  style: "currency",
  currency: "USD",
  maximumFractionDigits: 0,
}).format;
export const dateTime = (at: string | number) =>
  new Date(at).toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
export const plan = (name?: string) =>
  name === "promax"
    ? "Pro Max"
    : name === "prolite"
      ? "Pro Lite"
      : name
        ? name[0].toUpperCase() + name.slice(1).replaceAll("_", " ")
        : "Unknown plan";

// Anchor on the report clock, not the last busy hour. Holes inside the retained
// range are idle buckets. Never compare to an unobserved start of history.
export function demand(signal: SignalAnalytics, hours: number, provider: string, metric: Metric) {
  const end = new Date(signal.generated_at).setUTCMinutes(0, 0, 0);
  const start = end - 2 * hours * hour;
  const values = Array<number>(2 * hours).fill(0);
  const totals = new Map<string, { provider: string; current: number; previous: number }>();
  let first = Infinity;
  for (const row of signal.hourly) {
    const at = Date.parse(row.hour.slice(0, 13) + ":00Z");
    if (!Number.isFinite(at) || at >= end) continue;
    first = Math.min(first, at);
    if (at < start) continue;
    const i = (at - start) / hour;
    const value =
      metric === "Requests"
        ? row.request_count
        : metric === "Billable tokens"
          ? row.billable_tokens
          : tokenThroughput(row);
    const group = totals.get(row.account_type) ?? { provider: row.account_type, current: 0, previous: 0 };
    group[i >= hours ? "current" : "previous"] += value;
    totals.set(row.account_type, group);
    if (!provider || provider === row.account_type) values[i] += value;
  }
  const current = values.slice(hours);
  const prior = first <= start ? values.slice(0, hours) : null;
  const peak = Math.max(...current);
  const groups = Array.from(totals.values()).sort((a, b) => b.current - a.current || b.previous - a.previous);
  return {
    current,
    prior,
    groups,
    peak,
    end,
    partial: first > start + hours * hour,
    peakAt: end - (hours - current.indexOf(peak)) * hour,
  };
}

export function failureCauses(rows: FailureInsight[]) {
  const causes = new Map<
    string,
    { key: string; provider: string; label: string; total: number; terminal: number; items: FailureInsight[] }
  >();
  for (const row of rows) {
    const key = JSON.stringify([row.provider, row.error_domain, row.error_class, row.error_code]);
    const domain = row.error_domain === "http" ? "HTTP" : row.error_domain.replaceAll("_", " ");
    const label = [domain, row.error_code.replaceAll("_", " "), row.error_class.replaceAll("_", " ")]
      .filter(Boolean)
      .join(" ");
    const cause = causes.get(key) ?? { key, provider: row.provider, label, total: 0, terminal: 0, items: [] };
    cause.total += row.attempts;
    if (row.outcome === "terminal_failure") cause.terminal += row.attempts;
    cause.items.push(row);
    causes.set(key, cause);
  }
  return Array.from(causes.values()).sort((a, b) => b.total - a.total);
}

export function resetHistory(accounts: QuotaWasteAccount[], key: string) {
  return accounts
    .flatMap((account) =>
      account.windows
        .filter(
          (w) =>
            w.key === key &&
            w.kind === "scheduled" &&
            w.closed_window_count &&
            w.last_closed_unused_percent != null,
        )
        .map((window) => {
          const recent =
            window.recent_resets ??
            (window.last_closed_at
              ? [{ at: window.last_closed_at, unused_percent: window.last_closed_unused_percent! }]
              : []);
          return {
            account,
            window,
            recent,
            mean:
              window.closed_mean_unused_percent ??
              (window.closed_window_count === 1 ? window.last_closed_unused_percent : undefined),
          };
        }),
    )
    .sort((a, b) => (b.mean ?? -1) - (a.mean ?? -1) || b.recent.length - a.recent.length);
}

export function seatReviews(candidates: QuotaWasteCandidate[], stopped: boolean) {
  const groups = new Map<string, QuotaWasteCandidate[]>();
  for (const seat of candidates) {
    const key = JSON.stringify([seat.provider, seat.plan]);
    const group = groups.get(key) ?? [];
    group.push(seat);
    groups.set(key, group);
  }
  // Every independent removal in this compatibility group redistributes the
  // same total demand over N-1 seats. Missing loads are never zero.
  return [...groups.values()]
    .map((seats) => {
      const loads = seats.map((s) => s.projected_peak_load);
      const load =
        !stopped && seats.length > 1 && loads.every((v) => v != null && v === loads[0]) ? loads[0] : undefined;
      const fits = load != null && load <= 0.8 && seats.every((s) => s.eligibility === "modelled_safe");
      // Missing samples might conceal higher peaks. A lower bound can only
      // rule out the cut in this model, never qualify it for the reserve.
      const peaks = seats.flatMap((s) => (s.observed_peak == null ? [] : [s.observed_peak]));
      const floor =
        !stopped && load == null && seats.length > 1 && peaks.length > 0 && seats[0].plan
          ? sum(peaks) / (seats.length - 1)
          : null;
      return { seats, load, fits, floor, provider: seats[0].provider, plan: seats[0].plan };
    })
    .sort((a, b) => (a.load ?? Infinity) - (b.load ?? Infinity));
}

export function lastSample(accounts: QuotaWasteAccount[]) {
  return accounts
    .flatMap((a) => a.windows.map((w) => w.last_observed_at))
    .sort()
    .at(-1);
}

// Use the same UTC dates for both sides. Cumulative charges are cash-cycle
// totals, not the cost of the time that elapsed in that reporting period.
type Days = SignalAnalytics["economics"];
export function ledger(rows: Days) {
  const api = sum(rows.map((r) => r.daily_api_value));
  const burn =
    rows.length && rows.every((r) => r.daily_tokens != null) ? sum(rows.map((r) => r.daily_tokens!)) : null;
  const complete =
    rows.length > 0 && rows.every((r) => r.daily_subscription_cost != null && r.matched_api_value != null);
  const matched = complete ? sum(rows.map((r) => r.matched_api_value!)) : null;
  const spend =
    complete && rows.some((r) => r.priced_subscriptions) ? sum(rows.map((r) => r.daily_subscription_cost!)) : null;
  const gap = matched != null && spend != null ? matched - spend : null;
  const partial = !complete || rows.some((r) => r.unpriced_subscriptions) || api - (matched ?? 0) > 0.005;
  return { api, burn, spend, matched, gap, partial };
}

export function periods(days: Days, unit: "Day" | "Week" | "Month") {
  const buckets = new Map<string, Days>();
  for (const row of days) {
    const day = new Date(row.date + "T00:00Z");
    if (unit === "Week") day.setUTCDate(day.getUTCDate() - ((day.getUTCDay() + 6) % 7));
    const key = day.toISOString().slice(0, unit === "Month" ? 7 : 10);
    const rows = buckets.get(key) ?? [];
    rows.push(row);
    buckets.set(key, rows);
  }
  return [...buckets.values()].reverse();
}
