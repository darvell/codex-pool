import type { AccountStats, PassportUsagePoint, Provider } from "./types";

// Burn is account throughput, not API-price-equivalent tokens. Codex-style
// usage includes cache reads inside input_tokens; Anthropic reports them as a
// separate field, so only Claude needs the cached count added explicitly.
export function tokenThroughput(row: { account_type: Provider | "unknown"; input_tokens: number; cached_tokens: number; output_tokens: number }) {
  return row.input_tokens + row.output_tokens + (row.account_type === "claude" ? row.cached_tokens : 0);
}

export function personalActivity(rows: Pick<PassportUsagePoint, "hour" | "billable_tokens">[], hours: number, now = Date.now()) {
  if (!rows.length) return [];
  const daily = hours > 168;
  const keyLength = daily ? 10 : 13;
  const totals = new Map<string, number>();
  for (const row of rows) {
    const key = row.hour.slice(0, keyLength);
    totals.set(key, (totals.get(key) ?? 0) + row.billable_tokens);
  }
  // The rolling window includes a partial bucket at each end.
  const step = daily ? 24 : 1;
  return Array.from({ length: hours / step + 1 }, (_, i) => {
    const time = new Date(now - (hours - i * step) * 3600000).toISOString().slice(0, keyLength);
    return { time, tokens: totals.get(time) ?? 0 };
  });
}

export function accountThroughput(account: AccountStats) {
  return tokenThroughput({
    account_type: account.type,
    input_tokens: account.total_input_tokens,
    cached_tokens: account.total_cached_tokens,
    output_tokens: account.total_output_tokens,
  });
}
