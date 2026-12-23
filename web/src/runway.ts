import type { AccountStats, PoolStats, Provider } from "./types";
import type { DitherColor } from "./components/dither-kit";
import { weeklyQuotaEstimate } from "./insights";

export const PROVIDERS: Record<Provider, { label: string; color: string; dither: DitherColor; glyph: string }> = {
  codex: { label: "Codex", color: "#39e75f", dither: "green", glyph: "◎" },
  claude: { label: "Claude", color: "#a678ff", dither: "purple", glyph: "◉" },
  gemini: { label: "Gemini", color: "#27d8d1", dither: "cyan", glyph: "✦" },
	  antigravity: { label: "Antigravity", color: "#70d6ff", dither: "cyan", glyph: "✧" },
  kimi: { label: "Kimi", color: "#3f8cff", dither: "blue", glyph: "◈" },
  minimax: { label: "MiniMax", color: "#ffb23f", dither: "orange", glyph: "◇" },
  zai: { label: "Z.ai", color: "#ff5454", dither: "red", glyph: "◆" },
  xiaomi: { label: "Xiaomi", color: "#ff7b2d", dither: "orange", glyph: "◫" },
  grok: { label: "Grok", color: "#86efff", dither: "cyan", glyph: "⌁" },
  adverserial: { label: "Adverserial", color: "#ff5454", dither: "red", glyph: "◬" },
  opencode_go: { label: "OpenCode Go", color: "#ffd23f", dither: "gold", glyph: "⬢" },
  mistral: { label: "Mistral API", color: "#fa5b30", dither: "orange", glyph: "✥" },
  mistral_vibe: { label: "Mistral Vibe", color: "#fa5b30", dither: "orange", glyph: "✥" },
  subq: { label: "SubQ", color: "#80d6ac", dither: "green", glyph: "◇" },
};

export function providerDisplay(provider: string) {
  return Object.hasOwn(PROVIDERS, provider)
    ? PROVIDERS[provider as Provider]
    : { label: "Unknown", color: "#9c967f", dither: "grey" as DitherColor, glyph: "·" };
}

export function formatReset(minutes: number) {
  if (!minutes) return "—";
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  return days ? `${days}d ${hours}h` : `${hours}h ${minutes % 60}m`;
}

export const canRoute = (a: AccountStats) => a.status === "healthy" || a.status === "degraded";
export const needsRoutingAttention = (a: AccountStats) =>
  !["disabled", "reserved"].includes(a.status) &&
  (a.status !== "healthy" || (!a.credits_available && a.secondary_window_available && a.secondary_window_used_pct >= 80));
export const needsAttention = (a: AccountStats) => needsRoutingAttention(a) || (!!a.astra_flag && canRoute(a));
export const stateName = {
  healthy: "Ready",
  degraded: "Degraded",
  disabled: "Disabled",
  reserved: "Reserved",
  verify: "Verify",
  dead: "Offline",
  cooldown: "Waiting",
  frozen: "Frozen",
};
export function usageCredits(a: AccountStats) {
  if (a.credits_unlimited) return "Unlimited";
  if (!a.credits_as_of) return "Not reported";
  const balance = a.credits_balance ?? 0;
  return balance > 0 && balance < 0.01 ? "<0.01" : balance.toLocaleString("en-US", { maximumFractionDigits: 2 });
}

export function accountNote(a: AccountStats) {
  if (a.status === "healthy" && a.credits_available) {
    return `${a.credit_backed ? "Credit-backed · " : ""}${usageCredits(a)} credits`;
  }
  switch (a.status) {
    case "frozen":
      return a.frozen_until
        ? `Overload freeze until ${new Date(a.frozen_until).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}`
        : "Overload freeze";
    case "disabled":
      return "Disabled by an operator";
    case "reserved":
      return "Reserved for private use";
    case "verify":
      return "Complete provider verification";
    case "dead":
      return "Check the provider login";
    case "degraded":
      return "Recent errors or overloads";
    case "cooldown": {
      if (a.credits_available) return "Waiting for provider recovery";
      const reset =
        a.secondary_window_used_pct >= 99
          ? a.secondary_reset_minutes
          : a.type !== "grok" && a.primary_window_used_pct >= 95
            ? a.primary_reset_minutes
            : 0;
      return reset ? `Quota resets in ${formatReset(reset)}` : "Waiting for provider recovery";
    }
    default:
      return needsRoutingAttention(a)
        ? `${a.secondary_window_used_pct.toFixed(0)}% of long window used`
        : "Available for routing";
  }
}

export function groupTraffic(stats: PoolStats) {
  const end = new Date(stats.generated_at).setUTCMinutes(0, 0, 0);
  const hours = Array.from({length: 24}, (_, i) => new Date(end - (23 - i) * 3600000).toISOString().slice(0, 13));
  const requests = stats.provider_requests;
  const types = new Set(stats.accounts.map(a => a.type));
  for (const type of Object.keys(requests ?? {})) {
    if (Object.hasOwn(PROVIDERS, type)) types.add(type as Provider);
  }
  const buckets = Object.values(requests ?? {});
  const hourly = hours.map(hour => buckets.reduce((sum, row) => sum + (row[hour] ?? 0), 0));
  const total = hourly.reduce((sum, n) => sum + n, 0);
  const groups = [...types].map(type => {
    const seats = stats.accounts.filter(a => a.type === type);
    const hourly = hours.map(h => requests?.[type]?.[h] ?? 0);
    const count = hourly.reduce((n, value) => n + value, 0);
    const tokens = stats.provider_tokens ? stats.provider_tokens[type] ?? 0 : null;
    const inflight = seats.length && seats.every(a => a.inflight != null)
      ? seats.reduce((sum, a) => sum + a.inflight!, 0) : null;
    return { type, seats, ready: seats.filter(canRoute).length, inflight, tokens, hourly,
      count: requests ? count : null, share: total ? count / total : null };
  }).sort((a,b) => (b.count ?? 0) - (a.count ?? 0) || b.seats.length - a.seats.length || a.type.localeCompare(b.type));
  return {groups, hourly};
}

// A plan percentage cannot predict when the extra balance runs out.
export function runway(account: AccountStats) {
  const used = account.secondary_window_available ? account.secondary_window_used_pct : null;
  const reset = used !== null && account.secondary_reset_minutes > 0 ? account.secondary_reset_minutes : null;
  if (account.credits_available && canRoute(account)) {
    return {account, used, reset, limit: null, stage: "credits", estimate: null};
  }
  const estimate = reset !== null && account.secondary_window_minutes > 0 && used !== null && used > 0 && canRoute(account)
    ? weeklyQuotaEstimate(account) : null;
  const projected = estimate && used !== null ? Math.max(0, (99 - used) * estimate.elapsedMinutes / used) : null;
  const limit = projected !== null && reset !== null && Math.ceil(projected) < reset ? Math.ceil(projected) : null;
  const exhausted = account.status === "cooldown" && !account.credits_available && used !== null && used >= 99;
  const stage = exhausted ? "blocked" : !canRoute(account) ? "paused" : limit !== null ? "risk" : estimate ? "clear" : "unknown";
  return {account, used, reset, limit, stage, estimate};
}

export function duration(minutes: number) {
  if (minutes < 60) return `${minutes}m`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h${minutes % 60 ? ` ${minutes % 60}m` : ""}`;
  const hours = Math.floor(minutes % 1440 / 60);
  return `${Math.floor(minutes / 1440)}d${hours ? ` ${hours}h` : ""}`;
}
