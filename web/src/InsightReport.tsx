import { ArrowUpRight, ChevronDown } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ProviderIcon } from "./ProviderIcon";
import { useRanking } from "./ProviderUsage";
import { memberName, memberRole } from "./memberIdentity";
import { modelMix, originConcentration } from "./insights";
import { accountNote, canRoute, duration, providerDisplay, runway } from "./runway";
import { queryValue, updateURL, type View } from "./navigation";
import {
  periods,
  ledger,
  dateTime,
  demand,
  failureCauses,
  hour,
  money,
  number,
  plan,
  sum,
  type Metric,
} from "./report";
import type { FailureInsightsResponse, PoolStats, Provider, SignalAnalytics } from "./types";

type Navigate = (view: View, params?: Record<string, string | null>) => void;
type Scope = { stats: PoolStats; signal: SignalAnalytics; provider: string; navigate: Navigate };
const modes = { costs: "Spend", demand: "Usage", capacity: "Capacity", failures: "Failures" };
type Mode = keyof typeof modes;
const modeKeys = Object.keys(modes) as Mode[];
const metrics: Metric[] = ["Requests", "Billable tokens", "Throughput"];
const label = (name: string) => providerDisplay(name).label;
const delta = (value: number, prior: number) =>
  prior ? `${value > prior ? "+" : ""}${+((value / prior - 1) * 100).toFixed(1)}%` : value ? "New" : "No change";
const count = (n: number) => n.toLocaleString("en-US");
const day = (at: number) => new Date(at).toLocaleDateString("en-US", { month: "short", day: "numeric" });
const time = (at: number) => new Date(at).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

function readFilters() {
  const mode = queryValue("insight") as Mode | "flow";
  return {
    mode: mode === "flow" ? ("capacity" as const) : modeKeys.includes(mode) ? mode : ("costs" as const),
    provider: queryValue("provider") || "",
    hours: queryValue("period") === "168" ? 168 : 24,
    metric: metrics.find((m) => queryValue("panel") === m) ?? metrics[0],
  };
}

export function Insights({
  stats,
  signal,
  failures,
  failuresError,
  navigate,
}: {
  stats: PoolStats | null;
  signal: SignalAnalytics | null;
  failures: FailureInsightsResponse | null;
  failuresError: string;
  navigate: Navigate;
}) {
  const [filters, setFilters] = useState(readFilters);
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  useEffect(() => {
    const restore = () => setFilters(readFilters());
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, []);
  if (!stats || !signal)
    return (
      <div className="report" role="status">
        Loading insights…
      </div>
    );
  const { mode, provider, hours, metric } = filters;
  const change = (patch: Partial<typeof filters>) => {
    if (patch.mode === mode) return;
    const f = { ...filters, ...patch };
    if (patch.mode) window.scrollTo(0, 0);
    setFilters(f);
    updateURL(
      { insight: f.mode, provider: f.provider, period: String(f.hours), panel: f.metric },
      patch.mode ? "push" : "replace",
    );
  };
  const choices = new Set([
    ...stats.accounts.map((a) => a.type),
    ...signal.hourly.map((r) => r.account_type),
    ...(failures?.groups.map((g) => g.provider) ?? []),
  ]);
  const scope = { stats, signal, provider, navigate };
  return (
    <div className="signal-view report">
      <header className="report-head">
        <h1>Insights</h1>
        {mode !== "costs" && (
          <select
            aria-label="Filter provider"
            value={provider}
            onChange={(e) => change({ provider: e.target.value })}
          >
            <option value="">All providers</option>
            {[...choices].sort().map((p) => (
              <option key={p} value={p}>
                {label(p)}
              </option>
            ))}
          </select>
        )}
        {mode === "demand" && (
          <div className="switches">
            {[24, 168].map((h) => (
              <button key={h} aria-pressed={hours === h} onClick={() => change({ hours: h })}>
                {h === 24 ? "24 hours" : "7 days"}
              </button>
            ))}
          </div>
        )}
      </header>
      <div className="report-tabs" role="tablist" aria-label="Insights">
        {modeKeys.map((id, i) => (
          <button
            role="tab"
            key={id}
            id={`tab-${id}`}
            ref={(el) => {
              refs.current[i] = el;
            }}
            aria-controls="analysis"
            aria-selected={mode === id}
            tabIndex={mode === id ? 0 : -1}
            onClick={() => change({ mode: id })}
            onKeyDown={(e) => {
              const n = modeKeys.length;
              const next = (
                { ArrowRight: (i + 1) % n, ArrowLeft: (i + n - 1) % n, Home: 0, End: n - 1 } as Record<
                  string,
                  number
                >
              )[e.key];
              if (next == null) return;
              e.preventDefault();
              refs.current[next]?.focus();
              change({ mode: modeKeys[next] });
            }}
          >
            {modes[id]}
          </button>
        ))}
      </div>
      <div role="tabpanel" aria-labelledby={`tab-${mode}`} id="analysis">
        {mode === "demand" && <Usage {...scope} hours={hours} metric={metric} change={change} />}
        {mode === "capacity" && <Capacity {...scope} />}
        {mode === "failures" && <Failures {...scope} failures={failures} error={failuresError} />}
        {mode === "costs" && <Costs {...scope} />}
      </div>
    </div>
  );
}

function Trend({
  values,
  prior,
  end,
  format = number,
  step = hour,
}: {
  values: number[];
  prior?: number[] | null;
  end: number;
  format?: (n: number) => string;
  step?: number;
}) {
  const [cursor, setCursor] = useState<number | null>(null);
  const max = Math.max(...values, ...(prior ?? []), 1);
  const last = values.length - 1;
  const x = (i: number) => (100 * i) / Math.max(1, last);
  const y = (n: number) => 100 - (96 * n) / max;
  const points = (series: number[]) => series.map((v, i) => `${x(i)},${y(v)}`).join(" ");
  const at = (i: number) => end - (values.length - i) * step;
  const stamp = (i: number) => (step === hour ? dateTime(at(i)) : new Date(at(i)).toISOString().slice(0, 10));
  const value = (n: number) => (format === number ? count(n) : money(n));
  const hint = (i: number) => `${stamp(i)} · ${value(values[i])}${prior ? " vs " + value(prior[i]) : ""}`;
  const focus = cursor === null ? null : Math.min(last, cursor);
  if (last < 1) return <p>Not enough history for a trend.</p>;
  return (
    <div className="report-trend">
      <div className="chart-space">
        {[1, 0.5, 0].map((r) => (
          <span key={r} style={{ top: `${y(r * max)}%` }}>
            {format(Math.round(max * r))}
          </span>
        ))}
        <div
          className="halftone"
          style={{ clipPath: `polygon(0% 100%,${values.map((v, i) => `${x(i)}% ${y(v)}%`).join(",")},100% 100%)` }}
        />
        <svg viewBox="0 0 100 100" aria-hidden="true" preserveAspectRatio="none">
          {prior && <polyline points={points(prior)} className="prior-line" />}
          <polyline points={points(values)} />
        </svg>
        {focus !== null && (
          <>
            <i style={{ left: `${x(focus)}%` }} />
            <output>{hint(focus)}</output>
          </>
        )}
        <input
          aria-label="Inspect trend"
          type="range"
          min={0}
          max={last}
          value={focus ?? last}
          aria-valuetext={hint(focus ?? last)}
          onChange={(e) => setCursor(e.target.valueAsNumber)}
          onFocus={(e) => setCursor(e.target.valueAsNumber)}
          onBlur={() => setCursor(null)}
          onPointerLeave={(e) => {
            if (e.pointerType === "mouse") setCursor(null);
          }}
          onPointerMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            setCursor(Math.max(0, Math.round(((e.clientX - rect.left) * last) / rect.width)));
          }}
        />
      </div>
      <div className="chart-labels">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => {
          const t = at(Math.round(last * f));
          return (
            <span key={f}>
              {step !== hour ? new Date(t).toISOString().slice(5, 10) : last > 24 ? day(t) : time(t)}
            </span>
          );
        })}
      </div>
    </div>
  );
}

function Usage({
  signal,
  stats,
  provider,
  navigate,
  hours,
  metric,
  change,
}: Scope & { hours: number; metric: Metric; change: (f: Partial<ReturnType<typeof readFilters>>) => void }) {
  const data = demand(signal, hours, provider, metric);
  const total = sum(data.current),
    previous = sum(data.prior ?? []);
  const pool = sum(data.groups.map((g) => g.current));
  const concentration = originConcentration(
    signal.origin_weekly.filter((r) => !provider || r.account_type === provider),
  );
  const [expanded, setExpanded] = useState(false);
  return (
    <>
      <div className="report-split">
        <section>
          <div className="inline-options">
            {metrics.map((m) => (
              <button key={m} aria-pressed={metric === m} onClick={() => change({ metric: m })}>
                {m}
              </button>
            ))}
          </div>
          <div className="figure">
            <strong>{metric === "Requests" ? count(total) : number(total)}</strong>
            {data.prior && (
              <span>
                {delta(total, previous)} <small>vs {number(previous)}</small>
              </span>
            )}
          </div>
          {data.peak || previous ? (
            <>
              <Trend key={hours} values={data.current} prior={data.prior} end={data.end} />
              <div className="trend-key">
                <span>Through {time(data.end)}</span>
                {data.prior && <span>Previous {hours === 24 ? "24h" : "7 days"}</span>}
                {data.peak > 0 && (
                  <small>
                    Peak {number(data.peak)} · {dateTime(data.peakAt)}
                  </small>
                )}
              </div>
            </>
          ) : (
            <p>No recorded {metric.toLowerCase()} in this period.</p>
          )}
          {!data.prior && (
            <p>{data.partial ? "Partial history. " : ""}Not enough history to compare full periods.</p>
          )}
          {metric === "Throughput" && <p>Input and output tokens, including cache reads.</p>}
        </section>
        <section>
          <div className="report-title">
            <h2>By provider</h2>
            {provider && <button onClick={() => change({ provider: "" })}>Show all</button>}
          </div>
          <div className="provider-contrib column-labels">
            <span>Share of pool</span>
            <span>{metric}</span>
            <span>Change</span>
          </div>
          {data.groups.slice(0, expanded ? undefined : 5).map((g) => (
            <button
              key={g.provider}
              className="provider-contrib"
              aria-pressed={provider === g.provider}
              onClick={() => change({ provider: provider === g.provider ? "" : g.provider })}
            >
              <span>
                <ProviderIcon type={g.provider as Provider} />
                {label(g.provider)}
              </span>
              <b>{number(g.current)}</b>
              <span>{data.prior ? delta(g.current, g.previous) : "N/A"}</span>
              <i style={{ width: `${pool ? (g.current / pool) * 100 : 0}%` }} />
            </button>
          ))}
          {!data.groups.length && <p>No provider traffic recorded.</p>}
          {data.groups.length > 5 && (
            <button className="report-link" onClick={() => setExpanded(!expanded)}>
              {expanded ? "Show fewer" : `All ${data.groups.length} providers`}
            </button>
          )}
        </section>
      </div>
      <Attribution
        key={`${provider}:${hours}`}
        provider={provider}
        stats={stats}
        navigate={navigate}
        hours={hours}
      />
      {concentration.origins > 0 && (
        <p>
          Week of {concentration.week} · {concentration.origins} distinct origins. Top origin:{" "}
          {+concentration.topOriginShare.toFixed(1)}% of throughput. Top three:{" "}
          {+concentration.topThreeShare.toFixed(1)}%. Origins can span multiple people.
        </p>
      )}
    </>
  );
}

function Attribution({
  provider,
  stats,
  navigate,
  hours,
}: Pick<Scope, "provider" | "stats" | "navigate"> & { hours: number }) {
  const { result, failed, setRetry } = useRanking(provider, stats, hours, true);
  const [sort, setSort] = useState<"billable_tokens" | "request_count" | "api_equivalent_cost_usd">(
    "billable_tokens",
  );
  const [all, setAll] = useState(false);
  const data = result?.data;
  const people =
    data?.principals.filter((p) => p.request_count || p.billable_tokens || p.api_equivalent_cost_usd) ?? [];
  const tables = [
    { name: "People", rows: people.map((p) => ({ ...p, name: memberName(p), role: memberRole(p) })) },
    {
      name: "Models",
      rows: (data?.models ?? []).map((m) => ({ ...m, name: m.model || "Unknown model", id: "", role: "" })),
    },
  ];
  return (
    <section className="report-section">
      <div className="report-title">
        <h2>People and models</h2>
        <select aria-label="Rank usage by" value={sort} onChange={(e) => setSort(e.target.value as typeof sort)}>
          <option value="billable_tokens">Billable tokens</option>
          <option value="request_count">Requests</option>
          <option value="api_equivalent_cost_usd">Est. API value</option>
        </select>
      </div>
      <p>
        {provider ? label(provider) : "All providers"} · Last {hours === 168 ? "7 days" : "24 hours"} through the
        last full hour · Excludes passthrough. Retries can touch multiple models.
      </p>
      {failed ? (
        <p role="alert">
          Usage breakdown unavailable. <button onClick={() => setRetry((n) => n + 1)}>Retry</button>
        </p>
      ) : !data ? (
        <p role="status">Loading breakdown…</p>
      ) : (
        <>
          {result.warning && <p role="alert">{result.warning}</p>}
          <div className="report-pair">
            {tables.map((t) => (
              <div key={t.name}>
                <div className="ranking column-labels">
                  <span>{t.name}</span>
                  <span>Requests</span>
                  <span>Billable</span>
                  <span>API value</span>
                </div>
                {!t.rows.length && <p>No {t.name.toLowerCase()} recorded.</p>}
                {t.rows
                  .sort((a, b) => b[sort] - a[sort])
                  .slice(0, all ? undefined : 6)
                  .map((row) => {
                    const content = (
                      <>
                        <span title={row.name}>
                          {row.name}
                          {row.id && <ArrowUpRight size={13} />}
                        </span>
                        <span>{number(row.request_count)}</span>
                        <span>{number(row.billable_tokens)}</span>
                        <span>{money(row.api_equivalent_cost_usd)}</span>
                      </>
                    );
                    return row.id ? (
                      <button
                        className="ranking"
                        key={row.id}
                        title={`${row.role} · All providers`}
                        onClick={() => navigate("console", { member: row.id, period: String(hours) })}
                      >
                        {content}
                      </button>
                    ) : (
                      <div className="ranking" key={row.name}>
                        {content}
                      </div>
                    );
                  })}
              </div>
            ))}
          </div>
          {tables.some((t) => t.rows.length > 6) && (
            <button className="report-link" onClick={() => setAll(!all)}>
              {all ? "Show fewer" : "Show all people and models"}
            </button>
          )}
        </>
      )}
    </section>
  );
}

function Capacity({ stats, signal, provider, navigate }: Scope) {
  const rows = stats.accounts.filter((a) => !provider || a.type === provider).map(runway);
  const risks = rows.filter((r) => r.stage === "risk").sort((a, b) => a.limit! - b.limit!);
  const ready = rows.filter((r) => canRoute(r.account));
  const plans = new Map<string, typeof rows>();
  for (const row of rows) {
    const a = row.account;
    const key = [a.type, a.plan_type, a.secondary_window_minutes].join(":");
    const group = plans.get(key) ?? [];
    group.push(row);
    plans.set(key, group);
  }
  const first = risks[0];
  const evidence = signal.quota_capacity.filter((r) => !provider || r.account_type === provider);
  const changes = signal.reset_observations.filter((r) => !provider || r.account_type === provider);
  const efficiency = signal.model_efficiency.filter((r) => !provider || r.account_type === provider);
  return (
    <>
      <div className="report-title">
        <h2>
          {ready.length} of {rows.length} accounts ready
        </h2>
        <button onClick={() => navigate("quota-waste", { provider })}>
          Review unused quota <ArrowUpRight size={15} />
        </button>
      </div>
      <p className="finding">
        {first ? (
          <>
            <b>{risks.length} could reach 99% before reset.</b> First: {label(first.account.type)} ·{" "}
            {first.account.alias || plan(first.account.plan_type)} in about {duration(first.limit!)}. Resets in{" "}
            {duration(first.reset!)}.
          </>
        ) : (
          "No early cutoff projected from the available readings."
        )}{" "}
        {ready.filter((r) => r.stage === "unknown").length} ready without a reliable pace.
      </p>
      <p>
        Compare accounts on the same plan. The dotted marker shows how much of the long window has elapsed. Usage
        beyond it is ahead of pace.
      </p>
      {[...plans.values()]
        .sort(
          (a, b) =>
            Number(b.some((r) => r.stage === "risk")) - Number(a.some((r) => r.stage === "risk")) ||
            b.length - a.length,
        )
        .map((group) => {
          const { type, plan_type, secondary_window_minutes: minutes } = group[0].account;
          return (
            <section className="capacity-plan" key={[type, plan_type, minutes].join(":")}>
              <div className="report-title">
                <h3>
                  <ProviderIcon type={type} />
                  {label(type)}
                  {plan_type !== type && ` · ${plan(plan_type)}`}{" "}
                  {minutes > 0 && <small>{duration(minutes)} window</small>}
                </h3>
                <button onClick={() => navigate("accounts", { provider: type })}>
                  {group.filter((r) => canRoute(r.account)).length}/{group.length} ready <ArrowUpRight size={14} />
                </button>
              </div>
              <div className="plan-reading column-labels">
                <span>Account</span>
                <span>Long limit used</span>
                <span>Cutoff at current pace</span>
                <span>Reset in</span>
              </div>
              {group
                .sort((a, b) => (a.limit ?? Infinity) - (b.limit ?? Infinity) || (b.used ?? -1) - (a.used ?? -1))
                .map(({ account: a, used, reset, stage, limit }) => (
                  <button
                    key={a.id}
                    className="plan-reading"
                    onClick={() => navigate("accounts", { provider: type, account: a.id })}
                  >
                    <span>{a.alias || `Account ${stats.accounts.indexOf(a) + 1}`}</span>
                    <span>
                      {used == null ? (
                        "No reading"
                      ) : (
                        <>
                          <i className="meter">
                            <i style={{ width: `${used}%` }} />
                            {minutes > 0 && reset && reset <= minutes && (
                              <b style={{ left: `${100 * (1 - reset / minutes)}%` }} />
                            )}
                          </i>
                          {+used.toFixed(1)}%
                        </>
                      )}
                    </span>
                    <span className={stage === "risk" || stage === "blocked" ? "warm" : ""}>
                      {limit != null
                        ? `~${duration(limit)} to 99%`
                        : stage === "clear"
                          ? "Reset first"
                          : stage === "unknown"
                            ? "Pace unknown"
                            : accountNote(a)}
                    </span>
                    <span>{reset ? duration(reset) : "Unknown"}</span>
                  </button>
                ))}
            </section>
          );
        })}
      <p>
        Cutoff estimates use average consumption since reset. Short limits, cooldowns and routing changes can move
        them.
      </p>
      {!!evidence.length && (
        <details>
          <summary>Measured capacity by week</summary>
          {evidence.map((r, i) => (
            <p key={i}>
              {r.week_start} · {label(r.account_type)} {plan(r.plan_type)} · {number(r.estimated_weekly_tokens)}{" "}
              tokens/week ({number(r.low_estimate_tokens)} to {number(r.high_estimate_tokens)}) ·{" "}
              {r.interval_count} intervals · {r.confidence} confidence
            </p>
          ))}
        </details>
      )}
      {!!efficiency.length && (
        <details>
          <summary>Estimated API value per quota point</summary>
          {efficiency.map((r, i) => (
            <p key={i}>
              {label(r.account_type)} · {r.model} · {money(r.api_value_per_quota_pct)} per point ·{" "}
              {r.interval_count} intervals · {r.confidence} confidence
            </p>
          ))}
        </details>
      )}
      {!!changes.length && (
        <details>
          <summary>Observed reset timing</summary>
          {changes.map((r, i) => (
            <p key={i}>
              {dateTime(r.observed_at)} · {label(r.account_type)} ·{" "}
              {stats.accounts.find((a) => a.id === r.account_id)?.alias} {r.from_used_pct}% to {r.to_used_pct}% ·{" "}
              {r.timing.replaceAll("_", " ")} {r.deviation_minutes != null && `(${r.deviation_minutes} min)`}
            </p>
          ))}
        </details>
      )}
    </>
  );
}

function Failures({
  stats,
  provider,
  navigate,
  failures,
  error,
}: Scope & { failures: FailureInsightsResponse | null; error: string }) {
  const [outcome, setOutcome] = useState("");
  if (error) return <p role="alert">Failure report unavailable: {error}</p>;
  if (!failures) return <p role="status">Loading failures…</p>;
  const rows = failures.groups.filter((r) => !provider || r.provider === provider);
  const causes = failureCauses(rows.filter((r) => !outcome || r.outcome === outcome));
  const total = sum(causes.map((c) => c.total));
  const terminal = sum(causes.map((c) => c.terminal));
  const outcomes: Record<string, string> = {
    terminal_failure: "Terminal",
    attempt_failed: "Attempt failed",
    upstream_first_byte_timeout: "First byte timeout",
  };
  return (
    <>
      <div className="report-title">
        <h2>Failed attempts · 7 days</h2>
        <select value={outcome} aria-label="Failure outcome" onChange={(e) => setOutcome(e.target.value)}>
          <option value="">All outcomes</option>
          {[...new Set(failures.groups.map((g) => g.outcome))].map((k) => (
            <option key={k} value={k}>
              {outcomes[k] || k.replaceAll("_", " ")}
            </option>
          ))}
        </select>
      </div>
      <div className="figure">
        <strong>{count(total)}</strong>
        <span className="warm">{count(terminal)} terminal</span>
      </div>
      <p>
        {failures.groups.length >= 100 ? "Top 100 groups only. " : ""}Counts are attempt records, not unique
        requests. A failed attempt can be retried. Only terminal records are marked as final failures.
      </p>
      {causes.length > 0 ? (
        <>
          <div className="cause-row column-labels">
            <span>Provider and cause</span>
            <span>Share of attempts</span>
            <span>Attempts</span>
            <span>Terminal</span>
            <span />
          </div>
          {causes.map((c) => (
            <details key={c.key} className="cause">
              <summary className="cause-row">
                <span>
                  <ProviderIcon type={c.provider as Provider} />
                  {label(c.provider)} · {c.label}
                </span>
                <span>
                  <i className="meter">
                    <i style={{ width: `${(100 * c.total) / total}%` }} />
                  </i>
                  {+((100 * c.total) / total).toFixed(1)}%
                </span>
                <span>{count(c.total)}</span>
                <span className={c.terminal ? "warm" : ""}>{count(c.terminal)}</span>
                <ChevronDown size={16} />
              </summary>
              {c.items.map((item, i) => {
                const a = stats.accounts.find((a) => a.type === item.provider && a.id === item.account_id);
                return (
                  <div key={i} className="cause-detail">
                    {a ? (
                      <button onClick={() => navigate("accounts", { provider: a.type, account: a.id })}>
                        {a.alias || `Account ${stats.accounts.indexOf(a) + 1}`} <ArrowUpRight size={14} />
                      </button>
                    ) : (
                      <span>No account match</span>
                    )}
                    <span>{item.model || "Model unknown"}</span>
                    <span>{outcomes[item.outcome] || item.outcome.replaceAll("_", " ")}</span>
                    <span>{count(item.attempts)}</span>
                    <small>Last {dateTime(item.last_seen_at)}</small>
                  </div>
                );
              })}
            </details>
          ))}
        </>
      ) : (
        <p>No matching records in the returned groups.</p>
      )}
    </>
  );
}

const dollars = (n: number | null) => (n == null ? "N/A" : money(n));
const dateLabel = (date: string) =>
  new Date(date + "T00:00Z").toLocaleString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
const usdAxis = (n: number) => "$" + number(n);
function Costs({ stats, signal, navigate }: Scope) {
  const summary = signal.economics_summary ?? stats.aggregate.economics;
  const [scope, setScope] = useState("");
  const [all, setAll] = useState(false);
  const [period, setPeriod] = useState(30);
  const [unit, setUnit] = useState<"Day" | "Week" | "Month">("Day");
  const [showMore, setMore] = useState(false);
  const [chart, setChart] = useState<"API cost" | "Token burn" | "Subscriptions">("API cost");
  if (!summary || !signal.economics.length) return <p>Subscription and API pricing history is unavailable.</p>;
  const days = signal.economics.slice(-period);
  const end = Date.parse(days.at(-1)!.date + "T00:00Z") + 24 * hour;
  const t = ledger(days);
  const amounts = new Map<string, number>();
  for (const d of days)
    for (const [key, amount] of Object.entries(d.provider_api_value ?? {}))
      amounts.set(key, (amounts.get(key) ?? 0) + amount);
  const providers = [...amounts].sort((a, b) => b[1] - a[1]);
  const models = modelMix(
    signal.model_daily.filter(
      (m) => m.date >= days[0].date && m.date <= days.at(-1)!.date && (!scope || m.account_type === scope),
    ),
    period,
  ).sort((a, b) => b.apiValue - a.apiValue);
  const values = days.map((d) =>
    chart === "API cost" ? d.daily_api_value : chart === "Token burn" ? d.daily_tokens : d.daily_subscription_cost,
  );
  const groups = periods(signal.economics, unit);
  const rows: [string, SignalAnalytics["economics"]][] = [
    ["Today", days.slice(-1)],
    ["Yesterday", days.slice(-2, -1)],
    ["Last 7 days", signal.economics.slice(-7)],
    ["Last 30 days", signal.economics.slice(-30)],
    ["All time", signal.economics],
  ];
  const tableRow = (title: string, items: SignalAnalytics["economics"]) => {
    const data = ledger(items);
    return (
      <div className="ledger-row" key={title}>
        <span>{title}</span>
        <span>{money(data.api)}</span>
        <span>{dollars(data.spend)}</span>
        <span className={data.gap != null && data.gap > 0 ? "mint" : ""}>{dollars(data.gap)}</span>
        <span>{data.burn == null ? "N/A" : number(data.burn)}</span>
      </div>
    );
  };
  const ledgerLabels = (
    <div className="ledger-row column-labels">
      <span>Period · UTC</span>
      <span>API cost</span>
      <span>Subscriptions</span>
      <span>Est. subsidy</span>
      <span>Tokens</span>
    </div>
  );
  return (
    <>
      <div className="report-split money-split">
        <section>
          <div className="report-title">
            <div className="inline-options">
              {(["API cost", "Token burn", "Subscriptions"] as const).map((k) => (
                <button key={k} aria-pressed={chart === k} onClick={() => setChart(k)}>
                  {k}
                </button>
              ))}
            </div>
            <div className="switches">
              {[7, 30].map((n) => (
                <button
                  key={n}
                  aria-pressed={period === n}
                  onClick={() => {
                    setPeriod(n);
                    setScope("");
                  }}
                >
                  {n}d
                </button>
              ))}
            </div>
          </div>
          <div className="figure">
            <strong>
              {chart === "API cost"
                ? money(t.api)
                : chart === "Token burn"
                  ? t.burn == null
                    ? "N/A"
                    : number(t.burn)
                  : dollars(t.spend)}
            </strong>
            <small>
              {chart === "API cost"
                ? "at API rates"
                : chart === "Token burn"
                  ? "tokens processed"
                  : "allocated cost"}{" "}
              · {dateLabel(days[0].date)} to {dateLabel(days.at(-1)!.date)}
            </small>
          </div>
          {values.every((v) => v != null) && (chart !== "Subscriptions" || t.spend != null) ? (
            <Trend
              values={values as number[]}
              format={chart === "Token burn" ? number : usdAxis}
              end={end}
              step={24 * hour}
            />
          ) : (
            <p>Daily totals unavailable.</p>
          )}
          <div className="trend-key">
            <span>Daily {chart === "API cost" ? chart : chart.toLowerCase()}</span>
            <small>UTC · Today is partial</small>
          </div>
        </section>
        <section className="subsidy">
          <div className="report-title">
            <h2>{t.gap != null && t.gap < 0 ? "Above API cost" : "Estimated subsidy"}</h2>
            <small>{days.length} days</small>
          </div>
          <div className="figure">
            <strong className={t.gap != null && t.gap < 0 ? "warm" : "mint"}>
              {t.gap == null ? "N/A" : money(Math.abs(t.gap))}
            </strong>
            {t.matched != null && t.matched > 0 && t.gap != null && (
              <small>
                {+((100 * Math.abs(t.gap)) / t.matched).toFixed(1)}% {t.gap >= 0 ? "below" : "above"} API
              </small>
            )}
          </div>
          {t.matched != null && t.spend != null && (
            <div className="cover-band" aria-hidden="true">
              <i style={{ width: `${Math.min(100, t.matched ? (t.spend / t.matched) * 100 : 100)}%` }} />
            </div>
          )}
          <dl>
            <div>
              <dt>API cost on priced seats</dt>
              <dd>{dollars(t.matched)}</dd>
            </div>
            <div>
              <dt>Subscription cost</dt>
              <dd>{dollars(t.spend)}</dd>
            </div>
            <div>
              <dt>Current monthly rate</dt>
              <dd>
                {summary.current_monthly || !summary.unknown_accounts ? money(summary.current_monthly) : "Unknown"}
              </dd>
            </div>
          </dl>
          {t.partial && (
            <p>
              {t.matched == null
                ? "No matched billing history."
                : `${t.api - t.matched > 0.005 ? money(t.api - t.matched) + " of API use excluded. " : ""}Only seats with known rates or payments count.`}
            </p>
          )}
          <button className="report-link" onClick={() => navigate("quota-waste")}>
            Review unused quota <ArrowUpRight size={14} />
          </button>
        </section>
      </div>
      <section className="report-section">
        <div className="report-title">
          <h2>Pool totals</h2>
          <small>
            Known charges since {summary.since} ·{" "}
            {summary.recorded_cycles + summary.estimated_cycles ? money(summary.subscription_spend) : "Unknown"}
          </small>
        </div>
        {ledgerLabels}
        {rows.filter(([, items]) => items.length > 0).map(([title, items]) => tableRow(title, items))}
        <p>
          API cost is a list-price estimate. Subsidy is the API cost on priced seats minus their prorated
          subscriptions, not cash savings. Totals include today so far.
        </p>
        <details>
          <summary>Browse daily, weekly and monthly totals</summary>
          <div className="inline-options">
            {(["Day", "Week", "Month"] as const).map((u) => (
              <button
                key={u}
                aria-pressed={unit === u}
                onClick={() => {
                  setUnit(u);
                  setMore(false);
                }}
              >
                {u}
              </button>
            ))}
          </div>
          {ledgerLabels}
          {groups
            .slice(0, showMore ? undefined : 10)
            .map((g) =>
              tableRow(
                unit === "Month"
                  ? g[0].date.slice(0, 7)
                  : unit === "Week"
                    ? `${g[0].date} to ${g.at(-1)!.date.slice(5)}`
                    : g[0].date,
                g,
              ),
            )}
          {groups.length > 10 && (
            <button className="report-link" onClick={() => setMore(!showMore)}>
              {showMore ? "Show fewer" : "Show entire history"}
            </button>
          )}
        </details>
      </section>
      <div className="report-section">
        <div className="report-title">
          <h2>API cost by provider · {days.length} days</h2>
          {scope && <button onClick={() => setScope("")}>Show all models</button>}
        </div>
        <div className="cost-providers">
          {providers.map(([p, amount]) => (
            <button
              className="value-line"
              aria-pressed={scope === p}
              key={p}
              onClick={() => setScope(scope === p ? "" : p)}
            >
              <ProviderIcon type={p as Provider} />
              {label(p)}
              <span>{money(amount)}</span>
            </button>
          ))}
        </div>
      </div>
      <section className="report-section">
        <h2>{scope ? label(scope) : "All providers"} · Model costs at API rates</h2>
        <div className="model-cost column-labels">
          <span>Model</span>
          <span>Requests</span>
          <span>Throughput</span>
          <span>API value</span>
        </div>
        {models.slice(0, all ? undefined : 8).map((m) => (
          <div className="model-cost" key={`${m.provider}:${m.model}`}>
            <span>
              {m.model}
              <small>{label(m.provider)}</small>
            </span>
            <span>{number(m.requests)}</span>
            <span>{number(m.tokens)}</span>
            <span>{money(m.apiValue)}</span>
          </div>
        ))}
        {!models.length && <p>No model-level pricing in this period.</p>}
        {models.length > 8 && (
          <button className="report-link" onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show all ${models.length} models`}
          </button>
        )}
      </section>
      <details>
        <summary>Billing history since {summary.since}</summary>
        <p>
          {summary.recorded_cycles + summary.estimated_cycles ? money(summary.subscription_spend) : "Unknown"} in
          known cycle charges · {money(summary.api_value)} estimated API value. {summary.recorded_cycles} recorded
          cycles, {summary.estimated_cycles} estimated, {summary.unknown_accounts} unpriced. Shared logins count
          once per subscription. Cycle charges include prepaid days; the table allocates only elapsed time.
        </p>
      </details>
    </>
  );
}
