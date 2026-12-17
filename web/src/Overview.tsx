import { ArrowUpRight, ChevronRight, CircleAlert, Plus } from "lucide-react";
import { useState } from "react";
import { Sparkline } from "./components/dither-kit";
import { ProviderIcon } from "./ProviderIcon";
import type { View } from "./navigation";
import { groupTraffic, needsAttention, providerDisplay } from "./runway";
import type { PoolStats } from "./types";

type Group = ReturnType<typeof groupTraffic>["groups"][number];
type Navigate = (view: View, params?: Record<string, string | null>) => void;
const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const short = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

function share(group: Group) {
  if (group.share === null) return "–";
  if (group.share > 0 && group.share < .001) return "<0.1%";
  return `${+(group.share * 100).toFixed(1)}%`;
}

export function Traffic({ hours, stats, navigate, provider }: {
  hours: number[]; stats: PoolStats; navigate: Navigate; provider?: Group;
}) {
  const [cursor, setCursor] = useState<number | null>(null);
  const total = hours.reduce((sum, n) => sum + n, 0);
  const end = new Date(stats.generated_at).setUTCMinutes(0, 0, 0);
  const time = (i: number) => new Date(end - (23 - i) * 3600000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const label = (i: number) => `${time(i)} · ${hours[i].toLocaleString()} requests${i === 23 ? " (partial)" : ""}`;
  const tokens = provider ? provider.tokens : stats.hourly_tokens ? stats.last_24h_tokens : null;
  return <section className="volume tile">
      <header>
        <h2>{provider ? providerDisplay(provider.type).label : "Pool"} traffic · 24h</h2>
        <button onClick={() => navigate("insights", {insight:"demand", provider: provider?.type ?? null})}>Usage <ArrowUpRight size={14}/></button>
      </header>
      <div className="traffic-totals">
        <span><strong>{stats.provider_requests ? total.toLocaleString() : "–"}</strong> requests</span>
        {tokens != null && <span title={`${tokens.toLocaleString()} tokens`}><strong>{short.format(tokens)}</strong> tokens</span>}
      </div>
      {!!total && <div className="volume-chart">
        <Sparkline data={hours} color="blue" variant="dotted" markerIndex={cursor} bloom="low"/>
        <input type="range" min="0" max="23" aria-label="Hourly requests" value={cursor ?? 23} aria-valuetext={label(cursor ?? 23)}
          onFocus={e => setCursor(e.target.valueAsNumber)} onBlur={() => setCursor(null)} onChange={e => setCursor(e.target.valueAsNumber)}
          onPointerLeave={() => setCursor(null)} onPointerMove={e => {
            const box = e.currentTarget.getBoundingClientRect();
            setCursor(Math.min(23, Math.max(0, Math.round((e.clientX - box.left) / box.width * 23))));
          }}/>
        {cursor !== null && <output>{label(cursor)}</output>}
      </div>}
      <div className="volume-axis">{total ? <><span>{time(0)}</span><span>{time(8)}</span><span>{time(16)}</span><span>Now</span></> : stats.provider_requests ? "No recorded traffic" : "History unavailable"}</div>
      <footer>{provider ? (provider.share !== null ? `${share(provider)} of pool` : null) : `${stats.active_accounts} of ${stats.accounts.length} ready`}<span>Current hour partial</span></footer>
  </section>;
}

function ProviderRow({ group: g, navigate }: { group: Group; navigate: Navigate }) {
  const review = g.seats.filter(needsAttention).length;
  const label = providerDisplay(g.type).label;
  const status = !g.seats.length ? "No accounts" : !g.ready ? "None ready" : review ? `${review} to review` : "Ready";
  return <button className="provider-line" onClick={() => navigate("accounts", {provider: g.type})}>
    <span className="mix-name"><ProviderIcon type={g.type}/>{label}</span>
    <span className="request-count"><span className="sr-only">Requests: </span>{g.count?.toLocaleString() ?? "–"}</span>
    <span className="request-share"><span className="sr-only">Share: </span>
      {g.share !== null && <i><i style={{width: `${g.share * 100}%`}}/></i>}{share(g)}
    </span>
    <span className="provider-tokens" title={g.tokens?.toLocaleString()}>
      <span className="sr-only">Tokens: </span>{g.tokens == null ? "–" : short.format(g.tokens)}
    </span>
    <span className="provider-ready"><span className="sr-only">Ready: </span>{g.seats.length ? `${g.ready}/${g.seats.length}` : "–"}</span>
    <span className="provider-flight"><span className="sr-only">In flight: </span>{g.inflight ?? "–"}</span>
    <span className={`provider-state ${!g.ready || review ? "warning" : ""}`}>{status}</span>
    <ChevronRight size={15}/>
  </button>;
}

export function Overview({ stats, navigate }: {stats: PoolStats; navigate: Navigate}) {
  const {groups, hourly} = groupTraffic(stats);
  const review = stats.accounts.filter(needsAttention).length;
  const econ = stats.aggregate.economics;
  const partial = econ && (econ.unknown_accounts > 0 || econ.uncovered_value > 0);
  return <div className="signal-view overview">
    <div className="view-title">
      <h1>Overview</h1>
      {review > 0 && <button className="pool-review" onClick={() => navigate("accounts", {accounts:"attention"})}>
        <CircleAlert size={15}/>{review} {review === 1 ? "needs" : "need"} attention <ChevronRight size={15}/>
      </button>}
    </div>
    <div className="pool-summary">
      <Traffic hours={hourly} stats={stats} navigate={navigate}/>
      <section className="pool-spend tile">
        <header><h2>Spend · 30 days</h2><button onClick={() => navigate("insights", {insight:"costs"})}>Insights <ArrowUpRight size={14}/></button></header>
        {econ?.since ? <>
          <dl>
            <div><dt>Est. API value</dt><dd>{dollars.format(econ.recent_api_value)}</dd></div>
            <div><dt>Known subscriptions</dt><dd>{partial && !econ.recent_subscription_cost ? "–" : dollars.format(econ.recent_subscription_cost)}</dd></div>
          </dl>
          <p>{partial ? "Some costs are unknown." : "Subscription costs are prorated."}</p>
        </> : <p>Spend history unavailable</p>}
      </section>
    </div>
    {groups.length ? <section className="provider-summary" aria-label="All providers">
      <div className="provider-line provider-columns" aria-hidden="true">
        <h2>Providers</h2><span>Requests · 24h</span><span>Share</span><span className="provider-tokens">Tokens</span>
        <span>Ready</span><span className="provider-flight">In flight</span><span className="provider-state">Status</span><span/>
      </div>
      {groups.map(group => <ProviderRow key={group.type} group={group} navigate={navigate}/>)}
    </section> : <div className="empty-pool"><h2>No providers connected</h2>
      <button onClick={() => navigate("accounts", {add:"1"})}><Plus size={16}/>Add account</button>
    </div>}
  </div>;
}
