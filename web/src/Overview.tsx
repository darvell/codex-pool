import { ArrowUpRight, ChevronRight, Plus, RotateCcw, ArrowRight, ChevronDown, CircleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Sparkline } from "./components/dither-kit";
import { ProviderIcon } from "./ProviderIcon";
import { ProviderUsage } from "./ProviderUsage";
import { queryValue, updateURL, type View } from "./navigation";
import { accountNote, duration, groupTraffic, needsAttention, providerDisplay, runway, stateName } from "./runway";
import type { AdminAccount, PoolStats } from "./types";

type Group = ReturnType<typeof groupTraffic>["groups"][number];
type Navigate = (view: View, params?: Record<string, string | null>) => void;
const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const short = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const planNames: Record<string, string> = { promax: "Pro Max", prolite: "Pro Lite" };

function share(group: Group) {
  if (group.share === null) return group.count === null ? "No data" : "0 requests";
  if (group.share > 0 && group.share < .001) return "<0.1%";
  return `${+(group.share * 100).toFixed(1)}%`;
}

function PoolTraffic({ pool, active, stats, navigate }: { pool: number[]; active: Group; stats: PoolStats; navigate: Navigate }) {
  const [cursor, setCursor] = useState<number | null>(null);
  const [all, setAll] = useState(false);
  const hours = all ? pool : active.hourly;
  const total = hours.reduce((sum, n) => sum + n, 0);
  const end = new Date(stats.generated_at).setUTCMinutes(0, 0, 0);
  const time = (i: number) => new Date(end - (23 - i) * 3600000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const label = (i: number) => `${time(i)} · ${hours[i].toLocaleString()} requests${i === 23 ? " (partial)" : ""}`;
  return <section className="volume tile">
      <header><div className="rank-toggle">
        <button aria-pressed={!all} onClick={() => setAll(false)}>{providerDisplay(active.type).label}</button>
        <button aria-pressed={all} onClick={() => setAll(true)}>Pool</button>
      </div><button onClick={() => navigate("insights", {insight:"demand", provider: all ? null : active.type})}>Last 24h <ArrowUpRight size={14}/></button></header>
      <strong>{stats.provider_requests ? total.toLocaleString() : "–"}</strong> requests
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
      <footer>{all ? (stats.hourly_tokens ? `${short.format(stats.last_24h_tokens)} tokens` : "All providers") : active.share !== null ? `${share(active)} of pool` : null}<span>Current hour partial</span></footer>
  </section>;
}

type ProviderSelection = { groups: Group[]; active: Group; choose: (value: string) => void };

function Providers({groups, active, choose}: ProviderSelection) {
  return <section className="provider-list tile" aria-label="Choose a provider">
      <header><h2>Providers</h2><span>Share</span><span>Ready</span></header>
      {groups.map(g => <button key={g.type} aria-pressed={g === active} onClick={() => choose(g.type)}>
        <ProviderIcon type={g.type}/><b>{providerDisplay(g.type).label}</b><span>{share(g)}</span>
        <span className={g.ready ? "" : "down"}>{g.ready}/{g.seats.length}</span>
      </button>)}
    </section>;
}

function ProviderHeading({active, groups, choose, navigate}: ProviderSelection & {navigate: Navigate}) {
  const provider = active.type;
  const live = active.seats.length > 0 && active.seats.every(a => a.inflight !== undefined);
  const inflight = active.seats.reduce((n, a) => n + (a.inflight ?? 0), 0);
  return <header className="provider-heading">
    <h1><ProviderIcon type={provider}/><span>{providerDisplay(provider).label}</span>
      <label className="mobile-provider">
        <select aria-label="Provider" value={provider} onChange={e => choose(e.target.value)}>
          {groups.map(g => <option key={g.type} value={g.type}>{providerDisplay(g.type).label}</option>)}
        </select><ChevronDown size={18}/>
      </label>
    </h1>
    <p><b>{active.ready} of {active.seats.length}</b> ready{live && ` · ${inflight} in flight`}</p>
    <button onClick={() => navigate("accounts", {provider})}>Accounts <ArrowUpRight size={14}/></button>
  </header>;
}

function AccountTimeline({ group, admins, navigate }: { group: Group; admins: AdminAccount[]; navigate: Navigate }) {
  const rows = group.seats.map(runway).sort((a, b) =>
    (a.limit ?? Infinity) - (b.limit ?? Infinity) || (b.used ?? -1) - (a.used ?? -1) || a.account.id.localeCompare(b.account.id));
  const weekly = rows.some(r => r.used !== null) && rows.every(r => r.used === null || r.account.secondary_window_minutes === 10080);
  const risks = rows.filter(r => r.stage === "risk");
  const hasPace = rows.some(r => r.stage === "risk" || r.stage === "clear");
  const days = Math.max(1, Math.ceil(Math.max(...rows.map(r => r.reset ?? 0)) / 1440));
  const scale = (minutes: number) => `${100 * minutes / (days * 1440)}%`;
  const ticks = Array.from({length: Math.min(days, 7) + 1}, (_, i) => Math.round(days * i / Math.min(days, 7)));
  const name = (a: Group["seats"][number]) => admins.find(x => x.public_id === a.id)?.id || a.alias || `Account ${group.seats.indexOf(a) + 1}`;
  const provider = group.type;
  return <section className="runways" aria-label="Account routing and quota">
    <header><h2>{weekly ? "Weekly quota" : "Account limits"}</h2>
      <button onClick={() => navigate("accounts", {provider, add:"1"})}><Plus size={14}/>Add account</button></header>
    {!!risks.length && <p className="pace-call"><CircleAlert size={14}/>{risks.length} of {group.ready} ready accounts could hit 99% before reset.</p>}
    {!rows.length && <p>No accounts configured for this provider.</p>}
    {!!rows.length && <div className={`lanes ${hasPace ? "forecast" : "readings"}`}>
      <div className="lane lane-labels" aria-hidden="true">
        <span>Account</span><span>{hasPace ? "Used" : "Long limit"}</span>
        {hasPace && <span>To 99%</span>}
        <span className="axis">{hasPace ? ticks.map(t => <span key={t} style={{left: scale(t * 1440)}}>{t ? `+${t}d` : "Now"}</span>) : "Routing details"}</span>
        <span>Reset in</span><span />
      </div>
      {rows.map(({account: a, used, stage, reset, limit}) => {
        const primary = a.type !== "grok" && a.primary_window_available;
        const state = stage === "blocked" ? "At limit" : a.status === "cooldown" ? (primary && a.primary_window_used_pct >= 95 ? "Primary limit" : "Cooldown") : stateName[a.status];
        const plan = planNames[a.plan_type] || a.plan_type;
        const credits = a.reset_credits_known && a.reset_credits_available || 0;
        const note = stage === "paused" || stage === "blocked" ? accountNote(a) : primary ? `Primary ${+a.primary_window_used_pct.toFixed(1)}% used` : used === null ? "No window reported" : "Pace unavailable";
        const cutoff = limit !== null ? `~${duration(limit)}` : stage === "blocked" ? "Now" : stage === "clear" ? "Reset first" : "–";
        return <button key={a.id} className={`lane lane-data ${stage}`} title={`${name(a)} · ${accountNote(a)}`}
          onClick={() => navigate("accounts", {provider, account: a.id})}>
          <span className="seat-name"><b>{name(a)}</b> <small>{plan && plan !== provider && <>{plan} · </>}<em>{state}</em></small></span>
          <span className="seat-pct">{used !== null ? `${+used.toFixed(1)}%` : "–"}{!!credits && <small title={`${credits} reset credits`}><RotateCcw size={11}/>{credits}<span className="sr-only"> reset credits</span></small>}</span>
          {hasPace ? <>
            <span className="cutoff"><span className="sr-only">To 99%: </span>{cutoff}</span>
            <span className="track" aria-hidden="true">
              {ticks.map(t => <i key={t} style={{left: scale(t * 1440)}}/>)}
              {reset !== null && <span className="to-reset" style={{width: scale(reset)}}>
                {(stage === "risk" || stage === "clear") && <span className="until-limit" style={{width: `${100 * (limit ?? reset) / reset}%`}}/>}
              </span>}
            </span>
          </> : <span className="reading-note">{note}</span>}
          <span className="reset-in"><span className="sr-only">Reset in: </span>{reset ? duration(reset) : "–"}</span><ChevronRight size={14}/>
        </button>;
      })}
    </div>}
    {hasPace && <><div className="track-key"><span>To 99% or reset</span><span>Gap before reset</span><span>Reset</span></div>
      <p>Estimates use average consumption since the last {weekly ? "weekly" : "long-window"} reset. Shorter limits and routing changes can shift them.</p></>}
    {!weekly && rows.some(r => r.used !== null) && <p>Usage and reset refer to the secondary window. Open an account for all limits.</p>}
  </section>;
}

export function Overview({ stats, navigate, admins }: {stats: PoolStats; navigate: Navigate; admins: AdminAccount[]}) {
  const {groups, hourly} = groupTraffic(stats);
  const [models, setModels] = useState(() => queryValue("panel") === "models");
  const usageHours = () => {
    const period = Number(queryValue("period"));
    return period === 24 || period === 720 ? period : 168;
  };
  const [hours, setHours] = useState<number>(usageHours);
  const [chosen, setChosen] = useState(() => queryValue("provider") || groups[0]?.type);
  const active = groups.find(g => g.type === chosen) ?? groups[0];
  const provider = active?.type;
  useEffect(() => {
    if (provider) {
      setChosen(provider);
      updateURL({provider});
    }
    const restore = () => {
      setChosen(queryValue("provider") || "");
      setHours(usageHours());
      setModels(queryValue("panel") === "models");
    };
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, [provider]);
  useEffect(() => {
    updateURL({panel: models ? "models" : null, period: hours !== 168 ? String(hours) : null});
  }, [hours, models]);
  const econ = stats.aggregate.economics;
  const review = stats.accounts.filter(needsAttention).length;

  return <div className="signal-view overview">
    {!active ? <div className="tile empty-pool"><h1>Connect your first account</h1><button onClick={() => navigate("accounts", {add:"1"})}><Plus size={16}/>Add account</button></div> : <>
      <Providers groups={groups} active={active} choose={setChosen}/>
      <div className="desk">
        <ProviderHeading active={active} groups={groups} choose={setChosen} navigate={navigate}/>
        <div className="desk-top">
          <PoolTraffic pool={hourly} active={active} stats={stats} navigate={navigate}/>
          <ProviderUsage key={provider} provider={provider} snapshot={stats} hours={hours} setHours={setHours} showModels={models} onToggle={setModels} onMember={member => navigate("console", {member, period: String(hours)})}/>
        </div>
        <AccountTimeline group={active} admins={admins} navigate={navigate}/>
      </div>
    </>}
    <footer className="pool-spend">
      {review > 0 && <button onClick={() => navigate("accounts", {accounts:"attention"})}>Review {review} pool accounts <ArrowRight size={14}/></button>}
      {econ && <button onClick={() => navigate("insights", {insight:"costs"})}>Pool · 30d · {dollars.format(econ.recent_subscription_cost)} subscriptions · {dollars.format(econ.recent_api_value)} est. API value {econ.unknown_accounts > 0 ? "(partial costs)" : ""} <ArrowUpRight size={15}/></button>}
    </footer>
  </div>;
}
