import { ArrowUpRight, ChevronRight, Plus, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { ProviderIcon } from "./ProviderIcon";
import { ProviderUsage } from "./ProviderUsage";
import { queryValue, updateURL, type View } from "./navigation";
import { accountNote, duration, groupTraffic, needsAttention, providerDisplay, runway, stateName } from "./runway";
import type { AdminAccount, PoolStats } from "./types";

type Group = ReturnType<typeof groupTraffic>[number];
type Navigate = (view: View, params?: Record<string, string | null>) => void;
const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const short = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const planNames: Record<string, string> = { promax: "Pro Max", prolite: "Pro Lite" };

function share(group: Group) {
  if (group.share === null) return group.count === null ? "No data" : "0 requests";
  if (group.share > 0 && group.share < .001) return "<0.1%";
  return `${+(group.share * 100).toFixed(1)}%`;
}

function ProviderSwitch({ groups, active, choose }: { groups: Group[]; active: Group; choose: (value: string) => void }) {
  const leaders = groups.slice(0, 3);
  if (!leaders.includes(active)) leaders[2] = active;
  return <div className="provider-switch" role="group" aria-label="Share of recorded requests by provider">
    {leaders.map(group => {
      const peak = Math.max(1, ...group.hourly);
      return <button key={group.type} aria-pressed={group === active} onClick={() => choose(group.type)}>
        <span><ProviderIcon type={group.type} />{providerDisplay(group.type).label}</span>
        <strong>{share(group)}</strong>
        {group.count !== null && <svg viewBox="0 0 96 32" preserveAspectRatio="none" aria-hidden="true">
          {group.hourly.map((n, i) => <rect key={i} x={4*i} y={31 - n/peak*30} width="2.9" height={1 + n/peak*30} opacity={n ? 1 : .3} />)}
        </svg>}
        <small>{group.ready}/{group.seats.length} ready</small>
      </button>;
    })}
    <select aria-label="All providers" value="" onChange={event => choose(event.target.value)}>
      <option value="" disabled>All {groups.length} providers</option>
      {groups.map(g => <option value={g.type} key={g.type}>{providerDisplay(g.type).label} · {share(g)} · {g.ready}/{g.seats.length} ready</option>)}
    </select>
  </div>;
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
  const first = risks[0];
  return <section className="runways" aria-label="Account routing and quota">
    <header><h2>{weekly ? "Weekly quota" : "Account limits"}</h2>
      <button onClick={() => navigate("accounts", {provider})}>Accounts <ArrowUpRight size={15}/></button></header>
    {first && <p className="pace-call"><b>{risks.length} of {group.ready} ready {group.ready === 1 ? "account" : "accounts"}</b> could hit the 99% cutoff before reset. <button onClick={() => navigate("accounts", {provider, account: first.account.id})}>{name(first.account)} first in ~{duration(first.limit!)} <ArrowUpRight size={14}/></button></p>}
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
  const groups = groupTraffic(stats);
  const [panel, setPanel] = useState(() => queryValue("panel") === "usage" ? "usage" : "accounts");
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
      setPanel(queryValue("panel") === "usage" ? "usage" : "accounts");
    };
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, [provider]);
  useEffect(() => {
    updateURL({panel: panel === "usage" ? panel : null, period: hours !== 168 ? String(hours) : null});
  }, [hours, panel]);
  const econ = stats.aggregate.economics;
  const review = stats.accounts.filter(needsAttention).length;
  const load = active?.seats.reduce((n, a) => n + (a.inflight ?? 0), 0);
  return <div className="signal-view overview">
    <div className="work-heading"><h1>Request mix</h1><div className="work-actions">
      {!!review && <button onClick={() => navigate("accounts", {accounts:"attention"})}>Review {review} {review === 1 ? "account" : "accounts"}</button>}
      <button className="primary" onClick={() => navigate("accounts", {add:"1"})}><Plus size={16}/>Add account</button>
    </div></div>
    {!active ? <p>Add a provider account to start routing requests.</p> : <>
      <div className="period"><span>{stats.provider_requests ? "Last 24 hours · includes this hour" : "Request history unavailable"}</span>
        <button onClick={() => navigate("insights", {insight:"demand"})}>{stats.hourly_tokens && `${short.format(stats.last_24h_tokens)} tokens · `}Demand <ArrowUpRight size={15}/></button></div>
      <ProviderSwitch groups={groups} active={active} choose={setChosen}/>
      <div className="provider-title"><h2><ProviderIcon type={provider}/>{providerDisplay(provider).label}</h2>
        <span><b>{active.ready} of {active.seats.length}</b> ready</span>
        {active.count !== null && <span><b>{active.count.toLocaleString()}</b> recorded requests</span>}
        {active.seats.length > 0 && active.seats.every(a => a.inflight !== undefined) && <span><b>{load}</b> in flight</span>}
      </div>
      <div className="provider-panel-choice" role="group" aria-label="Provider detail">
        <button aria-pressed={panel === "accounts"} onClick={() => setPanel("accounts")}>Limits</button>
        <button aria-pressed={panel === "usage"} onClick={() => setPanel("usage")}>People &amp; models</button>
      </div>
      <div className={`provider-detail show-${panel}`}>
        <AccountTimeline group={active} admins={admins} navigate={navigate}/>
        <ProviderUsage key={provider} provider={provider} snapshot={stats} hours={hours} setHours={setHours} onMember={member => navigate("console", {member, period: String(hours)})}/>
      </div>
    </>}
    {econ && <footer className="pool-spend"><b>Whole pool · 30 days</b><span>{dollars.format(econ.recent_subscription_cost)} allocated subscriptions</span><span>{dollars.format(econ.recent_api_value)} est. API value</span>
      <button onClick={() => navigate("insights", {insight:"costs"})}>{econ.unknown_accounts > 0 ? "Incomplete costs" : "Costs"} <ArrowUpRight size={15}/></button></footer>}
  </div>;
}
