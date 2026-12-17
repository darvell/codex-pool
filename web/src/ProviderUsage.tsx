import { ArrowUpRight } from "lucide-react";
import { useEffect, useState } from "react";
import { loadAnalyticsHealth, loadConsolePrincipals, type Ranking } from "./api";
import { memberName, memberRole } from "./memberIdentity";
import type { PoolStats, Provider } from "./types";

const tokens = new Intl.NumberFormat("en-US", {notation: "compact", maximumFractionDigits: 1});
const dollars = new Intl.NumberFormat("en-US", {style: "currency", currency: "USD", maximumFractionDigits: 2});
const notice = { CURRENT: "", LAGGING: "Usage is delayed", GAP: "Accounting gap in progress", FAULTED: "Accounting check failed" };

export function ProviderUsage({ provider, snapshot, hours, setHours, onMember }: {
  provider: Provider; snapshot: PoolStats; hours: number; setHours: (hours: number) => void; onMember: (member: string) => void;
}) {
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<{data: Ranking; warning: string} | null>(null);
  const [failed, setFailed] = useState(false);
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    setFailed(false);
    Promise.all([loadConsolePrincipals(hours, provider, signal), loadAnalyticsHealth(signal).catch(() => null)])
      .then(([data, status]) => {
        if (signal.aborted) return;
        const since = Date.now() - hours * 3600000;
        const gap = status?.accounting_gaps?.some(g => !g.ended_at || Date.parse(g.ended_at) >= since);
        const warning = !status ? "Usage freshness unknown" : notice[status.health.state] || (gap ? "Incomplete accounting in this period" : "");
        setResult({data, warning});
      }).catch(() => {
        if (signal.aborted) return;
        setResult(null);
        setFailed(true);
      });
    return () => controller.abort();
  }, [provider, hours, retry, snapshot]);

  const data = result?.data;
  const people = data?.principals.filter(p => p.request_count || p.billable_tokens || p.api_equivalent_cost_usd) ?? [];
  const models = data?.models ?? [];
  const total = models.reduce((n, m) => n + m.billable_tokens, 0);
  const value = (r: Ranking["principals"][number] | typeof models[number]) => <span className="usage-numbers">
    <b title={`${r.billable_tokens.toLocaleString()} billable tokens`}>{tokens.format(r.billable_tokens)}</b>
    <small>{dollars.format(r.api_equivalent_cost_usd)}</small>
  </span>;
  return <section className="usage-split" aria-label="Provider usage">
    <header><h2>Who's using it</h2><select aria-label="Usage period" value={hours} onChange={e => {
      setHours(+e.target.value); setResult(null); setExpanded(false);
    }}><option value={24}>24 hours</option><option value={168}>7 days</option><option value={720}>30 days</option></select></header>
    {failed ? <p role="alert">Provider usage unavailable. <button onClick={() => setRetry(r => r + 1)}>Retry</button></p>
      : !data ? <p role="status">Loading usage…</p> : <>
        {result.warning && <p role="alert">{result.warning}</p>}
        <p>Billable tokens and estimated API value</p>
        {!people.length && <p>No attributed usage in this period.</p>}
        {people.slice(0, expanded ? undefined : 4).map(person => <button className="usage-person" key={person.id}
          title="Open member history across all providers" onClick={() => onMember(person.id)}>
          <span className="face" aria-hidden="true">{person.avatar_url ? <img src={person.avatar_url} alt=""/> : memberName(person).slice(0, 2).toUpperCase()}</span>
          <span className="usage-name"><b>{memberName(person)}</b><small>{memberRole(person)} · {person.request_count.toLocaleString()} req</small></span>
          {value(person)}<ArrowUpRight size={14}/>
        </button>)}
        {people.length > 4 && <button className="show-people" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{expanded ? "Show fewer" : `Show all ${people.length}`}</button>}
        {models.length > 0 && <><h2>Model mix</h2>
          {models.slice(0, 5).map(model => <div className="usage-model" key={model.model}>
            <span className="usage-name"><b title={model.model}>{model.model || "Unknown model"}</b>
              {total > 0 && <span className="model-bar"><i style={{width: `${model.billable_tokens / total * 100}%`}}/></span>}
            </span>{value(model)}
          </div>)}</>}
        <p>Excludes passthrough. Member links open all providers.</p>
      </>}
  </section>;
}
