import { ArrowUpRight } from "lucide-react";
import { useEffect, useState } from "react";
import { loadAnalyticsHealth, loadConsolePrincipals, type Ranking } from "./api";
import { providerDisplay } from "./runway";
import { memberName, memberRole } from "./memberIdentity";
import type { PoolStats, Provider } from "./types";

const tokens = new Intl.NumberFormat("en-US", {notation: "compact", maximumFractionDigits: 1});
const dollars = new Intl.NumberFormat("en-US", {style: "currency", currency: "USD", maximumFractionDigits: 2});
const notice = { CURRENT: "", LAGGING: "Usage is delayed", GAP: "Accounting gap in progress", FAULTED: "Accounting check failed" };

export function useRanking(provider: string, snapshot: PoolStats, hours: number, complete = false) {
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<{data: Ranking; warning: string} | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    setFailed(false);
    Promise.all([loadConsolePrincipals(hours, provider, signal, complete), loadAnalyticsHealth(signal).catch(() => null)])
      .then(([data, status]) => {
        if (signal.aborted) return;
        const end = complete ? new Date(snapshot.generated_at).setUTCMinutes(0,0,0) : Date.now();
        const since = end - hours * 3600000;
        const gap = status?.accounting_gaps?.some(g => Date.parse(g.started_at) < end && (!g.ended_at || Date.parse(g.ended_at) >= since));
        const warning = !status ? "Usage freshness unknown" : notice[status.health.state] || (gap ? "Incomplete accounting in this period" : "");
        setResult({data, warning});
      }).catch(() => {
        if (signal.aborted) return;
        setResult(null);
        setFailed(true);
      });
    return () => controller.abort();
  }, [provider, hours, retry, snapshot, complete]);

  return {result, failed, setRetry, setResult};
}

export function ProviderUsage({ provider, snapshot, hours, setHours, showModels, onToggle, onMember }: {
  provider: Provider; snapshot: PoolStats; showModels: boolean; onToggle: (value: boolean) => void; hours: number; setHours: (hours: number) => void; onMember: (member: string) => void;
}) {
  const {result, failed, setRetry, setResult} = useRanking(provider, snapshot, hours);
  const data = result?.data;
  const people = data?.principals.filter(p => p.request_count || p.billable_tokens || p.api_equivalent_cost_usd) ?? [];
  const models = data?.models ?? [];
  const total = models.reduce((n, m) => n + m.billable_tokens, 0);
  const value = (r: Ranking["principals"][number] | typeof models[number]) => <span className="usage-numbers">
    <b title={`${r.billable_tokens.toLocaleString()} billable tokens`}>{tokens.format(r.billable_tokens)}</b>
    <small>{dollars.format(r.api_equivalent_cost_usd)}</small>
  </span>;
  return <section className="usage-split tile" aria-label="Provider usage">
    <header><div className="rank-toggle">
      <button aria-pressed={!showModels} onClick={() => onToggle(false)}>People</button>
      <button aria-pressed={showModels} onClick={() => onToggle(true)}>Models</button>
    </div><select aria-label="Usage period" value={hours} onChange={e => {
      setHours(+e.target.value); setResult(null);
    }}><option value={24}>24 hours</option><option value={168}>7 days</option><option value={720}>30 days</option></select></header>
    {failed ? <p role="alert">Provider usage unavailable. <button onClick={() => setRetry(r => r + 1)}>Retry</button></p>
      : !data ? <p role="status">Loading usage…</p> : <>
        {result.warning && <p role="alert">{result.warning}</p>}
        <p>{providerDisplay(provider).label} · Billable tokens · Est. API value</p>
        <div className="usage-list" key={showModels ? "models" : "people"} tabIndex={0} role="region" aria-label={showModels ? "Models by usage" : "People by usage"}>
          {!showModels ? <>
            {!people.length && <p>No attributed usage in this period.</p>}
            {people.map(person => <button className="usage-person" key={person.id}
              title={`${memberName(person)} · Open history across all providers`} onClick={() => onMember(person.id)}>
              <span className="face" aria-hidden="true">{person.avatar_url ? <img src={person.avatar_url} alt=""/> : memberName(person).slice(0, 2).toUpperCase()}</span>
              <span className="usage-name"><b>{memberName(person)}</b><small>{memberRole(person)} · {person.request_count.toLocaleString()} req</small></span>
              {value(person)}<ArrowUpRight size={14}/>
            </button>)}
          </> : <>
            {!models.length && <p>No model usage in this period.</p>}
            {models.map(model => <div className="usage-model" key={model.model}>
              <span className="usage-name"><b title={model.model}>{model.model || "Unknown model"}</b>
                {total > 0 && <span className="model-bar"><i style={{width: `${model.billable_tokens / total * 100}%`}}/></span>}
              </span>{value(model)}
            </div>)}
          </>}
        </div>
        <small className="ledger-note">{showModels ? `${models.length} ${models.length === 1 ? "model" : "models"}` : `${people.length} ${people.length === 1 ? "person" : "people"}`} · Excludes passthrough</small>
      </>}
  </section>;
}
