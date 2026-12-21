import { useEffect, useState } from "react";
import { loadQuotaImpact, type ImpactKind, type ImpactReport, type ImpactRow, type ImpactSeat } from "./api";
import type { AccountStats } from "./types";

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const points = (v: number) => v > 0.000001 && v < 0.01 ? "<0.01" : String(+v.toFixed(2));
const names = { login: "Logins", model: "Models", workload: "Login × model", origin: "Origins" };
const metrics = { only: "Solo points", shared: "Shared points", events: "Events", billable: "Billable tokens", cached: "Cache reads", output: "Output tokens", reasoning: "Reasoning tokens", value: "Est. API value" };
type Metric = keyof typeof metrics;

export function combineImpact(seats: ImpactSeat[], kind: ImpactKind) {
  const groups = new Map<string, ImpactRow>();
  let total = 0, mixed = 0, solo = 0, seconds = 0;
  for (const seat of seats) {
    total += seat.points;
    mixed += seat.mixed[kind] ?? 0;
    seconds += seat.seconds;
    for (const row of seat.rows) {
      if (row.kind !== kind) continue;
      solo += row.only;
      const key = JSON.stringify([row.person, row.label]);
      const prior = groups.get(key);
      if (!prior) groups.set(key, { ...row });
      else {
        for (const metric of Object.keys(metrics) as Metric[]) prior[metric] += row[metric];
        prior.last = Math.max(prior.last, row.last);
      }
    }
  }
  return { rows: [...groups.values()], total, mixed, solo, seconds, unknown: Math.max(0, total - solo - mixed) };
}

export function QuotaImpact({ provider, accounts, nameOf }: {
  provider: string; accounts: AccountStats[]; nameOf: (a: AccountStats) => string;
}) {
  const [period, setPeriod] = useState(24);
  const [meter, setMeter] = useState("secondary");
  const [seat, choose] = useState("");
  const [kind, group] = useState<ImpactKind>("login");
  const [sort, order] = useState<Metric>("only");
  const [data, setData] = useState<ImpactReport | null>(null);
  const [error, setError] = useState(false);
  const [revision, refresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError(false);
    loadQuotaImpact(provider, meter, period, controller.signal).then(next => {
      if (!controller.signal.aborted) setData(next);
    }).catch(() => { if (!controller.signal.aborted) setError(true); });
    const timer = window.setInterval(() => { if (!document.hidden) refresh(n => n + 1); }, 300000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [provider, meter, period, revision]);
  const seats = data?.seats ?? [];
  const selected = seat ? seats.filter(s => s.accounts.includes(seat)) : seats;
  const { rows, total, solo, mixed, unknown, seconds } = combineImpact(selected, kind);
  const coverage = selected.length ? Math.round(100 * seconds / (period * 3600 * selected.length)) : 0;
  const measured = seconds > 0;
  const stale = selected.filter(s => s.latest && Date.parse(data?.as_of ?? "") - s.latest > 900000).length;
  const rank = !measured && (sort === "only" || sort === "shared") ? "events" : sort;
  rows.sort((a,b) => b[rank] - a[rank] || b.shared - a.shared || b.events - a.events);
  const detail = rank === "only" || rank === "shared" || rank === "events" ? "billable" : rank;
  const highest = rows[0]?.[rank] || 1;
  const label = (s: ImpactSeat, i: number) => {
    const matches = accounts.filter(a => s.accounts.includes(a.id));
    const ids = matches.map(a => nameOf(a) === a.id ? `Account ${accounts.indexOf(a) + 1}` : nameOf(a));
    return `${ids.join(" + ") || `Historical seat ${i + 1}`} ${s.plan ? `· ${s.plan}` : ""}`;
  };
  return <section className="impact" aria-label="Quota impact">
    <header><h2>Quota impact</h2>
      <select aria-label="Quota seat" value={seat} onChange={e => choose(e.target.value)}>
        <option value="">All seats</option>
        {seats.map((s,i) => <option key={s.accounts[0]} value={s.accounts[0]}>{label(s,i)} · {s.seconds ? `${points(s.points)} pts` : "No meter"}</option>)}
      </select>
      <select aria-label="Quota window" value={meter} onChange={e => { setData(null); setMeter(e.target.value); choose(""); }}>
        <option value="secondary">Weekly limit</option><option value="primary">5-hour limit</option>
      </select>
      <select aria-label="Impact period" value={period} onChange={e => { setData(null); setPeriod(+e.target.value); choose(""); }}>
        {[1,6,24].map(h => <option key={h} value={h}>Last {h}h</option>)}
      </select>
    </header>
    {error ? <p role="alert">Quota impact unavailable. <button onClick={() => refresh(n => n + 1)}>Retry</button></p> : !data ? <p role="status">Comparing activity with quota readings…</p> : <>
      {data.incomplete && <p role="alert">Accounting gaps or delayed events can make shared activity look like solo activity.</p>}
      {stale > 0 && <p role="alert">Readings are over 15 minutes old for {stale} {stale === 1 ? "seat" : "seats"}.</p>}
      {measured ? <>
        <div className="impact-summary"><strong>{points(total)} pts</strong><span>{points(solo)} solo</span><span>{points(mixed)} shared</span><span>{points(unknown)} unmatched</span></div>
        <div className="impact-band" aria-hidden="true">{total > 0 && <><i style={{width: `${100*solo/total}%`}}/><i style={{width: `${100*mixed/total}%`}}/></>}</div>
        <p>{coverage}% of seat time covered · {selected.length} {selected.length === 1 ? "seat" : "seats"} · {selected.reduce((n, s) => n + s.steps, 0)} increases. One point is 1% of one seat’s limit. Plans can differ in capacity.</p>
      </> : <p role="status">No comparable meter readings. Showing activity only, not zero quota use.</p>}
      <header><div className="rank-toggle" role="group" aria-label="Break down impact">
        {(Object.keys(names) as ImpactKind[]).map(k => <button key={k} aria-pressed={kind === k} onClick={() => group(k)}>{names[k]}</button>)}
      </div><select aria-label="Rank impact by" value={rank} onChange={e => order(e.target.value as Metric)}>
        {Object.entries(metrics).map(([k,v]) => <option key={k} value={k} disabled={!measured && ["only","shared"].includes(k)}>By {v.toLowerCase()}</option>)}
      </select></header>
      {kind === "origin" && <p>Origins group traffic by login and network source, not by individual device or person.</p>}
      {measured && <p>Solo means only this {kind === "workload" ? "login and model pair" : kind} was active between meter increases. Shared points overlap across rows. Neither proves who was charged.</p>}
      <div className="impact-list">
        {rows.map(row => {
          const person = row.person ? data.names[row.person] : "Unknown login";
          const model = row.label || "Unknown model";
          const title = kind === "model" ? model : kind === "login" ? person : `${person} · ${kind === "origin" ? (row.label ? `Source ${row.label}` : "Unknown source") : model}`;
          return <details key={JSON.stringify([kind,row.person,row.label])}>
            <summary><span>{title}<i style={{width: `${100*row[rank]/highest}%`}}/></span>
              <b>{measured ? `${points(row.only)} solo` : "—"}</b><span>{measured ? `${points(row.shared)} shared` : "—"}</span>
              <span>{compact.format(row.events)} events</span><span>{rank === "value" ? `$${row.value.toFixed(2)} est.` : `${compact.format(row[detail])} ${detail === "billable" ? "billable" : metrics[detail].toLowerCase()}`}</span>
            </summary>
            <dl>{(Object.keys(metrics) as Metric[]).slice(2).map(k => <div key={k}><dt>{metrics[k]}</dt><dd>{k === "value" ? `$${row.value.toFixed(2)}` : row[k].toLocaleString()}</dd></div>)}<div><dt>Last activity</dt><dd>{new Date(row.last).toLocaleTimeString()}</dd></div></dl>
          </details>;
        })}
      </div>
      {!rows.length && <p>No recorded traffic for this selection.</p>}
      <p>Activity covers the full period, including gaps in meter readings. Updated {new Date(data.as_of).toLocaleTimeString()}.</p>
    </>}
  </section>;
}
