import { line, curveMonotoneX } from "d3-shape";
import { ArrowUpRight } from "lucide-react";
import { useState } from "react";
import type { PoolStats } from "./types";

const tick = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const count = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

export function Traffic({ stats, onDemand }: { stats: PoolStats; onDemand: () => void }) {
  const [cursor, setCursor] = useState<number | null>(null);
  const end = new Date(stats.generated_at).setUTCMinutes(0, 0, 0);
  const hours = Array.from({length: 24}, (_, i) => new Date(end - (23 - i) * 3600000));
  const values = hours.map(h => stats.hourly_tokens?.[h.toISOString().slice(0, 13)] ?? 0);
  const peak = Math.max(...values);
  const y = (v: number) => 100 - v / (peak || 1) * 94;
  const path = line<number>().x((_, i) => i * 30).y(y).curve(curveMonotoneX)(values);
  const label = (i: number) => `${tick.format(hours[i])} · ${values[i].toLocaleString()} tokens${i === 23 ? " (partial)" : ""}`;
  return <section className="traffic">
    <header>
      <h2>Token traffic <span>Last 24 hours</span></h2>
      <button onClick={onDemand}>Insights <ArrowUpRight size={15} /></button>
    </header>
    <strong className="reading">{count.format(stats.last_24h_tokens)}</strong>
    {peak ? <div className="traffic-plot" onPointerLeave={e => { if (e.pointerType === "mouse") setCursor(null); }}>
      <svg viewBox="0 0 690 100" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="traffic-fill" x2="0" y2="1">
            <stop stopColor="currentColor" stopOpacity=".26" />
            <stop offset="1" stopColor="currentColor" stopOpacity=".01" />
          </linearGradient>
        </defs>
        {[peak, peak / 2, 0].map(n => <path key={n} d={`M0 ${y(n)}H690`} stroke="var(--rule)" strokeDasharray="3 5" />)}
        <path d={`${path}V100H0Z`} fill="url(#traffic-fill)" />
        <path d={path!} fill="none" stroke="currentColor" strokeWidth="2" vectorEffect="non-scaling-stroke" />
      </svg>
      <div className="traffic-point" style={{left: `${(cursor ?? 23) / 23 * 100}%`, top: `${y(values[cursor ?? 23])}%`}} />
      <input type="range" min="0" max="23" value={cursor ?? 23} aria-label="Hourly token traffic" aria-valuetext={label(cursor ?? 23)}
        onFocus={e => setCursor(e.target.valueAsNumber)} onBlur={() => setCursor(null)} onChange={e => setCursor(e.target.valueAsNumber)}
        onPointerMove={e => {
          const box = e.currentTarget.getBoundingClientRect();
          setCursor(Math.min(23, Math.max(0, Math.round((e.clientX - box.left) / box.width * 23))));
        }} />
      {cursor !== null && <output style={{left: `${cursor / 23 * 100}%`, transform: `translateX(-${cursor / 23 * 100}%)`}}>{label(cursor)}</output>}
      <div className="value-axis">{[peak, peak / 2, 0].map(n => <span key={n} style={{top: `${y(n)}%`}}>{count.format(n)}</span>)}</div>
      <div className="time-axis">{[0, 6, 12, 18, 23].map(i => <span key={i} style={{left: `${i / 23 * 100}%`}}>{tick.format(hours[i])}</span>)}</div>
    </div> : <p>{stats.hourly_tokens ? "No traffic in the last 24 hours." : "Hourly traffic unavailable."}</p>}
  </section>;
}
