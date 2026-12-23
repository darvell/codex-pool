import { QuotaImpact } from "./QuotaImpact";
import { ChevronRight, RotateCcw, CircleAlert } from "lucide-react";
import { accountNote, duration, runway, stateName, usageCredits, type groupTraffic } from "./runway";
import type { AccountStats } from "./types";

const planNames: Record<string, string> = { promax: "Pro Max", prolite: "Pro Lite" };

export function AccountTimeline({ group, nameOf, onOpen }: {
  group: ReturnType<typeof groupTraffic>["groups"][number];
  nameOf: (account: AccountStats) => string;
  onOpen: (id: string, trigger: HTMLButtonElement) => void;
}) {
  const rows = group.seats.map(runway).sort((a, b) =>
    (a.limit ?? Infinity) - (b.limit ?? Infinity) || (b.used ?? -1) - (a.used ?? -1) || a.account.id.localeCompare(b.account.id));
  const weekly = rows.some(r => r.used !== null) && rows.every(r => r.used === null || r.account.secondary_window_minutes === 10080);
  const risks = rows.filter(r => r.stage === "risk");
  const hasPace = rows.some(r => r.stage === "risk" || r.stage === "clear");
  const days = Math.max(1, Math.ceil(Math.max(...rows.map(r => r.reset ?? 0)) / 1440));
  const scale = (minutes: number) => `${100 * minutes / (days * 1440)}%`;
  const ticks = Array.from({length: Math.min(days, 7) + 1}, (_, i) => Math.round(days * i / Math.min(days, 7)));
  const provider = group.type;
  return <section className="runways" aria-label="Account routing and quota">
    <h2>{weekly ? "Weekly quota" : "Account limits"}</h2>
    {!!risks.length && <p className="pace-call"><CircleAlert size={14}/>{risks.length} of {group.ready} ready accounts could stop routing at 99% before reset.</p>}
    {!rows.length && <p>No accounts configured for this provider.</p>}
    {!!rows.length && <div className={`lanes ${hasPace ? "forecast" : "readings"}`}>
      <div className="lane lane-labels" aria-hidden="true">
        <span>Account</span><span>{hasPace ? "Used" : "Long limit"}</span>
        {hasPace && <span>Cutoff</span>}
        <span className="axis">{hasPace ? ticks.map(t => <span key={t} style={{left: scale(t * 1440)}}>{t ? `+${t}d` : "Now"}</span>) : "Routing details"}</span>
        <span>Reset in</span><span />
      </div>
      {rows.map(({account: a, used, stage, reset, limit}) => {
        const primary = a.type !== "grok" && a.primary_window_available;
        const state = stage === "blocked" ? "At limit" : a.status === "cooldown" ? (primary && !a.credits_available && a.primary_window_used_pct >= 95 ? "Primary limit" : "Cooldown") : stateName[a.status];
        const plan = planNames[a.plan_type] || a.plan_type;
        const credits = a.reset_credits_known && a.reset_credits_available || 0;
        const note = stage === "credits" ? (a.credit_backed ? "Credit-backed" : "Credits available") : stage === "paused" || stage === "blocked" ? accountNote(a) : primary ? `Primary ${+a.primary_window_used_pct.toFixed(1)}% used` : used === null ? "No window reported" : "Pace unavailable";
        const cutoff = stage === "credits" ? "Credits" : limit !== null ? `~${duration(limit)}` : stage === "blocked" ? "Now" : stage === "clear" ? "Reset first" : "–";
        return <button key={a.id} className={`lane lane-data ${stage}`} title={`${nameOf(a)} · ${accountNote(a)}`}
          onClick={event => onOpen(a.id, event.currentTarget)}>
          <span className="seat-name"><b>{nameOf(a)}</b> <small>{plan && plan !== provider && <>{plan} · </>}<em>{a.credit_backed && a.status === "healthy" ? "Credit-backed" : state}</em></small>{a.credits_available && <small>{usageCredits(a)} credits</small>}</span>
          <span className="seat-pct">{used !== null ? `${+used.toFixed(1)}%` : "–"}{!!credits && <small title={`${credits} reset credits`}><RotateCcw size={11}/>{credits}<span className="sr-only"> reset credits</span></small>}</span>
          {hasPace ? <>
            <span className="cutoff"><span className="sr-only">Cutoff: </span>{cutoff}</span>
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
      <p>Estimates use average consumption since the last {weekly ? "weekly" : "long-window"} reset. {rows.some(r => r.stage === "credits") ? "Credit balances are separate and have no estimated cutoff." : "Shorter limits and routing changes can shift them."}</p></>}
    {!weekly && rows.some(r => r.used !== null) && <p>Usage and reset refer to the secondary window. Open an account for all limits.</p>}
    {(provider === "codex" || provider === "claude") && <QuotaImpact key={provider} provider={provider} accounts={group.seats} nameOf={nameOf} />}
  </section>;
}
