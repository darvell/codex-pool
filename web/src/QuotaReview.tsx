import { ArrowUpRight, ChevronRight } from "lucide-react";
import { useEffect, useState } from "react";
import { loadPoolStats } from "./api";
import { queryValue, updateURL, type View } from "./navigation";
import { ProviderIcon } from "./ProviderIcon";
import { dateTime, lastSample, plan, resetHistory, seatReviews, sum } from "./report";
import { providerDisplay } from "./runway";
import type { PoolStats, Provider, QuotaWasteAccount, QuotaWasteResponse } from "./types";

type Props = {
  data: QuotaWasteResponse | null;
  days: number;
  error: string;
  onDaysChange: (n: number) => void;
  navigate: (view: View, params?: Record<string, string | null>) => void;
};
const percent = (n: number) => `${+n.toFixed(1)}%`;
const label = (p: string) => providerDisplay(p).label;
const windowName = (key: string) => (key === "primary" ? "Primary" : "Secondary");

export function QuotaReview({ data, error, days, onDaysChange, navigate }: Props) {
  const [provider, setProvider] = useState(() => queryValue("provider") || "");
  const [stats, setStats] = useState<PoolStats | null>(null);
  // Join only exact public IDs. A history response can contain removed accounts.
  useEffect(() => {
    if (!data?.accounts.length) return;
    let active = true;
    loadPoolStats()
      .then((s) => {
        if (active) setStats(s);
      })
      .catch(() => {
        if (active) setStats(null);
      });
    return () => {
      active = false;
    };
  }, [data]);
  const choices = [
    ...new Set([...(data?.accounts.map((a) => a.provider) ?? []), provider].filter(Boolean)),
  ].sort();
  return (
    <div className="signal-view report review">
      <header className="report-head">
        <h1>Quota waste</h1>
        <select
          aria-label="Filter provider"
          value={provider}
          onChange={(e) => {
            setProvider(e.target.value);
            updateURL({ provider: e.target.value });
          }}
        >
          <option value="">All providers</option>
          {choices.map((p) => (
            <option key={p} value={p}>
              {label(p)}
            </option>
          ))}
        </select>
        <div className="switches">
          {[7, 30, 90].map((n) => (
            <button key={n} aria-pressed={n === days} onClick={() => onDaysChange(n)}>
              {n}d
            </button>
          ))}
        </div>
      </header>
      {error ? (
        <p role="alert">Quota history unavailable: {error}</p>
      ) : !data || days !== data.days ? (
        <p role="status">Reading {days} days of quota history…</p>
      ) : (
        <History key={provider} data={data} provider={provider} stats={stats} navigate={navigate} />
      )}
    </div>
  );
}

function History({
  data,
  stats,
  navigate,
  provider,
}: {
  data: QuotaWasteResponse;
  stats: PoolStats | null;
  provider: string;
  navigate: Props["navigate"];
}) {
  const [chosen, setChosen] = useState("");
  const [selection, setSelection] = useState("");
  const [showAll, setAll] = useState(false);

  const accounts = data.accounts.filter((a) => !provider || a.provider === provider);
  const last = data.coverage.last_observed_at || lastSample(data.accounts);
  const stopped =
    !last || !Number.isFinite(Date.parse(last)) || Date.parse(data.generated_at) - Date.parse(last) > 900000;
  const current = (a: QuotaWasteAccount) => stats?.accounts.find((b) => b.id === a.id && b.type === a.provider);
  const name = (a: QuotaWasteAccount) => {
    const live = current(a);
    if (live) return live.alias || `Account ${stats!.accounts.indexOf(live) + 1}`;
    return `${stats ? "Historical account" : "Account"} ${data.accounts.indexOf(a) + 1}`;
  };
  const inspect = (a: QuotaWasteAccount) =>
    current(a) ? (
      <button className="jump" onClick={() => navigate("accounts", { account: a.id, provider: a.provider })}>
        {name(a)} <ArrowUpRight size={14} />
      </button>
    ) : (
      <span>{name(a)}</span>
    );
  const primary = resetHistory(accounts, "primary"),
    secondary = resetHistory(accounts, "secondary");
  const key = chosen || (!secondary.length && primary.length ? "primary" : "secondary");
  const history = key === "secondary" ? secondary : primary;
  const count = sum(history.map((r) => r.window.closed_window_count!));
  const focus = history.find((r) => r.account.id === selection) ?? history[0];
  const windows = accounts.flatMap((a) =>
    a.windows.filter((w) => w.kind === "scheduled" && w.key === key).map((w) => ({ a, w })),
  );
  const open = windows
    .filter(
      ({ w }) =>
        !stopped &&
        w.status === "open" &&
        w.remaining_fraction != null &&
        w.reset_at &&
        Date.parse(w.reset_at) > Date.parse(data.generated_at) &&
        Date.parse(data.generated_at) - Date.parse(w.last_observed_at) <= 900000,
    )
    .sort((a, b) => Date.parse(a.w.reset_at!) - Date.parse(b.w.reset_at!));
  const scenarios = seatReviews(
    data.candidates.filter((s) => !provider || s.provider === provider),
    stopped,
  );
  const fits = scenarios.filter((g) => g.fits);
  const opaque = accounts.filter((a) => !a.windows.some((w) => w.kind === "scheduled"));
  if (!accounts.length)
    return <p>No quota readings for this selection. Try a longer period or another provider.</p>;
  return (
    <>
      <p className={stopped ? "warm" : ""}>
        {last ? `Last sample ${dateTime(last)}` : "No samples"} ·{" "}
        {stopped
          ? "Readings out of date. Seat estimates paused."
          : `${accounts.length} accounts observed · ${opaque.length} without scheduled limits`}
      </p>
      <section className="report-section">
        <div className="report-title">
          <h2>Unused at reset</h2>
          <div className="switches">
            {["secondary", "primary"].map((id) => (
              <button
                key={id}
                aria-pressed={key === id}
                onClick={() => {
                  setChosen(id);
                  setSelection("");
                  setAll(false);
                }}
              >
                {windowName(id)}
              </button>
            ))}
          </div>
        </div>
        {focus ? (
          <>
            <p>
              {count} confirmed {key} {count === 1 ? "reset" : "resets"} across {history.length}{" "}
              {history.length === 1 ? "account" : "accounts"}. The last reading before each reset sets an upper
              bound, not an exact loss.
            </p>
            <div className="report-split reset-split">
              <div>
                <div className="reset-row column-labels">
                  <span>Account</span>
                  <span>Average unused · upper bound</span>
                  <span>Resets</span>
                  <span />
                </div>
                {history.slice(0, showAll ? undefined : 6).map(({ account, window, mean }) => (
                  <button
                    className="reset-row"
                    key={account.id}
                    aria-pressed={focus.account.id === account.id}
                    onClick={() => setSelection(account.id)}
                  >
                    <span>
                      <ProviderIcon type={account.provider as Provider} />
                      <span>
                        {name(account)}
                        <small>
                          {label(account.provider)}
                          {account.plan !== account.provider && ` · ${plan(account.plan)}`}
                        </small>
                      </span>
                    </span>
                    <span>
                      {mean == null ? (
                        "N/A"
                      ) : (
                        <>
                          <i className="meter">
                            <i style={{ width: `${mean}%` }} />
                          </i>
                          ≤{percent(mean)}
                        </>
                      )}
                    </span>
                    <span>
                      {window.closed_window_count}
                      <span className="compact-unit">
                        {" "}
                        {window.closed_window_count === 1 ? "reset" : "resets"}
                      </span>
                    </span>
                    <ChevronRight size={14} />
                  </button>
                ))}
                {history.length > 6 && (
                  <button className="report-link" onClick={() => setAll(!showAll)}>
                    {showAll ? "Show fewer" : `Show all ${history.length} accounts`}
                  </button>
                )}
              </div>
              <div className="reset-detail" aria-live="polite">
                <h3>{inspect(focus.account)}</h3>
                <p>
                  {focus.window.closed_window_count === 1
                    ? "One confirmed reset. No trend yet."
                    : `Last ${focus.recent.length} confirmed resets`}
                </p>
                {focus.recent
                  .slice()
                  .reverse()
                  .map((r) => (
                    <div className="reset-stamp" key={r.at}>
                      <span>{dateTime(r.at)}</span>
                      <i className="meter">
                        <i style={{ width: `${r.unused_percent}%` }} />
                      </i>
                      <b>≤{percent(r.unused_percent)}</b>
                    </div>
                  ))}
                {focus.window.closed_window_count! > 1 && (
                  <small>Average uses all {focus.window.closed_window_count} resets in this period.</small>
                )}
              </div>
            </div>
          </>
        ) : (
          <p>
            No confirmed {key} resets.{" "}
            {windows.length
              ? `Fresh readings on both sides of a reset are required. ${open.length} windows have an upcoming reset.`
              : "No scheduled readings for this limit."}
          </p>
        )}
        {!!open.length && (
          <details key={key} open={!focus}>
            <summary>
              Next resets · {open.length} open {key} windows
            </summary>
            <p>Remaining quota can still be used. It does not count as waste.</p>
            {open.map(({ a, w }) => (
              <div className="open-row" key={a.id}>
                {inspect(a)}
                <span>
                  {label(a.provider)}
                  {a.plan !== a.provider && ` · ${plan(a.plan)}`}
                </span>
                <span>{percent(w.remaining_fraction! * 100)} left</span>
                <span>{dateTime(w.reset_at!)}</span>
              </div>
            ))}
          </details>
        )}
      </section>
      <section className="report-section">
        <h2>Could we drop a subscription?</h2>
        <p>
          {fits.length
            ? `${fits.length} ${fits.length === 1 ? "plan has" : "plans have"} room in the model.`
            : "No plan clears the reserve check with the available evidence."}{" "}
          Each test moves one seat’s load to the remaining seats on that plan. The target is at most 80% load.
        </p>
        {scenarios.length > 0 ? (
          <>
            <div className="scenario-row column-labels">
              <span>Provider · Plan</span>
              <span>Paid seats</span>
              <span>Load after removal</span>
              <span>Result</span>
              <span />
            </div>
            {scenarios.map(({ provider: p, plan: t, load, fits, seats, floor }) => (
              <details key={`${p}:${t}`} className="cause">
                <summary className="scenario-row">
                  <span>
                    <ProviderIcon type={p as Provider} />
                    {label(p)}
                    {t !== p && ` · ${plan(t)}`}
                  </span>
                  <span>
                    {seats.length} → {seats.length - 1}
                  </span>
                  <span>
                    {load == null ? (
                      floor == null ? (
                        "Unknown"
                      ) : (
                        `≥${percent(floor * 100)}`
                      )
                    ) : (
                      <>
                        <i className="meter">
                          <i style={{ width: `${Math.min(100, 100 * load)}%` }} />
                          <b style={{ left: "80%" }} />
                        </i>
                        {percent(load * 100)}
                      </>
                    )}
                  </span>
                  <span className={fits ? "mint" : load != null ? "warm" : ""}>
                    {fits
                      ? "Within reserve"
                      : load != null || (floor != null && floor > 0.8)
                        ? "Over limit"
                        : "Missing readings"}
                  </span>
                  <ChevronRight size={15} />
                </summary>
                <p>
                  {fits
                    ? "Check routing constraints before changing a seat. These are alternatives, not cumulative cuts."
                    : floor != null && floor > 0.8
                      ? "Even the recorded peaks exceed the target. Gaps could hide higher usage."
                      : load == null
                        ? "Some readings are missing, stale or from unavailable seats. Recorded peaks only give a lower bound on modelled load."
                        : "The remaining seats would not retain a 20% reserve."}
                </p>
                {seats.map((s) => (
                  <div key={s.seat_id} className="seat-option">
                    <span>{s.removes_accounts.length === 1 ? "One login" : "Linked logins"}</span>
                    {s.removes_accounts.map((id) => {
                      const a = accounts.find((a) => a.id === id);
                      return a ? <span key={id}>{inspect(a)}</span> : null;
                    })}
                    {s.observation_count != null && (
                      <small>
                        {s.observed_peak == null ? "No measured peak" : `Peak ${percent(s.observed_peak * 100)}`} ·{" "}
                        {s.usable_samples?.toLocaleString()} / {s.observation_count.toLocaleString()} usable
                        readings
                      </small>
                    )}
                    {s.review_burden > 0 && s.review_burden <= 1 && (
                      <small>{percent(s.review_burden * 100)} of samples flagged</small>
                    )}
                  </div>
                ))}
              </details>
            ))}
          </>
        ) : (
          <p>No comparable group of two or more seats was observed.</p>
        )}
      </section>
      <details>
        <summary>Coverage and limits · {data.days} days</summary>
        <p>
          {data.coverage.first_observed_at && `From ${dateTime(data.coverage.first_observed_at)}. `}
          {data.coverage.fresh_observations?.toLocaleString()} fresh out of{" "}
          {data.coverage.observations?.toLocaleString()} observations across the pool. Sampled every five minutes.
        </p>
        <p>
          Reset history requires fresh provider readings no more than 15 minutes apart. Primary and secondary
          windows can cover the same traffic. Never add their percentages or convert them to dollars.
        </p>
        <p>
          The seat check uses the highest quota reading per paid seat, not a replay of simultaneous traffic. It
          does not predict health or routing restrictions.
        </p>
        {accounts.map((a) => (
          <div key={a.id} className="open-row">
            {inspect(a)}
            <span>
              {label(a.provider)}
              {a.plan !== a.provider && ` · ${plan(a.plan)}`}
            </span>
            <span>{a.health}</span>
            <span>
              {a.windows
                .filter((w) => w.kind === "scheduled")
                .map((w) => `${windowName(w.key)}: ${stopped ? "stale" : w.status}`)
                .join(" · ") || "No scheduled limits"}
            </span>
          </div>
        ))}
      </details>
    </>
  );
}
