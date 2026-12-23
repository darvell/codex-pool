import { Activity, Boxes, ChevronDown, Terminal, ChartNoAxesCombined, Database, KeyRound, Laptop, LayoutDashboard, LogOut, Plug, RefreshCw, Search, Server, Ticket, Users } from "lucide-react";
import can from "./assets/can.webp";
import piMark from "@lobehub/icons-static-svg/icons/pi.svg";
import { ArrowUpRight, Check, ChevronRight, CodeXml, ShieldCheck } from "lucide-react";
import { ProviderIcon } from "./ProviderIcon";
import { Overview, Traffic } from "./Overview";
import { AccountTimeline } from "./AccountTimeline";
import { ProviderUsage } from "./ProviderUsage";
import { QuotaReview } from "./QuotaReview";
import { Insights } from "./InsightReport";
import { PROVIDERS, accountNote, canRoute, duration, formatReset, groupTraffic, needsAttention, needsRoutingAttention, providerDisplay, runway, stateName, usageCredits } from "./runway";
export { providerDisplay } from "./runway";
import { AccountContribution } from "./AccountContribution";
import { apiStyle, recipe, languages, type Language } from "./recipes";
import { navigationGroups, queryValue, updateURL, type View } from "./navigation";
import { setupCommands } from "./setupCommands";
import { personalActivity } from "./throughput";
import { useSignedCredential } from "./useSignedCredential";
import { useAppSession } from "./useAppSession";
import { isUnclaimedLegacy, memberName as accountDisplayName, memberOrigin, memberRole } from "./memberIdentity";
import { type CSSProperties, type FormEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { Bar, BarChart, Grid, Tooltip, XAxis, YAxis } from "./components/dither-kit";
import {
  clearFriendSession,
  legacySignup,
  loadPassportMe,
  passportJoin,
  passportLogin,
  beginPasskeyLogin,
  finishPasskeyLogin,
  beginPasskeyRegistration,
  finishPasskeyRegistration,
  loadPasskeys,
  removePasskey,
  redeemMemberRecovery,
  createMemberLink,
  updateMyProfile,
  uploadMyAvatar,
  loadMyClients,
  loadOperatorAPITokens,
  createOperatorAPIToken,
  revokeOperatorAPIToken,
  replaceOperatorAPIToken,
  createMyClient,
  rotateMyClient,
  revealMyClient,
  revokeMyClient,
  loadPasses,
  createPass,
  updatePass,
  revokePass,
  restorePass,
  rotatePassLink,
  loadMyUsage,
  loadConsolePrincipals,
  loadConsolePrincipalUsage,
  loadConsoleAudit,
  loadAnalyticsHealth,
  setPrincipalStatus,
  mutateAccount,
  reloadAccounts,
  storedFriendSession,
  loadAuthConfig,
  operatorBootstrap,
} from "./api";
import type {
  AccountStats,
  AdminAccount,
  QuotaWindow,
  GuestPass,
  PasskeyCredential,
  PassportPrincipal,
  ClientCredential,
  OperatorAPIToken,
  ConsolePrincipal,
  PassportAuditEntry,
  PassportUsagePoint,
	ModelDescriptor,
  PoolStats,
  Provider,
} from "./types";

const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const preciseMoney = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 2 });

export function poolSurplus(aggregate: Pick<PoolStats["aggregate"], "total_api_cost" | "total_subscription_cost">) {
  return aggregate.total_api_cost - aggregate.total_subscription_cost;
}

function formatTokens(value: number) {
  return compact.format(value || 0);
}

function formatAdmission(value?: string) {
  if (!value) return "UNKNOWN";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "UNKNOWN" : date.toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
}

function paceLabel(paceRatio?: number) {
  if (!paceRatio || paceRatio <= 0) return "Pace unavailable";
  return paceRatio >= 1.1 ? `${paceRatio.toFixed(1)}× over pace` : `${paceRatio.toFixed(1)}× within pace`;
}

function AccountPace({ account }: { account: AccountStats }) {
  const { estimate, limit } = runway(account);
  if (!estimate) return null;
  const budget = 100 * 1440 / account.secondary_window_minutes;
  return <span className={classNames("quota-limit", limit !== null ? "fast" : "safe")}>
    <b>{estimate.burnPerDay.toFixed(1)}% per day</b>
    <small>{budget.toFixed(1)}% daily budget</small>
    <em>{limit !== null ? `99% cutoff in ~${duration(limit)}` : "Reset expected before 99%"}</em>
  </span>;
}

function ResetWindow({ label, available, used, resetMinutes, paceRatio, showPace = false, compact = false, className }: { label: string; available: boolean; used: number; resetMinutes: number; paceRatio?: number; showPace?: boolean; compact?: boolean; className?: string }) {
  if (!available) return <span className={classNames("reset-window unavailable", compact && "compact", className)}><b>{label}</b><small>Not reported</small></span>;
  if (compact) return <span className={classNames("reset-window compact", className)} aria-label={`${label} ${used.toFixed(0)}%, resets in ${formatReset(resetMinutes)}`}><b>{label}</b><meter aria-hidden="true" value={used} min={0} max={100} /><strong>{used.toFixed(0)}%</strong><small>{formatReset(resetMinutes)}</small></span>;
  return <span className="reset-window"><b>{label} {used.toFixed(0)}%</b><small>Resets in {formatReset(resetMinutes)}{showPace ? ` · ${paceLabel(paceRatio)}` : ""}</small></span>;
}

function AccountWindows({ account, compact = false }: { account: AccountStats; compact?: boolean }) {
  if (account.quota_windows?.length) {
    return <>{account.quota_windows.map((window) => (
      <ResetWindow key={window.label} className="quota" label={window.label} available used={window.used_pct} resetMinutes={window.reset_minutes} paceRatio={compact ? undefined : quotaPace(window)} showPace={!compact} compact={compact} />
    ))}</>;
  }
  return (
    <>
      <ResetWindow label={compact ? "Primary" : "Primary window"} available={account.primary_window_available} used={account.primary_window_used_pct} resetMinutes={account.primary_reset_minutes} paceRatio={account.primary_pace_ratio} showPace={!compact} compact={compact} />
      <ResetWindow label={account.secondary_window_minutes === 10080 ? "Weekly" : "Secondary"} available={account.secondary_window_available} used={account.secondary_window_used_pct} resetMinutes={account.secondary_reset_minutes} paceRatio={account.secondary_pace_ratio} showPace={!compact && account.secondary_pace_ratio > 0} compact={compact} />
    </>
  );
}

function quotaPace(window: QuotaWindow) {
  const elapsed = window.window_minutes - window.reset_minutes;
  if (elapsed < window.window_minutes / 100) return 0;
  return window.used_pct / (100 * elapsed / window.window_minutes);
}

function formatResetCreditExpiry(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return "UNKNOWN EXPIRATION";
  const absolute = new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(date);
  const remainingMinutes = Math.floor((date.valueOf() - Date.now()) / 60_000);
  if (remainingMinutes <= 0) return `${absolute} · expired`;
  const days = Math.floor(remainingMinutes / 1440);
  const hours = Math.floor((remainingMinutes % 1440) / 60);
  const minutes = remainingMinutes % 60;
  const relative = days > 0 ? `${days}D ${hours}H` : hours > 0 ? `${hours}H ${minutes}M` : `${minutes}M`;
  return `${absolute} · in ${relative.toLowerCase()}`;
}

function ResetCreditExpirations({ account }: { account: AccountStats }) {
  const expirations = account.reset_credit_expirations ?? [];
  const count = account.reset_credits_available ?? expirations.length;
  const missing = Math.max(0, count - expirations.length);
  return (
    <>
      {expirations.map((expiry, index) => <span key={`${expiry}-${index}`}>{formatResetCreditExpiry(expiry)}</span>)}
      {missing > 0 && <span>{missing} EXPIRATION {missing === 1 ? "IS" : "ARE"} NOT REPORTED</span>}
      {count === 0 && <span>NO BANKED RESETS</span>}
    </>
  );
}

function ResetCreditBadge({ account }: { account: AccountStats }) {
  if (account.type !== "codex" || !account.reset_credits_known) return <span className="reset-credit unknown">—</span>;
  const count = account.reset_credits_available ?? 0;
  return (
    <span className="reset-credit" aria-label={`${count} banked usage reset${count === 1 ? "" : "s"}; select account for expiration details`}>
      <b aria-hidden="true">↻</b><strong>{count}</strong>
      <span className="reset-credit-popover" role="tooltip">
        <em>{count} BANKED USAGE RESET{count === 1 ? "" : "S"}</em>
        <ResetCreditExpirations account={account} />
      </span>
    </span>
  );
}

function classNames(...values: Array<string | false | null | undefined>) {
  return values.filter(Boolean).join(" ");
}

export function App() {
  const { passport, setPassport, booting, view, setView, pendingJoin, setPendingJoin, recoveryToken, setRecoveryToken, joinError, setJoinError, goToView, refresh, signOut, adminAccounts, stats, signal, failureInsights, failureInsightsError, quotaWaste, quotaWasteError, quotaWasteDays, setQuotaWasteDays, models, loading, error } = useAppSession();

  if (booting) return <BootScreen />;
  if (recoveryToken && !passport) return <MemberRecovery token={recoveryToken} onAccess={(next) => { setRecoveryToken(""); setPassport(next); setView("mine"); }} />;
  if (pendingJoin) {
    return <JoinSwitch current={pendingJoin.current} onCancel={() => { setPassport(pendingJoin.current); setView("mine"); setPendingJoin(null); }} onConfirm={async () => {
      try {
        const result = await passportJoin(pendingJoin.token, true);
        if (result.principal) {
          setPassport(result.principal);
          setPendingJoin(null);
          setView("setup");
        }
      } catch (cause) {
        setPendingJoin(null);
        setJoinError(cause instanceof Error ? cause.message : "This pass is unavailable");
      }
    }} />;
  }
  if (!passport) {
    return joinError ? <JoinUnavailable /> : <AccessGate onAccess={(next) => { setPassport(next); setView(next.kind === "operator" ? "pulse" : "mine"); }} />;
  }

  return (
    <div className="signal-app">
      <a href="#main-content" className="skip-link">Skip to content</a>
      <div className="app-grid">
        <Navigation view={view} principal={passport} onChange={goToView} onSignOut={signOut}
          stats={["pulse", "accounts", "insights"].includes(view) ? stats : null}
          loading={loading}
          onRefresh={["pulse", "accounts", "models", "insights", "quota-waste"].includes(view) ? refresh : undefined}
        />
        <main className="signal-main" id="main-content">
          {error && <div className="signal-error" role="alert"> {error}</div>}
          {view === "pulse" && (stats ? <Overview stats={stats} navigate={goToView} /> : <SignalSkeleton />)}
          {view === "insights" && <Insights navigate={goToView} stats={stats} signal={signal} failures={failureInsights} failuresError={failureInsightsError} />}
          {view === "quota-waste" && <QuotaReview navigate={goToView} data={quotaWaste} error={quotaWasteError} days={quotaWasteDays} onDaysChange={setQuotaWasteDays} />}
          {view === "mine" && <PassportMine onSetup={()=>goToView("setup")} principal={passport} onPrincipal={setPassport} />}
          {view === "passes" && passport && passport.kind !== "guest" && <Passes />}
          {view === "console" && passport && passport.kind !== "guest" && <PassportConsole principal={passport} />}
          {view === "accounts" && passport.kind === "operator" && (
            <Providers navigate={goToView}
              stats={stats}
              adminAccounts={adminAccounts}
              loading={loading}
              onAccountsChanged={refresh}
            />
          )}
		  {view === "models" && <Models models={models} onUse={id=>goToView("setup",{model:id})} />}
          {view === "operator-api" && passport.kind === "operator" && <OperatorAPIKeys />}
          {view === "setup" && <SetupPage models={models} onUsage={() => goToView("mine")} />}
        </main>
      </div>
    </div>
  );
}

function Threshold({ title, lede, children }: { title: string; lede?: string; children?: ReactNode }) {
  return (
    <div className="threshold">
      <div className="threshold-crest" aria-hidden="true" />
      <div className="threshold-panel">
        <div className="threshold-body">
          <h1>{title}</h1>
          {lede && <p className="threshold-lede">{lede}</p>}
          {children}
        </div>
      </div>
    </div>
  );
}

function BootScreen() {
  return (
    <div className="threshold booting">
      <div className="threshold-crest" aria-hidden="true" />
      <p className="threshold-booting" role="status">Restoring your session…</p>
    </div>
  );
}

function JoinUnavailable() {
  return (
    <Threshold title="Pass unavailable" lede="This invitation has expired or been revoked. Ask whoever sent it to issue a new one.">
      <div className="threshold-actions">
        <button className="threshold-submit" onClick={() => { window.history.replaceState(null, "", "/"); window.location.reload(); }}>Go to sign in</button>
      </div>
    </Threshold>
  );
}

function JoinSwitch({ current, onConfirm, onCancel }: { current: PassportPrincipal; onConfirm: () => void | Promise<void>; onCancel: () => void }) {
  const who = current.display_name || current.email || current.id.slice(0, 8);
  return (
    <Threshold title="Switch accounts?" lede={`You are signed in as ${who}. Accepting this pass replaces that session in this browser.`}>
      <div className="threshold-actions">
        <button className="threshold-submit" onClick={onConfirm}>Accept the pass</button>
        <button type="button" className="threshold-alt" onClick={onCancel}>Stay signed in as {who}</button>
      </div>
    </Threshold>
  );
}

function MemberRecovery({ token, onAccess }: { token: string; onAccess: (principal: PassportPrincipal) => void }) {
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmationTouched, setConfirmationTouched] = useState(false);
  const mismatch = confirmationTouched && password !== confirmation;
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setConfirmationTouched(true);
    if (password !== confirmation) { setError("Passwords must match."); return; }
    setBusy(true); setError("");
    try { onAccess(await redeemMemberRecovery(token, password)); }
    catch (cause) { setError(cause instanceof Error ? cause.message : "This recovery link is unavailable."); }
    finally { setBusy(false); }
  };
  return (
    <Threshold title="Set your password" lede="This link works once and expires 30 minutes after it was issued.">
      <form className="threshold-form" onSubmit={submit}>
        <label className="threshold-field">
          <span>New password<i>12 characters minimum</i></span>
          <input type="password" minLength={12} autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} required autoFocus />
        </label>
        <label className={classNames("threshold-field", mismatch && "invalid")}>
          <span>Confirm password</span>
          <input type="password" minLength={12} autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} onBlur={() => setConfirmationTouched(true)} aria-invalid={mismatch} aria-describedby={mismatch ? "password-match-hint" : undefined} required />
          {mismatch && <em id="password-match-hint" className="threshold-hint">Passwords must match.</em>}
        </label>
        {error && <p className="threshold-error" role="alert">{error}</p>}
        <button className="threshold-submit" disabled={busy}>{busy ? "Setting…" : "Set password"}</button>
      </form>
    </Threshold>
  );
}

export function AccessGate({ onAccess }: { onAccess: (principal: PassportPrincipal) => void }) {
  const [mode, setMode] = useState<"login" | "signup" | "bootstrap">("login");
  const [authConfig, setAuthConfig] = useState<{ legacy_signup: boolean; operator_exists: boolean } | null>(null);
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    loadAuthConfig().then((config) => {
      setAuthConfig(config);
      if (!config.operator_exists) setMode("bootstrap");
    }).catch(() => {});
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (mode === "bootstrap") {
        await operatorBootstrap(username, email, password, displayName);
        onAccess(await passportLogin(email.trim(), password));
      } else if (mode === "signup") {
        const legacy = storedFriendSession();
        const principal = await legacySignup(code, username, password, legacy?.download_token || "");
        clearFriendSession();
        onAccess(principal);
      } else {
        onAccess(await passportLogin(email.trim(), password));
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Access denied");
    } finally {
      setBusy(false);
    }
  };
  const passkey = async () => {
    setBusy(true); setError("");
    try {
      const begin = await beginPasskeyLogin();
      const credential = await startAuthentication({ optionsJSON: begin.options });
      onAccess(await finishPasskeyLogin(begin.challenge_id, credential));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Passkey sign-in failed");
    } finally { setBusy(false); }
  };

  const showLegacy = authConfig?.legacy_signup && mode !== "bootstrap";
  const passkeyAvailable = mode === "login" && browserSupportsWebAuthn();

  if (mode === "bootstrap") {
    return (
      <Threshold title="Set up this pool" lede="Create the operator account to manage members and pool access.">
        <form onSubmit={submit} className="threshold-form">
          <label className="threshold-field">
            <span>Email</span>
            <input value={email} onChange={(event) => setEmail(event.target.value)} type="email" required autoFocus autoComplete="email" />
          </label>
          <label className="threshold-field">
            <span>Username<i>letters, numbers, . _ -</i></span>
            <input value={username} onChange={(event) => setUsername(event.target.value)} minLength={3} maxLength={32} pattern="[A-Za-z0-9._-]+" required autoComplete="username" />
          </label>
          <label className="threshold-field">
            <span>Display name<i>optional</i></span>
            <input value={displayName} onChange={(event) => setDisplayName(event.target.value)} maxLength={48} autoComplete="name" placeholder="How you appear to members" />
          </label>
          <label className="threshold-field">
            <span>Password<i>12 characters minimum</i></span>
            <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" minLength={12} required autoComplete="new-password" />
          </label>
          {error && <p className="threshold-error" role="alert">{error}</p>}
          <button className="threshold-submit" disabled={busy}>{busy ? "Creating…" : "Create operator account"}</button>
        </form>
      </Threshold>
    );
  }

  return (
    <Threshold title={mode === "signup" ? "Claim your account" : "Sign in"} lede={mode === "signup" ? "Exchange the pool code you were given for a permanent account." : undefined}>
      <form onSubmit={submit} className="threshold-form">
        {mode === "signup" ? (
          <>
            <label className="threshold-field">
              <span>Pool code</span>
              <input value={code} onChange={(event) => setCode(event.target.value)} type="password" required autoFocus autoComplete="off" />
            </label>
            <label className="threshold-field">
              <span>Choose a username<i>letters, numbers, . _ -</i></span>
              <input value={username} onChange={(event) => setUsername(event.target.value)} minLength={3} maxLength={32} pattern="[A-Za-z0-9._-]+" required autoComplete="username" />
            </label>
          </>
        ) : (
          <label className="threshold-field">
            <span>Username or email</span>
            <input value={email} onChange={(event) => setEmail(event.target.value)} required autoFocus autoComplete="username" />
          </label>
        )}
        <label className="threshold-field">
          <span>Password{mode === "signup" && <i>12 characters minimum</i>}</span>
          <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" minLength={mode === "signup" ? 12 : undefined} required autoComplete={mode === "signup" ? "new-password" : "current-password"} />
        </label>
        {error && <p className="threshold-error" role="alert">{error}</p>}
        <button className="threshold-submit" disabled={busy}>{busy ? (mode === "signup" ? "Creating…" : "Signing in…") : mode === "signup" ? "Create account" : "Sign in"}</button>
        {passkeyAvailable && <button type="button" className="threshold-alt" disabled={busy} onClick={passkey}>Use a passkey instead</button>}
      </form>
      <div className="threshold-aside">
        {showLegacy && (
          <button type="button" className="threshold-link" disabled={busy} onClick={() => { setMode(mode === "login" ? "signup" : "login"); setError(""); setPassword(""); }}>
            {mode === "login" ? "Have an old pool code?" : "Back to sign in"}
          </button>
        )}
        {mode === "login" && <p>Locked out? Ask the operator for a recovery link.</p>}
      </div>
    </Threshold>
  );
}

function ActivityChart({ usage, hours }: { usage: PassportUsagePoint[]; hours: number }) {
  const data = useMemo(() => personalActivity(usage, hours), [usage, hours]);
  return <>
    <div className="activity-chart">
      <BarChart animate={false} data={data} config={{tokens:{label:"Billable tokens", color:"blue"}}} margins={{left:48, bottom:28}}>
        <Grid horizontal/><Bar dataKey="tokens" variant="dotted" isClickable/>
        <XAxis dataKey="time" tickFormatter={value => hours === 24 ? `${String(value).slice(11)}:00` : String(value).slice(5, 10)} maxTicks={4}/>
        <YAxis tickFormatter={value => compact.format(Number(value))}/><Tooltip/>
      </BarChart>
    </div>
    <p>{hours > 168 ? "Daily" : "Hourly"} activity in UTC · Excludes passthrough</p>
  </>;
}
function PassportMine({ principal, onPrincipal,onSetup }: { onSetup:()=>void; principal: PassportPrincipal; onPrincipal: (principal: PassportPrincipal) => void }) {
  const [clients, setClients] = useState<ClientCredential[]>([]);
  const [passkeys, setPasskeys] = useState<PasskeyCredential[]>([]);
  const [usage, setUsage] = useState<PassportUsagePoint[]>([]);
  const [clientsLoading, setClientsLoading] = useState(true);
  const [usageLoading, setUsageLoading] = useState(true);
  const [passkeysLoading, setPasskeysLoading] = useState(principal.kind !== "guest");
  const [label, setLabel] = useState("");
  const [nickname, setNickname] = useState(principal.display_name || "");
  const [passkeyPassword, setPasskeyPassword] = useState("");
  const [passkeyLabel, setPasskeyLabel] = useState("");
  const [setupFor, setSetupFor] = useState<string | null>(null);
  const [setupToken, setSetupToken] = useState("");
  const [setupPlatform, setSetupPlatform] = useState("api");
  const [showMint, setShowMint] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState("");
  const [errors, setErrors] = useState({ clients: "", usage: "", passkeys: "", profile: "" });

  const loadClientsData = useCallback(async () => {
    setClientsLoading(true);
    try {
      setClients(await loadMyClients());
      setErrors((current) => ({ ...current, clients: "" }));
    } catch (cause) {
      setErrors((current) => ({ ...current, clients: cause instanceof Error ? cause.message : "Unable to load clients" }));
    } finally {
      setClientsLoading(false);
    }
  }, []);

  const loadUsageData = useCallback(async () => {
    setUsageLoading(true);
    try {
      const result = await loadMyUsage();
      setUsage(result.hourly);
      setErrors((current) => ({ ...current, usage: "" }));
    } catch (cause) {
      setErrors((current) => ({ ...current, usage: cause instanceof Error ? cause.message : "Unable to load usage" }));
    } finally {
      setUsageLoading(false);
    }
  }, []);

  const loadPasskeysData = useCallback(async () => {
    if (principal.kind === "guest") {
      setPasskeys([]);
      setPasskeysLoading(false);
      return;
    }

    setPasskeysLoading(true);
    try {
      setPasskeys(await loadPasskeys());
      setErrors((current) => ({ ...current, passkeys: "" }));
    } catch (cause) {
      setErrors((current) => ({ ...current, passkeys: cause instanceof Error ? cause.message : "Unable to load passkeys" }));
    } finally {
      setPasskeysLoading(false);
    }
  }, [principal.kind]);

  useEffect(() => {
    void loadClientsData();
    void loadUsageData();
    void loadPasskeysData();
  }, [loadClientsData, loadPasskeysData, loadUsageData]);

  const total = usage.reduce((sum, row) => sum + row.billable_tokens, 0);
  const cost = usage.reduce((sum, row) => sum + row.api_equivalent_cost_usd, 0);

  const platforms = Object.fromEntries(Object.entries(setupCommands(window.location.origin, setupToken)).map(([id, tool]) => [id, tool.oneliner]));

  const hideKey = () => {
    setSetupFor(null);
    setSetupToken("");
    setSetupPlatform("api");
  };

  const reveal = async (clientID: string) => {
    hideKey();
    setBusy(`reveal:${clientID}`);
    try {
      const result = await revealMyClient(clientID);
      setSetupFor(clientID);
      setSetupToken(result.setup_token);
      setErrors((current) => ({ ...current, clients: "" }));
    } catch (cause) {
      setErrors((current) => ({ ...current, clients: cause instanceof Error ? cause.message : "Unable to reveal setup" }));
    } finally {
      setBusy("");
    }
  };

  const create = async (event: FormEvent) => {
    event.preventDefault();
    hideKey();
    setBusy("create-client");
    try {
      const result = await createMyClient(label);
      setSetupFor(result.id ?? null);
      setSetupToken(result.setup_token);
      setLabel("");
      setShowMint(false);
      await loadClientsData();
    } catch (cause) {
      setErrors((current) => ({ ...current, clients: cause instanceof Error ? cause.message : "Unable to create client" }));
    } finally {
      setBusy("");
    }
  };

  const rotate = async (client: ClientCredential) => {
    if (!window.confirm(client.status === "active"
      ? `Replace the key for ${client.label}? Apps using its current key will stop working. This cannot be undone.`
      : `Restore ${client.label} with a new key? Apps will need the new key.`)) return;
    hideKey();
    setBusy(`rotate:${client.id}`);
    try {
      const result = await rotateMyClient(client.id);
      setSetupFor(client.id);
      setSetupToken(result.setup_token);
      setNotice(`${client.label} has a new key. Update apps using this client.`);
      await loadClientsData();
    } catch (cause) {
      setErrors((current) => ({ ...current, clients: cause instanceof Error ? cause.message : "Unable to rotate client" }));
    } finally {
      setBusy("");
    }
  };

  const revoke = async (client: ClientCredential) => {
    if (!window.confirm(`Revoke ${client.label}? Apps using this key will lose access. This cannot be undone.`)) return;

    hideKey();
    setBusy(`revoke:${client.id}`);
    try {
      await revokeMyClient(client.id);
      await loadClientsData();
    } catch (cause) {
      setErrors((current) => ({ ...current, clients: cause instanceof Error ? cause.message : "Unable to revoke client" }));
    } finally {
      setBusy("");
    }
  };

  const saveProfile = async (event: FormEvent) => {
    event.preventDefault();
    setBusy("profile");
    try {
      onPrincipal(await updateMyProfile(nickname));
      setErrors((current) => ({ ...current, profile: "" }));
    } catch (cause) {
      setErrors((current) => ({ ...current, profile: cause instanceof Error ? cause.message : "Unable to save profile" }));
    } finally {
      setBusy("");
    }
  };

  const uploadAvatar = async (file?: File) => {
    if (!file) return;

    setBusy("avatar");
    try {
      await uploadMyAvatar(file);
      onPrincipal(await loadPassportMe());
      setErrors((current) => ({ ...current, profile: "" }));
    } catch (cause) {
      setErrors((current) => ({ ...current, profile: cause instanceof Error ? cause.message : "Unable to upload avatar" }));
    } finally {
      setBusy("");
    }
  };

  const registerPasskey = async (event: FormEvent) => {
    event.preventDefault();
    setBusy("passkey");
    try {
      const begin = await beginPasskeyRegistration(passkeyPassword, passkeyLabel || "Passkey");
      const credential = await startRegistration({ optionsJSON: begin.options });
      await finishPasskeyRegistration(begin.challenge_id, credential);
      setPasskeyPassword("");
      setPasskeyLabel("");
      await loadPasskeysData();
    } catch (cause) {
      setErrors((current) => ({ ...current, passkeys: cause instanceof Error ? cause.message : "Unable to add passkey" }));
    } finally {
      setBusy("");
    }
  };

  const deletePasskey = async (passkey: PasskeyCredential) => {
    if (!window.confirm(`Remove ${passkey.label}? You will no longer be able to sign in with this passkey.`)) return;

    setBusy(`passkey:${passkey.id}`);
    try {
      await removePasskey(passkey.id);
      await loadPasskeysData();
    } catch (cause) {
      setErrors((current) => ({ ...current, passkeys: cause instanceof Error ? cause.message : "Unable to remove passkey" }));
    } finally {
      setBusy("");
    }
  };

  const error = Object.values(errors).filter(Boolean).join(" · ");

  return <section className="view-stack mine-page">
    {error && <div className="signal-error" role="alert">{error}</div>}
    {notice && <div className="signal-success" role="status">{notice}</div>}
    <div className="work-heading"><h1>Your usage</h1><div className="work-actions"><button className="primary" onClick={onSetup}>Connect a device or app</button></div></div>
    <div className="identity-strip">
      <div className="passport-avatar">{principal.avatar_url ? <img src={principal.avatar_url} alt="" /> : <span>{(principal.display_name || principal.email || "G").slice(0, 2).toUpperCase()}</span>}</div>
      <div><strong>{principal.display_name || principal.email || "Guest"}</strong><small>{principal.kind}</small></div>
      <button className="quiet-button" onClick={() => setShowProfile(!showProfile)}>{showProfile ? "Close profile" : "Edit profile"}</button>
    </div>

    {showProfile && <SignalPanel title="Profile and sign-in security">
      <div className="profile-settings">
        <form className="access-form profile-form" onSubmit={saveProfile}>
          <label><span>Display name</span><input value={nickname} onChange={(event) => setNickname(event.target.value)} maxLength={48} placeholder="How you appear" /></label>
          <button className="gold-button" disabled={busy === "profile"}>{busy === "profile" ? "Saving…" : "Save profile"}</button>
        </form>
        <label className="avatar-upload"><span>Avatar</span><input type="file" accept="image/png,image/jpeg" disabled={busy === "avatar"} onChange={(event) => uploadAvatar(event.target.files?.[0])} /></label>
        {principal.kind !== "guest" && browserSupportsWebAuthn() && <section className="passkey-settings" aria-labelledby="passkey-heading">
          <h3 id="passkey-heading">Passkeys</h3>
          {passkeysLoading ? <div className="empty-state">Loading passkeys…</div> : passkeys.length > 0 && <div className="passkey-list">{passkeys.map((passkey) => <div key={passkey.id}><span><strong>{passkey.label}</strong><small>{passkey.last_used_at ? `Used ${new Date(passkey.last_used_at).toLocaleDateString()}` : `Added ${new Date(passkey.created_at).toLocaleDateString()}`}</small></span><button className="danger-action" disabled={busy === `passkey:${passkey.id}`} onClick={() => deletePasskey(passkey)}>{busy === `passkey:${passkey.id}` ? "Removing…" : "Remove"}</button></div>)}</div>}
          <form className="passkey-form" onSubmit={registerPasskey}>
            <label><span>Passkey label</span><input value={passkeyLabel} onChange={(event) => setPasskeyLabel(event.target.value)} placeholder="MacBook Touch ID" maxLength={80} required /></label>
            <label><span>Password</span><input type="password" value={passkeyPassword} onChange={(event) => setPasskeyPassword(event.target.value)} autoComplete="current-password" required /></label>
            <button className="quiet-button" disabled={busy === "passkey"}>{busy === "passkey" ? "Adding…" : "Add passkey"}</button>
          </form>
        </section>}
      </div>
    </SignalPanel>}

    <section className="my-activity" aria-label="Your pool activity">
      <header><h2>Last 7 days</h2><button onClick={loadUsageData} disabled={usageLoading}><RefreshCw size={14}/>Refresh usage</button></header>
      {usageLoading ? <div className="empty-state">Loading usage…</div> : errors.usage ? <p>Usage unavailable</p> : usage.length ? <>
        <div className="activity-totals"><b>{formatTokens(total)}</b> billable tokens <span>{preciseMoney.format(cost)} est. API value</span></div>
        <ActivityChart usage={usage} hours={168}/>
      </> : <p>No usage in the last 7 days. Send a message from your tool, then refresh here.</p>}
    </section>

    <section className="mine-clients" aria-labelledby="client-heading">
      <header className="section-heading">
        <div><h2 id="client-heading">Clients</h2><p>Use a separate client for each device.</p></div>
        {!showMint && clients.length > 0 && <button className="quiet-button" onClick={() => setShowMint(true)}>Add client</button>}
      </header>
      {showMint && <form className="access-form client-create" onSubmit={create}>
        <label><span>Label</span><input value={label} onChange={(event) => setLabel(event.target.value)} placeholder="MacBook, server, work laptop…" maxLength={80} required autoFocus /></label>
        <button className="gold-button" disabled={busy === "create-client"}>{busy === "create-client" ? "Creating…" : "Create client"}</button>
        {clients.length > 0 && <button type="button" className="quiet-button" onClick={() => setShowMint(false)}>Cancel</button>}
      </form>}
      {clientsLoading ? <div className="empty-state">Loading clients…</div> : clients.length === 0 && !showMint ? <div className="empty-state client-empty"><p>No client credentials yet.</p><button className="gold-button" onClick={() => setShowMint(true)}>Create first client</button></div> : clients.map((client) => <article key={client.id} className="client-card">
        <div className="client-header">
          <span><strong>{client.label === "DEFAULT" ? "Default" : client.label}</strong>{client.status !== "active" && <small>{client.status}</small>}</span>
          <div className="row-actions">
            <button disabled={Boolean(busy) || client.status !== "active"} onClick={() => setupFor === client.id ? hideKey() : reveal(client.id)}>{busy === `reveal:${client.id}` ? "Loading…" : setupFor === client.id ? "Hide key" : "Show key"}</button>
            <button disabled={Boolean(busy)} onClick={() => rotate(client)}>{busy === `rotate:${client.id}` ? "Updating…" : client.status === "active" ? "Replace key" : "Restore"}</button>
            {client.status === "active" && <button className="danger-action" disabled={Boolean(busy)} onClick={() => revoke(client)}>{busy === `revoke:${client.id}` ? "Revoking…" : "Revoke"}</button>}
          </div>
        </div>
        {setupFor === client.id && setupToken && <div className="setup-secret">
          <div className="tabs client-platform-tabs" aria-label="Client credentials">
            <button className={classNames("tab", setupPlatform === "api" && "active")} aria-pressed={setupPlatform === "api"} onClick={() => setSetupPlatform("api")}>API key</button>
            <button className={classNames("tab", setupPlatform !== "api" && "active")} aria-pressed={setupPlatform !== "api"} onClick={() => setSetupPlatform("codex")}>CLI installers</button>
          </div>
          {setupPlatform === "api" ? <ClientApiKey key={setupToken} setupToken={setupToken} /> : <>
            <div className="tabs client-platform-tabs" aria-label="CLI installer">
              {Object.keys(platforms).map((platform) => <button key={platform} className={classNames("tab", setupPlatform === platform && "active")} onClick={() => setSetupPlatform(platform)}>{platform}</button>)}
            </div>
            <small>Run this command to configure your CLI.</small>
            <code>{platforms[setupPlatform]}</code>
            <CopyButton text={platforms[setupPlatform]} />
          </>}
        </div>}
      </article>)}
    </section>


  </section>;
}

function ClientApiKey({ setupToken }: { setupToken: string }) {
  const { apiKey, error, retry } = useSignedCredential(setupToken);

  const baseURL = `${window.location.origin}/v1`;
  const example = `curl "${baseURL}/models" \\\n  -H "Authorization: Bearer ${apiKey}"`;

  return <section className="client-api-key" aria-label="API credentials">
    {error ? <div className="signal-error" role="alert">Couldn't load the API key. Try again. <button className="quiet-button" onClick={retry}>Retry API key</button></div> : !apiKey ? <p role="status">Loading API key…</p> : <>
      <div className="api-card"><div className="api-card-title">API key</div><div className="api-key-value"><code>{apiKey}</code><CopyButton text={apiKey} label="Copy key" /></div></div>
      <div className="api-card"><div className="api-card-title">OpenAI base URL</div><div className="api-key-value"><code>{baseURL}</code><CopyButton text={baseURL} label="Copy URL" /></div></div>
      <div className="api-card"><div className="api-card-title">List models</div><div className="code-wrapper"><div className="code-block"><pre>{example}</pre></div><CopyButton className="copy-btn" text={example} /></div></div>
    </>}
  </section>;
}

function CopyButton({ text, label = "Copy", className }: { text: string; label?: string; className?: string }) {
  const [copiedText, setCopiedText] = useState("");
  const [failedText, setFailedText] = useState("");
  const copy = async () => {
    setCopiedText("");
    setFailedText("");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedText(text);
    } catch {
      setFailedText(text);
    }
  };
  return <>
    <button type="button" className={className} onClick={copy} onBlur={() => setCopiedText("")}>{copiedText === text ? "Copied" : label}</button>
    {failedText === text && <span className="access-error" role="alert">Copy failed. Select the text and copy it manually.</span>}
  </>;
}

function CodeSample({ text }: { text: string }) {
  return (
    <div className="code-wrapper">
      <div className="code-block">
        <pre>{text}</pre>
      </div>
      <CopyButton className="copy-btn" text={text} />
    </div>
  );
}

function ApiExample({ models, token, windows, setWindows }: {
  models: ModelDescriptor[]; token: string; windows: boolean; setWindows: (value: boolean) => void;
}) {
  const [id, setID] = useState(() => queryValue("model") || "");
  const [language, setLanguage] = useState<Language>("Python");
  const { apiKey, error, retry } = useSignedCredential(token);
  const choices = models.filter((m) => apiStyle(m)).sort((a, b) => Number(b.available_now) - Number(a.available_now));
  const selected = id ? choices.find((m) => m.id === id) : choices[0];
  const powershell = windows && language !== "curl";
  const example = selected && recipe(selected, window.location.origin, language, powershell);
  return (
    <div className="connection tool-detail">
      <div className="recipe-pickers">
        <label>
          Model
          <select
            value={selected?.id ?? ""}
            onChange={(e) => {
              setID(e.target.value);
              updateURL({ model: e.target.value });
            }}
          >
            {!selected && (
              <option value="" disabled>
                {choices.length ? "Choose a model" : "No models loaded"}
              </option>
            )}
            {choices.map((m) => (
              <option key={m.provider + ":" + m.id} value={m.id}>
                {m.id} · {providerDisplay(m.provider).label}
                {m.available_now ? "" : " · unavailable"}
              </option>
            ))}
          </select>
        </label>
        <div className="work-actions">
          {languages.map((l) => (
            <button key={l} aria-pressed={language === l} onClick={() => setLanguage(l)}>
              {l}
            </button>
          ))}
        </div>
      </div>
      {id && !selected && choices.length > 0 && (
        <p role="alert">This model is no longer listed. Choose another model.</p>
      )}
      {selected && example && (
        <>
          {!selected.available_now && (
            <p className="signal-error">No capacity for this model right now. You can still save the example.</p>
          )}
          <details className="manual-setup">
            <summary>Base URL, model ID and endpoint</summary>
            <div className="connection-info">
              <div><span>Base URL</span><code>{example.url}</code><CopyButton label="Copy URL" text={example.url} /></div>
              <div><span>Model ID</span><code>{selected.id}</code><CopyButton label="Copy ID" text={selected.id} /></div>
              <div><span>{example.style}</span><code>POST {example.endpoint}</code></div>
            </div>
          </details>
          <div className="setup-directions api-shell">
            <h2>1. Set your API key</h2>
            {language !== "curl" && <select aria-label="Shell" value={powershell ? "powershell" : "bash"} onChange={e => setWindows(e.target.value === "powershell")}>
              <option value="bash">Bash / Zsh</option><option value="powershell">PowerShell</option>
            </select>}
          </div>
          <p>Paste the command into a private terminal. It sets <code>POOL_API_KEY</code> for this session only. The sample file never contains your key.</p>
          {error ? (
            <button onClick={retry}>Retry API key</button>
          ) : apiKey ? (
            <div className="work-actions">
              <CopyButton className="primary" text={`${powershell ? "$env:" : "export "}POOL_API_KEY='${apiKey}'`} label={powershell ? "Copy PowerShell command" : "Copy shell command"} />
              <CopyButton text={apiKey} label="Copy API key" />
            </div>
          ) : (
            <p role="status">Loading API key…</p>
          )}
          <h2>2. {language === "curl" ? "Send a request in Bash" : `Save ${example.file}`}</h2>
          <CodeSample text={example.code} />
          <a download={example.file} href={`data:text/plain;charset=utf-8,${encodeURIComponent(example.code + "\n")}`}>
            Download {example.file}
          </a>
          {language !== "curl" && (
            <>
              <h2>3. Run in the same directory</h2>
              <CodeSample text={[example.install, example.run].filter(Boolean).join("\n")} />
            </>
          )}
        </>
      )}
    </div>
  );
}

function SetupPage({ models, onUsage }: { models: ModelDescriptor[]; onUsage: () => void }) {
  const [clients, setClients] = useState<Pick<ClientCredential, "id" | "label" | "status">[]>([]);
  const [selected, setSelected] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [tool, setTool] = useState(queryValue("model") ? "api" : "codex");
  const [install, setInstall] = useState(false);
  const [windows, setWindows] = useState(() => /Windows/i.test(navigator.userAgent));
  const [label, setLabel] = useState("");
  const [showMint, setShowMint] = useState(false);
  const [loading, setLoading] = useState(true);
  const [revealing, setRevealing] = useState(false);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const revealVersion = useRef(0);

  const base = window.location.origin;

  const reveal = useCallback(async (id: string) => {
    const version = ++revealVersion.current;
    setSelected(id);
    setSetupToken("");
    setRevealing(true);
    setError("");
    try {
      const result = await revealMyClient(id);
      if (version === revealVersion.current) setSetupToken(result.setup_token);
    } catch (cause) {
      if (version === revealVersion.current)
        setError(cause instanceof Error ? cause.message : "Unable to load setup. Select the client to retry.");
    } finally {
      if (version === revealVersion.current) setRevealing(false);
    }
  }, []);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const items = await loadMyClients();
      setClients(items);
      const target = items.find((client) => client.status === "active");
      if (target) await reveal(target.id);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load clients. Try again.");
    } finally {
      setLoading(false);
    }
  }, [reveal]);
  useEffect(() => {
    void refresh();
    return () => {
      revealVersion.current++;
    };
  }, [refresh]);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    if (creating) return;
    setCreating(true);
    setError("");
    try {
      const result = await createMyClient(label);
      revealVersion.current++;
      setClients((current) => [...current, { id: result.id, label: result.label, status: "active" }]);
      setSelected(result.id);
      setSetupToken(result.setup_token);
      setRevealing(false);
      setLabel("");
      setShowMint(false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create client. Try again.");
    } finally {
      setCreating(false);
    }
  };

  const token = setupToken || "…";
  const cliTools = setupCommands(base, token);
  const activeTool = cliTools[tool];
  const hasActiveDevice = clients.some(client => client.status === "active");
  const useDefault = clients.length === 1 && clients[0].label === "DEFAULT" && hasActiveDevice && !showMint;

  const choices = [...Object.entries(cliTools).map(([id, item]) => ({id, name: item.name})), {id: "api", name: "API & SDKs"}];
  const choose = (id: string) => {
    setTool(id);
    setInstall(false);
    if (id !== "api") updateURL({model: null});
  };
  const shell = windows ? "PowerShell" : "Terminal";
  const command = activeTool && [
    install ? activeTool.install : "",
    windows ? activeTool.powershell : activeTool.oneliner,
  ].filter(Boolean).join("\n");

  return (
    <section className="signal-view setup-page">
      <aside className="tool-shelf">
        <h2>Choose your tool</h2>
        <div className="tool-options">
          {choices.map(({id, name}) => <button key={id} aria-pressed={tool === id} onClick={() => choose(id)}>
            {id === "api" ? <CodeXml size={19}/> : id === "pi" ? <img src={piMark} alt="" className="provider-icon mono"/>
              : Object.hasOwn(PROVIDERS, id) ? <ProviderIcon type={id as Provider}/> : <img src={can} className="provider-icon" alt=""/>}
            {name}{tool === id && <Check size={15}/>}
          </button>)}
        </div>
        <select aria-label="Choose your tool" value={tool} onChange={e => choose(e.target.value)}>
          {choices.map(({id,name}) => <option key={id} value={id}>{name}</option>)}
        </select>
        <div className="pour" aria-hidden="true"/>
      </aside>
      <div className="setup-instructions">
        <div className="setup-title">
          <h1>{activeTool ? `Connect ${activeTool.name}` : "Use the API"}</h1>
          {useDefault && <button className="client-pill add" onClick={() => setShowMint(true)}>+ Add device</button>}
        </div>
        {error && <div role="alert" className="signal-error">{error}</div>}
        {!useDefault && (clients.length > 0 || showMint) && (
          <section className="setup-client-bar" aria-labelledby="setup-client-title">
            <div>
              <span id="setup-client-title">Device</span>
            </div>
            <div className="setup-clients">
              {clients.map((client) => (
                <button
                  key={client.id}
                  className={classNames(
                    "client-pill",
                    selected === client.id && "active",
                    client.status !== "active" && "inactive",
                  )}
                  disabled={client.status !== "active" || creating || showMint}
                  aria-pressed={selected === client.id}
                  onClick={() => reveal(client.id)}
                >
                  <Laptop size={16} aria-hidden="true" />{client.label === "DEFAULT" ? "Default" : client.label}
                </button>
              ))}
              {!showMint && hasActiveDevice && (
                <button className="client-pill add" onClick={() => setShowMint(true)}>
                  + Add device
                </button>
              )}
              {showMint && (
                <form className="setup-client-create" onSubmit={create}>
                  <input
                    aria-label="Device name"
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                    placeholder="Device name, e.g. Work laptop"
                    maxLength={80}
                    required
                    autoFocus
                  />
                  <button className="gold-button" disabled={creating}>
                    {creating ? "Creating…" : "Add device"}
                  </button>
                  <button type="button" className="quiet-button" disabled={creating} onClick={() => {
                    setShowMint(false);
                    setError("");
                    if (selected && !setupToken && !revealing) void reveal(selected);
                  }}>
                    Cancel
                  </button>
                </form>
              )}
            </div>
          </section>
        )}
        {!loading && !error && !hasActiveDevice && !showMint && (
          <div className="empty-state setup-empty">
            <p>Name this device to get a private setup command.</p>
            <button className="gold-button" onClick={() => setShowMint(true)}>
              Add device
            </button>
          </div>
        )}
        {loading || revealing ? (
          <div className="empty-state setup-loading" role="status">
            Preparing your command…
          </div>
        ) : (
          error && !showMint &&
          !setupToken && (
            <button className="quiet-button" onClick={() => (selected ? reveal(selected) : refresh())}>
              Retry setup
            </button>
          )
        )}
        {setupToken && activeTool && !showMint && <div className="tool-detail launcher" key={tool}>
          <div className="setup-directions">
            <h2>Run in {shell}</h2>
            <select aria-label="Operating system" value={windows ? "windows" : "unix"} onChange={e => setWindows(e.target.value === "windows")}>
              <option value="unix">macOS / Linux</option><option value="windows">Windows</option>
            </select>
          </div>
          {activeTool.install ? <label className="install-choice"><input type="checkbox" checked={install} onChange={e => setInstall(e.target.checked)}/>Install {activeTool.name} first{install && <span>Requires npm</span>}</label> : <p>This command installs and configures {activeTool.name}.</p>}
          <div className="setup-command">
            <header><Terminal size={16}/>{windows ? "PowerShell" : "Bash / Zsh"}<CopyButton className="copy-btn" text={command}/></header>
            <pre>{command}</pre>
          </div>
          <p className="keep-private"><ShieldCheck size={15}/>This command grants access to your account. Keep it private.</p>
          <h2>Try it out</h2>
          <p>Open a new terminal and run <code>{tool}</code>. {tool === "pi" || tool === "codex" ? <>Choose a pool model with <code>/model</code>, then send a message.</> : "Send a message to check the connection."}</p>
          <button className="usage-link" onClick={onUsage}>Check your usage <ArrowUpRight size={14}/></button>
          <details className="manual-setup">
            <summary><ChevronRight size={15}/>Manual configuration</summary>
            {activeTool.manual.map(item => <div key={item.file}><p>{item.file}</p><CodeSample text={windows ? `irm "${item.url}"` : `curl -fsSL "${item.url}"`}/></div>)}
          </details>
        </div>}
        {setupToken && tool === "api" && !showMint && <ApiExample models={models} token={setupToken} windows={windows} setWindows={setWindows}/>}
      </div>
    </section>
  );
}

export function shouldShowPassFormOnLoad(passes: GuestPass[]) {
  return passes.length === 0;
}

function localDateTime(value: string) {
  const date = new Date(value);
  const pad = (part: number) => String(part).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function Passes() {
  const [passes, setPasses] = useState<GuestPass[]>([]);
  const [note, setNote] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [expiry, setExpiry] = useState("");
  const [editing, setEditing] = useState<GuestPass | null>(null);
  const [fresh, setFresh] = useState<{ link: string; setupToken?: string } | null>(null);
  const [showForm, setShowForm] = useState(false);
  const initialLoad = useRef(true);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    try {
      const items = await loadPasses();
      setPasses(items);
      if (initialLoad.current) {
        setShowForm(shouldShowPassFormOnLoad(items));
        initialLoad.current = false;
      }
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load passes. Try again.");
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const expiresAt = expiry ? new Date(expiry).toISOString() : null;
      if (editing) {
        await updatePass(editing.id, note, displayName, expiresAt);
      } else {
        const result = await createPass(note, displayName, expiresAt);
        setFresh({ link: result.link, setupToken: result.setup_token });
      }
      setEditing(null); setNote(""); setDisplayName(""); setExpiry(""); setShowForm(false); await refresh();
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Unable to save pass. Try again."); }
    finally { setBusy(false); }
  };
  const beginEdit = (pass: GuestPass) => { setEditing(pass); setNote(pass.note); setDisplayName(pass.display_name || ""); setExpiry(pass.expires_at ? localDateTime(pass.expires_at) : ""); setShowForm(true); };
  const act = async (action: () => Promise<unknown>) => {
    if (busy) return;
    setBusy(true);
    setError("");
    try { await action(); await refresh(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : "Pass action failed. Try again."); }
    finally { setBusy(false); }
  };
  return <section className="view-stack passes-page">
    {error && <div className="signal-error" role="alert">{error}</div>}
    <div className="view-title">
      <h1>Guest passes</h1>
      <p>Each link grants access until it expires or you revoke it.</p>
      {!showForm && <button className="gold-button" onClick={() => { setEditing(null); setNote(""); setDisplayName(""); setExpiry(""); setShowForm(true); }}>Create a pass</button>}
    </div>
    {fresh && <div className="setup-secret"><strong>Send this link to your guest</strong><code>{window.location.origin + fresh.link}</code><CopyButton text={window.location.origin + fresh.link} label="Copy link" />{fresh.setupToken && <details><summary>Setup token</summary><code>{fresh.setupToken}</code><CopyButton text={fresh.setupToken} label="Copy token" /></details>}</div>}
    {showForm && <form className="pass-form" onSubmit={submit}>
      <label><span>Who is this for?</span><textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} placeholder="Dave from climbing" required /></label>
      <label><span>Name (optional)</span><input value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={48} placeholder="Dave" /></label>
      <label><span>Expiry (optional)</span><input type="datetime-local" value={expiry} onChange={(e) => setExpiry(e.target.value)} /></label>
      <div className="join-actions"><button className="gold-button" disabled={busy}>{busy ? "Saving…" : editing ? "Save changes" : "Create pass"}</button><button type="button" className="quiet-button" onClick={() => { setShowForm(false); setEditing(null); }}>Cancel</button></div>
    </form>}
    <div className="pass-list" role="list" aria-label="Guest passes">
      {loading ? <div className="empty-state" role="status">Loading passes…</div> : passes.length === 0 ? (!showForm && <div className="empty-state">{error ? <button className="quiet-button" onClick={refresh}>Retry loading passes</button> : "No passes yet."}</div>) : passes.map((pass) => <article className="pass-row" role="listitem" key={pass.id}>
        <div className="passport-avatar small">{pass.avatar_url ? <img src={pass.avatar_url} alt="" /> : <span>{(pass.display_name || "G").slice(0, 2).toUpperCase()}</span>}</div>
        <div className="pass-identity"><strong>{pass.note}</strong><span>{pass.display_name}</span><small>{pass.expires_at ? `Expires ${new Date(pass.expires_at).toLocaleDateString()}` : "No expiry"} · {pass.clients} client{pass.clients === 1 ? "" : "s"}</small></div>
        <span className={classNames("pass-status", pass.status !== "active" && "inactive")}>{pass.status}</span>
        <div className="row-actions"><CopyButton text={window.location.origin + pass.link} label="Copy link" /><button disabled={busy} onClick={() => beginEdit(pass)}>Edit</button><button disabled={busy} onClick={() => window.confirm(`Replace the invitation link for ${pass.note}? The old link will stop working.`) && act(async () => { const result = await rotatePassLink(pass.id); setFresh({ link: result.link }); })}>Replace link</button>{pass.status === "active" ? <button className="danger-action" disabled={busy} onClick={() => window.confirm(`Revoke access for ${pass.note}? Their ${pass.clients} client${pass.clients === 1 ? "" : "s"} will lose pool access.`) && act(() => revokePass(pass.id))}>Revoke</button> : <button disabled={busy} onClick={() => act(() => restorePass(pass.id))}>Restore</button>}</div>
      </article>)}
    </div>
  </section>;
}

function PassportConsole({ principal }: { principal: PassportPrincipal }) {
  const [principals, setPrincipals] = useState<ConsolePrincipal[]>([]);
  const [audit, setAudit] = useState<PassportAuditEntry[]>([]);
  const [selected, setSelected] = useState<ConsolePrincipal | null>(null);
  const [usage, setUsage] = useState<PassportUsagePoint[]>([]);
  const [usageLoading, setUsageLoading] = useState(false);
  const [health, setHealth] = useState<Awaited<ReturnType<typeof loadAnalyticsHealth>> | null>(null);
  const [hours, setHours] = useState(() => {
    const period = Number(queryValue("period"));
    return [24, 168, 720, 8760].includes(period) ? period : 168;
  });
  const [memberQuery, setMemberQuery] = useState("");
  const [memberFilter, setMemberFilter] = useState<"all" | "members" | "guests" | "legacy">("all");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberName, setMemberName] = useState("");
  const [memberLink, setMemberLink] = useState<{ label: string; link: string } | null>(null);
  const [showMemberForm, setShowMemberForm] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const usageLoadVersion = useRef(0);
  const detailRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!selected) return;
    detailRef.current?.focus({preventScroll: true});
    detailRef.current?.scrollIntoView?.({block: "start"});
  }, [selected?.id]);

  const refresh = useCallback(async () => {
    try {
      const [ranking, entries, analyticsHealth] = await Promise.all([loadConsolePrincipals(hours), loadConsoleAudit(), loadAnalyticsHealth()]);
      setPrincipals(ranking.principals);
      setAudit(entries);
      setHealth(analyticsHealth);
      setError("");
      setSelected((current) => {
        const requestedID = queryValue("member") || current?.id;
        return requestedID ? ranking.principals.find((item) => item.id === requestedID) || null : null;
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load console");
    }
  }, [hours]);

  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    if (selected) updateURL({ member: selected.id }, "replace");
  }, [selected]);
  useEffect(() => {
    const restoreMember = () => {
      const requestedID = queryValue("member");
      setSelected(requestedID ? principals.find((item) => item.id === requestedID) || null : null);
    };
    window.addEventListener("popstate", restoreMember);
    return () => window.removeEventListener("popstate", restoreMember);
  }, [principals]);
  useEffect(() => {
    const version = ++usageLoadVersion.current;
    if (!selected) {
      setUsage([]);
      setUsageLoading(false);
      return;
    }

    setUsage([]);
    setUsageLoading(true);
    loadConsolePrincipalUsage(selected.id, hours)
      .then((result) => {
        if (version === usageLoadVersion.current) setUsage(result.hourly);
      })
      .catch((cause) => {
        if (version === usageLoadVersion.current) setError(cause instanceof Error ? cause.message : "Unable to load principal usage");
      })
      .finally(() => {
        if (version === usageLoadVersion.current) setUsageLoading(false);
      });

    return () => { usageLoadVersion.current++; };
  }, [selected, hours]);

  const changeStatus = async (target: ConsolePrincipal) => {
    const status = target.status === "active" ? "suspended" : "active";
    if (!window.confirm(`${status === "suspended" ? "Suspend" : "Restore"} ${accountDisplayName(target)}? ${status === "suspended" ? "Their clients will lose pool access until restored." : "Their active clients will regain pool access."}`)) return;

    setBusy(`status:${target.id}`);
    try {
      await setPrincipalStatus(target.id, status);
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Status change failed");
    } finally {
      setBusy("");
    }
  };

  const issueMemberLink = async (event: FormEvent) => {
    event.preventDefault();
    setBusy("onboard");
    try {
      const result = await createMemberLink(memberEmail, memberName, "onboard");
      setMemberLink({ label: `Invite link for ${memberName || memberEmail}`, link: result.link });
      setMemberEmail("");
      setMemberName("");
      setShowMemberForm(false);
      setError("");
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create member link");
    } finally {
      setBusy("");
    }
  };

  const issueRecovery = async (target: ConsolePrincipal) => {
    if (!target.email) {
      setError("This member has no email address to recover.");
      return;
    }

    setBusy(`recover:${target.id}`);
    try {
      const result = await createMemberLink(target.email, target.display_name ?? "", "recover");
      setMemberLink({ label: `Recovery link for ${accountDisplayName(target)}`, link: result.link });
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create recovery link");
    } finally {
      setBusy("");
    }
  };

  const total = principals.reduce((sum, item) => sum + item.billable_tokens, 0);
  const normalizedMemberQuery = memberQuery.trim().toLowerCase();
  const filteredPrincipals = principals.filter((item) => {
    const category = isUnclaimedLegacy(item) ? "legacy" : item.kind === "guest" ? "guests" : "members";
    return (memberFilter === "all" || memberFilter === category) &&
      (!normalizedMemberQuery || [accountDisplayName(item), memberRole(item), item.note, item.email, item.username, item.id, item.status, memberOrigin(item)].some((value) => value?.toLowerCase().includes(normalizedMemberQuery)));
  });
  const windowLabel = hours === 24 ? "24 hours" : hours === 168 ? "7 days" : hours === 720 ? "30 days" : "1 year";
  const auditLabel = (action: string) => action.split(".").map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(" ");

  return <section className="view-stack members-page">
    {error && <div className="signal-error" role="alert">{error}</div>}
    <div className="view-title">
      <h1>Members</h1>
      {principal.kind === "operator" && !showMemberForm && <button className="quiet-button" onClick={() => setShowMemberForm(true)}>Add member</button>}
    </div>
    {showMemberForm && principal.kind === "operator" && <div className="member-admin">
      <form className="access-form" onSubmit={issueMemberLink}>
        <label><span>Email</span><input type="email" value={memberEmail} onChange={(event) => setMemberEmail(event.target.value)} required /></label>
        <label><span>Name</span><input value={memberName} onChange={(event) => setMemberName(event.target.value)} maxLength={48} /></label>
        <button className="gold-button" disabled={busy === "onboard"}>{busy === "onboard" ? "Creating…" : "Create invite link"}</button>
        <button type="button" className="quiet-button" onClick={() => setShowMemberForm(false)}>Cancel</button>
      </form>
    </div>}
    {memberLink && <div className="setup-secret member-link-result" role="status"><span>{memberLink.label}</span><code>{memberLink.link}</code><CopyButton text={memberLink.link} label="Copy link" /><small>Expires in 30 minutes. Send privately; it works once.</small></div>}
    <div className="console-toolbar">
      <div><strong>{principals.length}</strong><span>Accounts (all)</span></div>
      <div><strong>{formatTokens(total)}</strong><span>All accounts · billable tokens in window</span></div>
      <label><span>Window</span><select value={hours} onChange={(event) => { setHours(Number(event.target.value)); updateURL({period: event.target.value}); }}><option value={24}>24 hours</option><option value={168}>7 days</option><option value={720}>30 days</option><option value={8760}>1 year</option></select></label>
      <div className={classNames("analytics-health", health?.health.state.toLowerCase())}><strong>{health?.health.state || "…"}</strong><span>Outbox {health?.health.outbox_depth ?? "–"}</span></div>
    </div>
    {health?.active_gap && <div className="accounting-gap" role="alert"><strong>Accounting gap open since {new Date(health.active_gap.started_at).toLocaleString()}</strong><span>Traffic is still being served. Totals spanning this interval are incomplete.</span></div>}
    {health?.health.state === "FAULTED" && <div className="accounting-gap" role="alert"><strong>Analytics reconciliation failed</strong><span>{health.health.fault || health.health.last_reconciliation?.detail}</span></div>}
    <label className="member-search"><span>Search members</span><input value={memberQuery} onChange={(event) => setMemberQuery(event.target.value)} placeholder="Name, email, role, or status" /></label>
    <label className="member-filter"><span>Show accounts</span><select value={memberFilter} onChange={(event) => { setMemberFilter(event.target.value as typeof memberFilter); setSelected(null); updateURL({ member: null }, "replace"); }}><option value="all">All</option><option value="members">Members &amp; operator</option><option value="guests">Guests</option><option value="legacy">Unclaimed legacy</option></select></label>
    <div className="console-layout">
      <div className="principal-roster" role="list" aria-label="Accounts ranked by billable tokens in selected window">
        {filteredPrincipals.length === 0 && <div className="empty-state">{principals.length === 0 ? "No accounts yet." : "No accounts match this filter or search."}</div>}
        {filteredPrincipals.map((item, index) => {
          const primary = accountDisplayName(item);
          return <button className={classNames("principal-row", selected?.id === item.id && "selected", item.status !== "active" && "inactive")} key={item.id} onClick={() => { updateURL({ member: item.id }, "push"); setSelected(item); }} aria-label={`Open ${primary}`}>
            <span className="rank">{String(index + 1).padStart(2, "0")}</span>
            <span className="passport-avatar small">{item.avatar_url ? <img src={item.avatar_url} alt="" /> : primary.slice(0, 2).toUpperCase()}</span>
            <span className="principal-copy"><strong>{primary}</strong><small>{memberRole(item)}</small></span>
            <span className="principal-usage"><strong>{formatTokens(item.billable_tokens)}</strong><small>{preciseMoney.format(item.api_equivalent_cost_usd)}</small></span>
            <span className={classNames("pass-status", item.status !== "active" && "inactive")}>{item.status !== "active" ? item.status : ""}</span>
          </button>;
        })}
      </div>
      <aside className="principal-detail" ref={detailRef} tabIndex={-1}>
        {!selected ? <div className="empty-state">Select a person or pass to view usage.</div> : <>
          <div className="detail-heading">
            <div><span>{memberRole(selected)} · All providers · {windowLabel}</span><h3>{accountDisplayName(selected)}</h3><p>{selected.status !== "active" ? selected.status : memberOrigin(selected)}</p></div>
            {principal.kind === "operator" && selected.kind !== "operator" && <div className="detail-actions">
              {selected.kind === "member" && <button className="quiet-button" disabled={busy === `recover:${selected.id}`} onClick={() => issueRecovery(selected)}>{busy === `recover:${selected.id}` ? "Creating…" : "Recovery link"}</button>}
              <button className={selected.status === "active" ? "danger-action" : "quiet-button"} disabled={busy === `status:${selected.id}`} onClick={() => changeStatus(selected)}>{busy === `status:${selected.id}` ? "Updating…" : selected.status === "active" ? "Suspend" : "Restore"}</button>
            </div>}
          </div>
          <section className="my-activity" aria-label={`Usage · ${windowLabel}`}>
            <div className="activity-totals"><b>{formatTokens(selected.billable_tokens)}</b> billable tokens <span>{preciseMoney.format(selected.api_equivalent_cost_usd)} est. API value</span></div>
            <p>{selected.request_count.toLocaleString()} requests in {windowLabel}</p>
            {usageLoading ? <p>Loading usage…</p> : usage.length ? <ActivityChart usage={usage} hours={hours}/> : <p>{error ? "Usage unavailable" : "No usage in this period."}</p>}
          </section>
          <div className="detail-facts"><span>Account type <b>{memberRole(selected)}</b></span><span>Origin <b>{memberOrigin(selected)}</b></span><span>Status <b>{selected.status}</b></span><span>Created <b>{new Date(selected.created_at).toLocaleDateString()}</b></span><span>Username <b>{selected.username || "Not set"}</b></span><span>Display name <b>{selected.display_name || "Not set"}</b></span><span>Email <b>{selected.email || "Not set"}</b></span><span>Private note <b>{selected.note || "Not set"}</b></span><span>Last seen <b>{selected.last_seen_at ? new Date(selected.last_seen_at).toLocaleDateString() : "Never"}</b></span>{selected.expires_at && <span>Expires <b>{new Date(selected.expires_at).toLocaleDateString()}</b></span>}</div>
        </>}
      </aside>
    </div>
    <details className="audit-disclosure">
      <summary>Audit log <span>{audit.length}</span></summary>
      <div className="audit-list" role="log" aria-label="Recent account actions">{audit.length === 0 ? <div className="empty-state">No actions recorded.</div> : audit.slice(0, 50).map((entry) => <div key={entry.id}><time>{new Date(entry.at).toLocaleString()}</time><strong>{auditLabel(entry.action)}</strong><small>{entry.detail || "No additional detail."}</small><details><summary>Technical details</summary><code>Actor {entry.actor_id} · Subject {entry.subject_id}</code></details></div>)}</div>
    </details>
  </section>;
}

export function OperatorAPIKeys() {
  const [tokens, setTokens] = useState<OperatorAPIToken[]>([]);
  const [label, setLabel] = useState("");
  const [scope, setScope] = useState<"read" | "write">("read");
  const [expiresAt, setExpiresAt] = useState("");
  const [secret, setSecret] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);

  const refresh = useCallback(async () => {
    try {
      setTokens(await loadOperatorAPITokens());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load operator API keys");
    }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  const runExclusive = async (operation: () => Promise<void>) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      await operation();
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };
  const create = (event: FormEvent) => {
    event.preventDefault();
    if (secret) return;
    void runExclusive(async () => {
      try {
        const result = await createOperatorAPIToken(label, scope, expiresAt ? new Date(`${expiresAt}T23:59:59Z`).toISOString() : undefined);
        setSecret(result.secret);
        setLabel("");
        setExpiresAt("");
        setError("");
        await refresh();
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "Unable to create operator API key");
      }
    });
  };
  const copySecret = async () => {
    try {
      await navigator.clipboard.writeText(secret);
      setError("");
    } catch {
      setError("Could not copy the key. Select and copy it manually before dismissing it.");
    }
  };
  const replace = (token: OperatorAPIToken) => {
    if (secret || !window.confirm(`Replace ${token.label}? The current key will stop working immediately.`)) return;
    void runExclusive(async () => {
      try {
        const result = await replaceOperatorAPIToken(token.id);
        setSecret(result.secret);
        setError("");
        await refresh();
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "Unable to replace key");
      }
    });
  };
  const revoke = (token: OperatorAPIToken) => {
    if (!window.confirm(`Revoke ${token.label}? This cannot be undone.`)) return;
    void runExclusive(async () => {
      try {
        await revokeOperatorAPIToken(token.id);
        setError("");
        await refresh();
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "Unable to revoke key");
      }
    });
  };

  return <div className="signal-view keys-page">
    <div className="view-title"><h1>Admin API keys</h1><p>Use these keys for pool administration. They cannot run models or reveal account credentials.</p></div>
    {error && <p role="alert" className="signal-error">{error}</p>}
    {secret && <section className="key-section">
      <h2>Copy this key now</h2><p>This secret is stored only as a digest and cannot be shown again.</p>
      <div className="command-well"><code>{secret}</code><button disabled={busy} onClick={() => void copySecret()}>Copy</button></div>
      <button disabled={busy} onClick={() => setSecret("")}>I saved it</button>
    </section>}
    <section className="key-section"><h2>Create API key</h2><form onSubmit={create} className="access-form">
      <label><span>Label</span><input disabled={busy || !!secret} value={label} onChange={(event) => setLabel(event.target.value)} maxLength={80} required placeholder="Pool diagnostics" /></label>
      <label><span>Access</span><select disabled={busy || !!secret} value={scope} onChange={(event) => setScope(event.target.value as "read" | "write")}><option value="read">Read-only · defaults to 90 days</option><option value="write">Read + write · defaults to 30 days</option></select></label>
      <label><span>Custom expiry (optional)</span><input disabled={busy || !!secret} type="date" value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} /></label>
      <button disabled={busy || !!secret} type="submit">{busy ? "Working…" : "Issue key"}</button><small>Creating or replacing a key requires a password or passkey sign-in from the last 15 minutes. Sign out and back in if prompted.</small>
    </form></section>
    <section className="key-section"><h2>Issued keys</h2><div className="client-list">
      {tokens.map((token) => <div className="client-row" key={token.id}>
        <span><b>{token.label}</b><small>{token.scope === "write" ? "READ + WRITE" : "READ-ONLY"} · created {new Date(token.created_at).toLocaleDateString()} · expires {new Date(token.expires_at).toLocaleDateString()}{token.last_used_at ? ` · used ${new Date(token.last_used_at).toLocaleString()}` : " · never used"}</small></span>
        <strong>{token.status}</strong>{token.status === "active" && <><button disabled={busy || !!secret} onClick={() => replace(token)}>Replace</button><button disabled={busy} onClick={() => revoke(token)}>Revoke</button></>}
      </div>)}
      {!tokens.length && <p>No operator API keys issued.</p>}
    </div></section>
    <section className="key-section"><h2>API discovery</h2><p>Give an agent only the pool base URL and this path:</p><div className="command-well"><code>/api/operator/v1</code></div><p>The authenticated discovery response links the deployed OpenAPI specification, effective permissions, dashboard data, accounting records, model manifest, and credential-free Pi export.</p></section>
  </div>;
}

const navIcons = {
  pulse: LayoutDashboard, accounts: Server, insights: ChartNoAxesCombined, "quota-waste": Database,
  console: Users, passes: Ticket, "operator-api": KeyRound, setup: Plug, models: Boxes, mine: Activity,
};

function Navigation({ view, principal, onChange, onSignOut, stats, loading, onRefresh }: {
  view: View;
  principal: PassportPrincipal;
  onChange: (view: View) => void;
  onSignOut: () => void | Promise<void>;
  stats: PoolStats | null;
  loading: boolean;
  onRefresh?: () => void;
}) {
  const groups = navigationGroups(principal.kind);
  const name = principal.display_name || principal.username || principal.email || "Pool member";
  return (
    <nav className="signal-nav" aria-label="Codex Pool">
      <div className="command-bar">
        <div className="command-brand"><div className="threshold-crest" aria-hidden="true"/><span>Codex Pool</span></div>
        <label className="workspace-menu">
          <select aria-label="Workspace" value={view} onChange={event => onChange(event.target.value as View)}>
            {groups.map(group => <optgroup label={group.label} key={group.label}>{group.items.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</optgroup>)}
          </select><ChevronDown size={14}/>
        </label>
        <div className="rail-readouts">
          {onRefresh && <button onClick={onRefresh} disabled={loading} aria-label="Refresh" title="Refresh">
            <RefreshCw size={14}/><span>{loading ? "Refreshing…" : stats ? `Updated ${new Date(stats.generated_at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}` : "Refresh"}</span>
          </button>}
        </div>
        {view !== "setup" && view !== "mine" && <button className="setup-shortcut" onClick={() => onChange("setup")}><Terminal size={15}/>Setup</button>}
        <div className="nav-account">
          <div aria-hidden="true">{principal.avatar_url ? <img src={principal.avatar_url} alt=""/> : name[0].toUpperCase()}</div>
          <span>{name}<small>{principal.kind}</small></span>
          <button aria-label="Sign out" title="Sign out" onClick={onSignOut}><LogOut size={16}/></button>
        </div>
      </div>
      <div className="nav-groups">
        {groups.map(group => <section className="nav-group" key={group.label} aria-label={group.label}>
          {group.items.map(([id, label]) => {
            const Icon = navIcons[id];
            return <button key={id} className="nav-item" onClick={() => onChange(id)} aria-label={label} aria-current={view === id ? "page" : undefined}>
              <Icon size={18} aria-hidden="true"/><span>{label}</span>
            </button>;
          })}
        </section>)}
      </div>
    </nav>
  );
}

function Instrument({ label, value, note, accent, danger }: { label: string; value: string; note?: string; accent?: boolean; danger?: boolean }) {
  return <div className={classNames("instrument", accent && "accent", danger && "danger")}><span>{label}</span><strong>{value}</strong>{note && <small>{note}</small>}</div>;
}

function SignalPanel({ title, className, children }: { title: string; className?: string; children: ReactNode }) {
  return (
    <section className={classNames("signal-panel", className)}>
      <header><h2>{title}</h2></header>
      <div className="panel-body">{children}</div>
    </section>
  );
}

type AccountAction = "enable" | "disable" | "resurrect" | "refresh";
type ArmedAccountAction = { accountID: string; kind: AccountAction } | null;

export function isArmedAccountAction(action: ArmedAccountAction, accountID: string, kind: AccountAction) {
  return action?.accountID === accountID && action.kind === kind;
}

function providerScope() {
  const hours = Number(queryValue("period"));
  return {
    provider: queryValue("provider") ?? "",
    panel: queryValue("panel") ?? (hours && !queryValue("account") ? "people" : null),
    hours: hours === 24 || hours === 720 ? hours : 168,
  };
}

function Providers({ stats, adminAccounts, loading, onAccountsChanged, navigate }: {
  navigate: (view: View, params?: Record<string, string | null>) => void;
  stats: PoolStats | null;
  adminAccounts: AdminAccount[] | null;
  loading: boolean;
  onAccountsChanged: () => Promise<void>;
}) {
  const [selected, setSelected] = useState<string | null>(() => queryValue("account"));
  const [query, setQuery] = useState("");
  const [attentionOnly, setAttentionOnly] = useState(() => queryValue("accounts") === "attention");
  const [mobileInspector, setMobileInspector] = useState(() => window.matchMedia("(max-width: 760px)").matches);
  const [contributing, setContributing] = useState(() => queryValue("add") === "1");
  const [scope, setScope] = useState(providerScope);
  const {provider: providerFilter, panel, hours} = scope;
  const closeAdd = () => { setContributing(false); updateURL({add:null}); };
  const [action, setAction] = useState<ArmedAccountAction>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const inspectorRef = useRef<HTMLElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const accountTriggerRef = useRef<HTMLButtonElement | null>(null);

  const closeInspector = useCallback(() => {
    updateURL({ account: null }, "replace");
    setSelected(null);
    window.requestAnimationFrame(() => accountTriggerRef.current?.focus());
  }, []);

  useEffect(() => { setAction(null); setMessage(null); }, [selected]);
  useEffect(() => updateURL({ account: selected }, "replace"), [selected]);
  useEffect(() => updateURL({ accounts: attentionOnly ? "attention" : null }, "replace"), [attentionOnly]);
  useEffect(() => {
    const restoreAccountState = () => {
      setSelected(queryValue("account"));
      setScope(providerScope());
      setContributing(queryValue("add")==="1");
      setAttentionOnly(queryValue("accounts") === "attention");
    };
    window.addEventListener("popstate", restoreAccountState);
    return () => window.removeEventListener("popstate", restoreAccountState);
  }, []);
  useEffect(() => {
    const media = window.matchMedia("(max-width: 760px)");
    const update = () => setMobileInspector(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    if (!selected || !mobileInspector) return;

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    window.requestAnimationFrame(() => closeRef.current?.focus());

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeInspector();
        return;
      }
      if (event.key !== "Tab" || !inspectorRef.current) return;

      const focusable = [...inspectorRef.current.querySelectorAll<HTMLElement>('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')];
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [closeInspector, mobileInspector, selected]);

  if (!stats) return <SignalSkeleton />;

  const byPublicID = new Map(adminAccounts?.map(a => [a.public_id, a]));
  const nameOf = (a:AccountStats) => byPublicID.get(a.id)?.id ?? a.alias ?? a.id;
  const codexLogin = (a: AccountStats) => a.type === "codex" ? byPublicID.get(a.id) : undefined;
  const {groups} = groupTraffic(stats);
  const active = groups.find(g => g.type === providerFilter);
  const usage = active && (panel === "people" || panel === "models");
  const quota = active && panel === "quota";
  const changeScope = (changes: Partial<typeof scope>, mode: "push" | "replace" = "push") => {
    const next = {...scope, ...changes};
    if (!next.provider) next.panel = null;
    const ranking = next.panel === "people" || next.panel === "models";
    updateURL({
      provider: next.provider, panel: next.panel, account: null,
      period: ranking && next.hours !== 168 ? String(next.hours) : null,
    }, mode);
    setScope(next);
    setSelected(null);
    if (next.provider !== providerFilter) setQuery("");
  };
  const openAccount = (id: string, trigger: HTMLButtonElement) => {
    accountTriggerRef.current = trigger;
    updateURL({account: id}, "push");
    setSelected(id);
  };
  const normalizedQuery = query.trim().toLowerCase();
  const matching = stats.accounts.filter(a => {
    if (providerFilter && a.type !== providerFilter) return false;
    if (!normalizedQuery) return true;
    const login = codexLogin(a);
    return [
      providerDisplay(a.type).label, a.type, a.plan_type, a.id, nameOf(a), stateName[a.status],
      login?.email, login?.account_id, a.astra_flag ? "flagged astra gpt-6.3-astra sol gpt-6.2-sol" : "",
    ].some(value => value?.toLowerCase().includes(normalizedQuery));
  });
  const attentionCount = matching.filter(needsAttention).length;
  const filteredAccounts = attentionOnly ? matching.filter(needsAttention) : matching;
  const selectedAccount = stats.accounts.find(a=>a.id === selected || nameOf(a) === selected) ?? null;
  const selectedAdmin = selectedAccount ? byPublicID.get(selectedAccount.id) : null;
  const login = selectedAccount?.type === "codex" ? selectedAdmin : null;
  const toggleAction: AccountAction | null = selectedAdmin ? selectedAdmin.disabled ? "enable" : "disable" : null;
  const feedback = message && <div className={classNames("account-message", message.tone)} role="status" aria-live="polite">{message.text}</div>;

  const perform = async (nextAction: AccountAction) => {
    if (!selectedAdmin) return;
    if (!isArmedAccountAction(action, selectedAdmin.id, nextAction)) {
      setMessage(null);
      setAction({ accountID: selectedAdmin.id, kind: nextAction });
      return;
    }
    setBusy(true);
    try {
      await mutateAccount(selectedAdmin.id, nextAction);
      const result = {disable: "disabled", enable: "enabled", resurrect: "restored", refresh: "credentials refreshed"};
      setMessage({ tone: "success", text: `${selectedAdmin.id} ${result[nextAction]}` });
      setAction(null);
      await onAccountsChanged();
    } catch (cause) {
      setMessage({ tone: "error", text: cause instanceof Error ? cause.message : "Action failed" });
    } finally {
      setBusy(false);
    }
  };

  const reloadPool = async () => {
    setBusy(true);
    setMessage(null);
    try {
      await reloadAccounts();
      await onAccountsChanged();
      setMessage({ tone: "success", text: "Pool accounts reloaded" });
    } catch (cause) {
      setMessage({ tone: "error", text: cause instanceof Error ? cause.message : "Unable to reload pool accounts" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="signal-view accounts-view">
      <div className="view-title account-title">
        <h1>Providers</h1>
        <div className="account-title-actions">
          <button className="contribute-button" onClick={() => { updateURL({add:"1"},"push"); setContributing(true); }}>+ Add account</button>
          <button className="operator-badge" disabled={busy} onClick={reloadPool}>{busy ? "Reloading…" : "Reload pool"}</button>
        </div>
      </div>
      {!selectedAccount && feedback}
      <div className="provider-tools">
        <label className="provider-choice">
          {active && <ProviderIcon type={active.type}/>}
          <select className="work-select" aria-label="Provider" value={providerFilter} onChange={e => changeScope({provider: e.target.value})}>
            <option value="">All providers</option>
            {providerFilter && !active && <option value={providerFilter}>{providerDisplay(providerFilter).label}</option>}
            {groups.map(g => <option key={g.type} value={g.type}>{providerDisplay(g.type).label}</option>)}
          </select>
        </label>
        {active && <>
          <span>{active.ready} of {active.seats.length} ready{active.inflight != null && ` · ${active.inflight} in flight`}</span>
          <div className="rank-toggle" role="group" aria-label="Provider details">
            <button aria-pressed={!usage && !quota} onClick={() => changeScope({panel: null})}>Accounts</button>
            <button aria-pressed={quota} onClick={() => changeScope({panel: "quota"})}>Quota</button>
            <button aria-pressed={usage} onClick={() => changeScope({panel: "people"})}>Usage</button>
          </div>
        </>}
      </div>
      {active && usage && <div className="provider-usage desk-top">
        <Traffic hours={active.hourly} stats={stats} navigate={navigate} provider={active}/>
        <ProviderUsage key={active.type} provider={active.type} snapshot={stats} hours={hours}
          setHours={hours => changeScope({hours}, "replace")} showModels={panel === "models"}
          onToggle={models => changeScope({panel: models ? "models" : "people"}, "replace")}
          onMember={member => navigate("console", {member, period: String(hours)})}/>
      </div>}
      {!usage && !quota && <section className="account-filters" aria-label="Filter accounts">
        <label><span>Search accounts</span><Search size={16} aria-hidden="true" /><input value={query} onChange={(event) => setQuery(event.target.value)} autoComplete="off" spellCheck={false} placeholder="Name, email, plan or workspace ID" /></label>

        <div>
          <button className={!attentionOnly ? "active" : ""} aria-pressed={!attentionOnly} onClick={() => { updateURL({ accounts: null }, "push"); setAttentionOnly(false); }}>All <b>{matching.length}</b></button>
          <button className={attentionOnly ? "active" : ""} aria-pressed={attentionOnly} onClick={() => { updateURL({ accounts: "attention" }, "push"); setAttentionOnly(true); }}>Needs attention <b>{attentionCount}</b></button>
        </div>
      </section>}
      <div className={classNames("accounts-layout", selected && "inspecting")}>
        {active && quota && <AccountTimeline group={active} nameOf={nameOf} onOpen={openAccount}/>}
        {!quota && !usage && (
        <div className="account-table" role="list" aria-label="Provider accounts" aria-hidden={mobileInspector && Boolean(selected) ? true : undefined}>
          <div className="account-row account-head" aria-hidden="true">
            <span>Account / plan</span><span>Routing</span><span>Quota used · resets in</span><span>In flight</span><span>Cache hit</span>
          </div>
          {filteredAccounts.length === 0 && <div className="empty-state">{stats.accounts.length === 0 ? "No provider accounts are connected." : "No accounts match this filter."}</div>}
          {filteredAccounts.map((account) => {
            const rowID = account.id;
            const email = codexLogin(account)?.email;
            const domainStart = email ? email.lastIndexOf("@") + 1 : 0;
            const provider = providerDisplay(account.type);
            return (
              <button
                className={classNames("account-row", selectedAccount?.id === rowID && "selected")}
                key={account.id}
                onClick={event => openAccount(rowID, event.currentTarget)}
                style={{ "--provider": provider.color } as CSSProperties}
                aria-label={`Open ${provider.label} ${nameOf(account)} details: ${email ? `${email}, ` : ""}${accountNote(account)}${account.astra_flag ? ", flagged for GPT-6.3 Astra and GPT-6.2 Sol" : ""}`}
              >
                <span className="account-identity">
                  <ProviderIcon type={account.type} />
                  <b>{email ? <>{email.slice(0, domainStart)}<wbr />{email.slice(domainStart)}</> : nameOf(account)}</b>
                  <small>{provider.label} · {account.plan_type || "No plan"}{email && ` · ${nameOf(account)}`}</small>
                </span>
                <span className="route-note">
                  <b className={`health ${account.status}`}>{account.credit_backed && account.status === "healthy" ? "Credit-backed" : stateName[account.status]}</b>
                  {account.astra_flag && <strong className="astra-flag">Flagged · Astra &amp; Sol</strong>}
                  {needsRoutingAttention(account) && <small>{accountNote(account)}</small>}
                  {account.credits_available && <small>{usageCredits(account)} credits</small>}
                </span>
                <span className="account-windows" data-label="Quota used · resets in"><AccountWindows account={account} compact /></span>
                <span data-label="In flight">{account.inflight ?? "—"}</span>
                <span data-label="Cache hit">{account.total_input_tokens || account.total_cached_tokens ? `${account.cache_hit_rate_pct.toFixed(0)}%` : "—"}</span>
              </button>
            );
          })}
        </div>)}
        {selected && mobileInspector && <button className="inspector-backdrop" aria-label="Close account details" onClick={closeInspector} />}
        {selected && (
          <aside
            ref={inspectorRef}
            className="account-inspector"
            role={mobileInspector ? "dialog" : "complementary"}
            aria-modal={mobileInspector ? true : undefined}
            aria-label={selectedAccount ? `Account details for ${nameOf(selectedAccount)}` : "Account details"}
          >
            <button ref={closeRef} className="inspector-close" onClick={closeInspector} aria-label="Close account details">Close</button>
            {selectedAccount ? (
              <>
                <span className="inspector-code">Account details · {stateName[selectedAccount.status]}</span>
                <h2 id="account-inspector-title">{nameOf(selectedAccount)}</h2>
                {login?.email && <div className="login-email">{login.email}</div>}
                <p className="account-note">{accountNote(selectedAccount)}</p>
                {selectedAccount.astra_flag && <div className="astra-warning">
                  <strong>GPT-6.3 Astra and GPT-6.2 Sol blocked</strong>
                  <p>This account rejected Astra audio. The pool skips it for both models until it passes the audio check. Luna is unaffected.</p>
                  <small>Flagged {new Date(selectedAccount.astra_flag.since).toLocaleString()}<br />
                    {Date.parse(selectedAccount.astra_flag.next_check) <= Date.parse(stats.generated_at) ? "Audio check due when eligible" : `Next audio check ${new Date(selectedAccount.astra_flag.next_check).toLocaleTimeString([], {hour: "numeric", minute: "2-digit"})}`}
                  </small>
                </div>}
                <div className="inspector-provider"><ProviderIcon type={selectedAccount.type} />{providerDisplay(selectedAccount.type).label} · {selectedAccount.plan_type}</div>
                <div className="account-admission">{selectedAccount.account_added_at && <>Added {formatAdmission(selectedAccount.account_added_at)} · </>}Spend {money.format(selectedAccount.subscription_spend)}</div>
                {selectedAdmin ? (
                  <>
                    {login?.account_id && (
                      <div className="login-workspace">
                        <span>Workspace ID</span>
                        <CopyButton text={login.account_id} label="Copy ID" />
                        <code>{login.account_id}</code>
                      </div>
                    )}
                    {selectedAdmin.needs_verification && selectedAdmin.verification_url && (
                      <a className="verification-link" href={selectedAdmin.verification_url} target="_blank" rel="noreferrer">Verify Google account</a>
                    )}
                    <div className="operator-actions">
                      {toggleAction && <button disabled={busy} className={isArmedAccountAction(action, selectedAdmin.id, toggleAction) ? "confirm" : ""} onClick={() => perform(toggleAction)}>{isArmedAccountAction(action, selectedAdmin.id, toggleAction) ? `Confirm ${selectedAdmin.disabled ? "enable" : "disable"}` : selectedAdmin.disabled ? "Enable account" : "Disable account"}</button>}
                      {selectedAdmin.dead && <button disabled={busy} className={isArmedAccountAction(action, selectedAdmin.id, "resurrect") ? "confirm" : ""} onClick={() => perform("resurrect")}>{isArmedAccountAction(action, selectedAdmin.id, "resurrect") ? "Confirm restore" : "Restore offline account"}</button>}
                      <button disabled={busy || !!selectedAccount.frozen_until} className={isArmedAccountAction(action, selectedAdmin.id, "refresh") ? "confirm" : ""} onClick={() => perform("refresh")}>{isArmedAccountAction(action, selectedAdmin.id, "refresh") ? "Confirm refresh" : "Refresh credentials"}</button>
                    </div>
                  </>
                ) : (
                  <div className="operator-actions">
                    {loading ? <span role="status">Loading controls…</span> :
                      <button onClick={() => void onAccountsChanged()}>Retry loading account controls</button>}
                  </div>
                )}
                {feedback}
                <div className="inspector-windows" aria-label="Account usage reset windows">
                  <AccountWindows account={selectedAccount} />
                </div>
                {selectedAccount.secondary_window_available && <AccountPace account={selectedAccount} />}
                {selectedAccount.type === "codex" && (
                  <section className="inspector-reset-credits" aria-label="Extra usage credits">
                    <header><span>Extra usage credits</span><strong>{usageCredits(selectedAccount)}</strong></header>
                    <div>{selectedAccount.credit_backed ? "Routing continues past the plan cutoff. Codex uses included usage first."
                      : selectedAccount.credits_available ? "Available after included usage runs out."
                      : "No confirmed credits for routing."}</div>
                    {selectedAccount.credits_as_of && <small>Balance as of {new Date(selectedAccount.credits_as_of).toLocaleString()}</small>}
                  </section>
                )}
                {selectedAccount.type === "codex" && (
                  <section className="inspector-reset-credits" aria-label="Banked usage resets">
                    <header><span>Banked usage resets</span><strong>{selectedAccount.reset_credits_known ? selectedAccount.reset_credits_available ?? 0 : "—"}</strong></header>
                    <div>{selectedAccount.reset_credits_known ? <ResetCreditExpirations account={selectedAccount} /> : <span>Reset credit data is not reported.</span>}</div>
                    {selectedAccount.reset_credits_known && <small>Expiration times use your local timezone.</small>}
                  </section>
                )}
                <div className="inspector-metrics">
                  <Instrument label="In flight" value={String(selectedAccount.inflight ?? "—")} accent />
                  <Instrument label="Cache hit rate" value={selectedAccount.total_input_tokens || selectedAccount.total_cached_tokens ? `${selectedAccount.cache_hit_rate_pct.toFixed(1)}%` : "—"} />
                  <Instrument label="API-equivalent value" value={money.format(selectedAccount.api_cost_estimate)} />
                  <Instrument label="Return on cost" value={selectedAccount.subscription_spend ? `${selectedAccount.roi.toFixed(2)}×` : "—"} />
                </div>
                <div className="inspector-metrics operator-metrics">
                  <Instrument label="Score" value={selectedAccount.score.toFixed(2)} accent />
                  <Instrument label="Penalty" value={selectedAccount.penalty.toFixed(1)} danger={selectedAccount.penalty > 2} />
                  <Instrument label="Recorded output tokens" value={formatTokens(selectedAccount.total_output_tokens)} />
                  <Instrument label="Primary" value={selectedAccount.is_primary ? "Yes" : "No"} />
                </div>
                <details><summary>How routing is calculated</summary><pre className="score-trace">{selectedAccount.score_tooltip || selectedAdmin?.score_tooltip}</pre></details>
              </>
            ) : <p role="status">This account is no longer in the pool.</p>}
          </aside>
        )}
      </div>
      {contributing && <AccountContribution initialProvider={providerFilter} onClose={closeAdd} onAdded={async () => { await onAccountsChanged(); closeAdd(); }} />}
    </div>
  );
}

function Models({ models, onUse }: { models: ModelDescriptor[]; onUse: (id: string) => void }) {
  const [query, setQuery] = useState("");
  const [provider, setProvider] = useState<Provider | "all">("all");
  const [availableOnly, setAvailableOnly] = useState(false);
  const providers = [...new Set(models.map((model) => model.provider))].sort();
  const normalizedQuery = query.trim().toLowerCase();
  const filtered = models.filter((model) => {
    if (provider !== "all" && model.provider !== provider) return false;
    if (availableOnly && !model.available_now) return false;
    if (!normalizedQuery) return true;
    return [model.id, model.name, model.upstream_id, ...(model.aliases ?? [])]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(normalizedQuery));
  });
  const available = models.filter((model) => model.available_now).length;
  return (
    <div className="signal-view models-view">
      <div className="view-title">
        <h1>Models</h1>
        <p>
          {available} of {models.length} models available. Choose one to get an API example.
        </p>
      </div>
      <div className="catalog-filters">
        <input
          aria-label="Search models"
          placeholder="Search by model or alias"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select
          className="work-select"
          aria-label="Model provider"
          value={provider}
          onChange={(e) => setProvider(e.target.value as Provider | "all")}
        >
          <option value="all">All providers</option>
          {providers.map((p) => (
            <option key={p} value={p}>
              {providerDisplay(p).label}
            </option>
          ))}
        </select>
        <label>
          <input type="checkbox" checked={availableOnly} onChange={(e) => setAvailableOnly(e.target.checked)} />{" "}
          Available now
        </label>
        <span>{filtered.length} matches</span>
      </div>
      <div className="route-list" aria-label="Model routes">
        {filtered.map((model) => {
          const reset = model.next_reset_at ? new Date(model.next_reset_at) : null;
          const context = model.max_context_window || model.contextWindow;
          const style = apiStyle(model);
          return (
            <div className="catalog-row" key={`${model.provider}:${model.id}`}>
              <div>
                <strong><ProviderIcon type={model.provider} />{model.id}</strong>
                <small>
                  {[
                    providerDisplay(model.provider).label,
                    style || model.protocol,
                    context && `${formatTokens(context)} context`,
                    model.max_output_tokens && `${formatTokens(model.max_output_tokens)} output`,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </small>
                {model.aliases?.length ? <small>Aliases: {model.aliases.join(", ")}</small> : null}
              </div>
              <span className={`health ${model.available_now ? "healthy" : ""}`}>
                {model.available_now
                  ? "Available"
                  : reset && reset.getUTCFullYear() > 2000
                    ? `Resets ${reset.toLocaleString()}`
                    : "Unavailable"}
                {model.stale ? " · stale" : ""}
                {model.supporting_accounts !== undefined && (
                  <small>
                    {model.available_accounts ?? 0} / {model.supporting_accounts} accounts
                  </small>
                )}
              </span>
              <div className="work-actions">
                <CopyButton text={model.id} label="Copy ID" />
                {style && <button onClick={() => onUse(model.id)}>Use model →</button>}
              </div>
            </div>
          );
        })}
        {filtered.length === 0 && <div className="model-empty">No models match these filters.</div>}
      </div>
    </div>
  );
}

function SignalSkeleton() {
  return <div className="signal-skeleton" aria-label="Loading signal data"><i /><i /><i /><i /></div>;
}
