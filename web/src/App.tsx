import { Activity, ArrowRight, ArrowUpRight, Boxes, ChartNoAxesCombined, ChevronRight, CircleAlert, Clock3, Database, KeyRound, Laptop, LayoutDashboard, LockKeyhole, LogOut, Plug, RefreshCw, Search, Server, Ticket, UserPlus, Users, Zap } from "lucide-react";
import { ProviderIcon } from "./ProviderIcon";
import { Traffic } from "./Traffic";
import { AccountContribution } from "./AccountContribution";
import { apiStyle, recipe, languages, type Language } from "./recipes";
import { navigationGroups, queryValue, updateURL, type View } from "./navigation";
import { setupCommands } from "./setupCommands";
import { tokenThroughput } from "./throughput";
import { useSignedCredential } from "./useSignedCredential";
import { useAppSession } from "./useAppSession";
import { isUnclaimedLegacy, memberName as accountDisplayName, memberOrigin, memberRole } from "./memberIdentity";
import { type CSSProperties, type FormEvent, type KeyboardEvent as ReactKeyboardEvent, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { browserSupportsWebAuthn, startAuthentication, startRegistration } from "@simplewebauthn/browser";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Grid,
  Legend,
  Line,
  LineChart,
  Tooltip,
  XAxis,
  YAxis,
  type ChartConfig,
  type DitherColor,
} from "./components/dither-kit";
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
  unlockOperator,
  loadAuthConfig,
  operatorBootstrap,
} from "./api";
import {
  accountFlow,
  capacityForecasts,
  dailyDemandSeries,
  demandSummary,
  modelMix,
  originConcentration,
  peakHeatmap,
  weeklyQuotaEstimate,
  type AccountFlow,
  type CapacityForecast,
} from "./insights";
import type {
  AccountStats,
  AdminAccount,
  FailureInsightsResponse,
  QuotaWindow,
  QuotaWasteResponse,
  GuestPass,
  PasskeyCredential,
  PassportPrincipal,
  ClientCredential,
  OperatorAPIToken,
  ConsolePrincipal,
  PassportAuditEntry,
  PassportUsagePoint,
  HourlyUsage,
	ModelDailyUsage,
	ModelDescriptor,
  ModelQuotaEfficiency,
  PoolStats,
  Provider,
  QuotaCapacityPoint,
  ResetObservation,
  SignalAnalytics,
} from "./types";

type InsightMode = "overview" | "capacity" | "flow" | "demand" | "failures" | "costs";
const INSIGHT_MODES: InsightMode[] = ["overview", "capacity", "flow", "demand", "failures", "costs"];

const PROVIDERS: Record<Provider, { label: string; color: string; dither: DitherColor; glyph: string }> = {
  codex: { label: "Codex", color: "#39e75f", dither: "green", glyph: "◎" },
  claude: { label: "Claude", color: "#a678ff", dither: "purple", glyph: "◉" },
  gemini: { label: "Gemini", color: "#27d8d1", dither: "cyan", glyph: "✦" },
	  antigravity: { label: "Antigravity", color: "#70d6ff", dither: "cyan", glyph: "✧" },
  kimi: { label: "Kimi", color: "#3f8cff", dither: "blue", glyph: "◈" },
  minimax: { label: "MiniMax", color: "#ffb23f", dither: "orange", glyph: "◇" },
  zai: { label: "Z.ai", color: "#ff5454", dither: "red", glyph: "◆" },
  xiaomi: { label: "Xiaomi", color: "#ff7b2d", dither: "orange", glyph: "◫" },
  grok: { label: "Grok", color: "#86efff", dither: "cyan", glyph: "⌁" },
  adverserial: { label: "Adverserial", color: "#ff5454", dither: "red", glyph: "◬" },
  opencode_go: { label: "OpenCode Go", color: "#ffd23f", dither: "gold", glyph: "⬢" },
  mistral: { label: "Mistral API", color: "#fa5b30", dither: "orange", glyph: "✥" },
  mistral_vibe: { label: "Mistral Vibe", color: "#fa5b30", dither: "orange", glyph: "✥" },
  subq: { label: "SubQ", color: "#80d6ac", dither: "green", glyph: "◇" },
};

const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const preciseMoney = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 2 });

export function poolSurplus(aggregate: Pick<PoolStats["aggregate"], "total_api_cost" | "total_subscription_cost">) {
  return aggregate.total_api_cost - aggregate.total_subscription_cost;
}

function formatTokens(value: number) {
  return compact.format(value || 0);
}

function formatReset(minutes: number) {
  if (!minutes) return "—";
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  return days ? `${days}d ${hours}h` : `${hours}h ${minutes % 60}m`;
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

function WeeklyPace({ account }: { account: AccountStats }) {
  if (!account.secondary_window_available) {
    return <span className="quota-limit unavailable">N/A</span>;
  }
  const windowMinutes = account.secondary_window_minutes > 0 ? account.secondary_window_minutes : 7 * 1440;
  const windowDays = windowMinutes / 1440;
  const budgetPerDay = 100 / windowDays;
  const estimate = weeklyQuotaEstimate(account);
  if (!estimate || account.secondary_window_used_pct <= 0) {
    return (
      <span className="quota-limit acquiring" aria-label={`Weekly budget ${budgetPerDay.toFixed(1)} percent per day; not enough history to forecast`}>
        <b>—</b><small>{budgetPerDay.toFixed(1)}% daily budget</small><em>Not enough history</em>
      </span>
    );
  }
  const exhaustsEarly = estimate.fullInMinutes < account.secondary_reset_minutes;
  const forecast = exhaustsEarly ? `FULL IN ${formatReset(Math.max(1, Math.floor(estimate.fullInMinutes)))}` : "LASTS TO RESET";
  return (
    <span className={classNames("quota-limit", exhaustsEarly ? "fast" : "safe")} aria-label={`Burning ${estimate.burnPerDay.toFixed(1)} percent per day against a ${budgetPerDay.toFixed(1)} percent daily budget. ${forecast.toLowerCase()}.`}>
      <b>{estimate.burnPerDay.toFixed(1)}% per day</b><small>{budgetPerDay.toFixed(1)}% daily budget</small><em>{forecast === "LASTS TO RESET" ? "Lasts to reset" : forecast.toLowerCase()}</em>
    </span>
  );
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
      <ResetWindow label={compact ? "Weekly" : "Weekly window"} available={account.secondary_window_available} used={account.secondary_window_used_pct} resetMinutes={account.secondary_reset_minutes} paceRatio={account.secondary_pace_ratio} showPace={!compact} compact={compact} />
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
  const { passport, setPassport, booting, view, setView, pendingJoin, setPendingJoin, recoveryToken, setRecoveryToken, joinError, setJoinError, goToView, refresh, signOut, operatorToken, adminAccounts, lock, unlocked, accountsChanged, stats, signal, failureInsights, failureInsightsError, quotaWaste, quotaWasteError, quotaWasteDays, setQuotaWasteDays, models, loading, error } = useAppSession();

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
          onRefresh={["pulse", "accounts", "models", "setup", "insights", "quota-waste"].includes(view) ? refresh : undefined}
          onLock={operatorToken ? lock : undefined}
        />
        <main className="signal-main" id="main-content">
          {error && <div className="signal-error" role="alert"> {error}</div>}
          {view === "pulse" && <Overview stats={stats} navigate={goToView} admins={adminAccounts} />}
          {view === "insights" && <Insights onMember={(id) => goToView("console", {member:id})} stats={stats} signal={signal} failures={failureInsights} failuresError={failureInsightsError} onAccounts={() => goToView("accounts", { accounts: null })} />}
          {view === "quota-waste" && <QuotaWasteInsights data={quotaWaste} error={quotaWasteError} days={quotaWasteDays} onDaysChange={setQuotaWasteDays} />}
          {view === "mine" && <PassportMine onSetup={()=>goToView("setup")} principal={passport} onPrincipal={setPassport} />}
          {view === "passes" && passport && passport.kind !== "guest" && <Passes />}
          {view === "console" && passport && passport.kind !== "guest" && <PassportConsole principal={passport} />}
          {view === "accounts" && (
            <Accounts
              stats={stats}
              adminAccounts={adminAccounts}
              operatorToken={operatorToken}
              onUnlocked={unlocked}
              onAccountsChanged={accountsChanged}
            />
          )}
		  {view === "models" && <Models models={models} onUse={id=>goToView("setup",{model:id})} />}
          {view === "operator-api" && passport.kind === "operator" && <OperatorAPIKeys />}
          {view === "setup" && <SetupPage models={models} />}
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
  const chartData = Array.from(usage.reduce((hours, row) => {
    const key = row.hour;
    const existing = hours.get(key) ?? { hour: key, tokens: 0 };
    existing.tokens += row.billable_tokens;
    hours.set(key, existing);
    return hours;
  }, new Map<string, { hour: string; tokens: number }>()).values()).sort((a, b) => a.hour.localeCompare(b.hour));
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
      <div><strong>{principal.display_name || principal.email || `Guest ${principal.id.slice(0, 8)}`}</strong><small>{principal.kind}</small></div>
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
          <span><strong>{client.label}</strong>{client.status !== "active" && <small>{client.status}</small>}</span>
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

    <div className="instrument-grid mine-instruments">
      <Instrument label="7-day billable" value={usageLoading ? "…" : formatTokens(total)} accent />
      <Instrument label="API-equivalent value" value={usageLoading ? "…" : Number.isFinite(cost) ? `$${cost.toFixed(2)}` : "—"} />
      <Instrument label="Active clients" value={clientsLoading ? "…" : String(clients.filter((client) => client.status === "active").length)} />
    </div>
    <SignalPanel title="Usage · last 7 days">
      {usageLoading ? <div className="empty-state">Loading usage…</div> : chartData.length ? <div className="chart-stage medium"><BarChart data={chartData} config={{ tokens: { label: "Tokens", color: "orange" } }} margins={{ left: 52, bottom: 34 }}><Grid horizontal /><Bar dataKey="tokens" variant="hatched" isClickable /><XAxis dataKey="hour" tickFormatter={(value) => String(value).slice(11, 16)} maxTicks={8} /><YAxis tickFormatter={(value) => compact.format(Number(value))} /><Tooltip /></BarChart></div> : <div className="empty-state">No usage in the last 7 days.</div>}
    </SignalPanel>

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

function ApiExample({ models, token }: { models: ModelDescriptor[]; token: string }) {
  const [id, setID] = useState(() => queryValue("model") || "");
  const [language, setLanguage] = useState<Language>("Python");
  const { apiKey, error, retry } = useSignedCredential(token);
  const choices = models.filter((m) => apiStyle(m)).sort((a, b) => Number(b.available_now) - Number(a.available_now));
  const selected = id ? choices.find((m) => m.id === id) : choices[0];
  const example = selected && recipe(selected, window.location.origin, language);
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
          <div className="connection-info">
            <div>
              <span>Base URL</span>
              <code>{example.url}</code>
              <CopyButton label="Copy URL" text={example.url} />
            </div>
            <div>
              <span>{example.style}</span>
              <code>POST {example.endpoint}</code>
              <CopyButton label="Copy ID" text={selected.id} />
            </div>
          </div>
          <h2>1. Set your API key</h2>
          <p>
            Copy the key into your app’s secret store as <code>POOL_API_KEY</code>, or paste the export into a private
            terminal. The sample file never contains your key.
          </p>
          {error ? (
            <button onClick={retry}>Retry API key</button>
          ) : apiKey ? (
            <div className="work-actions">
              <CopyButton text={apiKey} label="Copy API key" />
              <CopyButton text={`export POOL_API_KEY='${apiKey}'`} label="Copy shell export" />
              <CopyButton text={`$env:POOL_API_KEY='${apiKey}'`} label="Copy PowerShell export" />
            </div>
          ) : (
            <p role="status">Loading API key…</p>
          )}
          <h2>2. {language === "curl" ? "Send a request" : `Save ${example.file}`}</h2>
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

function SetupPage({ models }: { models: ModelDescriptor[] }) {
  const [clients, setClients] = useState<ClientCredential[]>([]);
  const [selected, setSelected] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [tool, setTool] = useState(queryValue("model") ? "api" : "codex");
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
      setClients((current) => [...current, result]);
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

  return (
    <section className="signal-view setup-page">
      {error && (
        <div className="signal-error" role="alert">
          {error}
        </div>
      )}
      <div className="view-title">
        <h1>Connect to the pool</h1>
        <p>Each client has its own key and usage history.</p>
      </div>
      <section className="setup-client-bar" aria-labelledby="setup-client-title">
        <div>
          <span id="setup-client-title">Client</span>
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
              disabled={client.status !== "active" || creating}
              aria-pressed={selected === client.id}
              onClick={() => reveal(client.id)}
            >
              <Laptop size={16} aria-hidden="true" />{client.label}
            </button>
          ))}
          {!showMint && clients.length > 0 && (
            <button className="client-pill add" onClick={() => setShowMint(true)}>
              Add client
            </button>
          )}
          {showMint && (
            <form className="setup-client-create" onSubmit={create}>
              <input
                aria-label="Client name"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Work laptop"
                maxLength={80}
                required
                autoFocus
              />
              <button className="gold-button" disabled={creating}>
                {creating ? "Creating…" : "Add client"}
              </button>
              <button type="button" className="quiet-button" onClick={() => setShowMint(false)}>
                Cancel
              </button>
            </form>
          )}
        </div>
      </section>
      {!loading && !error && !clients.some((client) => client.status === "active") && !showMint && (
        <div className="empty-state setup-empty">
          <p>No active clients. Create one to connect a tool.</p>
          <button className="gold-button" onClick={() => setShowMint(true)}>
            Create a client
          </button>
        </div>
      )}
      {loading || revealing ? (
        <div className="empty-state setup-loading" role="status">
          Loading setup…
        </div>
      ) : (
        error &&
        !setupToken && (
          <button className="quiet-button" onClick={() => (selected ? reveal(selected) : refresh())}>
            Retry setup
          </button>
        )
      )}
      {setupToken && (
        <>
          <div className="work-actions setup-mode">
            <button
              className={tool !== "api" ? "primary" : ""}
              aria-pressed={tool !== "api"}
              onClick={() => {
                setTool("codex");
                updateURL({ model: null });
              }}
            >
              Coding agents
            </button>
            <button
              className={tool === "api" ? "primary" : ""}
              aria-pressed={tool === "api"}
              onClick={() => setTool("api")}
            >
              API & SDKs
            </button>
          </div>
          {activeTool && (
            <div className="connection tool-detail">
              <div className="recipe-pickers">
                <label>
                  Coding agent
                  <select value={tool} onChange={(e) => setTool(e.target.value)}>
                    {Object.entries(cliTools).map(([key, t]) => (
                      <option key={key} value={key}>
                        {t.name}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="work-actions">
                  <button aria-pressed={!windows} onClick={() => setWindows(false)}>
                    macOS / Linux
                  </button>
                  <button aria-pressed={windows} onClick={() => setWindows(true)}>
                    Windows
                  </button>
                </div>
              </div>
              <h2>1. Install {activeTool.name}</h2>
              <p>Skip this if you already have it installed.</p>
              <CodeSample text={activeTool.install} />
              <h2>2. Connect {activeTool.name}</h2>
              <p>
                Run in {windows ? "PowerShell" : "your terminal"} to update your configuration. Keep this command private.
              </p>
              <CodeSample text={windows ? activeTool.powershell : activeTool.oneliner} />
              <h2>3. Check the connection</h2>
              <p>
                Restart {activeTool.name}
                {tool === "pi" || tool === "codex" ? ", open /model and select a pool model" : ""}. Send a short
                request, then check this client under Your usage.
              </p>
              <details className="manual-setup">
                <summary>Download configuration manually</summary>
                {activeTool.manual.map((item) => (
                  <div key={item.file}>
                    <p>{item.file}</p>
                    <CodeSample text={`curl -fsSL "${item.url}"`} />
                  </div>
                ))}
              </details>
            </div>
          )}
          {tool === "api" && <ApiExample models={models} token={setupToken} />}
        </>
      )}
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
  const [hours, setHours] = useState(168);
  const [memberQuery, setMemberQuery] = useState("");
  const [memberFilter, setMemberFilter] = useState<"all" | "members" | "guests" | "legacy">("all");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberName, setMemberName] = useState("");
  const [memberLink, setMemberLink] = useState<{ label: string; link: string } | null>(null);
  const [showMemberForm, setShowMemberForm] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const usageLoadVersion = useRef(0);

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
  const chartData = usage.map((row) => ({ hour: row.hour, tokens: row.billable_tokens, cost: row.api_equivalent_cost_usd }));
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
      <label><span>Window</span><select value={hours} onChange={(event) => setHours(Number(event.target.value))}><option value={24}>24 hours</option><option value={168}>7 days</option><option value={720}>30 days</option><option value={8760}>1 year</option></select></label>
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
      <aside className="principal-detail">
        {!selected ? <div className="empty-state">Select a person or pass to view usage.</div> : <>
          <div className="detail-heading">
            <div><span>{memberRole(selected)}</span><h3>{accountDisplayName(selected)}</h3><p>{selected.status !== "active" ? selected.status : memberOrigin(selected)}</p></div>
            {principal.kind === "operator" && selected.kind !== "operator" && <div className="detail-actions">
              {selected.kind === "member" && <button className="quiet-button" disabled={busy === `recover:${selected.id}`} onClick={() => issueRecovery(selected)}>{busy === `recover:${selected.id}` ? "Creating…" : "Recovery link"}</button>}
              <button className={selected.status === "active" ? "danger-action" : "quiet-button"} disabled={busy === `status:${selected.id}`} onClick={() => changeStatus(selected)}>{busy === `status:${selected.id}` ? "Updating…" : selected.status === "active" ? "Suspend" : "Restore"}</button>
            </div>}
          </div>
          <div className="detail-facts"><span>Account type <b>{memberRole(selected)}</b></span><span>Origin <b>{memberOrigin(selected)}</b></span><span>Status <b>{selected.status}</b></span><span>Created <b>{new Date(selected.created_at).toLocaleDateString()}</b></span><span>Username <b>{selected.username || "Not set"}</b></span><span>Display name <b>{selected.display_name || "Not set"}</b></span><span>Email <b>{selected.email || "Not set"}</b></span><span>Private note <b>{selected.note || "Not set"}</b></span><span>Last seen <b>{selected.last_seen_at ? new Date(selected.last_seen_at).toLocaleDateString() : "Never"}</b></span><span>Requests · {windowLabel} <b>{selected.request_count.toLocaleString()}</b></span><span>Billable tokens · {windowLabel} <b>{formatTokens(selected.billable_tokens)}</b></span><span>API-equivalent value · {windowLabel} <b>{preciseMoney.format(selected.api_equivalent_cost_usd)}</b></span>{selected.expires_at && <span>Expires <b>{new Date(selected.expires_at).toLocaleDateString()}</b></span>}</div>
          <SignalPanel title={`Usage · ${windowLabel}`}>{usageLoading ? <div className="empty-state">Loading usage…</div> : chartData.length ? <div className="chart-stage medium"><AreaChart animate={false} data={chartData} config={{ tokens: { label: "Tokens", color: "orange" } }} margins={{ left: 52, bottom: 34 }}><Grid horizontal /><Area dataKey="tokens" variant="hatched" isClickable /><XAxis dataKey="hour" tickFormatter={(value) => String(value).slice(5, 13)} maxTicks={7} /><YAxis tickFormatter={(value) => compact.format(Number(value))} /><Tooltip /></AreaChart></div> : <div className="empty-state">No usage in this period.</div>}</SignalPanel>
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

function Navigation({ view, principal, onChange, onSignOut, stats, loading, onRefresh, onLock }: {
  view: View;
  principal: PassportPrincipal;
  onChange: (view: View) => void;
  onSignOut: () => void | Promise<void>;
  stats: PoolStats | null;
  loading: boolean;
  onRefresh?: () => void;
  onLock?: () => void;
}) {
  const groups = navigationGroups(principal.kind);
  const name = principal.display_name || principal.username || principal.email || "Pool member";
  return (
    <nav className="signal-nav" aria-label="Codex Pool">
      <div className="command-brand">
        <svg width="29" height="29" viewBox="0 0 32 32" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round">
          {[0, 7, 14].map(y => <path key={y} transform={`translate(0 ${y})`} d="M3 10C12 10 11 4 17 4S22 10 29 8" />)}
        </svg>
        <span>Codex Pool</span>
      </div>
      <select className="mobile-nav" aria-label="Workspace" value={view} onChange={event => onChange(event.target.value as View)}>
        {groups.map(group => <optgroup label={group.label} key={group.label}>{group.items.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</optgroup>)}
      </select>
      <div className="nav-groups">
        {groups.map(group => (
          <section className="nav-group" key={group.label} aria-label={group.label}>
            <h2>{group.label}</h2>
            {group.items.map(([id, label]) => {
              const Icon = navIcons[id];
              return <button key={id} className="nav-item" onClick={() => onChange(id)} aria-current={view === id ? "page" : undefined}>
                <Icon size={17} aria-hidden="true" />{label}
              </button>;
            })}
          </section>
        ))}
      </div>
      <div className="rail-readouts">
        {onLock && <button onClick={onLock} aria-label="Lock operator" title="Lock operator"><LockKeyhole size={16} /><span>Lock operator</span></button>}
        {onRefresh && <button onClick={onRefresh} disabled={loading} aria-label="Refresh" title="Refresh">
          <RefreshCw size={15} /><span>{loading ? "Refreshing…" : stats ? `Updated ${new Date(stats.generated_at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}` : "Refresh"}</span>
        </button>}
      </div>
      <div className="nav-account">
        <div aria-hidden="true">{name[0].toUpperCase()}</div>
        <span>{name}<small>{principal.kind}</small></span>
        <button aria-label="Sign out" title="Sign out" onClick={onSignOut}><LogOut size={16} /></button>
      </div>
    </nav>
  );
}

function QuotaWasteInsights({ data, error, days, onDaysChange }: { data: QuotaWasteResponse | null; error: string; days: number; onDaysChange: (days: number) => void }) {
  if (error) return <section className="signal-view quota-waste-view"><header className="section-heading"><h1>Quota waste</h1></header><div className="signal-error" role="alert">Quota-waste insights unavailable: {error}</div></section>;
  if (!data) return <section className="signal-view quota-waste-view"><header className="section-heading"><h1>Quota waste</h1></header><div className="empty-state" role="status">Gathering quota history…</div></section>;
  return <section className="signal-view quota-waste-view">
    <header className="section-heading quota-waste-heading">
      <div><h1>Quota waste</h1><p>Expired unused subscription quota, measured independently from failed requests.</p></div>
      <label className="quota-waste-days">History window <select value={days} onChange={(event) => onDaysChange(Number(event.target.value))}><option value={7}>7 days</option><option value={30}>30 days</option><option value={90}>90 days</option></select></label>
      <span className="status-pill">{data.confidence} confidence · {data.days} days</span>
    </header>
    {data.warning && <div className="quota-waste-warning" role="note"><strong>Warning:</strong> {data.warning}</div>}
    <SignalPanel title="Coverage and method"><p>{data.methodology}</p><p><strong>{String(data.coverage.observations ?? 0)}</strong> raw observations · <strong>{String(data.coverage.accounts ?? 0)}</strong> accounts · response is aggregated by account and window</p>{data.gaps.map((gap) => <p key={gap} className="muted">{gap}</p>)}</SignalPanel>
    <SignalPanel title="Independent seat scenarios"><p className="muted">Scenarios are not additive. Removing a problem account does not cure load-induced risk.</p>{data.candidates.length ? <div className="stack-list">{data.candidates.map((candidate) => <article className="stack-row quota-waste-candidate" key={candidate.seat_id}><div><strong>{candidate.provider} · {candidate.plan || "unknown plan"}</strong><small>{candidate.eligibility} · {candidate.confidence} · review burden {(candidate.review_burden * 100).toFixed(0)}%</small></div><span>{candidate.projected_peak_load === undefined ? "Load unknown" : `${Math.round(candidate.projected_peak_load * 100)}% modelled load`}</span><p>{candidate.rationale.join(" ")}</p></article>)}</div> : <div className="empty-state">No seat scenarios have sufficient evidence yet.</div>}</SignalPanel>
    <SignalPanel title="Accounts and current windows">{!data.accounts.length && <p>No account windows recorded for this period.</p>}<div className="stack-list">{data.accounts.map((account) => <article className="stack-row quota-waste-account" key={account.id}><div><strong>{account.provider} · {account.plan || "unknown plan"}</strong><small>{account.status} · health {account.health}</small></div><div className="quota-waste-windows">{account.windows.length ? account.windows.map((window) => <div className="quota-waste-window" key={window.key}><strong>{window.key}</strong><span className="quota-limit">{window.used_fraction === undefined ? "usage unknown" : `${(window.used_fraction * 100).toFixed(0)}% used · ${(window.remaining_fraction! * 100).toFixed(0)}% remaining`}</span><small>status {window.status} · {window.confidence} confidence · source {window.source || "unknown"}</small>{window.last_closed_at && <small>closed evidence: {window.closed_window_count} window{window.closed_window_count === 1 ? "" : "s"}, last observed {new Date(window.last_closed_at).toLocaleString()} · {window.last_closed_unused_percent?.toFixed(0)}% unused</small>}</div>) : <span className="muted">No windows observed yet.</span>}</div></article>)}</div></SignalPanel>
  </section>;
}

const canRoute = (a: AccountStats) => a.status === "healthy" || a.status === "degraded";
const needsAttention = (a: AccountStats) =>
  !["disabled", "reserved"].includes(a.status) &&
  (a.status !== "healthy" || (a.secondary_window_available && a.secondary_window_used_pct >= 80));
const stateName = {
  healthy: "Ready",
  degraded: "Degraded",
  disabled: "Disabled",
  reserved: "Reserved",
  verify: "Verify",
  dead: "Offline",
  cooldown: "Waiting",
  frozen: "Frozen",
};
function accountNote(a: AccountStats) {
  switch (a.status) {
    case "frozen":
      return a.frozen_until
        ? `Overload freeze until ${new Date(a.frozen_until).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}`
        : "Overload freeze";
    case "disabled":
      return "Disabled by an operator";
    case "reserved":
      return "Reserved for private use";
    case "verify":
      return "Complete provider verification";
    case "dead":
      return "Check the provider login";
    case "degraded":
      return "Recent errors or overloads";
    case "cooldown": {
      const reset =
        a.secondary_window_used_pct >= 99
          ? a.secondary_reset_minutes
          : a.type !== "grok" && a.primary_window_used_pct >= 95
            ? a.primary_reset_minutes
            : 0;
      return reset ? `Quota resets in ${formatReset(reset)}` : "Waiting for provider recovery";
    }
    default:
      return needsAttention(a)
        ? `${a.secondary_window_used_pct.toFixed(0)}% of long window used`
        : "Available for routing";
  }
}
function Overview({
  stats,
  navigate,
  admins,
}: {
  stats: PoolStats | null;
  navigate: (view: View, params?: Record<string, string | null>) => void;
  admins: AdminAccount[];
}) {
  if (!stats) return <SignalSkeleton />;
  const rows = stats.accounts;
  const review = rows.filter(needsAttention).sort((a, b) => Number(canRoute(a)) - Number(canRoute(b)));
  const groups = [...new Set(rows.map((a) => a.type))]
    .map((type) => {
      const seats = rows.filter((a) => a.type === type);
      return { type, seats, ready: seats.filter(canRoute).length };
    })
    .sort((a, b) => b.seats.length - a.seats.length || a.type.localeCompare(b.type));
  const load = (seats: AccountStats[]) => seats.reduce((sum, a) => sum + (a.inflight ?? 0), 0);
  return (
    <div className="signal-view overview">
      <div className="work-heading">
        <h1>Pool overview</h1>
        <div className="work-actions">
          <button onClick={() => navigate("setup")}><Plug size={16} />Connect an app</button>
          <button onClick={() => navigate("passes")}><UserPlus size={16} />Share access</button>
          <button className="primary" onClick={() => navigate("accounts", { add: "1" })}>
            + Add account
          </button>
        </div>
      </div>
      <div className="overview-columns">
        <Traffic stats={stats} onDemand={() => navigate("insights", { insight: "demand" })} />
        <section className="routing">
          <header>
            <h2>Accounts ready to route</h2>
            <button onClick={() => navigate("accounts")}>Accounts <ArrowUpRight size={15} /></button>
          </header>
          <strong className="reading">{stats.active_accounts} <small>/ {rows.length}</small></strong>
          <div className="seat-strip" aria-hidden="true">
            {rows.map((row, i) => <i key={row.id} className={i < stats.active_accounts ? "ready" : ""} />)}
          </div>
          <div className="routing-details">
            <div><span><Server size={15} />Providers available</span><b>{groups.filter(g => g.ready).length} <small>/ {groups.length}</small></b></div>
            <div><span><Zap size={15} />Requests in flight</span><b>{load(rows)}</b></div>
          </div>
        </section>
        <section className="providers">
          <header>
            <h2>Provider availability</h2>
            <button onClick={() => navigate("insights", { insight: "flow" })}>View flow <ArrowUpRight size={15} /></button>
          </header>
          <div className="coverage labels">
            <span>Provider</span><span>Ready / total</span><span>In flight</span><span />
          </div>
          {groups.map(({ type, seats, ready }) => (
            <button className="coverage" key={type} onClick={() => navigate("accounts", { provider: type })}>
              <strong><ProviderIcon type={type} />{providerDisplay(type).label}</strong>
              <span className="coverage-meter">
                <span className={classNames("seat-strip", !ready && "down")} aria-hidden="true">
                  {seats.map(seat => <i key={seat.id} className={canRoute(seat) ? "ready" : ""} />)}
                </span>
                <span>{ready} <small>/ {seats.length}</small></span>
              </span>
              <span>{load(seats)}</span>
              <ChevronRight size={15} />
            </button>
          ))}
          {!groups.length && <p>Add a provider account to start serving requests.</p>}
        </section>
        <section className="attention">
          <header>
            <h2>Needs attention <span>{review.length}</span></h2>
            <button onClick={() => navigate("accounts", { accounts: "attention" })}>Review all <ArrowRight size={15} /></button>
          </header>
          {review.map(a => {
            const name = admins.find(x => x.public_id === a.id)?.id;
            const Icon = a.status === "cooldown" || a.status === "frozen" ? Clock3 : CircleAlert;
            return (
              <button key={a.id} className={`issue ${a.status}`} onClick={() => navigate("accounts", { account: a.id })}>
                <Icon size={17} />
                <strong>{providerDisplay(a.type).label} <span>/</span> {name || a.alias || a.plan_type || "Account"}</strong>
                <span>{a.status === "healthy" ? "High usage" : stateName[a.status]}</span>
                <small>{accountNote(a)}</small>
              </button>
            );
          })}
          {!review.length && <p>No accounts need attention.</p>}
          <div className="shortcuts">
            <button onClick={() => navigate("models")}><Boxes size={16} />Find a model<ChevronRight size={15} /></button>
            <button onClick={() => navigate("console")}><Users size={16} />Manage members<ChevronRight size={15} /></button>
          </div>
        </section>
      </div>
    </div>
  );
}

function Economics({ stats, signal, onAccounts, onMember }: { stats: PoolStats | null; signal: SignalAnalytics | null; onAccounts: () => void; onMember: (id: string) => void }) {
  if (!stats || !signal) return <SignalSkeleton />;
  const economics = signal.economics_summary ?? stats.aggregate.economics;
  const historical = economics ?? { ...stats.aggregate, since: "", estimated_cycles: 0, recorded_cycles: 0, unknown_accounts: 0, uncovered_value: 0, api_value: stats.aggregate.total_api_cost, subscription_spend: stats.aggregate.total_subscription_cost, recent_api_value: 0, recent_subscription_cost: 0, current_monthly: stats.aggregate.total_subscription_monthly };
  const surplus = historical.api_value - historical.subscription_spend;
  const recentSurplus = historical.recent_api_value - historical.recent_subscription_cost;
  const incomplete = historical.unknown_accounts > 0 || historical.uncovered_value > 0;
  const burn = burnSummary(signal.hourly);
  return (
    <div className="signal-view pulse-view">
      <section className="inline-instruments" aria-label="Pool economics and demand">
        <Instrument label="API-equivalent value" value={money.format(historical.api_value)} note={`Since ${historical.since || "tracking began"}; estimated API pricing`} accent />
        <Instrument label="Subscription spend" value={money.format(historical.subscription_spend)} note={`${historical.recorded_cycles} recorded / ${historical.estimated_cycles} estimated cycles`} />
        <Instrument label="Value above subscription spend" value={incomplete ? "Incomplete" : money.format(surplus)} note={incomplete ? `${historical.unknown_accounts} unknown cycles; ${money.format(historical.uncovered_value)} uncovered value` : "Estimated API value minus subscription spend; not profit"} accent={!incomplete && surplus >= 0} danger={!incomplete && surplus < 0} />
        <Instrument label="Tokens in 24 hours" value={formatTokens(burn.current24)} note={`${burn.delta >= 0 ? "+" : ""}${burn.delta.toFixed(1)}% from prior day`} danger={burn.delta > 25} />
      </section>

      <section className="inline-instruments" aria-label="Recent economics (last 30 days)">
        <Instrument label="30-day API value" value={money.format(historical.recent_api_value)} note="Estimated replacement value" />
        <Instrument label="30-day subscription cost" value={money.format(historical.recent_subscription_cost)} note="Allocated across 30-day billing cycles" />
        <Instrument label="30-day value above cost" value={incomplete ? "Incomplete" : money.format(recentSurplus)} note={`${money.format(historical.current_monthly)} / month current rate`} />
      </section>
      <SignalPanel title="Provider health and capacity">
        <ProviderLanes accounts={stats.accounts} />
      </SignalPanel>

      <section className="primary-signal-grid">
        <SignalPanel title="Cumulative estimated API value and subscription spend" className="value-panel">
          <ValueGapChart data={signal.economics} />
          <div className="chart-corner-readout">
            <strong>{!incomplete && historical.subscription_spend > 0 ? `${(historical.api_value / historical.subscription_spend).toFixed(2)}×` : "—"}</strong>
            <span>estimated value / cost</span>
            <small>{money.format(stats.aggregate.total_subscription_monthly)} / month</small>
          </div>
        </SignalPanel>
        <SignalPanel title="Token demand by provider" className="burn-panel">
          <BurnChart hourly={signal.hourly} />
          <div className="burn-readout"><span>Now {formatTokens(burn.latestHour)}/h</span><span>14d avg {formatTokens(burn.averageHour)}/h</span></div>
        </SignalPanel>
      </section>

      <section className="lower-signal-grid">
        <SignalPanel title="Token mix, 14 days">
          <TokenComposition hourly={signal.hourly} />
        </SignalPanel>
        <SignalPanel title="Heavy pool users · last 7 days">
          <HeavyAccounts onMember={onMember} />
        </SignalPanel>
      </section>
    </div>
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

function ValueGapChart({ data }: { data: SignalAnalytics["economics"] }) {
  const chartData = data.map((point) => ({ date: point.date, value: point.cumulative_api_value, spend: point.cumulative_subscription_spend }));
  if (chartData.length < 2) return <EmptyChart label="Waiting for enough cost history to draw this chart." />;
  const config: ChartConfig = {
    value: { label: "API-equivalent value", color: "gold" },
    spend: { label: "Subscription spend", color: "grey" },
  };
  return (
    <div className="chart-stage large">
      <AreaChart animate={false} data={chartData} config={config} margins={{ left: 54, top: 48, bottom: 28 }} bloom="low" bloomOnHover>
        <Grid horizontal />
        <Area dataKey="value" variant="hatched" isClickable />
        <Area dataKey="spend" variant="solid" strokeVariant="dashed" isClickable />
        <XAxis dataKey="date" tickFormatter={(value) => String(value).slice(5)} maxTicks={7} />
        <YAxis tickFormatter={(value) => `$${compact.format(value)}`} />
        <Legend isClickable />
        <Tooltip labelKey="date" valueFormatter={(value) => preciseMoney.format(value)} />
      </AreaChart>
    </div>
  );
}

function aggregateHourly(hourly: HourlyUsage[]) {
  const rows = new Map<string, Record<string, string | number>>();
  for (const item of hourly) {
    const row = rows.get(item.hour) ?? { hour: item.hour };
    row[item.account_type] = Number(row[item.account_type] ?? 0) + tokenThroughput(item);
    row.input = Number(row.input ?? 0) + item.input_tokens;
    row.cached = Number(row.cached ?? 0) + item.cached_tokens;
    row.output = Number(row.output ?? 0) + item.output_tokens;
    row.reasoning = Number(row.reasoning ?? 0) + item.reasoning_tokens;
    rows.set(item.hour, row);
  }
  return [...rows.values()].sort((a, b) => String(a.hour).localeCompare(String(b.hour)));
}

function BurnChart({ hourly }: { hourly: HourlyUsage[] }) {
  const data = aggregateHourly(hourly);
  const providers = Object.keys(PROVIDERS).filter((provider) => data.some((row) => Number(row[provider]) > 0)) as Provider[];
  if (data.length < 2 || providers.length === 0) return <EmptyChart label="Waiting for enough provider usage history." />;
  const config = Object.fromEntries(providers.map((provider) => [provider, { label: PROVIDERS[provider].label, color: PROVIDERS[provider].dither }])) as ChartConfig;
  return (
    <div className="chart-stage large">
      <LineChart animate={false} data={data} config={config} margins={{ left: 48, top: 48, bottom: 28 }} bloom="low" bloomOnHover>
        <Grid horizontal />
        {providers.map((provider) => <Line key={provider} dataKey={provider} isClickable />)}
        <XAxis dataKey="hour" tickFormatter={(value) => String(value).slice(5).replace("T", " ")} maxTicks={6} />
        <YAxis tickFormatter={formatTokens} />
        <Legend isClickable />
        <Tooltip labelKey="hour" valueFormatter={(value) => `${formatTokens(value)} tok`} />
      </LineChart>
    </div>
  );
}

function burnSummary(hourly: HourlyUsage[]) {
  const data = aggregateHourly(hourly);
  const totals = data.map((row) => Object.keys(PROVIDERS).reduce((sum, provider) => sum + Number(row[provider] ?? 0), 0));
  const current = totals.slice(-24).reduce((sum, value) => sum + value, 0);
  const previous = totals.slice(-48, -24).reduce((sum, value) => sum + value, 0);
  return {
    current24: current,
    latestHour: totals.at(-1) ?? 0,
    averageHour: totals.length ? totals.reduce((sum, value) => sum + value, 0) / totals.length : 0,
    delta: previous ? ((current - previous) / previous) * 100 : 0,
  };
}

function ProviderLanes({ accounts }: { accounts: AccountStats[] }) {
  const groups = Object.keys(PROVIDERS).map((provider) => {
    const rows = accounts.filter((account) => account.type === provider);
    return { provider: provider as Provider, rows };
  }).filter((group) => group.rows.length);
  return (
    <div className="provider-lanes">
      <div className="provider-head" aria-hidden="true">
        <span>Provider</span><span>Weekly capacity</span><span>API value</span><span>Spend</span><span>Return</span><span>Ready</span><span>State</span>
      </div>
      {groups.map(({ provider, rows }) => {
        const used = rows.filter((row) => row.secondary_window_available).reduce((sum, row) => sum + row.secondary_window_used_pct, 0) / Math.max(1, rows.filter((row) => row.secondary_window_available).length);
        const value = rows.reduce((sum, row) => sum + row.api_cost_estimate, 0);
        const spend = rows.reduce((sum, row) => sum + row.subscription_spend, 0);
        const roi = spend ? value / spend : 0;
        const ready = rows.filter(canRoute).length;
        const status = ready === 0 ? "Unavailable" : ready === rows.length ? "Available" : "Partial";
        return (
          <div className="provider-lane" key={provider} style={{ "--provider": PROVIDERS[provider].color } as CSSProperties}>
            <div className="provider-name"><span className="provider-mark" aria-hidden="true" /><b>{PROVIDERS[provider].label}</b><small>{rows.length} account{rows.length === 1 ? "" : "s"}</small></div>
            <div className="quota-field"><i style={{ width: `${Math.min(100, used)}%` }} /><span>{rows.some(row=>row.secondary_window_available) ? `${used.toFixed(0)}% week` : "window n/a"}</span></div>
            <div className="lane-stat"><span>API VALUE</span><b>{money.format(value)}</b></div>
            <div className="lane-stat"><span>SPEND</span><b>{money.format(spend)}</b></div>
            <div className="lane-stat"><span>ROI</span><b>{roi ? `${roi.toFixed(2)}×` : "—"}</b></div>
            <div className="lane-spark">{ready}/{rows.length}</div>
            <div className="lane-status">{status}</div>
          </div>
        );
      })}
    </div>
  );
}

function TokenComposition({ hourly }: { hourly: HourlyUsage[] }) {
  const data = aggregateHourly(hourly);
  if (data.length < 2) return <EmptyChart label="Waiting for enough token history." />;
  const config: ChartConfig = {
    input: { label: "Input", color: "blue" },
    cached: { label: "Cached", color: "green" },
    output: { label: "Output", color: "orange" },
    reasoning: { label: "Reasoning", color: "purple" },
  };
  return (
    <div className="chart-stage medium">
      <AreaChart animate={false} data={data} config={config} stackType="stacked" margins={{ left: 46, top: 48, bottom: 28 }}>
        <Grid horizontal />
        <Area dataKey="input" variant="dotted" isClickable />
        <Area dataKey="cached" variant="hatched" isClickable />
        <Area dataKey="output" variant="dotted" isClickable />
        <Area dataKey="reasoning" variant="hatched" isClickable />
        <XAxis dataKey="hour" tickFormatter={(value) => String(value).slice(5, 10)} maxTicks={5} />
        <YAxis tickFormatter={formatTokens} />
        <Legend isClickable />
        <Tooltip labelKey="hour" valueFormatter={(value) => `${formatTokens(value)} tok`} />
      </AreaChart>
    </div>
  );
}

function HeavyAccounts({ onMember }: { onMember: (id: string) => void }) {
  const [rows, setRows] = useState<ConsolePrincipal[] | null>(null);
  const [health, setHealth] = useState<Awaited<ReturnType<typeof loadAnalyticsHealth>> | null>(null);
  const [error, setError] = useState("");
  const refresh = useCallback(() => {
    Promise.all([loadConsolePrincipals(168), loadAnalyticsHealth()])
      .then(([ranking, status]) => { setRows(ranking.principals); setHealth(status); setError(""); })
      .catch((cause) => setError(cause instanceof Error ? cause.message : "Unable to load accounts"));
  }, []);
  useEffect(() => { refresh(); const timer = window.setInterval(refresh, 30_000); return () => window.clearInterval(timer); }, [refresh]);
  const top = (rows ?? []).filter((item) => item.billable_tokens > 0).slice(0, 10);
  const total = (rows ?? []).reduce((sum, item) => sum + item.billable_tokens, 0);
  return <div className="origin-drain">
    {health?.health.state !== "CURRENT" && health && <p className="accounting-gap" role="status">Analytics {health.health.state.toLowerCase()}: rankings may be incomplete or delayed.</p>}
    {error && <p role="alert">{error} <button onClick={refresh}>Retry</button></p>}
    <div className="origin-head heavy-account-head"><span>PERSON / PASS</span><span>BILLABLE TOKENS</span><span>POOL SHARE</span><span>ROLE</span></div>
    {!rows && !error && <div className="empty-signal">Loading account usage…</div>}
    {rows && !top.length && <div className="empty-signal">No account usage in the last 7 days.</div>}
    {top.map((item, index) => <button className="origin-row heavy-account-row" key={item.id} onClick={() => onMember(item.id)} aria-label={`Open ${accountDisplayName(item)} in Members`}>
      <span><i>{String(index + 1).padStart(2, "0")}</i>{accountDisplayName(item)}</span>
      <b>{formatTokens(item.billable_tokens)}</b>
      <span>{total ? `${(item.billable_tokens / total * 100).toFixed(1)}%` : "0%"}</span>
      <span>{memberRole(item)}</span>
    </button>)}
    <footer>Trailing 7 days · share of all attributed billable tokens · excludes passthrough</footer>
  </div>;
}

function DemandTrendChart({ hourly }: { hourly: HourlyUsage[] }) {
  const data = dailyDemandSeries(hourly);
  if (data.length < 2) return <EmptyChart label="Waiting for two complete days of demand history." />;
  const config: ChartConfig = {
    demand: { label: "Daily demand", color: "gold" },
    trend: { label: "3-day trend", color: "cyan" },
  };
  return (
    <div className="chart-stage large">
      <LineChart animate={false} data={data} config={config} margins={{ left: 52, top: 48, bottom: 28 }} bloom="low" bloomOnHover>
        <Grid horizontal />
        <Line dataKey="demand" isClickable />
        <Line dataKey="trend" isClickable />
        <XAxis dataKey="date" tickFormatter={(value) => String(value).slice(5)} maxTicks={7} />
        <YAxis tickFormatter={formatTokens} />
        <Legend isClickable />
        <Tooltip labelKey="date" valueFormatter={(value) => `${formatTokens(value)} tok`} />
      </LineChart>
    </div>
  );
}

function CapacityForecastTable({ forecasts }: { forecasts: CapacityForecast[] }) {
  return (
    <div className="capacity-table" role="table" aria-label="Provider capacity forecast">
      <div className="capacity-row capacity-head" role="row"><span>Provider</span><span>Load</span><span>Active</span><span>Min.</span><span>+20%</span><span>Action</span></div>
      {forecasts.map((forecast) => {
        const state = forecast.minimumToAdd > 0 ? "gap" : forecast.bufferedToAdd > 0 ? "buffer" : "covered";
        return (
          <div className={classNames("capacity-row", state)} role="row" key={forecast.provider} style={{ "--provider": PROVIDERS[forecast.provider].color } as CSSProperties}>
            <span className="capacity-provider"><ProviderIcon type={forecast.provider} /><b>{PROVIDERS[forecast.provider].label}</b><small>{forecast.measuredAccounts} measured</small></span>
            <span><b>{forecast.loadEquivalents.toFixed(1)}</b><small>Load</small></span>
            <span><b>{forecast.activeAccounts}</b><small>Active</small></span>
            <span><b>{forecast.baselineAccounts}</b><small>Minimum</small></span>
            <span><b>{forecast.bufferedAccounts}</b><small>Target</small></span>
            <span className="capacity-action"><b>{forecast.minimumToAdd > 0 ? `+${forecast.minimumToAdd} now` : forecast.bufferedToAdd > 0 ? `+${forecast.bufferedToAdd} buffer` : "Covered"}</b><small>{forecast.earliestFullMinutes !== null ? `Full in ${formatReset(Math.floor(forecast.earliestFullMinutes))}` : "Lasts to reset"}</small></span>
          </div>
        );
      })}
    </div>
  );
}

export function providerDisplay(provider: string) {
  return provider in PROVIDERS
    ? PROVIDERS[provider as Provider]
    : { label: "Unknown", color: "#9c967f", dither: "grey" as DitherColor, glyph: "·" };
}

function Insights({ stats, signal, failures, failuresError, onAccounts, onMember }: { onMember:(id:string)=>void; stats: PoolStats | null; signal: SignalAnalytics | null; failures: FailureInsightsResponse | null; failuresError: string; onAccounts: () => void }) {
  const [mode, setMode] = useState<InsightMode>(() => {
    const candidate = queryValue("insight") as InsightMode | null;
    return candidate && INSIGHT_MODES.includes(candidate) ? candidate : "overview";
  });
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const tabs: Array<[InsightMode, string, string]> = [
    ["overview", "Overview", "Risk and recommended actions"],
    ["capacity", "Capacity", "Measured limits, resets, and scenarios"],
    ["flow", "Flow", "Unused supply and routing balance"],
    ["demand", "Demand", "Peaks, models, and concentration"],
    ["failures", "Failures", "Provider errors and retry outcomes"],
    ["costs", "Costs", "Spend and API value"],
  ];

  useEffect(() => updateURL({ insight: mode }, "replace"), [mode]);
  useEffect(() => {
    const restoreMode = () => {
      const candidate = queryValue("insight") as InsightMode | null;
      setMode(candidate && INSIGHT_MODES.includes(candidate) ? candidate : "overview");
    };
    window.addEventListener("popstate", restoreMode);
    return () => window.removeEventListener("popstate", restoreMode);
  }, []);

  const chooseMode = (nextMode: InsightMode) => {
    if (nextMode === mode) return;
    updateURL({ insight: nextMode }, "push");
    setMode(nextMode);
  };

  const handleTabKey = (event: ReactKeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = index;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;

    event.preventDefault();
    chooseMode(tabs[next][0]);
    tabRefs.current[next]?.focus();
  };

  if (!stats || !signal) return <SignalSkeleton />;

  return (
    <div className="signal-view insights-view">
      <div className="view-title"><h1>Insights</h1><p>{tabs.find(([id]) => id === mode)?.[2]}</p></div>
      <nav className="insight-tabs" aria-label="Insights dashboards" role="tablist">
        {tabs.map(([id, label, description], index) => (
          <button
            key={id}
            ref={(node) => { tabRefs.current[index] = node; }}
            id={`insight-tab-${id}`}
            className={mode === id ? "active" : ""}
            onClick={() => chooseMode(id)}
            onKeyDown={(event) => handleTabKey(event, index)}
            role="tab"
            aria-controls={`insight-panel-${id}`}
            aria-selected={mode === id}
            tabIndex={mode === id ? 0 : -1}
          >
            <b title={description}>{label}</b>
          </button>
        ))}
      </nav>
      <div id={`insight-panel-${mode}`} role="tabpanel" aria-labelledby={`insight-tab-${mode}`} tabIndex={0}>
        {mode === "costs" && <Economics stats={stats} signal={signal} onAccounts={onAccounts} onMember={onMember} />}
        {mode === "overview" && <InsightsOverview stats={stats} signal={signal} onAccounts={onAccounts} />}
        {mode === "capacity" && <CapacityDashboard stats={stats} signal={signal} onAccounts={onAccounts} />}
        {mode === "flow" && <FlowDashboard stats={stats} onAccounts={onAccounts} />}
        {mode === "demand" && <DemandDashboard stats={stats} signal={signal} />}
        {mode === "failures" && <FailureDashboard failures={failures} error={failuresError} />}
      </div>
    </div>
  );
}

function CapacityHistoryChart({ rows }: { rows: QuotaCapacityPoint[] }) {
  const eligible = rows.filter((row) => row.estimated_weekly_tokens > 0 && row.account_type in PROVIDERS);
  const series = [...new Set(eligible.map((row) => `${row.account_type}|${row.plan_type}`))];
  const weeks = [...new Set(eligible.map((row) => row.week_start))].sort();
  const data = weeks.map((week) => {
    const point: Record<string, string | number> = { week };
    for (const row of eligible.filter((item) => item.week_start === week)) point[`${row.account_type}|${row.plan_type}`] = row.estimated_weekly_tokens;
    return point;
  });
  if (data.length === 0) return <EmptyChart label="A weekly quota change is required before capacity can be estimated." />;
  const config = Object.fromEntries(series.map((key) => {
    const [provider, plan] = key.split("|") as [Provider, string];
    return [key, { label: `${PROVIDERS[provider].label} ${plan}`, color: PROVIDERS[provider].dither }];
  })) as ChartConfig;
  return (
    <div className="chart-stage large">
      <LineChart animate={false} data={data} config={config} margins={{ left: 52, top: 48, bottom: 28 }} bloom="low" bloomOnHover>
        <Grid horizontal />
        {series.map((key) => <Line key={key} dataKey={key} isClickable />)}
        <XAxis dataKey="week" tickFormatter={(value) => String(value).slice(5)} maxTicks={6} />
        <YAxis tickFormatter={formatTokens} />
        <Legend isClickable />
        <Tooltip labelKey="week" valueFormatter={(value) => `${formatTokens(value)} tok/week`} />
      </LineChart>
    </div>
  );
}

function CapacityEvidenceTable({ rows }: { rows: QuotaCapacityPoint[] }) {
  const latestWeek = rows.reduce((latest, row) => row.week_start > latest ? row.week_start : latest, "");
  const latest = rows.filter((row) => row.week_start === latestWeek).sort((a, b) => b.estimated_weekly_tokens - a.estimated_weekly_tokens);
  return (
    <div className="evidence-table" role="table" aria-label="Empirical token capacity estimates">
      <div className="evidence-row evidence-head" role="row"><span>PLAN</span><span>WEEKLY TOKENS</span><span>RANGE</span><span>OBSERVED</span><span>CONFIDENCE</span></div>
      {latest.length === 0 && <div className="empty-signal">NO QUOTA MOVEMENT SAMPLES YET</div>}
      {latest.map((row) => {
        const provider = providerDisplay(row.account_type);
        return (
          <div className="evidence-row" role="row" key={`${row.account_type}-${row.plan_type}`} style={{ "--provider": provider.color } as CSSProperties}>
            <span className="evidence-plan"><i className="provider-mark" aria-hidden="true" /><b>{provider.label}</b><small>{row.plan_type}</small></span>
            <span><b>{formatTokens(row.estimated_weekly_tokens)}</b><small>OBSERVED MIX</small></span>
            <span><b>{formatTokens(row.low_estimate_tokens)}–{formatTokens(row.high_estimate_tokens)}</b><small>MIDDLE 50% RANGE</small></span>
            <span><b>{row.observed_quota_pct.toFixed(1)}%</b><small>{row.interval_count} TICKS</small></span>
            <span className={`confidence ${row.confidence}`}><b>{row.confidence}</b><small>{row.request_count} REQUESTS</small></span>
          </div>
        );
      })}
      <footer>Estimated from complete intervals between weekly quota changes. The range is observed, not provider-published.</footer>
    </div>
  );
}

type CalendarEvent = { id: string; at: Date; provider: Provider | "unknown"; kind: string; detail: string; tone: "future" | "credit" | "risk" };

function ResetCalendar({ stats, forecasts, observations }: { stats: PoolStats; forecasts: CapacityForecast[]; observations: ResetObservation[] }) {
  const generated = new Date(stats.generated_at).valueOf();
  const events: CalendarEvent[] = [];
  for (const account of stats.accounts) {
    if (account.secondary_window_available && account.secondary_reset_minutes >= 0) {
      events.push({ id: `${account.id}-weekly`, at: new Date(generated + account.secondary_reset_minutes * 60000), provider: account.type, kind: "WEEKLY RESET", detail: `${account.secondary_window_used_pct.toFixed(0)}% used · ${account.id.slice(-5)}`, tone: "future" });
    }
    for (const [index, expiration] of (account.reset_credit_expirations ?? []).entries()) {
      const at = new Date(expiration);
      if (!Number.isNaN(at.valueOf())) events.push({ id: `${account.id}-credit-${index}`, at, provider: account.type, kind: "BANKED RESET EXPIRES", detail: `${account.id.slice(-5)} · redeemable capacity`, tone: "credit" });
    }
  }
  for (const forecast of forecasts) {
    if (forecast.earliestFullMinutes !== null) {
      events.push({ id: `${forecast.provider}-full`, at: new Date(generated + forecast.earliestFullMinutes * 60000), provider: forecast.provider, kind: "PROJECTED EXHAUSTION", detail: `${forecast.loadEquivalents.toFixed(1)} account-eq load`, tone: "risk" });
    }
  }
  events.sort((a, b) => a.at.valueOf() - b.at.valueOf());
  return (
    <div className="calendar-board">
      <div className="calendar-list">
        {events.slice(0, 14).map((event) => {
          const provider = providerDisplay(event.provider);
          return (
            <div className={`calendar-event ${event.tone}`} key={event.id}>
              <time>{event.at.toLocaleDateString([], { month: "short", day: "numeric" })}<b>{event.at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}</b></time>
              <i className="provider-mark" style={{ "--provider": provider.color } as CSSProperties} aria-hidden="true" />
              <span><b>{event.kind}</b><small>{provider.label} · {event.detail}</small></span>
            </div>
          );
        })}
        {events.length === 0 && <div className="empty-signal">NO UPCOMING RESET EVENTS REPORTED</div>}
      </div>
      <div className="reset-behavior">
        <header><b>OBSERVED RESET BEHAVIOR</b><span>{observations.length} EVENTS / 30D</span></header>
        {observations.slice(0, 8).map((event) => {
          const provider = providerDisplay(event.account_type);
          const deviation = event.deviation_minutes;
          return (
            <div className={`reset-observation ${event.timing}`} key={`${event.account_id}-${event.observed_at}`}>
              <i className="provider-mark" style={{ "--provider": provider.color } as CSSProperties} aria-hidden="true" />
              <span><b>{provider.label} {event.timing.replace("_", " ").toUpperCase()}</b><small>{event.from_used_pct.toFixed(0)}% → {event.to_used_pct.toFixed(0)}% · {new Date(event.observed_at).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}</small></span>
              <strong>{deviation === undefined ? "SCHEDULE UNKNOWN" : `${deviation > 0 ? "+" : ""}${Math.round(deviation / 60)}H`}</strong>
            </div>
          );
        })}
        {observations.length === 0 && <div className="empty-signal compact-empty">RESET TIMING BASELINE STARTS WITH THIS DEPLOY</div>}
      </div>
    </div>
  );
}

function ScenarioPlanner({ forecasts, onAccounts }: { forecasts: CapacityForecast[]; onAccounts: () => void }) {
  const [demandPct, setDemandPct] = useState(100);
  const [reservePct, setReservePct] = useState(20);
  const rows = forecasts.map((forecast) => {
    const load = forecast.loadEquivalents * demandPct / 100;
    const required = Math.ceil(load * (1 + reservePct / 100));
    return { ...forecast, scenarioLoad: load, required, add: Math.max(0, required - forecast.activeAccounts) };
  });
  const totalAdds = rows.reduce((sum, row) => sum + row.add, 0);
  return (
    <div className="scenario-planner">
      <div className="scenario-controls">
        <label><span>DEMAND</span><b>{demandPct}%</b><input type="range" min="50" max="200" step="5" value={demandPct} onChange={(event) => setDemandPct(Number(event.target.value))} /></label>
        <label><span>RESERVE</span><b>{reservePct}%</b><input type="range" min="0" max="50" step="5" value={reservePct} onChange={(event) => setReservePct(Number(event.target.value))} /></label>
        <div className={classNames("scenario-outcome", totalAdds > 0 && "risk")}><span>POOL ACTION</span><strong>{totalAdds ? `ADD ${totalAdds}` : "CAPACITY HOLDS"}</strong><button onClick={onAccounts}>Open accounts →</button></div>
      </div>
      <div className="scenario-rows">
        {rows.map((row) => <div key={row.provider} style={{ "--provider": PROVIDERS[row.provider].color } as CSSProperties}><b><i className="provider-mark" aria-hidden="true" /> {PROVIDERS[row.provider].label}</b><span>{row.scenarioLoad.toFixed(1)} account-equivalent demand</span><span>{row.activeAccounts} active</span><strong>{row.add ? `+${row.add} REQUIRED` : `${row.required} REQUIRED`}</strong></div>)}
      </div>
      <footer>SCENARIO SCALES THE CURRENT OBSERVED QUOTA DRAIN; IT DOES NOT ASSUME TOKENS ARE INTERCHANGEABLE BETWEEN PROVIDERS.</footer>
    </div>
  );
}

function ModelSubsidyTable({ rows }: { rows: ModelQuotaEfficiency[] }) {
  const eligible = rows.filter((row) => row.api_value > 0 && row.observed_quota_pct > 0).slice(0, 12);
  return (
    <div className="subsidy-table">
      <div className="subsidy-row subsidy-head"><span>MODEL</span><span>QUOTA</span><span>API VALUE</span><span>VALUE / 1%</span><span>VS PROVIDER</span><span>CONF.</span></div>
      {eligible.map((row) => {
        const provider = providerDisplay(row.account_type);
        return <div className="subsidy-row" key={`${row.account_type}-${row.model}`} style={{ "--provider": provider.color } as CSSProperties}>
          <span><i className="provider-mark" aria-hidden="true" /><b>{row.model}</b><small>{provider.label}</small></span>
          <span><b>{row.observed_quota_pct.toFixed(1)}%</b><small>{row.interval_count} intervals</small></span>
          <span><b>{preciseMoney.format(row.api_value)}</b><small>{formatTokens(row.tokens)} tok</small></span>
          <span><b>{preciseMoney.format(row.api_value_per_quota_pct)}</b><small>API-EQUIV</small></span>
          <span className={row.relative_subsidy >= 1 ? "favorable" : "costly"}><b>{row.relative_subsidy.toFixed(2)}×</b><small>{row.relative_subsidy >= 1 ? "MORE SUBSIDIZED" : "LESS SUBSIDIZED"}</small></span>
          <span className={`confidence ${row.confidence}`}><b>{row.confidence}</b></span>
        </div>;
      })}
      {eligible.length === 0 && <div className="empty-signal">Model efficiency needs priced requests observed across a quota change.</div>}
      <footer>SUBSIDY INDEX COMPARES API-EQUIVALENT VALUE PER OBSERVED QUOTA POINT WITH OTHER MODELS ON THE SAME PROVIDER. 1.00× IS PROVIDER AVERAGE.</footer>
    </div>
  );
}

function CapacityDashboard({ stats, signal, onAccounts }: { stats: PoolStats; signal: SignalAnalytics; onAccounts: () => void }) {
  const forecasts = capacityForecasts(stats.accounts);
  const latestCapacity = signal.quota_capacity.filter((row) => row.week_start === signal.quota_capacity.reduce((latest, row) => row.week_start > latest ? row.week_start : latest, ""));
  const measuredWeekly = latestCapacity.reduce((sum, row) => sum + row.estimated_weekly_tokens, 0);
  const highConfidence = latestCapacity.filter((row) => row.confidence === "high").length;
  const surpriseCount = signal.reset_observations.filter((event) => event.timing === "early" || event.timing === "late").length;
  return (
    <div className="insight-dashboard">
      <section className="inline-instruments insights-instruments">
        <Instrument label="MEASURED / WEEK" value={measuredWeekly ? formatTokens(measuredWeekly) : "acquiring"} accent />
        <Instrument label="PLANS MEASURED" value={String(latestCapacity.length)} />
        <Instrument label="HIGH CONFIDENCE" value={String(highConfidence)} accent />
        <Instrument label="QUOTA INTERVALS" value={String(latestCapacity.reduce((sum, row) => sum + row.interval_count, 0))} />
        <Instrument label="RESET SURPRISES / 30D" value={String(surpriseCount)} danger={surpriseCount > 0} />
        <Instrument label="MODEL REFRESH" value={signal.quota_generated_at ? new Date(signal.quota_generated_at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : "acquiring"} />
      </section>
      <section className="capacity-history-grid">
        <SignalPanel title="Observed weekly token capacity"><CapacityHistoryChart rows={signal.quota_capacity} /></SignalPanel>
        <SignalPanel title="Latest capacity evidence"><CapacityEvidenceTable rows={signal.quota_capacity} /></SignalPanel>
      </section>
      <SignalPanel title="Capacity calendar"><ResetCalendar stats={stats} forecasts={forecasts} observations={signal.reset_observations} /></SignalPanel>
      <section className="capacity-lower-grid">
        <SignalPanel title="Demand and reserve planner"><ScenarioPlanner forecasts={forecasts} onAccounts={onAccounts} /></SignalPanel>
        <SignalPanel title="API value per quota point"><ModelSubsidyTable rows={signal.model_efficiency} /></SignalPanel>
      </section>
    </div>
  );
}

function AccountFlowTable({ rows }: { rows: AccountFlow[] }) {
  return (
    <div className="flow-table">
      <div className="flow-row flow-head"><span>ACCOUNT</span><span>USED</span><span>PROJECTED AT RESET</span><span>UNUSED</span><span>ROUTING CALL</span></div>
      {rows.map((row) => {
        const provider = PROVIDERS[row.provider];
        const canReceiveShift = row.state === "stranded" && rows.some((candidate) => candidate.provider === row.provider && candidate.id !== row.id && (candidate.state === "exhausts" || candidate.state === "tight"));
        return <div className={`flow-row ${row.state}`} key={row.id} style={{ "--provider": provider.color } as CSSProperties}>
          <span><i className="provider-mark" aria-hidden="true" /><b>{provider.label}</b><small>{row.name}</small></span>
          <span><b>{row.usedPct.toFixed(0)}%</b><small>NOW</small></span>
          <span><div className="flow-meter"><i style={{ width: `${Math.min(100, row.projectedFinalPct)}%` }} /></div><b>{row.projectedFinalPct.toFixed(0)}%</b></span>
          <span><b>{row.strandedPct.toFixed(0)}%</b><small>FORECAST</small></span>
          <span><b>{row.state === "exhausts" ? "ROUTE AWAY" : canReceiveShift ? "ROUTE HERE" : row.state === "stranded" ? "SURPLUS" : row.state === "tight" ? "WATCH" : "BALANCED"}</b><small>RESETS IN {formatReset(row.resetMinutes)}</small></span>
        </div>;
      })}
    </div>
  );
}

function FlowDashboard({ stats, onAccounts }: { stats: PoolStats; onAccounts: () => void }) {
  const flows = accountFlow(stats.accounts);
  const stranded = flows.reduce((sum, row) => sum + row.strandedPct / 100, 0);
  const exhausting = flows.filter((row) => row.state === "exhausts");
  const providers = [...new Set(flows.map((row) => row.provider))];
  const routingCalls = providers.map((provider) => {
    const rows = flows.filter((row) => row.provider === provider);
    const hot = rows[0];
    const cold = [...rows].sort((a, b) => a.projectedFinalPct - b.projectedFinalPct)[0];
    const spread = hot && cold ? hot.projectedFinalPct - cold.projectedFinalPct : 0;
    return { provider, hot, cold, spread, score: Math.max(0, 100 - spread) };
  }).sort((a, b) => a.score - b.score);
  const unhealthy = stats.accounts.filter(needsAttention).length;
  const cyberFailures = stats.cyber_policy?.counters?.swap_no_candidate ?? 0;
  return (
    <div className="insight-dashboard">
      <section className="inline-instruments insights-instruments">
        <Instrument label="STRANDED FORECAST" value={`${stranded.toFixed(1)} acct-eq`} accent />
        <Instrument label="EXHAUSTING EARLY" value={String(exhausting.length)} danger={exhausting.length > 0} />
        <Instrument label="BALANCED" value={String(flows.filter((row) => row.state === "balanced").length)} />
        <Instrument label="ROUTING SPREAD" value={`${(routingCalls[0]?.spread ?? 0).toFixed(0)}pt`} danger={(routingCalls[0]?.spread ?? 0) > 40} />
        <Instrument label="NEEDS ATTENTION" value={String(unhealthy)} danger={unhealthy > 0} />
        <Instrument label="UNSERVED POLICY SWAPS" value={String(cyberFailures)} danger={cyberFailures > 0} />
      </section>
      <section className="flow-grid">
        <SignalPanel title="Projected utilization · ready accounts"><AccountFlowTable rows={flows} /></SignalPanel>
        <SignalPanel title="Routing balance by provider">
          <div className="routing-calls">
            {routingCalls.map((call) => <div className={call.score < 60 ? "risk" : ""} key={call.provider} style={{ "--provider": PROVIDERS[call.provider].color } as CSSProperties}>
              <span><i className="provider-mark" aria-hidden="true" /><b>{PROVIDERS[call.provider].label}</b><small>{call.score.toFixed(0)}/100 balance</small></span>
              <p>{call.hot && call.cold && call.hot.id !== call.cold.id && call.spread > 20 ? <>Shift new traffic from <b>{call.hot.name}</b> toward <b>{call.cold.name}</b>; projected utilization differs by {call.spread.toFixed(0)} points.</> : <>Current accounts are draining within a reasonable range.</>}</p>
            </div>)}
          </div>
        </SignalPanel>
      </section>
      <section className="flow-lower-grid">
        <SignalPanel title="Capacity likely to reset unused">
          <div className="stranded-list">
            {flows.filter((row) => row.strandedPct >= 20).slice(0, 10).map((row) => <div key={row.id}><span className="provider-mark" style={{ "--provider": PROVIDERS[row.provider].color } as CSSProperties} aria-hidden="true" /><b>{PROVIDERS[row.provider].label} {row.name}</b><div><i style={{ width: `${row.strandedPct}%` }} /></div><strong>{row.strandedPct.toFixed(0)}% UNUSED</strong></div>)}
            {flows.every((row) => row.strandedPct < 20) && <div className="empty-signal">NO MATERIAL STRANDED WEEKLY CAPACITY</div>}
          </div>
        </SignalPanel>
        <SignalPanel title="Current routing health">
          <div className="health-board">
            <div><span>HEALTHY</span><b>{stats.accounts.filter((account) => account.status === "healthy").length}</b><small>routing normally</small></div>
            <div><span>DEGRADED</span><b>{stats.accounts.filter((account) => account.status === "degraded").length}</b><small>penalty elevated</small></div>
            <div><span>COOLDOWN</span><b>{stats.accounts.filter((account) => account.status === "cooldown").length}</b><small>temporarily unavailable</small></div>
            <div><span>OTHER UNAVAILABLE</span><b>{stats.accounts.filter(a=>!canRoute(a) && a.status!=="cooldown").length}</b><small>not in supply</small></div>
            <footer>RELIABILITY COUNTERS ARE PROCESS-LIFETIME SIGNALS TODAY. DURABLE LATENCY AND FAILURE HISTORY IS NOT YET RECORDED, SO THIS PANEL DOES NOT CLAIM A LONG-TERM SLA.</footer>
            <button onClick={onAccounts}>INSPECT ACCOUNTS →</button>
          </div>
        </SignalPanel>
      </section>
    </div>
  );
}

function PeakDemandHeatmap({ hourly }: { hourly: HourlyUsage[] }) {
  const cells = peakHeatmap(hourly);
  const maximum = Math.max(1, ...cells.map((cell) => cell.averageTokens));
  const days = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
  return (
    <div className="peak-heatmap">
      <div className="heatmap-hours">{Array.from({ length: 24 }, (_, hour) => <span key={hour}>{hour % 3 === 0 ? String(hour).padStart(2, "0") : ""}</span>)}</div>
      {days.map((day, dayIndex) => <div className="heatmap-row" key={day}><b>{day}</b><div>{cells.filter((cell) => cell.day === dayIndex).map((cell) => {
        const intensity = cell.averageTokens / maximum;
        return <i key={cell.hour} title={`${day} ${String(cell.hour).padStart(2, "0")}:00 UTC · ${formatTokens(cell.averageTokens)} tokens · ${cell.averageRequests.toFixed(1)} requests`} style={{ opacity: 0.12 + intensity * 0.88 }} />;
      })}</div></div>)}
      <footer><span>QUIET</span><i /><i /><i /><i /><i /><span>PEAK</span><b>UTC · 14D HOURLY AVERAGE</b></footer>
    </div>
  );
}

function ModelDemandTable({ rows }: { rows: ModelDailyUsage[] }) {
  const models = modelMix(rows);
  const [metric, setMetric] = useState<"tokens" | "requests" | "apiValue">("tokens");
  const ranked = [...models].sort((a, b) => b[metric] - a[metric]);
  const total = ranked.reduce((sum, row) => sum + row[metric], 0);
  return (
    <div className="model-demand-table">
      <div className="model-demand-controls">
        <span>ALL {models.length} MODELS · RANK BY</span>
        {(["tokens", "requests", "apiValue"] as const).map((value) => <button className={metric === value ? "active" : ""} key={value} onClick={() => setMetric(value)}>{value === "apiValue" ? "API VALUE" : value.toUpperCase()}</button>)}
      </div>
      {ranked.map((row, index) => {
        const provider = providerDisplay(row.provider);
        const share = total ? row[metric] / total * 100 : 0;
        return <div key={`${row.provider}-${row.model}`} style={{ "--provider": provider.color } as CSSProperties}>
          <span><i>{String(index + 1).padStart(2, "0")}</i><b>{row.model}</b><small>{provider.label}</small></span>
          <div><i style={{ width: `${Math.max(1, share)}%` }} /></div>
          <strong>{share.toFixed(1)}%</strong><span><b>{metric === "tokens" ? formatTokens(row.tokens) : metric === "requests" ? `${compact.format(row.requests)} req` : preciseMoney.format(row.apiValue)}</b><small>{formatTokens(row.requests ? row.tokens / row.requests : 0)}/req · {preciseMoney.format(row.apiValue)}</small></span>
        </div>;
      })}
      {models.length === 0 && <div className="empty-signal">No model demand history has been recorded yet.</div>}
    </div>
  );
}

function ConservationBoard({ stats, signal }: { stats: PoolStats; signal: SignalAnalytics }) {
  const concentration = originConcentration(signal.origin_weekly);
  const models = modelMix(signal.model_daily);
  const totalTokens = models.reduce((sum, row) => sum + row.tokens, 0);
  const totalRequests = models.reduce((sum, row) => sum + row.requests, 0);
  const cacheShare = stats.aggregate.overall_cache_hit_rate_pct;
  const reasoningShare = stats.aggregate.total_billable_tokens ? stats.aggregate.total_reasoning_tokens / stats.aggregate.total_billable_tokens * 100 : 0;
  const calls = [
    { label: "CACHE REUSE", value: `${cacheShare.toFixed(1)}%`, state: cacheShare < 20 ? "review" : "good", copy: cacheShare < 20 ? "Low observed cache share. Repeated large contexts are the first conservation target." : "Cache reuse is materially reducing repeated input work." },
    { label: "REASONING LOAD", value: `${reasoningShare.toFixed(1)}%`, state: reasoningShare > 30 ? "review" : "good", copy: reasoningShare > 30 ? "Reasoning is a large share of billable work. Check whether every origin needs the current effort level." : "Reasoning share is within the current operating band." },
    { label: "AVG REQUEST", value: formatTokens(totalRequests ? totalTokens / totalRequests : 0), state: "neutral", copy: "Use the model and origin tables to investigate workloads far above this pool-wide baseline." },
    { label: "TOP ORIGIN", value: `${concentration.topOriginShare.toFixed(1)}%`, state: concentration.topOriginShare > 40 ? "review" : "good", copy: concentration.topOriginShare > 40 ? "One origin drives a large share of this week’s drain. Review it before adding broad capacity." : "Demand is not dominated by a single origin." },
  ];
  return <div className="conservation-board">{calls.map((call) => <div className={call.state} key={call.label}><span>{call.label}</span><b>{call.value}</b><p>{call.copy}</p></div>)}</div>;
}

function DemandDashboard({ stats, signal }: { stats: PoolStats; signal: SignalAnalytics }) {
  const concentration = originConcentration(signal.origin_weekly);
  const models = modelMix(signal.model_daily);
  const topModel = models[0];
  const demand = demandSummary(signal.hourly);
  return (
    <div className="insight-dashboard">
      <section className="inline-instruments insights-instruments">
        <Instrument label="24H DEMAND" value={formatTokens(demand.current24)} accent />
        <Instrument label="P95 burst" value={`${demand.peakFactor.toFixed(1)}×`} danger={demand.peakFactor > 2} />
        <Instrument label="ACTIVE ORIGINS" value={String(concentration.origins)} />
        <Instrument label="TOP ORIGIN SHARE" value={`${concentration.topOriginShare.toFixed(1)}%`} danger={concentration.topOriginShare > 40} />
        <Instrument label="TOP 3 SHARE" value={`${concentration.topThreeShare.toFixed(1)}%`} />
        <Instrument label="TOP MODEL" value={topModel?.model ?? "acquiring"} accent />
      </section>
      <section className="demand-grid">
        <SignalPanel title="Peak demand by hour"><PeakDemandHeatmap hourly={signal.hourly} /></SignalPanel>
        <SignalPanel title="Model mix over 14 days"><ModelDemandTable rows={signal.model_daily} /></SignalPanel>
      </section>
      <section className="demand-lower-grid">
        <SignalPanel title="Usage concentration this week">
          <div className="concentration-board">
            <div className="concentration-gauge" style={{ "--share": `${concentration.topOriginShare}%` } as CSSProperties}><strong>{concentration.topOriginShare.toFixed(1)}%</strong><span>TOP ORIGIN</span></div>
            <div><span>ACTIVE ORIGINS</span><b>{concentration.origins}</b></div><div><span>TOP THREE</span><b>{concentration.topThreeShare.toFixed(1)}%</b></div><div><span>GINI</span><b>{concentration.gini.toFixed(2)}</b></div>
            <p>{concentration.topOriginShare > 40 ? "Demand is concentrated enough that one workload can materially change account requirements." : "Demand is distributed; broad pool growth matters more than a single origin."}</p>
          </div>
        </SignalPanel>
        <SignalPanel title="Opportunities to conserve capacity"><ConservationBoard stats={stats} signal={signal} /></SignalPanel>
      </section>
    </div>
  );
}

function formatFailureLastSeen(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "—" : date.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

function FailureDashboard({ failures, error }: { failures: FailureInsightsResponse | null; error: string }) {
  if (error) {
    return <div className="failure-state failure-error" role="alert">Unable to load failure insights: {error}</div>;
  }
  if (!failures) {
    return <div className="failure-state" role="status" aria-live="polite">Loading failure insights…</div>;
  }
  const providers = new Set(failures.groups.map((row) => row.provider)).size;
  const accounts = new Set(failures.groups.map((row) => row.account_id)).size;
  return (
    <div className="insight-dashboard failure-dashboard">
      <section className="inline-instruments insights-instruments" aria-label="Failure insights summary">
        <Instrument label="FAILURE ATTEMPTS" value={compact.format(failures.total)} danger={failures.total > 0} />
        <Instrument label="GROUPED SIGNATURES" value={compact.format(failures.groups.length)} accent />
        <Instrument label="AFFECTED PROVIDERS" value={compact.format(providers)} />
        <Instrument label="AFFECTED ACCOUNTS" value={compact.format(accounts)} />
      </section>
      {failures.groups.length === 0 ? (
        <SignalPanel title="Failure groups"><div className="failure-state" role="status">No provider failures recorded in the last 7 days.</div></SignalPanel>
      ) : (
        <SignalPanel title="Grouped provider failures">
          <div className="failure-table" role="table" aria-label="Grouped provider failures">
            <div className="failure-row failure-head" role="row">
              <span role="columnheader">PROVIDER</span><span role="columnheader">HASHED ACCOUNT ID</span><span role="columnheader">NORMALIZED CLASS / DOMAIN / CODE</span><span role="columnheader">OUTCOME</span><span role="columnheader">ATTEMPTS</span><span role="columnheader">LAST SEEN</span>
            </div>
            {failures.groups.map((row) => {
              const provider = providerDisplay(row.provider);
              return <div className="failure-row" role="row" key={`${row.provider}-${row.account_id}-${row.error_class}-${row.error_domain}-${row.error_code}-${row.outcome}`} style={{ "--provider": provider.color } as CSSProperties}>
                <span role="cell"><i className="provider-mark" aria-hidden="true" /><b>{provider.label}</b>{row.model && <small>{row.model}</small>}</span>
                <span role="cell"><code>{row.account_id || "unknown"}</code></span>
                <span role="cell"><b>{row.error_class || "unknown"}</b><small>{row.error_domain || "unknown"} / {row.error_code || "unknown"}</small></span>
                <span role="cell"><b className="failure-outcome">{row.outcome || "unknown"}</b></span>
                <span role="cell"><b>{compact.format(row.attempts)}</b></span>
                <span role="cell"><time dateTime={row.last_seen_at}>{formatFailureLastSeen(row.last_seen_at)}</time></span>
              </div>;
            })}
          </div>
        </SignalPanel>
      )}
    </div>
  );
}

function InsightsOverview({ stats, signal, onAccounts }: { stats: PoolStats; signal: SignalAnalytics; onAccounts: () => void }) {
  const demand = demandSummary(signal.hourly);
  const forecasts = capacityForecasts(stats.accounts);
  const minimumAdds = forecasts.reduce((sum, forecast) => sum + forecast.minimumToAdd, 0);
  const bufferedAdds = forecasts.reduce((sum, forecast) => sum + forecast.bufferedToAdd, 0);
  const required = forecasts.filter((forecast) => forecast.minimumToAdd > 0);
  const reserves = forecasts.filter((forecast) => forecast.bufferedToAdd > 0);
  const directiveForecasts = minimumAdds > 0 ? required : reserves;
  const directiveBreakdown = directiveForecasts.map((forecast) => {
    const count = minimumAdds > 0 ? forecast.minimumToAdd : forecast.bufferedToAdd;
    return `${PROVIDERS[forecast.provider].label} ${count}`;
  }).join(" · ");
  const directiveTitle = minimumAdds > 0
    ? `Add ${minimumAdds} account${minimumAdds === 1 ? "" : "s"} now`
    : bufferedAdds > 0
      ? `Add ${bufferedAdds} account${bufferedAdds === 1 ? "" : "s"} for reserve`
      : forecasts.length > 0 ? "Current capacity holds" : "Waiting for weekly quota history";
  const directiveDetail = minimumAdds > 0
    ? `${directiveBreakdown}. The 20% reserve target is +${bufferedAdds} total.`
    : bufferedAdds > 0
      ? `${directiveBreakdown}. Baseline demand is covered; these additions establish the 20% reserve.`
      : forecasts.length > 0
        ? "Observed weekly drain is covered with the 20% operating reserve intact."
        : "No provider is reporting enough weekly-window history yet.";
  const modeledProviders = new Set(forecasts.map((forecast) => forecast.provider));
  const unmodeled = [...new Set(stats.accounts.map((account) => account.type))].filter((provider) => !modeledProviders.has(provider));
  const sampleDays = forecasts.reduce((sum, forecast) => sum + forecast.sampleAccountDays, 0);
  const demandDirection = demand.deltaPct >= 0 ? `+${demand.deltaPct.toFixed(1)}%` : `${demand.deltaPct.toFixed(1)}%`;

  return (
    <>
      <section className="inline-instruments insights-instruments" aria-label="Capacity planning summary">
        <Instrument label="Demand · 24h" value={formatTokens(demand.current24)} accent />
        <Instrument label="Daily change" value={demandDirection} danger={demand.deltaPct > 20} />
        <Instrument label="7-day average" value={formatTokens(demand.averageDay7d)} />
        <Instrument label="P95 burst" value={`${demand.peakFactor.toFixed(1)}×`} danger={demand.peakFactor > 2} />
        <Instrument label="Minimum additions" value={`+${minimumAdds}`} danger={minimumAdds > 0} />
        <Instrument label="With 20% reserve" value={`+${bufferedAdds}`} accent />
      </section>

      <section className={classNames("capacity-directive", minimumAdds > 0 ? "urgent" : bufferedAdds > 0 ? "advisory" : "clear")}>
        <span>Recommended action</span>
        <strong>{directiveTitle}</strong>
        <p>{directiveDetail}</p>
        <button onClick={onAccounts}>Open accounts →</button>
      </section>

      <section className="insights-grid">
        <SignalPanel title="Daily demand and three-day trend"><DemandTrendChart hourly={signal.hourly} /></SignalPanel>
        <SignalPanel title="Account capacity at the current pace"><CapacityForecastTable forecasts={forecasts} /></SignalPanel>
      </section>

      <section className="insight-method">
        <b>HOW THE ACCOUNT NUMBER WORKS</b>
        <span>For each provider: sum <code>weekly used % ÷ expected used % by now</code>, then round up. “+20%” adds an operating reserve. Recommendations use {sampleDays.toFixed(1)} observed account-days and update every 30 seconds.</span>
        {unmodeled.length > 0 && <span>Unmodeled: {unmodeled.map((provider) => PROVIDERS[provider].label).join(" · ")}. Their tokens appear in demand trends, but they do not report a weekly limit.</span>}
      </section>
    </>
  );
}

type AccountAction = "enable" | "disable" | "resurrect" | "refresh";
type ArmedAccountAction = { accountID: string; kind: AccountAction } | null;

export function isArmedAccountAction(action: ArmedAccountAction, accountID: string, kind: AccountAction) {
  return action?.accountID === accountID && action.kind === kind;
}

function Accounts({ stats, adminAccounts, operatorToken, onUnlocked, onAccountsChanged }: {
  stats: PoolStats | null;
  adminAccounts: AdminAccount[];
  operatorToken: string;
  onUnlocked: (token: string, accounts: AdminAccount[]) => void;
  onAccountsChanged: () => Promise<void>;
}) {
  const [selected, setSelected] = useState<string | null>(() => queryValue("account"));
  const [query, setQuery] = useState("");
  const [attentionOnly, setAttentionOnly] = useState(() => queryValue("accounts") === "attention");
  const [mobileInspector, setMobileInspector] = useState(() => window.matchMedia("(max-width: 760px)").matches);
  const [unlocking, setUnlocking] = useState(false);
  const [contributing, setContributing] = useState(() => queryValue("add") === "1");
  const [providerFilter,setProviderFilter] = useState(() => queryValue("provider") ?? "");
  const closeAdd = () => { setContributing(false); updateURL({add:null}); };
  const [action, setAction] = useState<ArmedAccountAction>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const inspectorRef = useRef<HTMLElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const accountTriggerRef = useRef<HTMLButtonElement | null>(null);
  const previousOperatorToken = useRef(operatorToken);

  const closeInspector = useCallback(() => {
    updateURL({ account: null }, "replace");
    setSelected(null);
    window.requestAnimationFrame(() => accountTriggerRef.current?.focus());
  }, []);

  useEffect(() => { setAction(null); setMessage(null); }, [selected]);
  useEffect(() => {
    if (previousOperatorToken.current && !operatorToken) setSelected(null);
    previousOperatorToken.current = operatorToken;
  }, [operatorToken]);
  useEffect(() => updateURL({ account: selected }, "replace"), [selected]);
  useEffect(() => updateURL({ accounts: attentionOnly ? "attention" : null }, "replace"), [attentionOnly]);
  useEffect(() => {
    const restoreAccountState = () => {
      setSelected(queryValue("account"));
      setProviderFilter(queryValue("provider") ?? "");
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

  const byPublicID = new Map(operatorToken ? adminAccounts.map(a=>[a.public_id,a]) : []);
  const nameOf = (a:AccountStats) => byPublicID.get(a.id)?.id ?? a.alias ?? a.id;
  const normalizedQuery = query.trim().toLowerCase();
  const matching = stats.accounts.filter(a => (!providerFilter || a.type === providerFilter) && (!normalizedQuery ||
    [providerDisplay(a.type).label,a.type,a.plan_type,a.id,nameOf(a),stateName[a.status]].some(value=>value?.toLowerCase().includes(normalizedQuery))));
  const attentionCount = matching.filter(needsAttention).length;
  const filteredAccounts = attentionOnly ? matching.filter(needsAttention) : matching;
  const selectedAccount = stats.accounts.find(a=>a.id === selected || nameOf(a) === selected) ?? null;
  const selectedAdmin = selectedAccount ? byPublicID.get(selectedAccount.id) : null;
  const toggleAction: AccountAction | null = selectedAdmin ? selectedAdmin.disabled ? "enable" : "disable" : null;

  const perform = async (nextAction: AccountAction) => {
    if (!selectedAdmin) return;
    if (!isArmedAccountAction(action, selectedAdmin.id, nextAction)) {
      setAction({ accountID: selectedAdmin.id, kind: nextAction });
      return;
    }
    setBusy(true);
    try {
      await mutateAccount(selectedAdmin.id, nextAction);
      setMessage({ tone: "success", text: `${selectedAdmin.id} ${nextAction} complete` });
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
        <h1>Accounts</h1>
        <div className="account-title-actions">
          <button className="contribute-button" onClick={() => { updateURL({add:"1"},"push"); setContributing(true); }}>+ Add account</button>
          {!operatorToken && <button className="unlock-button" onClick={() => setUnlocking(true)}>Unlock controls</button>}
          {operatorToken && <button className="operator-badge" disabled={busy} onClick={reloadPool}>{busy ? "Reloading…" : "Reload pool"}</button>}
        </div>
      </div>
      {message && <div className={classNames("account-message", message.tone)} role="status" aria-live="polite">{message.text}</div>}
      <section className="account-filters" aria-label="Filter accounts">
        <label><span>Search accounts</span><Search size={16} aria-hidden="true" /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Name, plan or ID" /></label>
        <select className="work-select" aria-label="Provider" value={providerFilter} onChange={e=>{setProviderFilter(e.target.value);updateURL({provider:e.target.value||null},"push")}}><option value="">All providers</option>{[...new Set(stats.accounts.map(a=>a.type))].sort().map(type=><option key={type} value={type}>{providerDisplay(type).label}</option>)}</select>
        <div>
          <button className={!attentionOnly ? "active" : ""} aria-pressed={!attentionOnly} onClick={() => { updateURL({ accounts: null }, "push"); setAttentionOnly(false); }}>All <b>{matching.length}</b></button>
          <button className={attentionOnly ? "active" : ""} aria-pressed={attentionOnly} onClick={() => { updateURL({ accounts: "attention" }, "push"); setAttentionOnly(true); }}>Needs attention <b>{attentionCount}</b></button>
        </div>
      </section>
      <div className={classNames("accounts-layout", selected && "inspecting")}>
        <div className="account-table" role="list" aria-label="Provider accounts" aria-hidden={mobileInspector && Boolean(selected) ? true : undefined}>
          <div className="account-row account-head" aria-hidden="true">
            <span>Account / plan</span><span>Routing</span><span>Quota used · resets in</span><span>In flight</span><span>Cache hit</span>
          </div>
          {filteredAccounts.length === 0 && <div className="empty-state">{stats.accounts.length === 0 ? "No provider accounts are connected." : "No accounts match this filter."}</div>}
          {filteredAccounts.map((account) => {
            const rowID = account.id;
            const provider = providerDisplay(account.type);
            return (
              <button
                className={classNames("account-row", selectedAccount?.id === rowID && "selected")}
                key={account.id}
                onClick={(event) => { accountTriggerRef.current = event.currentTarget; updateURL({ account: rowID }, "push"); setSelected(rowID); }}
                style={{ "--provider": provider.color } as CSSProperties}
                aria-label={`Open ${provider.label} ${nameOf(account)} details: ${accountNote(account)}`}
              >
                <span className="account-identity"><ProviderIcon type={account.type} /><b>{nameOf(account)}</b><small>{provider.label} · {account.plan_type || "No plan"}</small></span>
                <span className="route-note"><b className={`health ${account.status}`}>{stateName[account.status]}</b>{needsAttention(account) && <small>{accountNote(account)}</small>}</span>
                <span className="account-windows" data-label="Quota used · resets in"><AccountWindows account={account} compact /></span>
                <span data-label="In flight">{account.inflight ?? "—"}</span>
                <span data-label="Cache hit">{account.total_input_tokens || account.total_cached_tokens ? `${account.cache_hit_rate_pct.toFixed(0)}%` : "—"}</span>
              </button>
            );
          })}
        </div>
        {selected && mobileInspector && <button className="inspector-backdrop" aria-label="Close account details" onClick={closeInspector} />}
        {selected && (
          <aside
            ref={inspectorRef}
            className="account-inspector"
            role={mobileInspector ? "dialog" : "complementary"}
            aria-modal={mobileInspector ? true : undefined}
            aria-label={selectedAccount ? `Account details for ${selectedAccount.id}` : "Account details"}
          >
            <button ref={closeRef} className="inspector-close" onClick={closeInspector} aria-label="Close account details">Close</button>
            {selectedAccount ? (
              <>
                <span className="inspector-code">Account details · {stateName[selectedAccount.status]}</span>
                <h2 id="account-inspector-title">{nameOf(selectedAccount)}</h2>
                <p className="account-note">{accountNote(selectedAccount)}</p>
                <div className="inspector-provider"><ProviderIcon type={selectedAccount.type} />{providerDisplay(selectedAccount.type).label} · {selectedAccount.plan_type}</div>
                <div className="account-admission">{selectedAccount.account_added_at && <>Added {formatAdmission(selectedAccount.account_added_at)} · </>}Spend {money.format(selectedAccount.subscription_spend)}</div>
                <div className="inspector-windows" aria-label="Account usage reset windows">
                  <AccountWindows account={selectedAccount} />
                </div>
                {selectedAccount.secondary_window_available && <WeeklyPace account={selectedAccount} />}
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
                {selectedAdmin ? (
                  <>
                    <span className="inspector-code operator-section">Operator controls · {selectedAdmin.id}</span>
                    <div className="inspector-metrics operator-metrics">
                      <Instrument label="Score" value={selectedAccount.score.toFixed(2)} accent />
                      <Instrument label="Penalty" value={selectedAccount.penalty.toFixed(1)} danger={selectedAccount.penalty > 2} />
                      <Instrument label="Recorded output tokens" value={formatTokens(selectedAccount.total_output_tokens)} />
                      <Instrument label="Primary" value={selectedAccount.is_primary ? "Yes" : "No"} />
                    </div>
                    <details><summary>How routing is calculated</summary><pre className="score-trace">{selectedAccount.score_tooltip || selectedAdmin.score_tooltip}</pre></details>
                    {selectedAdmin.needs_verification && selectedAdmin.verification_url && (
                      <a className="verification-link" href={selectedAdmin.verification_url} target="_blank" rel="noreferrer">Verify Google account</a>
                    )}
                    <div className="operator-actions">
                      {toggleAction && <button disabled={busy} className={isArmedAccountAction(action, selectedAdmin.id, toggleAction) ? "confirm" : ""} onClick={() => perform(toggleAction)}>{isArmedAccountAction(action, selectedAdmin.id, toggleAction) ? `Confirm ${selectedAdmin.disabled ? "enable" : "disable"}` : selectedAdmin.disabled ? "Enable account" : "Disable account"}</button>}
                      <button disabled={busy || !selectedAdmin.dead} className={isArmedAccountAction(action, selectedAdmin.id, "resurrect") ? "confirm" : ""} onClick={() => perform("resurrect")}>{isArmedAccountAction(action, selectedAdmin.id, "resurrect") ? "Confirm restore" : "Restore offline account"}</button>
                      <button disabled={busy || !!selectedAccount.frozen_until} className={isArmedAccountAction(action, selectedAdmin.id, "refresh") ? "confirm" : ""} onClick={() => perform("refresh")}>{isArmedAccountAction(action, selectedAdmin.id, "refresh") ? "Confirm refresh" : "Refresh credentials"}</button>
                    </div>
                  </>
                ) : (
                  <div className="locked-inspector"><b>Operator controls are locked</b><p>Usage windows and account economics remain visible. Unlock only when you need to change pool state.</p><button onClick={() => setUnlocking(true)}>Unlock controls</button></div>
                )}
              </>
            ) : <p role="status">This account is no longer in the pool.</p>}
          </aside>
        )}
      </div>
      {contributing && <AccountContribution onClose={closeAdd} onAdded={async () => { await onAccountsChanged(); closeAdd(); }} />}
      {unlocking && <OperatorUnlock onClose={() => setUnlocking(false)} onUnlocked={(token, accounts) => { onUnlocked(token, accounts); setUnlocking(false); }} />}
    </div>
  );
}

function OperatorUnlock({ onClose, onUnlocked }: { onClose: () => void; onUnlocked: (token: string, accounts: AdminAccount[]) => void }) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      onUnlocked(token, await unlockOperator(token));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unlock failed");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="operator-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <form className="operator-dialog" onSubmit={submit} role="dialog" aria-modal="true" aria-labelledby="operator-title">
        <h2 id="operator-title">Unlock operator controls</h2>
        <p>The admin token stays in this tab and is cleared when you lock operator controls or sign out.</p>
        <input type="password" value={token} onChange={(event) => setToken(event.target.value)} autoFocus aria-label="Admin token" required />
        {error && <div className="access-error" role="alert">{error}</div>}
        <div><button type="button" onClick={onClose}>Cancel</button><button className="gold-button" disabled={busy}>{busy ? "Verifying…" : "Unlock controls"}</button></div>
      </form>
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

function EmptyChart({ label }: { label: string }) {
  return <div className="empty-chart"><span>{label}</span><i aria-hidden="true" /></div>;
}

function SignalSkeleton() {
  return <div className="signal-skeleton" aria-label="Loading signal data"><i /><i /><i /><i /></div>;
}
