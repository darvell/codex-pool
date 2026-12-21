import type { AuthenticationResponseJSON, PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON, RegistrationResponseJSON } from "@simplewebauthn/browser";
import type { AdminAccount, ClientCredential, ConsolePrincipal, FailureInsightsResponse, FriendSession, GuestPass, ModelCatalog, OperatorAPIToken, PasskeyCredential, PassportAuditEntry, PassportPrincipal, PassportUsagePoint, PoolStats, SignalAnalytics, VibeLoginSession, VibeLoginStatus } from "./types";

const FRIEND_SESSION_KEY = "friendSession";

export const storedFriendSession = (): FriendSession | null => {
  try {
    const raw = localStorage.getItem(FRIEND_SESSION_KEY);
    return raw ? (JSON.parse(raw) as FriendSession) : null;
  } catch {
    return null;
  }
};

function csrfToken() {
  return document.cookie.split("; ").find((part) => part.startsWith("pool_csrf="))?.split("=").slice(1).join("=") ?? "";
}

export async function loadAuthConfig(): Promise<{ legacy_signup: boolean; operator_exists: boolean }> {
  return decode(await fetch("/api/auth/config", { credentials: "same-origin" }));
}
export async function operatorBootstrap(username: string, email: string, password: string, displayName = ""): Promise<PassportPrincipal> {
  return decode<PassportPrincipal>(await fetch("/api/setup/operator", {
    method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin",
    body: JSON.stringify({ username, email, password, display_name: displayName }),
  }));
}
export async function passportLogin(email: string, password: string): Promise<PassportPrincipal> {
  const result = await decode<{ principal: PassportPrincipal }>(await fetch("/api/auth/login", {
    method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin",
    body: JSON.stringify({ email, password }),
  }));
  return result.principal;
}
export async function legacySignup(code: string, username: string, password: string, downloadToken = ""): Promise<PassportPrincipal> {
  const result = await decode<{ principal: PassportPrincipal }>(await fetch("/api/auth/signup", {
    method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin",
    body: JSON.stringify({ code, username, password, download_token: downloadToken }),
  }));
  return result.principal;
}
export async function beginPasskeyLogin(): Promise<{ challenge_id: string; options: PublicKeyCredentialRequestOptionsJSON }> {
  return decode(await fetch("/api/auth/passkey/begin", { method: "POST", credentials: "same-origin" }));
}
export async function finishPasskeyLogin(challengeID: string, credential: AuthenticationResponseJSON): Promise<PassportPrincipal> {
  const result = await decode<{ principal: PassportPrincipal }>(await fetch("/api/auth/passkey/finish", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-WebAuthn-Challenge": challengeID }, body: JSON.stringify(credential) }));
  return result.principal;
}
export async function beginPasskeyRegistration(password: string, label: string): Promise<{ challenge_id: string; options: PublicKeyCredentialCreationOptionsJSON }> {
  return decode(await fetch("/api/me/passkeys/register/begin", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ password, label }) }));
}
export async function finishPasskeyRegistration(challengeID: string, credential: RegistrationResponseJSON): Promise<void> {
  await decode(await fetch("/api/me/passkeys/register/finish", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken(), "X-WebAuthn-Challenge": challengeID }, body: JSON.stringify(credential) }));
}
export async function loadPasskeys(): Promise<PasskeyCredential[]> {
  return decode(await fetch("/api/me/passkeys", { cache: "no-store", credentials: "same-origin" }));
}
export async function removePasskey(id: string): Promise<void> {
  await decode(await fetch(`/api/me/passkeys/${encodeURIComponent(id)}`, { method: "DELETE", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function loadPassportMe(): Promise<PassportPrincipal> {
  return decode(await fetch("/api/auth/me", { cache: "no-store", credentials: "same-origin" }));
}
export async function passportJoin(token: string, switchAccount = false): Promise<{ principal?: PassportPrincipal; switch_required?: boolean; current?: PassportPrincipal }> {
  return decode(await fetch("/api/auth/join", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token, switch: switchAccount }) }));
}
export async function redeemMemberRecovery(token: string, password: string): Promise<PassportPrincipal> {
  const result = await decode<{ principal: PassportPrincipal }>(await fetch("/api/auth/recover", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token, password }) }));
  return result.principal;
}
export async function passportLogout(): Promise<void> {
  await decode(await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function updateMyProfile(nickname: string): Promise<PassportPrincipal> {
  return decode(await fetch("/api/me/profile", { method: "PATCH", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ nickname }) }));
}
export async function uploadMyAvatar(file: File): Promise<{ avatar_url: string }> {
  return decode(await fetch("/api/me/avatar", { method: "PUT", credentials: "same-origin", headers: { "Content-Type": file.type || "application/octet-stream", "X-CSRF-Token": csrfToken() }, body: file }));
}
export async function loadMyClients(): Promise<ClientCredential[]> {
  return decode(await fetch("/api/me/clients", { cache: "no-store", credentials: "same-origin" }));
}
export async function createMyClient(label: string): Promise<Pick<ClientCredential, "id" | "label" | "expires_at"> & { setup_token: string }> {
  return decode(await fetch("/api/me/clients", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ label }) }));
}
export async function rotateMyClient(id: string): Promise<ClientCredential & { setup_token: string }> {
  return decode(await fetch(`/api/me/clients/${encodeURIComponent(id)}/rotate`, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function revealMyClient(id: string): Promise<{ setup_token: string }> {
  return decode(await fetch(`/api/me/clients/${encodeURIComponent(id)}/reveal`, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function loadClientApiKey(setupToken: string, signal?: AbortSignal): Promise<string> {
  const config = await decode<{ access_token: string }>(await fetch(`/config/claude/${encodeURIComponent(setupToken)}`, {
    cache: "no-store", credentials: "same-origin", signal,
  }));
  if (!config.access_token) throw new Error("Couldn't load the API key. Retry setup.");
  return config.access_token;
}
export async function revokeMyClient(id: string): Promise<void> {
  await decode(await fetch(`/api/me/clients/${encodeURIComponent(id)}`, { method: "DELETE", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function loadOperatorAPITokens(): Promise<OperatorAPIToken[]> {
  return decode(await fetch("/api/operator-tokens", { cache: "no-store", credentials: "same-origin" }));
}
export async function createOperatorAPIToken(label: string, scope: "read" | "write", expiresAt?: string): Promise<{ token: OperatorAPIToken; secret: string }> {
  return decode(await fetch("/api/operator-tokens", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ label, scope, expires_at: expiresAt || undefined }) }));
}
export async function revokeOperatorAPIToken(id: string): Promise<void> {
  await decode(await fetch(`/api/operator-tokens/${encodeURIComponent(id)}`, { method: "DELETE", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function replaceOperatorAPIToken(id: string): Promise<{ token: OperatorAPIToken; secret: string }> {
  return decode(await fetch(`/api/operator-tokens/${encodeURIComponent(id)}/replace`, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}

export async function loadPasses(): Promise<GuestPass[]> {
  return decode(await fetch("/api/passes", { cache: "no-store", credentials: "same-origin" }));
}
export async function createPass(note: string, displayName: string, expiresAt: string | null): Promise<{ principal: PassportPrincipal; link: string; setup_token: string }> {
  return decode(await fetch("/api/passes", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ note, display_name: displayName, expires_at: expiresAt }) }));
}
export async function updatePass(id: string, note: string, displayName: string, expiresAt: string | null): Promise<PassportPrincipal> {
  return decode(await fetch(`/api/passes/${encodeURIComponent(id)}`, { method: "PATCH", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ note, display_name: displayName, expires_at: expiresAt }) }));
}
export async function revokePass(id: string): Promise<void> {
  await decode(await fetch(`/api/passes/${encodeURIComponent(id)}`, { method: "DELETE", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function restorePass(id: string): Promise<void> {
  await decode(await fetch(`/api/passes/${encodeURIComponent(id)}/restore`, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function rotatePassLink(id: string): Promise<{ link: string }> {
  return decode(await fetch(`/api/passes/${encodeURIComponent(id)}/rotate`, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() } }));
}
export async function loadMyUsage(hours = 168): Promise<{ hourly: PassportUsagePoint[]; excludes_passthrough: boolean }> {
  return decode(await fetch(`/api/me/usage?hours=${hours}`, { cache: "no-store", credentials: "same-origin" }));
}
export interface Ranking {
  principals: ConsolePrincipal[];
  hours: number;
  excludes_passthrough: boolean;
  provider?: string;
  models?: Array<{model: string; request_count: number; billable_tokens: number; api_equivalent_cost_usd: number}>;
}

export async function loadConsolePrincipals(hours = 168, provider = "", signal?: AbortSignal, complete = false): Promise<Ranking> {
  const params = new URLSearchParams({hours: String(hours)});
  if (provider) params.set("provider", provider);
  if (complete) params.set("complete_hours", "1");
  const result = await decode<Ranking>(await fetch(`/api/console/principals?${params}`, { cache: "no-store", credentials: "same-origin", signal }));
  if (provider && result.provider !== provider) throw new Error("Provider breakdown unavailable");
  return result;
}
export async function createMemberLink(email: string, displayName: string, purpose: "onboard" | "recover"): Promise<{ principal: PassportPrincipal; link: string; expires_at: string }> {
  return decode(await fetch("/api/console/members", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify({ email, display_name: displayName, purpose }) }));
}
export async function loadConsolePrincipalUsage(id: string, hours = 168): Promise<{ principal: PassportPrincipal; hourly: PassportUsagePoint[]; excludes_passthrough: boolean }> {
  const result = await decode<{ principal: PassportPrincipal; hourly: PassportUsagePoint[] | null; excludes_passthrough: boolean }>(await fetch(`/api/console/principals/${encodeURIComponent(id)}/usage?hours=${hours}`, { cache: "no-store", credentials: "same-origin" }));
  return { ...result, hourly: result.hourly ?? [] };
}
export async function loadConsoleAudit(): Promise<PassportAuditEntry[]> {
  return decode(await fetch("/api/console/audit", { cache: "no-store", credentials: "same-origin" }));
}
export async function loadAnalyticsHealth(signal?: AbortSignal): Promise<{ health: { state: "CURRENT" | "LAGGING" | "FAULTED" | "GAP"; outbox_depth: number; oldest_outbox_at?: string; fault?: string; last_reconciliation?: { checked_at: string; clean: boolean; detail?: string } }; accounting_gaps: Array<{ started_at: string; ended_at?: string; reason: string }>; active_gap?: { started_at: string; reason: string } | null }> {
  return decode(await fetch("/api/console/analytics-health", { signal, cache: "no-store", credentials: "same-origin" }));
}
export async function setPrincipalStatus(id: string, status: "active" | "suspended", kind?: "operator" | "member" | "guest"): Promise<PassportPrincipal> {
  return decode(await fetch(`/api/principals/${encodeURIComponent(id)}`, { method: "PATCH", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }, body: JSON.stringify(kind === undefined ? { status } : { status, kind }) }));
}

async function decode<T>(response: Response): Promise<T> {
  const data = (await response.json().catch(() => null)) as T | { error?: string } | null;
  if (!response.ok) {
    const message = data && typeof data === "object" && "error" in data ? data.error : null;
    throw new Error(message || `${response.status} ${response.statusText}`);
  }
  return data as T;
}

export async function exchangeLegacySession(downloadToken: string): Promise<PassportPrincipal> {
  const result = await decode<{ principal: PassportPrincipal }>(await fetch("/api/auth/legacy", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ download_token: downloadToken }) }));
  return result.principal;
}

export function clearFriendSession() {
  localStorage.removeItem("friendCode");
  localStorage.removeItem("friendEmail");
  localStorage.removeItem(FRIEND_SESSION_KEY);
}

export async function loadPoolStats(): Promise<PoolStats> {
  return decode(await fetch("/api/pool/stats", { credentials: "same-origin", cache: "no-store" }));
}

export async function loadQuotaWaste(days = 30, signal?: AbortSignal): Promise<import("./types").QuotaWasteResponse> {
  return decode(await fetch(`/api/pool/quota-waste?days=${days}`, { signal, credentials: "same-origin", cache: "no-store" }));
}

export async function loadFailureInsights(hours = 168, limit = 100): Promise<FailureInsightsResponse> {
  const insights = await decode<FailureInsightsResponse>(await fetch(`/api/pool/failure-insights?hours=${hours}&limit=${limit}`, { credentials: "same-origin", cache: "no-store" }));
  return { ...insights, groups: insights.groups ?? [], total: insights.total ?? 0 };
}

export async function loadSignalAnalytics(): Promise<SignalAnalytics> {
  const signal = await decode<SignalAnalytics>(await fetch("/api/pool/signal?weeks=6", { credentials: "same-origin", cache: "no-store" }));
  return {
    ...signal,
    economics: signal.economics ?? [],
    hourly: signal.hourly ?? [],
    origin_weekly: signal.origin_weekly ?? [],
    model_daily: signal.model_daily ?? [],
    quota_capacity: signal.quota_capacity ?? [],
    model_efficiency: signal.model_efficiency ?? [],
    reset_observations: signal.reset_observations ?? [],
    quota_generated_at: signal.quota_generated_at,
  };
}

export async function loadModelCatalog(personal = false): Promise<ModelCatalog> {
  const catalog = await decode<ModelCatalog>(await fetch(personal ? "/api/me/models" : "/api/pool/catalog", { credentials: "same-origin", cache: "no-store" }));
  return { models: catalog.models ?? [] };
}

export async function loadAdminAccounts(): Promise<AdminAccount[]> {
  return decode(await fetch("/admin/accounts", { credentials: "same-origin", cache: "no-store" }));
}

async function accountPost(path: string) {
  const response = await fetch(path, {
    method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken() },
  });
  if (!response.ok) await decode(response);
}

export function mutateAccount(accountID: string, action: "enable" | "disable" | "resurrect" | "refresh") {
  return accountPost(`/admin/accounts/${encodeURIComponent(accountID)}/${action}`);
}

export interface AccountContributionResult {
  success?: boolean;
  account_id?: string;
  oauth_url?: string;
  verifier?: string;
  state?: string;
	  session_id?: string;
	  status?: "pending" | "exchanging" | "complete" | "error";
	  error?: string;
	  verification_url?: string;
}

export async function contributeAPIKey(provider: "kimi" | "minimax" | "zai" | "xiaomi" | "opencode_go" | "mistral", apiKey: string) {
  // The backend route uses a hyphen (opencode-go); the pool type uses an underscore.
  const route = provider === "opencode_go" ? "opencode-go" : provider;
  return decode<AccountContributionResult>(await fetch(`/api/pool/accounts/${route}/add`, {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: JSON.stringify({ api_key: apiKey }),
  }));
}

export async function contributeGrok(authJSON: string) {
  return decode<AccountContributionResult>(await fetch("/api/pool/accounts/grok/add", {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: JSON.stringify({ auth_json: authJSON }),
  }));
}

export async function startAccountOAuth(provider: "codex" | "claude") {
  return decode<AccountContributionResult>(await fetch(`/api/pool/accounts/${provider}/add`, {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: "{}",
  }));
}

export async function exchangeAccountOAuth(provider: "codex" | "claude", code: string, verifier: string) {
  return decode<AccountContributionResult>(await fetch(`/api/pool/accounts/${provider}/exchange`, {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: JSON.stringify({ code, verifier }),
  }));
}

export async function startVibeLogin(signal?: AbortSignal) {
  return decode<VibeLoginSession>(await fetch("/api/pool/accounts/mistral-vibe/start", {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: "{}",
    signal,
  }));
}

export async function vibeLoginStatus(sessionID: string, signal?: AbortSignal) {
  return decode<VibeLoginStatus>(await fetch("/api/pool/accounts/mistral-vibe/status", {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: JSON.stringify({ session_id: sessionID }),
    signal,
  }));
}

export async function startAntigravityOAuth() {
  return decode<AccountContributionResult>(await fetch("/api/pool/accounts/antigravity/add", {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: "{}",
  }));
}

export async function antigravityOAuthStatus(sessionID: string) {
  return decode<AccountContributionResult>(await fetch("/api/pool/accounts/antigravity/status", {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
    body: JSON.stringify({ session_id: sessionID }),
  }));
}

export async function exchangeAntigravityOAuth(sessionID: string, value: string, state: string) {
  const trimmed = value.trim();
  const isCallback = /^https?:\/\//i.test(trimmed);
  return decode<AccountContributionResult>(await fetch("/api/pool/accounts/antigravity/exchange", {
    method: "POST",
    credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
	    body: JSON.stringify({ session_id: sessionID, ...(isCallback ? { callback_url: trimmed } : { code: trimmed, state }) }),
  }));
}

export async function reloadAccounts() {
  await accountPost("/admin/reload");
}

export type ImpactKind = "login" | "model" | "origin" | "workload";
export interface ImpactRow {
  kind: ImpactKind; person?: string; label: string; only: number; shared: number;
  events: number; billable: number; cached: number; output: number; reasoning: number; value: number; last: number;
}
export interface ImpactSeat {
  accounts: string[]; plan: string; points: number; steps: number; seconds: number; latest: number;
  breaks: number; mixed: Partial<Record<ImpactKind, number>>; rows: ImpactRow[];
}
export interface ImpactReport {
  as_of: string; incomplete: boolean; names: Record<string, string>; seats: ImpactSeat[];
}
export async function loadQuotaImpact(provider: string, window: string, hours: number, signal: AbortSignal): Promise<ImpactReport> {
  const query = new URLSearchParams({ provider, window, hours: String(hours) });
  return decode(await fetch(`/api/pool/quota-impact?${query}`, { signal, credentials: "same-origin", cache: "no-store" }));
}
