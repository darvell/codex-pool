export type Provider = "codex" | "claude" | "gemini" | "antigravity" | "kimi" | "minimax" | "zai" | "xiaomi" | "grok" | "adverserial" | "opencode_go" | "mistral" | "mistral_vibe" | "subq";

export interface QuotaWasteWindow {
  key: string;
  kind: string;
  used_fraction?: number;
  remaining_fraction?: number;
  reset_at?: string;
  last_observed_at: string;
  status: string;
  unused_percent?: number;
  closed_window_count?: number;
  last_closed_at?: string;
  last_closed_unused_percent?: number;
  closed_mean_unused_percent?: number;
  recent_resets?: {at: string; unused_percent: number}[];
  confidence: string;
  source: string;
}
export interface QuotaWasteAccount {
  id: string;
  seat_id?: string;
  provider: string;
  plan?: string;
  status: string;
  health: string;
  windows: QuotaWasteWindow[];
}
export interface QuotaWasteCandidate {
  seat_id: string;
  provider: string;
  plan: string;
  removes_accounts: string[];
  eligibility: string;
  rationale: string[];
  confidence: string;
  projected_peak_load?: number;
  monthly_saving_known: boolean;
  independent_scenario: boolean;
  review_burden: number;
  usable_samples?: number;
  observation_count?: number;
  observed_peak?: number;
}
export interface QuotaWasteResponse {
  schema_version: number;
  generated_at: string;
  days: number;
  accounts: QuotaWasteAccount[];
  candidates: QuotaWasteCandidate[];
  coverage: { accounts?: number; observations?: number; fresh_observations?: number; first_observed_at?: string; last_observed_at?: string };
  gaps: string[];
  confidence: string;
  methodology: string;
  warning: string;
}

export interface VibeLoginSession {
  session_id: string;
  oauth_url: string;
  expires_at: string;
}

export interface VibeLoginStatus {
  status: "pending" | "complete" | "expired" | "denied" | "error";
  account_id?: string;
  error?: string;
}

export interface PassportPrincipal {
  id: string;
  kind: "operator" | "member" | "guest";
  status: "active" | "suspended" | "expired";
  display_name?: string;
  username?: string;
  email?: string;
  expires_at?: string | null;
  avatar_url?: string;
}

export interface ConsolePrincipal {
  id: string;
  kind: "operator" | "member" | "guest";
  status: "active" | "suspended" | "expired";
  note: string;
  source?: "migrated_credential" | "legacy_code_signup" | "operator_invite" | "guest_pass" | "operator_bootstrap";
  display_name?: string;
  username?: string;
  email?: string;
  avatar_url?: string;
  expires_at?: string | null;
  created_at: string;
  last_seen_at?: string;
  billable_tokens: number;
  request_count: number;
  api_equivalent_cost_usd: number;
}

export interface PassportAuditEntry {
  id: string;
  actor_id: string;
  action: string;
  subject_id: string;
  at: string;
  detail?: string;
}

export interface GuestPass {
  id: string;
  note: string;
  source?: "migrated_credential" | "legacy_code_signup" | "operator_invite" | "guest_pass" | "operator_bootstrap";
  display_name?: string;
  avatar_url?: string;
  status: "active" | "suspended" | "expired";
  expires_at?: string | null;
  created_at: string;
  created_by: string;
  link: string;
  clients: number;
}

export interface PasskeyCredential {
  id: string;
  label: string;
  created_at: string;
  last_used_at?: string;
}

export interface ClientCredential {
  id: string;
  label: string;
  status: string;
  expires_at?: string | null;
  created_at: string;
  last_seen_at?: string;
}

export interface OperatorAPIToken {
  id: string;
  principal_id: string;
  label: string;
  scope: "read" | "write";
  status: "active" | "revoked" | "expired";
  created_at: string;
  expires_at: string;
  last_used_at?: string;
}

export interface PassportUsagePoint {
  hour: string;
  account_type: string;
  client_credential_id: string;
  billable_tokens: number;
  request_count: number;
  api_equivalent_cost_usd: number;
}

export interface FriendSession {
  public_url: string;
  origin_id: string;
  download_token: string;
  auth_json: string;
  gemini_auth_json: string;
  gemini_api_key: string;
  claude_api_key: string;
  pi_models_json: string;
  cute_code_settings_json: string;
}

export interface AccountStats {
  alias?: string;
  id: string;
  type: Provider;
  plan_type: string;
  status: "healthy" | "degraded" | "cooldown" | "verify" | "dead" | "frozen" | "disabled" | "reserved";
  frozen_until?: string;
  astra_flag?: { since: string; next_check: string };
  inflight?: number;
  penalty: number;
  primary_window_used_pct: number;
  secondary_window_used_pct: number;
  primary_window_available: boolean;
  secondary_window_available: boolean;
  primary_reset_minutes: number;
  secondary_reset_minutes: number;
  primary_window_minutes: number;
  secondary_window_minutes: number;
  primary_pace_ratio: number;
  secondary_pace_ratio: number;
  account_added_at?: string;
  total_input_tokens: number;
  total_cached_tokens: number;
  total_output_tokens: number;
  total_reasoning_tokens: number;
  total_billable_tokens: number;
  cache_hit_rate_pct: number;
  score: number;
  score_tooltip?: string;
  is_primary: boolean;
  subscription_cost_monthly: number;
  subscription_spend: number;
  subscription_billing_cycles: number;
  subscription_label: string;
  api_cost_estimate: number;
  api_cost_last_30d: number;
  roi: number;
  credits_balance?: number;
  credits_unlimited?: boolean;
  credits_as_of?: string;
  credits_available?: boolean;
  credit_backed?: boolean;
  reset_credits_available?: number;
  reset_credit_expirations?: string[];
  reset_credits_known?: boolean;
  quota_windows?: QuotaWindow[];
}

export interface QuotaWindow {
  label: string;
  used_pct: number;
  reset_minutes: number;
  window_minutes: number;
}

export interface FailureInsight {
  account_id: string;
  provider: string;
  model?: string;
  error_class: string;
  error_domain: string;
  error_code: string;
  outcome: string;
  attempts: number;
  last_seen_at: string;
}

export interface FailureInsightsResponse {
  since: string;
  until: string;
  total: number;
  groups: FailureInsight[];
}

export interface PoolStats {
  total_accounts: number;
  active_accounts: number;
  total_pool_users: number;
  last_24h_tokens: number;
  hourly_tokens?: Record<string, number> | null;
  provider_requests?: Record<string, Record<string, number>> | null;
  provider_tokens?: Record<string, number> | null;
  accounts: AccountStats[];
  aggregate: {
    total_input_tokens: number;
    total_cached_tokens: number;
    total_output_tokens: number;
    total_reasoning_tokens: number;
    total_billable_tokens: number;
    overall_cache_hit_rate_pct: number;
    total_api_cost: number;
    total_subscription_cost: number;
    total_subscription_monthly: number;
    overall_roi: number;
    economics?: EconomicsSummary;
  };
  capacity_analysis?: {
    total_samples: number;
    model_formula: string;
    plans: Record<string, {
      sample_count: number;
      confidence: "low" | "medium" | "high";
      total_input_tokens: number;
      total_output_tokens: number;
      total_cached_tokens: number;
      total_reasoning_tokens: number;
      output_multiplier: number;
      estimated_5h_capacity: number;
      estimated_7d_capacity: number;
    }>;
  };
  cyber_policy?: {
    healthy: boolean;
    cyber_candidates_available: number;
    counters: Record<string, number>;
  };
  generated_at: string;
}

export interface ModelDescriptor {
  id: string;
  name?: string;
  protocol: string;
  contextWindow?: number;
  max_context_window?: number;
  description?: string;
  provider: Provider;
  upstream_id?: string;
  max_output_tokens?: number;
  protocols?: string[];
  modalities?: string[];
  capabilities?: Record<string, boolean>;
  supported_mime_types?: string[];
  recommended?: boolean;
  quota_remaining_fraction?: number;
  aliases?: string[];
  supporting_accounts?: number;
  available_accounts?: number;
  available_now: boolean;
  next_reset_at?: string;
  stale?: boolean;
}

export interface ModelCatalog {
  models: ModelDescriptor[];
}

export interface SignalEconomicsPoint {
  date: string;
  daily_api_value: number;
  daily_tokens?: number;
  daily_subscription_cost?: number;
  matched_api_value?: number;
  priced_subscriptions?: number;
  unpriced_subscriptions?: number;
  cumulative_api_value: number;
  cumulative_subscription_spend: number;
  provider_api_value: Record<string, number>;
}

export interface HourlyUsage {
  hour: string;
  account_type: Provider | "unknown";
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  reasoning_tokens: number;
  billable_tokens: number;
  request_count: number;
}

export interface OriginWeeklyUsage {
  week_start: string;
  origin_id: string;
  account_id: string;
  account_type: Provider | "unknown";
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  reasoning_tokens: number;
  billable_tokens: number;
  request_count: number;
}

export interface ModelDailyUsage {
  date: string;
  account_type: Provider | "unknown";
  model: string;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  reasoning_tokens: number;
  request_count: number;
  cost_usd: number;
}

export interface QuotaCapacityPoint {
  week_start: string;
  account_type: Provider | "unknown";
  plan_type: string;
  window_minutes: number;
  estimated_window_tokens: number;
  estimated_weekly_tokens: number;
  low_estimate_tokens: number;
  high_estimate_tokens: number;
  observed_quota_pct: number;
  interval_count: number;
  request_count: number;
  confidence: "low" | "medium" | "high";
}

export interface ModelQuotaEfficiency {
  account_type: Provider | "unknown";
  model: string;
  tokens: number;
  request_count: number;
  api_value: number;
  observed_quota_pct: number;
  api_value_per_quota_pct: number;
  relative_subsidy: number;
  interval_count: number;
  confidence: "low" | "medium" | "high";
}

export interface ResetObservation {
  account_id: string;
  account_type: Provider | "unknown";
  observed_at: string;
  expected_at?: string;
  deviation_minutes?: number;
  from_used_pct: number;
  to_used_pct: number;
  timing: "early" | "late" | "on_time" | "observed";
}

export interface EconomicsSummary {
  since: string;
  api_value: number;
  subscription_spend: number;
  recent_api_value: number;
  recent_subscription_cost: number;
  current_monthly: number;
  estimated_cycles: number;
  recorded_cycles: number;
  unknown_accounts: number;
  uncovered_value: number;
}

export interface SignalAnalytics {
  economics_summary?: EconomicsSummary;
  generated_at: string;
  origin_data_since: string;
  economics: SignalEconomicsPoint[];
  hourly: HourlyUsage[];
  origin_weekly: OriginWeeklyUsage[];
  model_daily: ModelDailyUsage[];
  quota_capacity: QuotaCapacityPoint[];
  model_efficiency: ModelQuotaEfficiency[];
  reset_observations: ResetObservation[];
  quota_generated_at?: string;
}

export interface AdminAccount {
  id: string;
  public_id: string;
  email?: string;
  account_id?: string;
  type: Provider;
  plan_type: string;
  disabled: boolean;
  dead: boolean;
  inflight: number;
  expires_at?: string;
  last_refresh?: string;
  penalty: number;
  score: number;
  score_tooltip?: string;
  is_primary: boolean;
  needs_verification?: boolean;
  verification_url?: string;
  usage: Record<string, unknown>;
  totals: Record<string, number>;
}
