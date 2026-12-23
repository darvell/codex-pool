<p align="center">
  <img src="logo.png" alt="codex-pool" width="400">
</p>

<h1 align="center">codex-pool</h1>

<p align="center">
  <strong>Pool your accounts. Share with friends. Never swap credentials again.</strong>
</p>

---

A reverse proxy that distributes coding-agent sessions across pooled provider accounts. Got three Codex accounts? Five Claude logins? The proxy spreads your usage across all of them automatically - no manual switching, no juggling auth files. Google subscription accounts use the Antigravity sign-in flow; Gemini remains the API-key provider.

The setup dashboard configures **Codex CLI**, **Claude Code**, **Gemini CLI**, **Grok Build**, **Pi**, and **Cute Code**. Grok Build runs through the proxy without its own login and can select the other pool models; Pi merges pool providers into its existing `models.json`.

For browser, mobile, or CLI speech-to-speech agents, see [Realtime voice agents through codex-pool](docs/realtime-voice-agent.md). It uses a pooled ephemeral secret followed by a direct WebRTC session.

## Pool failure insights API

Authenticated members and admins can query `GET /api/pool/failure-insights` for aggregate provider failure attempts. The optional `hours` (1–8784) and `limit` (1–500) parameters control the time window and group count. Responses include hashed account IDs, provider/model, normalized error class/domain/code, outcome, attempt count, and last-seen timestamp; request/response bodies and credentials are never persisted.

---

## Why

You hit rate limits. You have multiple accounts. Swapping credentials is annoying.

Or maybe you want to pool accounts with friends - everyone throws their accounts into the pot, everyone benefits from the combined capacity.

**codex-pool** handles it:
- Distributes sessions across all your accounts for each service
- Routes to whichever account has capacity
- Keeps healthy Codex conversations on their current account to preserve cache affinity
- Auto-refreshes tokens before they expire
- Proxies WebSocket upgrades (including Codex Responses WS and realtime `/ws` flows)
- Tracks usage so you can see who's burning through quota

---

## Codex account selection

New conversations share eligible seats in proportion to remaining capacity. The baseline ratios are 5:2:1 for Pro Max, Pro and Pro Lite. A half-used Pro therefore has the same weight as a fresh Lite when reset schedules and health match. The tighter of the weekly and five-hour windows governs remaining capacity. The pool favors earlier weekly resets, treating the last day as one day to avoid a last-minute spike. In-flight work, recent failures, slow responses and overload recovery reduce weight. The account inspector shows relative weight, not a guaranteed fraction of tokens.

At 95% five-hour or 99% weekly usage, a Codex seat normally stops taking work. If Codex reports a positive usable credit balance or unlimited credits, the seat stays eligible with one Pro Lite baseline share, adjusted for health and load but not for weekly reset timing. This is a routing weight, not a conversion from credits to plan percentage. Provider denials, spending controls and cooldowns still apply. A zero balance or 15 minutes without a credit reading removes the extra share. Banked resets keep their existing redemption rules.

Providers shows the original window percentages and the separate extra usage balance. **Credit-backed** means the seat can route past the local cutoff, not that a particular request was charged to credits. The pool does not purchase credits or change reload settings.

Existing chats keep their eligible seat through quota pacing changes, large requests, reconnects and account-file reloads. A seat at a hard limit, disabled or unavailable for the requested model or service tier cannot keep the turn. New independent work can move; a linked turn that cannot be safely replayed requires a client resend. A request without a stable conversation or session key cannot be matched across connections.

### Flagged Astra accounts

GPT-6.3 Astra requests from all pool users share the eligible seats that passed the audio check. Advertising the model is not sufficient. The pool checks newly discovered physical seats before serving Astra and retries inconclusive results hourly when eligible. An authentication failure or timeout is not evidence of an audio rejection. Aliases share one verification result and count once toward Astra coverage.

A Codex seat that rejects `gpt-6.3-astra` audio with `invalid_value` on `input` and “Audio input is not supported by this model.” is **Flagged** in Providers. This is a capability mismatch, not proof of a particular substitute model. The pool excludes that physical seat from both GPT-6.3 Astra and GPT-6.2 Sol, including aliases, pinned conversations and retries. Sol uses the confirmed flag as a precaution, not as a separate verification result. Pending or inconclusive checks alone do not block Sol. Luna and other models remain eligible. Safe pre-output retries keep the requested model. If no eligible seat remains, the pool does not substitute another model.

The flag and next check survive reloads and restarts in the usage database. Starting one hour after rejection, the pool checks each eligible flagged seat hourly using only an embedded 2.1-second synthetic MP3. The check never fails over or uses customer audio. Only a completed GPT-6.3 Astra response identifying the tones in order clears the flag. Failures and timeouts leave it blocked. `/api/pool/stats` exposes `astra_flag.since` and `astra_flag.next_check` only while flagged.

### Codex overload freezes

The pool freezes a physical Codex seat for 120 hours when its observed overload rate stays above 10% for at least 30 minutes. The rate is explicit overloads divided by completed plus explicitly overloaded turns across all chats and aliases, including turns without conversation IDs. Retries on the same seat count once per request. Ordinary throttling, quota exhaustion and generic processing errors do not count.

The rate uses the current minute and 34 preceding minutes. An overload starts the streak; another must confirm it after 30 minutes. At least three overloads must be spaced five minutes or more apart. A rate at or below 10%, 25 minutes without outcomes, or 35 minutes without a qualifying overload resets the streak. Short overload recovery still applies while collecting evidence.

The freeze blocks new traffic, including warm chats, last-resort routing, probes, refreshes, polling and credit redemption. Existing responses can finish. The usage database preserves recent counts and deadlines through restarts. `/status` and operator account details show the UTC deadline. Clearing ordinary cooldowns cannot override it. Evidence starts fresh after expiry.

## Using the dashboard

- **Overview:** compare every provider, including idle ones. Traffic covers 23 closed hours plus the current partial hour. Request share is a share of recorded requests, not capacity. Select a row to open Providers.
- **Providers:** signed-in operators can reload the pool or open an account and confirm an action directly. No separate admin token is needed. Codex rows show the full email when available. Search by email or workspace ID, or open a row to copy the workspace ID. To reconnect, use **Add account** and sign in to Codex again. An operator login with the same email and workspace replaces the credentials in place, keeping the alias, history and restrictions. A different email or workspace creates a separate account. Select a provider for Quota and Usage. Peach dots mark the possible gap between the 99% routing cutoff and reset if average use continues. Usage compares people and models by billable tokens and estimated API value over 24 hours, 7 days or 30 days. A person opens in Members with the same period across all providers.
- **Insights:** opens on Spend. Switch the daily chart between estimated API cost, token burn and subscriptions. Pool totals include today, yesterday, the last 7 and 30 UTC dates and all history. Open the calendar breakdown for individual days, Monday weeks and months. The subsidy estimate includes only usage matched to priced seats. Usage compares complete hours, Capacity shows cutoff risk by plan, and Failures separates terminal records from other attempts.
- **Quota waste:** compare primary or secondary reset history by account, then check whether a plan could absorb one fewer seat. Current remaining quota is not waste.
- **Guest passes:** share the invitation link, not your own device credentials. Set an expiry for temporary access. A guest opens Setup after joining. Revoking the pass cuts off its clients.
- **Setup:** choose your tool and check the operating system. If the tool isn't installed, select the install option. Copy the command into a private terminal, open the tool and send a message. **Check your usage** shows the last seven days. An invite already includes a default device. Use **Add device** for a separate key on another machine. Keep setup URLs private.
- **Models → Use model:** choose a text model and download a Python, TypeScript or curl example. Set `POOL_API_KEY` in the process environment using Setup. The example contains the selected routing ID and pool URL, not the key. Admin API keys are for management, not model requests.

## Quick Start

### 1. Add your accounts

```bash
mkdir -p pool/codex pool/claude pool/gemini pool/antigravity pool/opencode_go pool/mistral

# Codex accounts
cp ~/.codex/auth.json pool/codex/work.json
cp ~/backup/.codex/auth.json pool/codex/personal.json

# Claude accounts
cp ~/.claude/credentials.json pool/claude/main.json

# Gemini accounts
cp ~/.gemini/oauth_creds.json pool/gemini/main.json

# OpenCode Go subscription (API key from https://opencode.ai/auth)
cat > pool/opencode_go/main.json <<'EOF'
{"api_key": "sk-..."}
EOF
chmod 600 pool/opencode_go/main.json

# Mistral paid API key (from https://console.mistral.ai)
cat > pool/mistral/main.json <<'EOF'
{"api_key": "..."}
EOF
chmod 600 pool/mistral/main.json
```

Structure:
```
pool/
├── codex/
│   ├── work.json
│   └── personal.json
├── claude/
│   └── main.json
└── gemini/
    └── main.json
```

### 2. Run it

Build the frontend before compiling the Go binary, which embeds `web/dist`.

```bash
(cd web && npm ci && npm run build)
go build && ./codex-pool
```

### 3. Point your CLI

**Codex** - `~/.codex/config.toml`:
```toml
model_provider = "codex-pool"
chatgpt_base_url = "http://127.0.0.1:8989/backend-api"

[model_providers.codex-pool]
name = "OpenAI via codex-pool proxy"
base_url = "http://127.0.0.1:8989/v1"
wire_api = "responses"
requires_openai_auth = true
```

**Claude Code**:
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8989"
export ANTHROPIC_API_KEY="pool"
```

**Gemini CLI**:
```bash
export CODE_ASSIST_ENDPOINT="http://127.0.0.1:8989"
```

**Google Antigravity account**: open the dashboard, choose "Contribute an account", then press "Google Antigravity". The popup completes the callback automatically. Pasting the callback URL remains available when popups are blocked.

The sign-in flow uses Antigravity's shipped Google OAuth client and its fixed `http://localhost:51121/oauth-callback` redirect, matching CLIProxyAPI and VibeProxy. When the pool runs on the same machine as the browser, the popup completes on its own. For a remote pool, paste the failed localhost callback URL into the contribution dialog; the state and PKCE verifier are still checked before exchange.

`ANTIGRAVITY_OAUTH_CLIENT_ID`, `ANTIGRAVITY_OAUTH_CLIENT_SECRET`, and `ANTIGRAVITY_OAUTH_REDIRECT_URI` remain available for tests or a separately registered Google OAuth client. `ANTIGRAVITY_CLIENT_VERSION` overrides the Antigravity client version used in upstream requests. `UPSTREAM_ANTIGRAVITY_BASE`, `UPSTREAM_ANTIGRAVITY_DAILY_BASE`, and `UPSTREAM_ANTIGRAVITY_ONBOARD_BASE` override the production, generation, and onboarding Cloud Code Assist hosts.

---

## Pool Passport

Members sign in with a username or email and may add a passkey. Members and operators can create revocable guest passes whose magic links open the pool directly. Each principal can keep separately labelled client credentials and inspect token usage over time; operators can manage principals, provider accounts, passes, audit events, and analytics health from the Signal Room. Pulse ranks the ten heaviest pool users over the last seven days by billable tokens and links into Members; the roster shows display names with roles, distinguishes unclaimed migrated credentials, and filters account categories without removing them from pool-wide totals. Hashed origin analytics remain available in Insights for IP-based demand analysis.

Existing pool-user IDs and credentials migrate into guest principals. During the migration window, the former `friend_code` lets an existing holder choose a username and password; when the browser still has its old setup token, Passport claims the same principal ID and preserves its history. The code never authorizes ordinary API or provider requests. Clear it after migration to disable further account claims while the independently persisted analytics salt keeps historical origin hashes stable.

Pool status economics now compare full tracked API-equivalent history with a
sparse subscription-rate/payment ledger and show a separate last-30-days
run-rate view. Backfilled rates are estimates, not invoices; see
[Pool status economics](docs/pool-economics.md) for coverage, corrections, and
pricing limitations. Operators also have independent [Quota Waste Insights](docs/quota-waste.md)
for bounded expired-quota observations and conservative, non-additive seat scenarios.

---

## Configuration

```toml
listen_addr = "127.0.0.1:8989"
pool_dir = "pool"
db_path = "./data/proxy.db"
public_url = "https://pool.example.com"

# Migration-only salt seed. Remove only after Passport has persisted analytics_salt.
friend_code = "former-secret"

[pool_users]
jwt_secret = "32-char-secret-for-existing-tokens"
storage_path = "./data/pool_users.json"
```

Set `POOL_AUTH_ENCRYPTION_KEY` to a stable 32-byte secret (hex or base64) before starting Passport. `ADMIN_TOKEN` remains the break-glass operator credential.

`UPSTREAM_FIRST_BYTE_TIMEOUT_SECONDS` bounds how long the pool waits for upstream response headers, a websocket handshake, or the first upstream websocket frame. The default is 30 seconds, which is inside Cloudflare's roughly 100 second proxy timeout, so a silent upstream is returned as JSON `upstream_timeout` (HTTP 504) or a websocket error frame instead of an HTML 524 page. An HTTP request first retries once on another account when one is available, so the worst case is two deadlines. Set it to `0` to wait forever. This is not the mid-stream idle timer: `STREAM_IDLE_TIMEOUT_SECONDS` and `WEBSOCKET_IDLE_TIMEOUT_SECONDS` still default to off so a long generation is not cut after it has started. `PROXY_REQUEST_TIMEOUT_SECONDS` and `PROXY_STREAM_TIMEOUT_SECONDS` likewise still default to off.

A Codex `previous_response_id` is valid only on the socket that minted it. On a Codex Responses websocket, same-account overload recovery and cyber-account swaps never forward that id. If the client frame still carries it and does not contain a pool context envelope, or it also contains a tool result that is not that envelope and is not paired with a tool call in the same input, the pool does not strip the id and send only this turn's input, and it does not rebuild the turn from recorded history. Recorded output items belong to the previous upstream. A tool-result delta forwarded that way is rejected with `No tool call found for function call output`, and a message-only delta would succeed while dropping the conversation. The pool returns `error.code` `previous_response_not_found` without dialing, which is the signal Pi already uses to resend the full conversation without the id. That resend, and any other frame that never carried the id, is forwarded unchanged so native context can be re-expanded for the new account. A frame that carries both the id and a `codex-pool-context-v1:` envelope keeps the client's input, drops the id, and is expanded for the new account.

Relays that are not Codex Responses still rebuild a covering transcript from history the pool has actually seen and drop the id. History that exceeds 256 items or 8 MiB is discarded rather than replayed as a partial tail. A cached delta that cannot be rebuilt returns the same `previous_response_not_found` code. Keeping the id on a new socket hard-fails the turn. Stripping it and forwarding the delta alone would succeed without the conversation.

Environment variable `PROXY_MAX_INMEM_BODY_BYTES` controls the ordinary replay buffer ceiling. Default is 16777216 (16 MiB). Large `/v1/responses` requests use bounded temporary files instead: `PROXY_MAX_WIRE_BODY_BYTES` limits compressed/on-wire bytes and `PROXY_MAX_SPOOL_BODY_BYTES` independently limits decoded JSON (both default to 1073741824, 1 GiB); transformed output has 1 MiB of fixed headroom. `PROXY_RESPONSES_BODY_TIMEOUT_SECONDS` bounds upload/decompression time (default 120 seconds). Zstd decoding uses one worker and a 64 MiB maximum window, so frames requiring larger windows are rejected as resource admission even when their decoded byte count would fit. Disk-backed pooled Responses currently require `stream=true`; every decoded request that fits the RAM ceiling returns to the existing buffered retry/aggregation path. `/v1/responses/compact` retains its dedicated buffered validation path. Oversized model routes needing provider-specific whole-object transforms are rejected rather than forwarded in the wrong shape. See [Oversized Responses HTTP replay](docs/responses-replay.md) for architecture, limits, deployment guidance, and production uncertainties.

### Codex upstream TLS

The default and `CODEX_TLS_FINGERPRINT=rustls` use a Go uTLS ClientHello modeled on rustls, not a Rust runtime. Codex Responses, compaction, usage, and Realtime use an HTTP/2 pool with idle probes. Only a pre-request ALPN mismatch selects HTTP/1.1. WebSockets use a separate HTTP/1.1 Upgrade connection without ALPN, including passthrough and reconnects. OAuth exchange and refresh use the profile over direct egress, never `CODEX_PROXY_URL`. Anthropic keeps its Node.js profile. `CODEX_TLS_FINGERPRINT=bun` restores the previous Anthropic-only default; `standard` disables both profiles. Changes take effect at startup.

Fresh connections measured on `https://kittens.sh/api/all` against rustls 0.23.46 (aws-lc-rs 1.18.1) and reqwest 0.12.28, matching the versions in Codex CLI 0.173.0:

| ClientHello | JA4 (both clients) | Bytes |
| --- | --- | ---: |
| HTTP (`h2`, `http/1.1`) | `t13d1011h2_61a7ad8aa9b6_0d308c48d2a3` | 1480 |
| WebSocket TLS (no ALPN) | `t13d101000_61a7ad8aa9b6_0d308c48d2a3` | 1462 |

The HTTP/2 fingerprint is `2:0;4:2097152;5:16384;6:16384|5177345|0|m,s,a,p`. It matches a loopback Responses POST from Codex CLI 0.173.0 using a test CA and the reqwest reference on kittens.sh. This sets a 2 MiB stream window, 5 MiB connection window, 16 KiB maximum frame and response header list sizes, and pseudo-headers in `:method`, `:scheme`, `:authority`, `:path` order. Only the Codex HTTP/2 pool uses these settings.

These measurements cover fresh TLS handshakes and initial HTTP/2 frames, not resumed sessions, arbitrary header order, or byte-for-byte equivalence. TLS extension order varies, so JA3 is not stable.

`go test -run '^Test(Rustls|CodexHTTP2)' .` checks the wire profile and streaming locally. For a credential-free external fingerprint comparison set `CODEX_RUSTLS_PROBE_KITTENS=1` and run `go test -count=1 -run '^TestRustlsLiveFingerprint$' .`. To exercise two real Codex turns, set `CODEX_RUSTLS_PROBE_ACCOUNT` to an active upstream account JSON file and run `go test -count=1 -run '^TestRustlsLiveCodex$' .`. The latter uses the catalog default or `CODEX_RUSTLS_PROBE_MODEL` and does not refresh credentials.

### Operator API

Operators can issue digest-only, expiring read-only or read + write automation keys from the Signal Room's **Operator API** view. A cold client starts at authenticated `GET /api/operator/v1`, then follows links to the OpenAPI contract, effective permissions, every dashboard data source, bounded request accounting, the canonical model manifest, and a credential-free Pi configuration. Operator keys are separate from model credentials and never authorize inference, credential downloads, role elevation, or key management.

See [Operator API](docs/operator-api.md) for security boundaries and diagnostic workflows. The machine-readable contract is checked in at [`docs/openapi/operator-v1.openapi.json`](docs/openapi/operator-v1.openapi.json) and served by the running binary.


### Model capability discovery

Authenticated clients can query `GET /api/pool/catalog` for the pool's model catalog, current account availability, and provider capabilities. The response includes a `schema_version`; clients should ignore fields they do not understand and treat an unknown schema version as unsupported.

Models with provider-hosted web search advertise both `capabilities.web_search` and a declarative `native_tools.web_search` route:

```json
{
  "id": "grok-4.5",
  "provider": "grok",
  "capabilities": { "web_search": true },
  "native_tools": {
    "web_search": {
      "protocol": "openai-responses",
      "endpoint": "/v1/responses",
      "tool_type": "web_search"
    }
  },
  "available_now": true
}
```

Native-tool endpoints are same-origin relative paths. The `native_tools` map key is also the wire tool name for protocols that require one; `tool_type` is the provider-specific type value. Capability means the model and protocol support the tool, while `available_now` separately reports whether an account can currently be routed. The catalog never includes account credentials.

---

## Credential Formats

**Codex** - `pool/codex/*.json`
```json
{"tokens": {"access_token": "...", "refresh_token": "...", "account_id": "acct_..."}}
```

**Claude** - `pool/claude/*.json`
```json
{"claudeAiOauth": {"accessToken": "...", "refreshToken": "...", "expiresAt": 1234567890000}}
```

**Gemini** - `pool/gemini/*.json`
```json
{"access_token": "ya29...", "refresh_token": "1//...", "expiry_date": 1234567890000}
```

**Antigravity** - `pool/antigravity/*.json`
```json
{"type":"antigravity","access_token":"ya29...","refresh_token":"1//...","email":"person@example.com","project_id":"project-id","expiry_date":1234567890000}
```

**OpenCode Go** - `pool/opencode_go/*.json`
```json
{"api_key": "sk-..."}
```

OpenCode Go models are namespaced as `opencode-go/<model-id>` (e.g. `opencode-go/longcat-2.0`), matching OpenCode's own config convention. Bare IDs also route to Go unless another provider already claims them (`kimi-k3` is Go-only; bare `mimo-v2.5-pro` stays on Xiaomi, bare `grok-4.6` stays on Grok). Go quota (rolling/weekly/monthly from `GET /zen/go/v1/usage`) is polled every 15 minutes; the weekly window drives routing score. Configure a different endpoint with `UPSTREAM_OPENCODE_GO_BASE`.

**Mistral** - `pool/mistral/*.json`
```json
{"api_key": "..."}
```

Mistral is an ordinary paid API-key account, like Kimi/MiniMax/Z.ai/Xiaomi. Each key's chat-capable catalog is discovered from `GET /v1/models` and refreshed on the same 15-minute poll as other dynamic providers; models that don't advertise `capabilities.completion_chat` (embeddings, moderation, OCR, etc.) are filtered out. Public model IDs are always namespaced `mistral/<upstream-id>` (e.g. `mistral/mistral-large-latest`) — bare IDs are never claimed, since Mistral's catalog can overlap other pools. A small set of well-known chat models ships pre-pinned so Pi/Cute Code configs are useful before the first discovery poll completes; routing itself still requires a key that has actually advertised the model.

Pi sees Mistral as `pool-mistral`, an `openai-completions` provider at `/v1`. This provider key avoids overriding Pi's built-in `mistral` catalog. Pi 0.87.1's historically named `mistral-conversations` adapter also uses Chat Completions, but it is not selected by the generated pool configuration: its model-specific controls recognize bare upstream IDs, whereas the pool requires namespaced IDs, and its native structured-content stream differs from the pool's generic OpenAI stream.

Mistral reasoning models return structured `thinking` content blocks. The pool exposes their text as `reasoning_content` for generic OpenAI clients, then restores assistant `reasoning_content`, `reasoning`, and `reasoning_text` strings to native thinking blocks when clients replay history. Existing text, structured content, tool calls, and tool-result IDs are retained. Forwarding a generic assistant reasoning field unchanged causes Mistral to reject the post-tool continuation with HTTP 422 (`extra_forbidden`), even though the initial request and tool call succeed.

Cute Code's own `openai` protocol speaks the Responses API, which this Mistral backend does not implement, so Mistral is exported to Cute Code as an `anthropic` Messages adapter instead. The pool translates `/v1/messages` requests to Chat Completions and back. This shared Messages translator currently omits historical Anthropic thinking blocks; the OpenAI reasoning-replay fix does not change that separate limitation.

Reasoning effort is read from whichever carrier the client sent (`reasoning_effort`, `reasoning.effort`, `thinking.effort`/`budget_tokens`) and collapsed to the two-value enum Mistral's API accepts: `low`/`minimal` becomes `none`, and `medium`/`high`/`max` all become `high`, matching Mistral's own Vibe CLI. Usage is parsed from `usage.prompt_tokens`/`completion_tokens`/`prompt_tokens_details.cached_tokens` on buffered and streamed responses, including a usage-only terminal chunk. Rate-limit headers reflect short per-minute windows and are not monthly quota. 429s cool the requesting key; 402s apply a heavy penalty and rotate to another key without being marked permanently dead unless the body indicates a deactivated workspace. Configure another endpoint with `UPSTREAM_MISTRAL_BASE` (default `https://api.mistral.ai`).

For acceptance, use an isolated pool and client configuration with only the test key and harmless read fixture. Test **reasoning → tool call → tool result → final answer as one complete sequence** at medium thinking; separate text, reasoning, and tool tests do not establish continuation compatibility. The October 7, 2026 fix passed this sequence with Pi 0.87.1 on `mistral/mistral-large-4`, `mistral/mistral-medium-latest`, `mistral/mistral-small-latest`, and `mistral/magistral-medium-latest`, and with Cute Code's Messages path on Medium Latest. Those are small-request canaries, not proof of maximum context, output limits, or independent-workspace failover. Repeat the canaries after deploying the fix before enabling models in downstream clients.


Antigravity model names come from Google's live `fetchAvailableModels` response. Use `antigravity/<model-id>` to force this provider. `/api/pool/catalog`, `/v1/models`, `/v1beta/models`, Pi, Cute Code, and the Codex catalog consume the same registry. Temporary quota exhaustion changes `available_now` without removing a supported model from the catalog.

### Antigravity routing and failover

Each account attempt tries the daily generation host first. The production host is used as a fallback for daily transport errors, 404s, 429s, and 5xx responses; other daily responses remain authoritative for that attempt. If the host pair ends in a transport failure, authentication failure after one token refresh, a 429, or a 5xx response, the request rotates to another eligible account. Non-retryable request errors such as 400 stop immediately, and streaming responses are never replayed after bytes have been committed downstream.

Routing reserves an account before releasing the scheduler lock, favors usable quota headroom, and spreads equal candidates. Conversation affinity is recorded only after an upstream 2xx response. Native function-call replay is scoped to the pool user/origin while remaining independent of the selected account, so ordinary account failover can preserve a turn without sharing signed state between users.

Live 429s normally cool only the requested model. They become family-wide only when Google's error identifies a known shared quota bucket; authoritative quota polling can independently mark the Gemini or Claude/GPT family exhausted. The proxy honors both `Retry-After` forms and Google retry metadata, using the later precise deadline. If otherwise-usable accounts are all temporarily cooling or quota-exhausted, the response is 429 with the earliest pool-wide `Retry-After`; 503 means there is no currently usable supply for a non-quota reason. Public diagnostics contain aggregate exclusion reasons, not account identities or credential data.

Model inventory, quota snapshots, verification health, and active cooldowns are persisted in each Antigravity account JSON. `model_rate_limits`, `model_backoff_levels`, and `account_cooldown_until` are proxy-managed compatibility fields. Account reload stages the full model registry before publishing it with the account set, and late quota polls from an older pool generation are discarded rather than overwriting refreshed credentials.

---

## Disclaimer

This pools credentials you own. Using multiple accounts or sharing access may violate terms of service. If something goes sideways, that's on you.

---

## License

MIT
