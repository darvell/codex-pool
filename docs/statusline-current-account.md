# Current session account

`GET /api/pool/session-account` returns the account currently pinned to an authenticated client’s **session and provider**, if the pool can verify it. The pin persists between turns. It is not a ranking, the last account to reply, or a guarantee that the next request will use that account.

## Request

```http
GET /api/pool/session-account HTTP/1.1
Authorization: Bearer <pool credential used for the model request>
X-Claude-Code-Session-Id: 123e4567-e89b-12d3-a456-426614174001
X-Pool-Provider: codex
Accept: application/json
```

Use the same pool client identity as the model request, not just another credential belonging to the same member. The session header is the lowercase, hyphenated UUID from Cute Code’s `session_id`. The provider must be `codex` or `claude`. Send one of each header and no query parameters. This is a pool-client endpoint, not an operator API or browser-cookie route.

## Response

| Result | HTTP | JSON |
| --- | --- | --- |
| Confirmed pin | 200 | `{"provider":"codex","pinned":true,"account_id":"codex-b"}` |
| No verifiable pin | 200 | `{"provider":"codex","pinned":false,"account_id":null}` |

An absent, expired, ambiguous or foreign binding returns the same no-pin result. Errors include `400` for malformed inputs, `401` for missing or invalid credentials, `403` for denied credentials and `405` for unsupported methods. Responses use `Cache-Control: no-store`.

A footer should match the full `(provider, account_id)` to exactly one fresh `(Type, ID)` row in the public `/status` JSON **before** shortening labels. Display `Current` with that row’s plan, usage and resets. If either response is unavailable, stale or inconsistent, keep the existing `Best` fallback. Never infer a pin from score, recency or in-flight counts. Keep the private lookup separate from any shared `/status` cache. Send the credential only to the trusted pool, without following redirects.

## Local demo, no production accounts

Run from the repository root. On a fresh checkout, build the embedded UI first: `npm --prefix web ci && npm --prefix web run build`.

```sh
POOL_SESSION_DEMO=1 go test -run '^TestSessionAccountDemo$' -v -count=1 -timeout=20m
```

The test starts a loopback-only listener on a random port. It uses the real pool handler, temporary Passport state and two disposable client credentials. Fake providers answer HTTP requests in memory and Codex WebSocket requests on a second loopback listener. No real model keys, production configuration or external providers are needed. Stop it with Ctrl-C; it also exits after 15 minutes.

Copy the four printed assignments (`POOL`, `TOKEN`, `OTHER_TOKEN`, `DEMO_SESSION`) into a second terminal. Use only these temporary values. The mock starts with a session established through both model routes, deliberately pinned to a lower-ranked Codex account.

```sh
lookup() {
  curl -fsS "$POOL/api/pool/session-account" \
    -H "Authorization: Bearer $1" \
    -H "X-Claude-Code-Session-Id: $DEMO_SESSION" \
    -H "X-Pool-Provider: $2"
  echo
}
lookup "$TOKEN" codex        # pinned: true, account_id: codex-b
lookup "$TOKEN" claude       # pinned: true, account_id: claude-a
lookup "$OTHER_TOKEN" codex  # pinned: false, account_id: null
curl -fsS -H 'Accept: application/json' "$POOL/status"
```

`codex-a` ranks above `codex-b` in `/status`. This is the difference between **Best** and **Current**. To establish a new pin rather than inspecting the seeded one:

```sh
DEMO_SESSION=123e4567-e89b-12d3-a456-426614174002
lookup "$TOKEN" codex  # no pin yet
curl -fsS "$POOL/responses" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Claude-Code-Session-Id: $DEMO_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-5.5","stream":true,"prompt_cache_key":"demo-thread-2","input":"test"}'
lookup "$TOKEN" codex  # matches the mock response's account
```

The demo accepts `GET /status`, `GET /api/pool/session-account`, model POSTs to `/responses`, `/v1/responses` and `/v1/messages`, and WebSocket upgrades on the two Responses paths. Codex replies name the mock account and transport, so you can distinguish WebSocket turns from HTTP fallback. It is a pinning fixture, not a complete model emulator.

For a footer check, use a disposable Cute Code profile with `codexPool.url`, `openaiBaseUrl` and `anthropicBaseUrl` set to the demo URL and both API keys set to the same demo token. Use only mock models (`gpt-5.5` and `claude-sonnet-4-6`) pointed at that URL. Start a fresh session rather than reusing the pre-seeded ID. With a footer that supports `--session-account`, check `Best` before a pin exists, then compare `Current` to the account named in the mock reply. Never copy a production profile or put tokens in the status command.

To run the automated checks without starting the manual demo:

```sh
go test -race -run '^TestSessionAccount' -count=1 .
```

## How attribution works

Cute Code can send a different conversation key in the body than the UUID in `X-Claude-Code-Session-Id`. For example, `prompt_cache_key` or `metadata.user_id` can take precedence over the header. The lookup does not reconstruct these opaque values.

- For HTTP Responses and Messages turns, including buffered and streamed requests, the pool pairs the incoming UUID, authenticated identity and resolved provider with the actual routing key **when a pin write is accepted**. It uses the existing router’s choice; it does not change the key, selection, retry policy or pin lifetime.
- The binding is updated under the same lock as the pin. Rejected writes leave it alone. Accepted overwrites invalidate the previous writer’s binding even if the account ID stays the same. This matters because Claude conversation keys are not necessarily scoped to one caller. The endpoint does not change Claude routing itself.
- For Codex Responses WebSockets, the session UUID comes from the handshake. Only a successful turn with an explicit frame routing key matching `<UUID>::main::gptws` establishes ownership. The relay still routes other frames normally. Handshake routing hints, inherited keys and auxiliary threads do not establish ownership. The same main-thread check applies to scoped Cute Code HTTP keys. A different client key format may therefore show `Best`.
- Missing or invalid session headers never block model traffic. Unverified writes invalidate prior evidence for the same routing key. Conflicting keys for one owner produce a no-pin result rather than selecting by completion order.
- Bindings are process-local, cleared on roster replacement and lost on restart. They expire no later than the pin or one hour after the last verified write. The index holds at most 4,096 entries and retains routing keys up to 1 KiB. When attribution cannot be stored, routing continues normally. A replica without the binding returns no pin.
- A GET checks the binding, current pin, expiry and roster together. It does not reserve an account, poll upstream, change routing counters or extend lifetimes. Normal credential validation and Passport last-seen accounting still apply.
