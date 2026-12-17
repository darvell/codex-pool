package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const testWebSocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func TestWebSocketOverloadRetriesOnSameClientConnection(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	var overloads int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			_, _, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			if overloads < 2 {
				overloads++
				_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"error","error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`))
				continue
			}
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"response.created","response":{"id":"resp-1"}}`))
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"response.completed","response":{"id":"resp-1"}}`))
			return
		}
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewProviderRegistry(
		NewCodexProvider(baseURL, baseURL, baseURL),
		NewClaudeProvider(baseURL),
		NewGeminiProvider(baseURL, baseURL),
	)
	pool := newPoolState([]*Account{{
		Type:        AccountTypeCodex,
		ID:          "codex",
		AccessToken: "codex-token",
		AccountID:   "acct",
		PlanType:    "pro",
	}}, false)
	requests := newCodexRequestTracker()
	h := &proxyHandler{
		cfg:           &config{maxAttempts: 1, websocketReadLimit: 1 << 20, disableRefresh: true},
		transport:     http.DefaultTransport,
		pool:          pool,
		registry:      registry,
		metrics:       newMetrics(),
		recent:        newRecentErrors(5),
		codexRequests: requests,
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	wsURL, _ := url.Parse(proxy.URL)
	wsURL.Scheme = "ws"
	wsURL.Path = "/responses"
	auth := "Bearer " + generateClaudePoolToken("test-secret", "ws-overload-user")
	client, _, err := websocket.Dial(context.Background(), wsURL.String(), &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": []string{auth}}})
	if err != nil {
		t.Fatalf("dial proxy websocket: %v", err)
	}
	defer client.CloseNow()
	if err := client.Write(context.Background(), websocket.MessageText, []byte(`{"type":"response.create","model":"gpt-5.6-sol","input":"hello","client_metadata":{"turn_id":"turn-1"}}`)); err != nil {
		t.Fatalf("write response.create: %v", err)
	}

	readCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	seenCompleted := false
	for !seenCompleted {
		_, data, err := client.Read(readCtx)
		if err != nil {
			t.Fatalf("read proxy websocket: %v", err)
		}
		if isServerOverloadedError(data) {
			t.Fatalf("overload error leaked to websocket client: %s", data)
		}
		seenCompleted = isTerminalCodexWebSocketEvent(data) && strings.Contains(string(data), `"response.completed"`)
	}
	if overloads != 2 {
		t.Fatalf("upstream overload frames=%d, want 2", overloads)
	}
	// The relay recovered inside the session, so the user got the answer
	// on the first try. Only the first shed is a policy decision; the
	// repeat always moves, and the answer scores the decision.
	if day := requests.lastDay(); day.All().ServedFirstTry != 1 || len(day.FailedAttempts) != 0 {
		t.Fatalf("request stats = %+v, want one request served first try", day)
	}
	samples := int64(0)
	for _, arm := range requests.policy.snapshot() {
		samples += arm.Samples
	}
	if samples != 1 {
		t.Fatalf("policy arms = %+v, want one scored decision", requests.policy.snapshot())
	}
}

func TestWebSocketScopesCodexDeviceIdentity(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")
	const installation = "5f0c3a52-9d2e-4b8f-a1c7-3e6d9b2f4a10"

	handshake := make(chan http.Header, 1)
	frames := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handshake <- r.Header.Clone()
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		frames <- string(data)
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"response.created","response":{"id":"resp-1"}}`))
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"response.completed","response":{"id":"resp-1"}}`))
	}))
	defer upstream.Close()

	baseURL, _ := url.Parse(upstream.URL)
	account := &Account{Type: AccountTypeCodex, ID: "codex", AccessToken: "codex-token", AccountID: "acct", PlanType: "pro"}
	h := &proxyHandler{
		cfg:       &config{maxAttempts: 1, websocketReadLimit: 1 << 20, disableRefresh: true},
		transport: http.DefaultTransport,
		pool:      newPoolState([]*Account{account}, false),
		registry:  NewProviderRegistry(NewCodexProvider(baseURL, baseURL, baseURL), NewClaudeProvider(baseURL), NewGeminiProvider(baseURL, baseURL)),
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	wsURL, _ := url.Parse(proxy.URL)
	wsURL.Scheme = "ws"
	wsURL.Path = "/responses"
	headers := http.Header{
		"Authorization":           {"Bearer " + generateClaudePoolToken("test-secret", "ws-device-user")},
		"X-Codex-Installation-Id": {installation},
	}
	client, _, err := websocket.Dial(context.Background(), wsURL.String(), &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatalf("dial proxy websocket: %v", err)
	}
	defer client.CloseNow()
	frame := `{"type":"response.create","model":"gpt-5.6-sol","input":"hello","client_metadata":{"x-codex-installation-id":"` + installation + `"}}`
	if err := client.Write(context.Background(), websocket.MessageText, []byte(frame)); err != nil {
		t.Fatalf("write response.create: %v", err)
	}

	got := <-handshake
	sent := <-frames
	scoped := got.Get("X-Codex-Installation-Id")
	if scoped == "" || scoped == installation {
		t.Fatalf("handshake installation id = %q, want a scoped replacement", scoped)
	}
	if strings.Contains(sent, installation) || !strings.Contains(sent, scoped) {
		t.Fatalf("frame = %s, want installation id %s", sent, scoped)
	}
	if beta := got.Get("OpenAI-Beta"); beta != codexWebSocketBeta {
		t.Fatalf("OpenAI-Beta = %q, want %q", beta, codexWebSocketBeta)
	}
	if version := got.Get("version"); version != currentCodexFingerprint().Version {
		t.Fatalf("version = %q, want %q", version, currentCodexFingerprint().Version)
	}
}

func TestCodexRelayTransportRetryOnlyBeforeOutput(t *testing.T) {
	turn := &codexRelayTurn{model: "gpt-5.6-sol"}
	state := &codexRelayState{turns: []*codexRelayTurn{turn}}
	if pending := state.transportRetry(fmt.Errorf("upstream->client read: EOF")); pending == nil || pending.turn != turn {
		t.Fatalf("transport retry = %#v, want pending turn", pending)
	}
	turn.outputStarted = true
	if pending := state.transportRetry(fmt.Errorf("upstream->client read: EOF")); pending != nil {
		t.Fatalf("transport retry after output = %#v, want nil", pending)
	}
	if pending := state.transportRetry(fmt.Errorf("upstream->client read: received close frame: status = StatusInternalError")); pending != nil {
		t.Fatalf("explicit close retry = %#v, want nil", pending)
	}
}

func TestCodexRelayOverloadRecoveryCooldownBounded(t *testing.T) {
	now := time.Now()
	a := &Account{Type: AccountTypeCodex, ID: "a", AccessToken: "a", PlanType: "pro", RateLimitUntil: now.Add(5 * time.Second)}
	b := &Account{Type: AccountTypeCodex, ID: "b", AccessToken: "b", PlanType: "pro", RateLimitUntil: now.Add(30 * time.Second)}
	pool := newPoolState([]*Account{a, b}, false)
	state := &codexRelayState{
		h:             &proxyHandler{pool: pool},
		activeAccount: a,
	}
	turn := &codexRelayTurn{model: "gpt-5.5"}

	first, ok := state.overloadRecoveryCooldown(turn)
	if !ok {
		t.Fatal("first recovery round should be allowed")
	}
	// nearestCooldown excludes active account a; b is 30s out, so the cap
	// should clamp the wait to websocketOverloadRecoveryWait.
	if first > websocketOverloadRecoveryWait {
		t.Fatalf("recovery wait %s exceeds cap %s", first, websocketOverloadRecoveryWait)
	}

	for i := 0; i < websocketOverloadRecoveryMax-1; i++ {
		if _, ok := state.overloadRecoveryCooldown(turn); !ok {
			t.Fatalf("recovery round %d should be allowed", i+2)
		}
	}
	if _, ok := state.overloadRecoveryCooldown(turn); ok {
		t.Fatal("recovery rounds must be bounded")
	}
}

// Every other account still cooling after the recovery wait must fall back
// to the same-socket replay without unlocking turnMu twice.
func TestCodexRelayOverloadRecoveryWithoutCandidateReplaysInPlace(t *testing.T) {
	frames := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, data, err := conn.Read(r.Context())
		if err == nil {
			frames <- string(data)
		}
		<-r.Context().Done()
	}))
	defer upstream.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(upstream.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	active := &Account{Type: AccountTypeCodex, ID: "active", AccessToken: "a", PlanType: "promax"}
	// The other account is still cooling when the retry delay ends, so the
	// relay waits for it. Its plan cannot serve the turn, so candidate
	// selection still finds nothing after the wait.
	retryDelay := websocketOverloadDelay(1)
	other := &Account{Type: AccountTypeCodex, ID: "other", AccessToken: "b", PlanType: "pro", RateLimitUntil: time.Now().Add(retryDelay + 300*time.Millisecond)}
	turn := &codexRelayTurn{model: "gpt-5.6-sol", request: []byte(`{"type":"response.create","model":"gpt-5.6-sol","input":"hi"}`)}
	state := &codexRelayState{
		ctx:           ctx,
		h:             &proxyHandler{pool: newPoolState([]*Account{active, other}, false)},
		opts:          codexCyberSwapOptions{ReqID: "test", RequiredPlan: "promax"},
		activeAccount: active,
		upstreamConn:  conn,
		turns:         []*codexRelayTurn{turn},
	}

	if err := state.retryOverloadedTurn(&overloadPendingErr{turn: turn, count: 1}); err != nil {
		t.Fatalf("retry: %v", err)
	}
	select {
	case got := <-frames:
		if !strings.Contains(got, "response.create") {
			t.Fatalf("replayed frame = %s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("turn was not replayed on the same socket")
	}
}

func TestCodexRelayOverloadRecoveryDoesNotWaitWithoutAlternate(t *testing.T) {
	only := &Account{Type: AccountTypeCodex, ID: "only", AccessToken: "only", PlanType: "pro", RateLimitUntil: time.Now().Add(30 * time.Second)}
	state := &codexRelayState{h: &proxyHandler{pool: newPoolState([]*Account{only}, false)}, activeAccount: only}
	if wait, ok := state.overloadRecoveryCooldown(&codexRelayTurn{model: "gpt-5.5"}); ok {
		t.Fatalf("recovery waited %s with no alternate account; it must retry the current account instead", wait)
	}
	if state.overloadRecovery != 0 {
		t.Fatalf("recovery budget spent without waiting: %d", state.overloadRecovery)
	}
}

func TestCodexRelayOverloadRecoveryUsesNearestCooldown(t *testing.T) {
	now := time.Now()
	a := &Account{Type: AccountTypeCodex, ID: "a", AccessToken: "a", PlanType: "pro", RateLimitUntil: now.Add(30 * time.Second)}
	b := &Account{Type: AccountTypeCodex, ID: "b", AccessToken: "b", PlanType: "pro", RateLimitUntil: now.Add(2 * time.Second)}
	pool := newPoolState([]*Account{a, b}, false)
	state := &codexRelayState{
		h:             &proxyHandler{pool: pool},
		activeAccount: a,
	}
	turn := &codexRelayTurn{model: "gpt-5.5"}

	wait, ok := state.overloadRecoveryCooldown(turn)
	if !ok {
		t.Fatal("recovery round should be allowed")
	}
	if wait < 1500*time.Millisecond || wait > websocketOverloadRecoveryWait {
		t.Fatalf("recovery wait = %s, want nearest cooldown of about 2s", wait)
	}
}

func TestIsWebSocketUpgradeRequest(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://localhost/ws", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Connection", "keep-alive, Upgrade")
	req.Header.Set("Upgrade", "websocket")
	if !isWebSocketUpgradeRequest(req) {
		t.Fatalf("expected websocket upgrade request")
	}

	req.Header.Set("Upgrade", "h2c")
	if isWebSocketUpgradeRequest(req) {
		t.Fatalf("unexpected websocket upgrade detection for non-websocket upgrade")
	}
}

func TestRealtimeCallAndSidebandUseSamePooledAccount(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	callAccount := make(chan string, 1)
	sidebandAccount := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/calls":
			if beta := r.Header.Get("OpenAI-Beta"); beta != "" {
				t.Errorf("Realtime call forwarded legacy OpenAI-Beta header %q", beta)
			}
			callAccount <- r.Header.Get("ChatGPT-Account-ID")
			w.Header().Set("Location", "/v1/realtime/calls/rtc_pool_test")
			w.Header().Set("Content-Type", "application/sdp")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("v=0\r\n"))
		case isWebSocketUpgradeRequest(r) && r.URL.Path == "/v1/realtime" && r.URL.Query().Get("call_id") == "rtc_pool_test":
			sidebandAccount <- r.Header.Get("ChatGPT-Account-ID")
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.CloseNow()
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"session.updated"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	codex := NewCodexProviderWithRealtime(baseURL, baseURL, baseURL, baseURL)
	registry := NewProviderRegistry(codex, NewClaudeProvider(baseURL), NewGeminiProvider(baseURL, baseURL))
	accounts := []*Account{
		{Type: AccountTypeCodex, ID: "first", AccessToken: "first-token", AccountID: "acct_first", PlanType: "pro"},
		{Type: AccountTypeCodex, ID: "second", AccessToken: "second-token", AccountID: "acct_second", PlanType: "pro"},
	}
	h := &proxyHandler{
		cfg:       &config{requestTimeout: 5 * time.Second, maxAttempts: 1, maxInMemoryBodyBytes: 1024, disableRefresh: true, websocketReadLimit: 8 << 20},
		transport: http.DefaultTransport,
		pool:      newPoolState(accounts, false),
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()
	auth := "Bearer " + generateClaudePoolToken("test-secret", "voice-user")

	req, err := http.NewRequest(http.MethodPost, proxy.URL+"/v1/realtime/calls", strings.NewReader("offer"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/sdp")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("create call: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create call status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/sdp" {
		t.Fatalf("create call Content-Type = %q, want application/sdp", got)
	}
	if got := resp.Header.Get("Location"); got != "/v1/realtime/calls/rtc_pool_test" {
		t.Fatalf("create call Location = %q", got)
	}

	wsURL, _ := url.Parse(proxy.URL)
	wsURL.Scheme = "ws"
	wsURL.Path = "/v1/realtime"
	wsURL.RawQuery = "call_id=rtc_pool_test"
	conn, _, err := websocket.Dial(context.Background(), wsURL.String(), &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": []string{auth}}})
	if err != nil {
		t.Fatalf("join sideband: %v", err)
	}
	defer conn.CloseNow()
	if _, _, err := conn.Read(context.Background()); err != nil {
		t.Fatalf("read sideband: %v", err)
	}

	var createdOn, joinedOn string
	select {
	case createdOn = <-callAccount:
	case <-time.After(time.Second):
		t.Fatal("call creation did not reach upstream")
	}
	select {
	case joinedOn = <-sidebandAccount:
	case <-time.After(time.Second):
		t.Fatal("sideband did not reach upstream")
	}
	if createdOn == "" || joinedOn != createdOn {
		t.Fatalf("call account = %q, sideband account = %q", createdOn, joinedOn)
	}
}

func TestProxyWebSocketPoolRewritesAuthAndPinsSession(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	type upstreamReq struct {
		path            string
		auth            string
		accountID       string
		sessionID       string
		clientRequestID string
		connection      string
		upgrade         string
	}

	upstreamReqCh := make(chan upstreamReq, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamReqCh <- upstreamReq{
			path:            r.URL.Path,
			auth:            r.Header.Get("Authorization"),
			accountID:       r.Header.Get("ChatGPT-Account-ID"),
			sessionID:       r.Header.Get("session_id"),
			clientRequestID: r.Header.Get("x-client-request-id"),
			connection:      r.Header.Get("Connection"),
			upgrade:         r.Header.Get("Upgrade"),
		}
		writeWebSocketSwitchingProtocolsResponseWithHeaders(w, r, http.Header{"x-codex-turn-state": []string{"turn-from-ws-upgrade"}})
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	acc := &Account{
		Type:        AccountTypeCodex,
		ID:          "codex_pool_1",
		AccessToken: "pool-access-token",
		AccountID:   "acct_pool_1",
		PlanType:    "pro",
	}
	pool := newPoolState([]*Account{acc}, false)

	h := &proxyHandler{
		cfg: &config{
			requestTimeout:       5 * time.Second,
			maxInMemoryBodyBytes: 1024,
		},
		transport: http.DefaultTransport,
		pool:      pool,
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	statusLine := performRawWebSocketHandshake(t, proxy.URL, "/responses", map[string]string{
		"Authorization":       "Bearer " + generateClaudePoolToken("test-secret", "ws-user"),
		"session_id":          "thread-ws-1",
		"x-client-request-id": "thread-ws-1",
	})
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 response, got %q", statusLine)
	}

	select {
	case got := <-upstreamReqCh:
		if got.path != "/responses" {
			t.Fatalf("upstream path = %q, want %q", got.path, "/responses")
		}
		if got.auth != "Bearer pool-access-token" {
			t.Fatalf("upstream auth = %q, want pooled auth", got.auth)
		}
		if got.accountID != "acct_pool_1" {
			t.Fatalf("upstream ChatGPT-Account-ID = %q, want %q", got.accountID, "acct_pool_1")
		}
		if got.sessionID != "thread-ws-1" {
			t.Fatalf("upstream session_id = %q, want %q", got.sessionID, "thread-ws-1")
		}
		if got.clientRequestID != "thread-ws-1" {
			t.Fatalf("upstream x-client-request-id = %q, want %q", got.clientRequestID, "thread-ws-1")
		}
		if !strings.EqualFold(got.upgrade, "websocket") {
			t.Fatalf("upstream Upgrade = %q, want websocket", got.upgrade)
		}
		if !headerContainsToken(http.Header{"Connection": []string{got.connection}}, "Connection", "Upgrade") {
			t.Fatalf("upstream Connection header missing Upgrade token: %q", got.connection)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream websocket request")
	}

	if got := extractConversationIDFromHeaders(http.Header{"Session_id": []string{"thread-ws-1"}}); got != "thread-ws-1" {
		t.Fatalf("extractConversationIDFromHeaders = %q, want %q", got, "thread-ws-1")
	}
}

func TestProxyWebSocketUsesPinnedAccountBeforeCyberPolicy(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	upstreamAccountID := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAccountID <- r.Header.Get("ChatGPT-Account-ID")
		writeWebSocketSwitchingProtocolsResponse(w, r)
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	ordinary := &Account{Type: AccountTypeCodex, ID: "ordinary", AccessToken: "ordinary-token", AccountID: "acct_ordinary", PlanType: "pro"}
	cyber := &Account{Type: AccountTypeCodex, ID: "cyber", AccessToken: "cyber-token", AccountID: "acct_cyber", PlanType: "pro", CyberAccess: true}
	pool := newPoolState([]*Account{ordinary, cyber}, false)
	pool.pin(codexPinKey("ws-user", "thread-ws-cyber"), "ordinary")

	h := &proxyHandler{
		cfg:       &config{requestTimeout: 5 * time.Second, maxInMemoryBodyBytes: 1024},
		transport: http.DefaultTransport,
		pool:      pool,
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	statusLine := performRawWebSocketHandshake(t, proxy.URL, "/responses", map[string]string{
		"Authorization": "Bearer " + generateClaudePoolToken("test-secret", "ws-user"),
		"session_id":    "thread-ws-cyber",
	})
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 response, got %q", statusLine)
	}

	select {
	case got := <-upstreamAccountID:
		if got != "acct_ordinary" {
			t.Fatalf("upstream ChatGPT-Account-ID = %q, want pinned ordinary account", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream websocket request")
	}
}

func TestProxyWebSocketPassthroughPreservesAuthorization(t *testing.T) {
	upstreamAuth := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth <- r.Header.Get("Authorization")
		writeWebSocketSwitchingProtocolsResponse(w, r)
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	h := &proxyHandler{
		cfg: &config{
			requestTimeout:       5 * time.Second,
			maxInMemoryBodyBytes: 1024,
		},
		transport: http.DefaultTransport,
		pool:      newPoolState(nil, false),
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	statusLine := performRawWebSocketHandshake(t, proxy.URL, "/responses", map[string]string{
		"Authorization": "Bearer sk-proj-test-passthrough",
	})
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 response, got %q", statusLine)
	}

	select {
	case got := <-upstreamAuth:
		if got != "Bearer sk-proj-test-passthrough" {
			t.Fatalf("upstream auth = %q, want passthrough auth", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream websocket auth header")
	}
}

func TestProxyWebSocketPinsMaxPlanWhen1MHeaderPresent(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	type upstreamReq struct {
		authorization string
		apiKey        string
	}
	upstreamReqCh := make(chan upstreamReq, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamReqCh <- upstreamReq{
			authorization: r.Header.Get("Authorization"),
			apiKey:        r.Header.Get("X-Api-Key"),
		}
		writeWebSocketSwitchingProtocolsResponse(w, r)
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	pro := &Account{Type: AccountTypeClaude, ID: "claude_pro", AccessToken: "pro-token", PlanType: "pro"}
	max := &Account{Type: AccountTypeClaude, ID: "claude_max", AccessToken: "max-token", PlanType: "max"}
	pool := newPoolState([]*Account{pro, max}, false)

	h := &proxyHandler{
		cfg:       &config{requestTimeout: 5 * time.Second, maxInMemoryBodyBytes: 1024},
		transport: http.DefaultTransport,
		pool:      pool,
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	statusLine := performRawWebSocketHandshake(t, proxy.URL, "/v1/messages", map[string]string{
		"Authorization":  "Bearer " + generateClaudePoolToken("test-secret", "ws-user"),
		"anthropic-beta": "context-1m-2025-08-07",
	})
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 response, got %q", statusLine)
	}

	select {
	case got := <-upstreamReqCh:
		if got.authorization != "" {
			t.Fatalf("upstream authorization = %q, want empty for API-key auth", got.authorization)
		}
		if got.apiKey != "max-token" {
			t.Fatalf("upstream X-Api-Key = %q, want max plan token", got.apiKey)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream websocket request")
	}
}

func TestProxyWebSocketForwardsTurnStateBothWays(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	type upstreamReq struct {
		turnState string
	}
	upstreamReqCh := make(chan upstreamReq, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamReqCh <- upstreamReq{turnState: r.Header.Get("x-codex-turn-state")}
		writeWebSocketSwitchingProtocolsResponseWithHeaders(w, r, http.Header{"x-codex-turn-state": []string{"turn-from-upstream"}})
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	acc := &Account{Type: AccountTypeCodex, ID: "codex_pool_1", AccessToken: "pool-access-token", AccountID: "acct_pool_1", PlanType: "pro"}
	h := &proxyHandler{
		cfg:       &config{requestTimeout: 5 * time.Second, maxInMemoryBodyBytes: 1024, websocketReadLimit: 128 * 1024 * 1024},
		transport: http.DefaultTransport,
		pool:      newPoolState([]*Account{acc}, false),
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	statusLine, headers := performRawWebSocketHandshakeWithResponseHeaders(t, proxy.URL, "/responses", map[string]string{
		"Authorization":       "Bearer " + generateClaudePoolToken("test-secret", "ws-user"),
		"session_id":          "thread-ws-turn-state",
		"x-codex-turn-state":  "turn-from-client",
		"x-client-request-id": "thread-ws-turn-state",
		"conversation_id":     "thread-ws-turn-state",
		"ChatGPT-Account-ID":  "client-account-should-be-overwritten",
		"Sec-WebSocket-Dummy": "ignored-by-helper",
	})
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 response, got %q", statusLine)
	}
	if got := headers.Get("x-codex-turn-state"); got != "turn-from-upstream" {
		t.Fatalf("downstream x-codex-turn-state = %q, want turn-from-upstream", got)
	}

	select {
	case got := <-upstreamReqCh:
		if got.turnState != "turn-from-client" {
			t.Fatalf("upstream x-codex-turn-state = %q, want turn-from-client", got.turnState)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream websocket request")
	}
}

func TestProxyWebSocketRelaysFrameLargerThanOld64MiBLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const payloadSize = 65 * 1024 * 1024
	largePayload := strings.Repeat("x", payloadSize)
	largeMessage := `{"type":"response.output_text.delta","delta":"` + largePayload + `"}`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte(largeMessage))
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	h := &proxyHandler{
		cfg: &config{
			requestTimeout:             5 * time.Second,
			maxInMemoryBodyBytes:       1024,
			websocketHeartbeatInterval: 0,
			websocketReadLimit:         128 * 1024 * 1024,
		},
		transport: http.DefaultTransport,
		pool:      newPoolState(nil, false),
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	proxyURL.Scheme = "ws"
	proxyURL.Path = "/responses"

	conn, _, err := websocket.Dial(ctx, proxyURL.String(), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer sk-proj-test-passthrough"}},
	})
	if err != nil {
		t.Fatalf("dial proxy websocket: %v", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(128 * 1024 * 1024)

	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create","model":"gpt-5.5"}`)); err != nil {
		t.Fatalf("write response.create: %v", err)
	}

	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read large proxied websocket message: %v", err)
	}
	if len(data) != len(largeMessage) {
		t.Fatalf("large message len = %d, want %d", len(data), len(largeMessage))
	}
}

func TestProxyWebSocketKeepsCodexConnectionAliveDuringSilentUpstream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.created","response":{"id":"resp_keepalive","status":"in_progress"}}`)); err != nil {
			return
		}
		time.Sleep(80 * time.Millisecond)
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.completed","response":{"id":"resp_keepalive","status":"completed"}}`))
	}))
	defer upstream.Close()

	baseURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	codex := NewCodexProvider(baseURL, baseURL, baseURL)
	claude := NewClaudeProvider(baseURL)
	gemini := NewGeminiProvider(baseURL, baseURL)
	registry := NewProviderRegistry(codex, claude, gemini)

	h := &proxyHandler{
		cfg: &config{
			requestTimeout:             5 * time.Second,
			maxInMemoryBodyBytes:       1024,
			websocketHeartbeatInterval: 20 * time.Millisecond,
			websocketReadLimit:         128 * 1024 * 1024,
		},
		transport: http.DefaultTransport,
		pool:      newPoolState(nil, false),
		registry:  registry,
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	proxyURL.Scheme = "ws"
	proxyURL.Path = "/responses"

	conn, _, err := websocket.Dial(ctx, proxyURL.String(), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer sk-proj-test-passthrough"}},
	})
	if err != nil {
		t.Fatalf("dial proxy websocket: %v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create","model":"gpt-5.5"}`)); err != nil {
		t.Fatalf("write response.create: %v", err)
	}

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read proxied websocket message: %v", err)
		}
		if strings.Contains(string(data), "response.completed") {
			break
		}
	}
}

func performRawWebSocketHandshake(
	t *testing.T,
	serverURL string,
	path string,
	headers map[string]string,
) string {
	t.Helper()
	statusLine, _ := performRawWebSocketHandshakeWithResponseHeaders(t, serverURL, path, headers)
	return statusLine
}

func performRawWebSocketHandshakeWithResponseHeaders(
	t *testing.T,
	serverURL string,
	path string,
	headers map[string]string,
) (string, http.Header) {
	t.Helper()

	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dial websocket endpoint: %v", err)
	}
	defer conn.Close()

	key := "dGhlIHNhbXBsZSBub25jZQ=="
	request := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n",
		path,
		u.Host,
		key,
	)
	for k, v := range headers {
		request += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	request += "\r\n"

	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatalf("write websocket handshake: %v", err)
	}

	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read websocket status line: %v", err)
	}
	responseHeaders := make(http.Header)
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatalf("read websocket response header: %v", readErr)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok {
			responseHeaders.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	return strings.TrimSpace(statusLine), responseHeaders
}

func writeWebSocketSwitchingProtocolsResponse(w http.ResponseWriter, r *http.Request) {
	writeWebSocketSwitchingProtocolsResponseWithHeaders(w, r, nil)
}

func writeWebSocketSwitchingProtocolsResponseWithHeaders(w http.ResponseWriter, r *http.Request, headers http.Header) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	sum := sha1.Sum([]byte(key + testWebSocketGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_, _ = rw.WriteString("Upgrade: websocket\r\n")
	_, _ = rw.WriteString("Connection: Upgrade\r\n")
	_, _ = rw.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
	for key, values := range headers {
		for _, value := range values {
			_, _ = rw.WriteString(key + ": " + value + "\r\n")
		}
	}
	_, _ = rw.WriteString("\r\n")
	_ = rw.Flush()
}
