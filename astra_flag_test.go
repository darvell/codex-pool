package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const astraReject = `{"type":"error","status":400,"error":{"code":"invalid_value","message":"Audio input is not supported by this model.","param":"input","type":"invalid_request_error"}}`
const astraOK = `{"type":"response.completed","response":{"model":"gpt-6.3-astra","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"LOW HIGH LOW"}]}]}}`

// Fixtures that exercise customer traffic start after successful audio checks.
func verifyTestAstraSeats(accounts ...*Account) {
	for _, a := range accounts {
		if a.astra != nil {
			a.astra.state.Store(&astraState{Verified: true})
		}
	}
}

func TestAstraFlagScope(t *testing.T) {
	for _, bad := range []string{persistent400, strings.Replace(astraReject, "invalid_value", "bad_request", 1), strings.Replace(astraReject, "input\"", "other\"", 1), strings.Replace(astraReject, "400", "500", 1), strings.Replace(astraReject, "Audio input", "Image input", 1), `{"message":"Audio input is not supported by this model."}`} {
		if astraAudioRejected(astraSlug, []byte(bad)) {
			t.Fatalf("false positive: %s", bad)
		}
	}
	for _, model := range []string{"gpt-6.2-sol", "gpt-6.2-astra", "", astraSlug + "-preview"} {
		if astraAudioRejected(model, []byte(astraReject)) {
			t.Fatal(model)
		}
	}
	for _, code := range []string{"400", "500"} {
		bw := &responsesBufferingWriter{model: astraSlug}
		_, _ = bw.Write([]byte("data: " + strings.Replace(astraReject, "400", code, 1) + "\n\n"))
		if astraAudioRejected(astraSlug, bw.failureEvent) != (code == "400") {
			t.Fatal("buffered error lost status", code)
		}
	}
	if !astraAudioRejected(astraSlug, []byte(`{"type":"response.failed","response":`+astraReject+`}`)) {
		t.Fatal("missed response.failed")
	}
}

func TestAstraFlagRouting(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, mode := range []string{"buffered", "spooled", "ws", "sse", "spooled-sse", "nonstream"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			var first atomic.Value
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body []byte
				var ws *websocket.Conn
				var err error
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				if isWebSocketUpgradeRequest(r) {
					ws, err = websocket.Accept(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer ws.CloseNow()
					_, body, err = ws.Read(ctx)
				} else {
					body, err = io.ReadAll(r.Body)
				}
				if err != nil {
					t.Error(err)
					return
				}
				n := calls.Add(1)
				auth := r.Header.Get("Authorization")
				if extractRequestedModelFromJSON(body) != astraSlug || (n <= 2 && !bytes.Contains(body, []byte("input_audio"))) {
					t.Error("changed request")
				}
				reply := astraOK
				if n == 1 {
					first.Store(auth)
					reply = astraReject
				} else if auth == first.Load() {
					t.Error("dispatched to flagged seat")
				}
				if ws != nil {
					_ = ws.Write(ctx, websocket.MessageText, []byte(reply))
					_, _, _ = ws.Read(ctx)
					return
				}
				if n == 1 && !strings.Contains(mode, "sse") && mode != "nonstream" {
					w.WriteHeader(400)
					io.WriteString(w, reply)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if mode == "nonstream" && n > 1 {
					io.WriteString(w, `data: {"type":"response.output_text.delta","delta":"LOW HIGH LOW"}`+"\n\n")
				}
				io.WriteString(w, "data: "+reply+"\n\n")
			}))
			defer up.Close()
			a, b := contextTestAccount("one", "first"), contextTestAccount("two", "second")
			h, proxy := contextProxyFixture(t, up.URL, a, b)
			h.cfg.maxSpoolBodyBytes = 1 << 20
			h.cfg.websocketReadLimit = 1 << 20
			h.cfg.maxInMemoryBodyBytes = 1 << 20
			body := `{"model":"gpt-6.3-astra","stream":true,"store":false,"input":[{"role":"user","content":[{"type":"input_audio","audio_url":"data:audio/mpeg;base64,` + strings.Repeat("AAAA", 128) + `"}]}]}`
			if mode == "nonstream" {
				body = strings.Replace(body, `"stream":true`, `"stream":false`, 1)
			}
			if strings.HasPrefix(mode, "spooled") {
				h.cfg.maxInMemoryBodyBytes = 256
			}
			if mode == "ws" {
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()
				c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(proxy.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("context-proxy-secret", "test")}}})
				if err != nil {
					t.Fatal(err)
				}
				defer c.CloseNow()
				if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create",`+body[1:])); err != nil {
					t.Fatal(err)
				}
				_, data, err := c.Read(ctx)
				if err != nil || string(data) != astraOK {
					t.Fatalf("ws: %s %v", data, err)
				}
			} else {
				status, data := contextProxyCall(t, proxy, "POST", "/v1/responses", "test", []byte(body), nil)
				if status != 200 || !bytes.Contains(data, []byte("LOW HIGH LOW")) {
					t.Fatalf("%d %s", status, data)
				}
			}
			if calls.Load() != 2 || (a.astraFlag() == nil) == (b.astraFlag() == nil) {
				t.Fatalf("wrong flag or calls %d", calls.Load())
			}
			bad, good := a, b
			if bad.astraFlag() == nil {
				bad, good = b, a
			}
			if first.Load() != "Bearer "+bad.AccessToken {
				t.Fatal("flagged wrong seat")
			}
			text := []byte(`{"model":"gpt-6.3-astra","stream":true,"input":"hello"}`)
			if status, _ := contextProxyCall(t, proxy, "POST", "/v1/responses", "test", text, nil); status != 200 || calls.Load() != 3 {
				t.Fatal("text not rerouted", status)
			}
			good.observeAstraRejection(astraSlug, []byte(astraReject))
			if status, _ := contextProxyCall(t, proxy, "POST", "/v1/responses", "test", text, nil); status != 503 || calls.Load() != 3 {
				t.Fatal("all flagged", status, calls.Load())
			}
		})
	}
}

func TestAstraFlagVerifiedOnly(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	bad, unknown, good, alias := contextTestAccount("bad", "a"), contextTestAccount("auth", "b"), contextTestAccount("verified", "c"), contextTestAccount("same", "c")
	seats := []*Account{bad, unknown, good, alias}
	for _, a := range seats {
		a.Models = map[string]DiscoveredModel{astraSlug: {ID: astraSlug}}
	}
	var probes, customers atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if extractRequestedModelFromJSON(data) != astraSlug {
			t.Error("model changed")
		}
		if bytes.Contains(data, []byte("data:audio/mpeg;base64,")) {
			probes.Add(1)
			switch auth {
			case "Bearer " + bad.AccessToken:
				w.WriteHeader(400)
				io.WriteString(w, astraReject)
				return
			case "Bearer " + unknown.AccessToken:
				w.WriteHeader(401)
				return
			}
		} else {
			customers.Add(1)
			if auth != "Bearer "+good.AccessToken {
				t.Error("sent customer turn to unverified seat")
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: "+astraOK+"\n\n")
	}))
	defer up.Close()
	h, proxy := contextProxyFixture(t, up.URL, seats...)
	// A brand new pool has not verified any seats yet.
	h.pool = newPoolState(seats, false)
	h.nativeContext.pool = h.pool
	call := func(user string, want int) {
		t.Helper()
		code, _ := contextProxyCall(t, proxy, "POST", "/v1/responses", user, []byte(`{"model":"gpt-6.3-astra","input":"hello","stream":true}`), nil)
		if code != want {
			t.Fatalf("got %d want %d", code, want)
		}
	}
	call("user1", 503)
	now := time.Now().UTC()
	h.checkAstraSeats(context.Background(), now)
	h.checkAstraSeats(context.Background(), now.Add(time.Minute))
	if probes.Load() != 3 || bad.astraFlag() == nil || unknown.astraFlag() != nil || unknown.astraVerified() || !good.astraVerified() || !alias.astraVerified() {
		t.Fatalf("unexpected probe state, calls %d", probes.Load())
	}
	call("user1", 200)
	call("user2", 200)
	if n, m, _ := poolModelAvailability(h.pool, AccountTypeCodex, astraSlug); n != 1 || m != 1 {
		t.Errorf("physical coverage = %d/%d", m, n)
	}
	for _, m := range poolModelDescriptors(h.pool) {
		if m.ID == astraSlug && (m.AvailableAccounts != 1 || m.SupportingAccounts != 1) {
			t.Errorf("advertised coverage = %d/%d", m.AvailableAccounts, m.SupportingAccounts)
		}
	}
	good.observeAstraRejection(astraSlug, []byte(astraReject))
	call("user2", 503)
	if customers.Load() != 2 || !alias.blocksCodexModel(astraSlug) || !alias.blocksCodexModel("gpt-6.2-sol") || unknown.blocksCodexModel("gpt-6.2-sol") {
		t.Fatal("wrong scope or unexpected upstream call")
	}
}

func TestAstraFlagModelLessTurn(t *testing.T) {
	a, b := contextTestAccount("a", "one"), contextTestAccount("b", "two")
	p := newPoolState([]*Account{a, b}, false)
	verifyTestAstraSeats(a, b)
	s := &codexRelayState{h: &proxyHandler{pool: p, cfg: &config{}}, activeAccount: a, activeModel: astraSlug}
	a.observeAstraRejection(astraSlug, []byte(astraReject))
	_, err := s.inspectClient([]byte(`{"type":"response.create","input":"next"}`))
	retry, ok := err.(*seatRetry)
	if !ok || retry.next != b || extractCodexWebSocketRequestedModel(retry.turn.request) != astraSlug {
		t.Fatalf("lost inherited model: %v", err)
	}
}

func TestAstraFlagSol(t *testing.T) {
	const sol = "gpt-6.2-sol"
	a, b := contextTestAccount("one", "first"), contextTestAccount("two", "second")
	p := newPoolState([]*Account{a, b}, false)
	a.observeAstraRejection(astraSlug, []byte(astraReject))
	if p.candidateForModel("", nil, AccountTypeCodex, "", "", sol) != b {
		t.Fatal("cold discovery must allow unverified Sol, not flagged Sol")
	}
	for _, seat := range []*Account{a, b} {
		seat.Models = map[string]DiscoveredModel{sol: {ID: sol}, "gpt-6-luna": {ID: "gpt-6-luna"}}
	}
	p.commitPin("codex:sol", a, time.Now())
	for _, model := range []string{sol, "gpt-6-sol", "gpt-6-sol[1m]", "GPT-6.2-SOL-high-fast", "gpt-6.2-sol(8192)"} {
		if p.warmCodexOwner("codex:sol", "", "", model, "") != nil || p.candidateForTier("codex:sol", nil, AccountTypeCodex, "", "", model, "") != b {
			t.Errorf("pinned Sol not rerouted: %s", model)
		}
		if p.candidateForTier("", map[string]bool{b.ID: true}, AccountTypeCodex, "", "", model, "") != nil {
			t.Errorf("flagged retry: %s", model)
		}
	}
	for alias, target := range defaultModelAliases {
		if target == sol && !a.blocksCodexModel(alias) {
			t.Errorf("missed Sol alias: %s", alias)
		}
	}
	if p.candidateForTier("codex:sol", nil, AccountTypeCodex, "", "", "gpt-6-luna", "") != a || a.blocksCodexModel("gpt-5.6-sol") || a.blocksCodexModel("gpt-6.2-sol-preview") {
		t.Fatal("unrelated models affected")
	}
	for _, m := range poolModelDescriptors(p) {
		if (m.ID == sol || m.ID == "gpt-6-sol") && (m.SupportingAccounts != 1 || m.AvailableAccounts != 1) {
			t.Errorf("%s includes flagged seat", m.ID)
		}
	}
	s := &codexRelayState{h: &proxyHandler{pool: p, cfg: &config{}}, activeAccount: a, activeModel: sol}
	_, err := s.inspectClient([]byte(`{"type":"response.create","input":"next"}`))
	retry, ok := err.(*seatRetry)
	if !ok || retry.next != b || extractCodexWebSocketRequestedModel(retry.turn.request) != sol {
		t.Fatalf("lost inherited Sol on socket change: %v", err)
	}
}

func TestAstraFlagSolHTTP(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	a, b := contextTestAccount("one", "first"), contextTestAccount("two", "second")
	for _, seat := range []*Account{a, b} {
		seat.Models = map[string]DiscoveredModel{"gpt-6.2-sol": {ID: "gpt-6.2-sol"}, "gpt-6-luna": {ID: "gpt-6-luna"}}
	}
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		model := extractRequestedModelFromJSON(body)
		if model != "gpt-6.2-sol" || r.Header.Get("Authorization") != "Bearer "+b.AccessToken {
			t.Errorf("wrong model or seat: %s", model)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: "+strings.Replace(astraOK, astraSlug, model, 1)+"\n\n")
	}))
	defer up.Close()
	h, proxy := contextProxyFixture(t, up.URL, a, b)
	h.cfg.maxSpoolBodyBytes = 1 << 20
	a.observeAstraRejection(astraSlug, []byte(astraReject))
	body := []byte(`{"model":"gpt-6.2-sol","stream":true,"input":"` + strings.Repeat("hello ", 120) + `"}`)
	for _, limit := range []int64{1 << 20, 256} {
		h.cfg.maxInMemoryBodyBytes = limit
		if status, data := contextProxyCall(t, proxy, "POST", "/v1/responses", "test", body, nil); status != 200 || !bytes.Contains(data, []byte("gpt-6.2-sol")) {
			t.Fatalf("body limit %d: %d %s", limit, status, data)
		}
	}
	b.observeAstraRejection(astraSlug, []byte(astraReject))
	if status, _ := contextProxyCall(t, proxy, "POST", "/v1/responses", "test", body, nil); status != 503 || calls.Load() != 2 {
		t.Fatalf("all flagged: status %d, calls %d", status, calls.Load())
	}
}

func TestAstraFlagSolWebSocket(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "sol-ws-secret")
	a, b := tierAccounts(t)
	a.Models = map[string]DiscoveredModel{"gpt-6-luna": {ID: "gpt-6-luna"}, solSlug: {ID: solSlug}}
	b.Models = map[string]DiscoveredModel{solSlug: {ID: solSlug}}
	up := newFakeCodexUpstream(t)
	for seat, model := range map[*Account]string{a: "gpt-6-luna", b: solSlug} {
		up.on(seat.ID, func(ctx context.Context, conn *websocket.Conn) {
			_, frame, err := conn.Read(ctx)
			if err != nil || extractCodexWebSocketRequestedModel(frame) != model {
				t.Errorf("wrong turn for %s: %s %v", seat.ID, frame, err)
				return
			}
			_ = conn.Write(ctx, websocket.MessageText, []byte(strings.Replace(astraOK, astraSlug, model, 1)))
			if _, frame, err := conn.Read(ctx); err == nil {
				t.Errorf("unexpected extra turn on %s: %s", seat.ID, frame)
			}
		})
	}
	fx := newCodexProxyFixture(t, mustParse(up.server.URL), []*Account{a, b})
	a.observeAstraRejection(astraSlug, []byte(astraReject))
	conn := dialClientWS(t, fx, http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("sol-ws-secret", "test")}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, model := range []string{"gpt-6-luna", solSlug} {
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create","model":"`+model+`","input":[]}`)); err != nil {
			t.Fatal(err)
		}
		_, frame, err := conn.Read(ctx)
		if err != nil || !bytes.Contains(frame, []byte(model)) {
			t.Fatalf("%s: %s %v", model, frame, err)
		}
	}
}

func TestAstraFlagLastSeat(t *testing.T) {
	a := contextTestAccount("only", "seat")
	a.Models = map[string]DiscoveredModel{astraSlug: {ID: astraSlug}, "gpt-6.2-sol": {ID: "gpt-6.2-sol"}}
	a.codexCatalog = &nativeCodexCatalog{version: "0.177.1", rows: json.RawMessage(`[{"slug":"gpt-6.3-astra"},{"slug":"gpt-6.2-sol"}]`)}
	other := contextTestAccount("other", "no-astra")
	p := newPoolState([]*Account{a, other}, false)
	a.observeAstraRejection(astraSlug, []byte(astraReject))
	if p.candidateForModel("", nil, AccountTypeCodex, "", "", astraSlug) != nil {
		t.Fatal("fell back to undiscovered seat")
	}
	if p.codexSupportsTurn(a, astraSlug, "") || p.codexSupportsTurn(a, "gpt-6.2-sol", "") {
		t.Fatal("incorrect live socket eligibility")
	}
	for _, serve := range []func(http.ResponseWriter){func(w http.ResponseWriter) {
		serveCodexCatalog(w, httptest.NewRequest("GET", "/v1/models?client_version=0.177.1", nil), p)
	}, func(w http.ResponseWriter) { serveUnifiedOpenAIModels(w, p) }} {
		rec := httptest.NewRecorder()
		serve(rec)
		for _, id := range []string{astraSlug, "gpt-6.2-sol", "gpt-6-sol"} {
			if strings.Contains(rec.Body.String(), id) {
				t.Errorf("advertised blocked %s", id)
			}
		}
	}
	req := httptest.NewRequest("POST", "/v1/responses", nil)
	if _, err := (&proxyHandler{}).roundTripForSeat(a, astraSlug, req); err != errSeatModelBlocked {
		t.Fatal("HTTP sent after flag", err)
	}
	writer := &webSocketWriter{seat: a}
	if _, err := (&proxyHandler{}).roundTripForSeat(a, "gpt-6.2-sol", httptest.NewRequest("POST", "/v1/responses", nil)); err != errSeatModelBlocked {
		t.Fatal("HTTP sent Sol after flag", err)
	}
	if err := writer.Write(context.Background(), websocket.MessageText, []byte(`{"type":"response.create","model":"gpt-6.2-sol"}`)); err != errSeatModelBlocked {
		t.Fatal("WS sent Sol after flag", err)
	}
	if err := writer.Write(context.Background(), websocket.MessageText, []byte(`{"type":"response.create","response":{"model":"gpt-6.3-astra"}}`)); err != errSeatModelBlocked {
		t.Fatal("WS sent after flag", err)
	}
}

func TestAstraFlagLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	open := func() (*usageStore, *poolState, *Account, *Account) {
		store, err := newUsageStore(path, 1)
		if err != nil {
			t.Fatal(err)
		}
		a, b := contextTestAccount("one", "first"), contextTestAccount("two", "other")
		for _, s := range []*Account{a, b} {
			s.Models = map[string]DiscoveredModel{astraSlug: {ID: astraSlug}}
		}
		p := newPoolState([]*Account{a, b}, false)
		if err := p.astraFlags.restore(store.db); err != nil {
			t.Fatal(err)
		}
		if b.astra.state.Load() == nil {
			verifyTestAstraSeats(b)
		}
		return store, p, a, b
	}
	store, p, a, b := open()
	a.observeAstraRejection(astraSlug, []byte(astraReject))
	due := a.astraFlag().NextCheck
	p.commitPin("codex:t", a, time.Now())
	if p.warmCodexOwner("codex:t", "", "", astraSlug, "") != nil || p.candidateForTier("codex:t", nil, AccountTypeCodex, "", "", astraSlug, "") != b {
		t.Fatal("pinned to flagged seat")
	}
	if p.candidateForModel("", map[string]bool{b.ID: true}, AccountTypeCodex, "", "", "gpt-6.2-sol") != nil || !a.blocksCodexModel("GPT-6.3-ASTRA-high-fast") {
		t.Fatal("model scope")
	}
	if n, m, _ := poolModelAvailability(p, AccountTypeCodex, astraSlug); n != 1 || m != 1 {
		t.Fatal(n, m)
	}
	for _, model := range poolModelDescriptors(p) {
		if model.ID == astraSlug && (model.AvailableAccounts != 1 || model.SupportingAccounts != 1) {
			t.Fatal("catalog counted flagged seat")
		}
	}
	rec := httptest.NewRecorder()
	(&proxyHandler{pool: p, cfg: &config{}}).handlePoolStats(rec, httptest.NewRequest("GET", "/api/pool/stats", nil))
	var stats PoolStats
	if json.Unmarshal(rec.Body.Bytes(), &stats) != nil || len(stats.Accounts) != 2 || stats.ActiveAccounts != 2 {
		t.Fatal("lost availability")
	}
	for _, row := range stats.Accounts {
		if (row.ID == hashAccountID(a.ID)) != (row.AstraFlag != nil) {
			t.Fatal("wrong dashboard flag")
		}
	}
	alias, replacement := contextTestAccount("alias", "first"), contextTestAccount("one", "new")
	p.replace([]*Account{alias, replacement})
	if alias.astraFlag() == nil || replacement.astraFlag() != nil {
		t.Fatal("wrong physical identity")
	}
	store.Close()
	store, p, a, b = open()
	if !a.blocksCodexModel("gpt-6.2-sol") || a.astraFlag() == nil || !due.Equal(a.astraFlag().NextCheck) || b.astraFlag() != nil {
		t.Fatal("lost schedule on restart")
	}
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+a.AccessToken || r.URL.Path != "/backend-api/codex/responses" || !bytes.Contains(data, []byte("data:audio/mpeg;base64,")) || bytes.Contains(data, []byte("LOW HIGH LOW")) || extractRequestedModelFromJSON(data) != astraSlug {
			t.Error("invalid probe")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		answer := astraOK
		switch n.Add(1) {
		case 1:
			w.WriteHeader(400)
			io.WriteString(w, astraReject)
			return
		case 2:
			answer = strings.Replace(answer, "LOW HIGH LOW", "HIGH LOW HIGH", 1)
		case 3:
			answer = strings.Replace(answer, astraSlug, "gpt-6.2-sol", 1)
		case 4:
			a.observeAstraRejection(astraSlug, []byte(astraReject))
		}
		io.WriteString(w, "data: "+answer+"\n\n")
	}))
	defer srv.Close()
	base := mustParse(srv.URL + "/backend-api/codex")
	h := &proxyHandler{pool: p, registry: NewProviderRegistry(NewCodexProvider(base, base, nil), NewClaudeProvider(base), NewGeminiProvider(base, base)), transport: http.DefaultTransport}
	check := func(at time.Time) { h.checkAstraSeats(context.Background(), at) }
	check(due.Add(-time.Second))
	a.Disabled = true
	check(due)
	a.Disabled = false
	if n.Load() != 0 {
		t.Fatal("premature probe")
	}
	for i := 0; i < 5; i++ {
		at := due.Add(time.Duration(i) * time.Hour)
		check(at)
		check(at)
		if int(n.Load()) != i+1 || (a.astraFlag() == nil) != (i == 4) {
			t.Fatalf("probe %d calls=%d flag=%v", i, n.Load(), a.astraFlag())
		}
	}
	store.Close()
	store, _, a, _ = open()
	defer store.Close()
	if a.blocksCodexModel("gpt-6.2-sol") || a.astraFlag() != nil || !a.astraVerified() {
		t.Fatal("clear not persisted")
	}
}
