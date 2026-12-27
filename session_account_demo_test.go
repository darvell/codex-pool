package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// The demo and HTTP tests share real Passport credentials, routing and status
// handlers. HTTP replies are in-memory; WebSocket upstreams are loopback only.
type sessionFixture struct {
	h                 *proxyHandler
	client            *ClientCredential
	token, otherToken string
	calls             atomic.Int32
	fail              atomic.Bool
}

func newSessionFixture(t *testing.T) *sessionFixture {
	t.Helper()
	secret, err := secureToken(32)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("POOL_JWT_SECRET", secret)
	passport, _ := testPassportWithOperator(t)
	member := insertTestPrincipal(t, passport, "member", PrincipalMember, "tester", "tester@example.invalid")
	newClient := func(label string) (*ClientCredential, string) {
		c, err := passport.createClient(member.ID, label, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c, generateClaudePoolToken(secret, member.ID+"-c-"+c.ID)
	}
	f := &sessionFixture{}
	f.client, f.token = newClient("terminal")
	_, f.otherToken = newClient("laptop")
	a, b := contextTestAccount("codex-a", "mock-a"), contextTestAccount("codex-b", "mock-b")
	c := &Account{Type: AccountTypeClaude, ID: "claude-a", AccessToken: "sk-ant-oat-mock", PlanType: "max"}
	a.Usage.PrimaryUsedPercent, a.Usage.SecondaryUsedPercent = 0.12, 0.28
	b.Usage.PrimaryUsedPercent, b.Usage.SecondaryUsedPercent = 0.32, 0.54
	c.Usage.PrimaryUsedPercent, c.Usage.SecondaryUsedPercent = 0.21, 0.47
	h := preflightHandler(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		f.calls.Add(1)
		if r.Body != nil {
			defer r.Body.Close()
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return nil, err
			}
		}
		w := httptest.NewRecorder()
		if f.fail.Load() {
			respondJSONError(w, http.StatusBadRequest, "mock failure")
			return w.Result(), nil
		}
		switch r.Header.Get("Authorization") {
		case "Bearer " + a.AccessToken, "Bearer " + b.AccessToken:
			id := a.ID
			if r.Header.Get("Authorization") == "Bearer "+b.AccessToken {
				id = b.ID
			}
			w.Header().Set("Content-Type", "text/event-stream")
			for _, event := range demoCodexEvents(id, "HTTP") {
				fmt.Fprintf(w, "data: %s\n\n", event)
			}
		case "Bearer " + c.AccessToken:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"msg_claude-a","type":"message","role":"assistant","content":[{"type":"text","text":"local mock"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":2}}`)
		default:
			respondJSONError(w, http.StatusUnauthorized, "not a mock account")
		}
		return w.Result(), nil
	}))
	h.startTime = time.Now()
	h.passport = passport
	h.cfg.disableRefresh = true
	h.cfg.maxSpoolBodyBytes = 4 << 20
	h.pool = newPoolState([]*Account{a, b, c}, false)
	base, _ := url.Parse("http://127.0.0.1:1")
	h.registry = NewProviderRegistry(NewCodexProvider(base, base, nil), NewClaudeProvider(base), NewGeminiProvider(base, base))
	f.h = h
	return f
}

// A text delta and a completed message let interactive clients finish the turn
// and refresh their status line. Return the actual mock seat used for dispatch.
func demoCodexEvents(id, transport string) []string {
	responseID := id + "_" + randomID()
	text := fmt.Sprintf("local mock: %s (%s)", id, transport)
	item := fmt.Sprintf(`{"type":"message","id":"msg_%s","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q,"annotations":[]}]}`, id, text)
	return []string{
		fmt.Sprintf(`{"type":"response.created","response":{"id":"resp_%s","status":"in_progress","output":[]}}`, responseID),
		fmt.Sprintf(`{"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"msg_%s","role":"assistant","content":[]}}`, id),
		fmt.Sprintf(`{"type":"response.content_part.added","output_index":0,"content_index":0,"item_id":"msg_%s","part":{"type":"output_text","text":"","annotations":[]}}`, id),
		fmt.Sprintf(`{"type":"response.output_text.delta","output_index":0,"content_index":0,"item_id":"msg_%s","delta":%q}`, id, text),
		fmt.Sprintf(`{"type":"response.output_text.done","output_index":0,"content_index":0,"item_id":"msg_%s","text":%q}`, id, text),
		fmt.Sprintf(`{"type":"response.content_part.done","output_index":0,"content_index":0,"item_id":"msg_%s","part":{"type":"output_text","text":%q,"annotations":[]}}`, id, text),
		fmt.Sprintf(`{"type":"response.output_item.done","output_index":0,"item":%s}`, item),
		fmt.Sprintf(`{"type":"response.completed","response":{"id":"resp_%s","status":"completed","output":[%s],"usage":{"input_tokens":10,"output_tokens":4,"total_tokens":14}}}`, responseID, item),
	}
}

func (f *sessionFixture) enableDemoWebSocket(t *testing.T) {
	t.Helper()
	seats := make(map[string]string)
	for _, a := range f.h.pool.allAccounts() {
		if a.Type == AccountTypeCodex {
			seats["Bearer "+a.AccessToken] = a.ID
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := seats[r.Header.Get("Authorization")]
		if id == "" {
			http.Error(w, "not a mock seat", http.StatusUnauthorized)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(4 << 20)
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
			f.calls.Add(1)
			for _, event := range demoCodexEvents(id, "WebSocket") {
				if c.Write(r.Context(), websocket.MessageText, []byte(event)) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(upstream.Close)
	base, _ := url.Parse(upstream.URL)
	f.h.registry = NewProviderRegistry(NewCodexProvider(base, base, nil), NewClaudeProvider(base), NewGeminiProvider(base, base))
	f.h.cfg.websocketReadLimit = 4 << 20
}

// Opt in explicitly. Expose only the lookup, status and fixture model routes.
func TestSessionAccountDemo(t *testing.T) {
	if os.Getenv("POOL_SESSION_DEMO") != "1" {
		t.Skip("manual loopback server")
	}
	f := newSessionFixture(t)
	f.enableDemoWebSocket(t)
	// Establish a real pin while the higher-ranked seat is unavailable. Once
	// it returns, the demo shows why Current and Best are different.
	best := f.h.pool.getLocked("codex-a")
	best.Disabled = true
	f.turn(t, f.token, secondSession, "/responses", sessionCodexBody, true)
	best.Disabled = false
	f.turn(t, f.token, secondSession, "/v1/messages", sessionClaudeBody, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgradeRequest(r) != (r.Method == http.MethodGet && (r.URL.Path == "/responses" || r.URL.Path == "/v1/responses")) {
			http.Error(w, "unsupported transport", http.StatusBadRequest)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /status", "GET " + sessionAccountPath:
		case "GET /responses", "GET /v1/responses", "POST /responses", "POST /v1/responses", "POST /v1/messages":
			auth := r.Header.Get("Authorization")
			if auth != "Bearer "+f.token && auth != "Bearer "+f.otherToken {
				http.Error(w, "use a demo token", http.StatusUnauthorized)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		f.h.ServeHTTP(w, r)
	}))
	defer server.Close()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	fmt.Printf("Local demo only (Ctrl-C or 15 min):\nPOOL=%s\nTOKEN=%s\nOTHER_TOKEN=%s\nDEMO_SESSION=%s\n", server.URL, f.token, f.otherToken, secondSession)
	select {
	case <-stop:
	case <-time.After(15 * time.Minute):
	}
}
