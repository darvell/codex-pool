package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
)

const secondSession = "123e4567-e89b-12d3-a456-426614174001"

func sessionLookup(token, session, provider string) *http.Request {
	r := httptest.NewRequest("GET", sessionAccountPath, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set(sessionHeader, session)
	r.Header.Set(providerHeader, provider)
	return r
}

func (f *sessionFixture) check(t *testing.T, token, session, provider, want string) {
	t.Helper()
	before := f.calls.Load()
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, sessionLookup(token, session, provider))
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" || f.calls.Load() != before {
		t.Fatalf("unexpected lookup: %d %v %s, upstream calls: %d", w.Code, w.Header(), w.Body, f.calls.Load()-before)
	}
	var got map[string]any
	var label any
	if want != "" {
		label = want
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !maps.Equal(got, map[string]any{"account_id": label, "provider": provider, "pinned": want != ""}) {
		t.Fatalf("want %s account %q, got %s", provider, want, w.Body)
	}
}

func (f *sessionFixture) turn(t *testing.T, token, session, path, body string, compressed bool) string {
	t.Helper()
	data := []byte(body)
	if compressed {
		encoder, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatal(err)
		}
		data = encoder.EncodeAll(data, nil)
		encoder.Close()
	}
	r := httptest.NewRequest("POST", path, bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	if session != "" {
		r.Header.Set(sessionHeader, session)
	}
	if compressed {
		r.Header.Set("Content-Encoding", "zstd")
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if f.fail.Load() {
		if w.Code != 400 {
			t.Fatalf("expected upstream failure, got %d", w.Code)
		}
		return ""
	}
	if w.Code != 200 {
		t.Fatalf("turn failed: %d %s", w.Code, w.Body)
	}
	for _, id := range []string{"codex-a", "codex-b", "claude-a"} {
		if strings.Contains(w.Body.String(), id) {
			return id
		}
	}
	t.Fatalf("missing mock upstream ID in %q", w.Body.String())
	return ""
}

const sessionClaudeBody = `{"model":"claude-sonnet-4-6","max_tokens":64,"metadata":{"user_id":"shared-opaque-value"},"messages":[{"role":"user","content":"test"}]}`
const sessionCodexBody = `{"model":"gpt-5.5","stream":true,"prompt_cache_key":"opaque-prefix:thread-a","input":"hello"}`

func TestSessionAccountHTTP(t *testing.T) {
	f := newSessionFixture(t)
	p := f.h.pool
	f.check(t, f.token, contextProxySession, "codex", "")
	f.fail.Store(true)
	f.turn(t, f.token, contextProxySession, "/responses", sessionCodexBody, false)
	f.check(t, f.token, contextProxySession, "codex", "")
	f.fail.Store(false)
	first := f.turn(t, f.token, contextProxySession, "/responses", sessionCodexBody, true)
	key := codexPinKey(f.client.PrincipalID+"-c-"+f.client.ID, "opaque-prefix:thread-a")
	if p.convPin[key] != first {
		t.Fatal("spooled request did not pin the winning body key")
	}
	f.check(t, f.token, contextProxySession, "codex", first)
	f.check(t, f.otherToken, contextProxySession, "codex", "")
	f.check(t, f.token, secondSession, "codex", "")
	f.check(t, f.token, contextProxySession, "claude", "")
	// Force a different real upstream for the second session. Neither rank nor
	// temporary unavailability should change ownership of the first pin.
	seat := p.getLocked(first)
	seat.Disabled = true
	second := f.turn(t, f.token, secondSession, "/v1/responses", strings.ReplaceAll(sessionCodexBody, "thread-a", "thread-b"), false)
	if second == first {
		t.Fatal("expected two distinct upstream accounts")
	}
	f.check(t, f.token, contextProxySession, "codex", first)
	f.check(t, f.token, secondSession, "codex", second)
	seat.Disabled = false
	f.turn(t, f.token, contextProxySession, "/v1/messages", sessionClaudeBody, false)
	f.check(t, f.token, contextProxySession, "claude", "claude-a")
	f.check(t, f.token, contextProxySession, "codex", first)
	before, counts, rr := maps.Clone(p.pinTimes), maps.Clone(p.routeCounts), p.rr
	for range 3 {
		f.check(t, f.token, contextProxySession, "codex", first)
	}
	if !maps.Equal(before, p.pinTimes) || !maps.Equal(counts, p.routeCounts) || rr != p.rr {
		t.Fatal("lookup altered routing state")
	}
	// A change to the existing conversation moves the pin on the next GET.
	seat.Disabled = true
	if got := f.turn(t, f.token, contextProxySession, "/responses", sessionCodexBody, false); got != second {
		t.Fatal("expected failover")
	}
	f.check(t, f.token, contextProxySession, "codex", second)
}

func TestSessionAccountWebSocket(t *testing.T) {
	f := newSessionFixture(t)
	f.enableDemoWebSocket(t)
	server := httptest.NewServer(f.h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Cute Code supplies different handshake and frame keys. Neither the
	// handshake's routing hint nor a footer-only provider header is proof.
	headers := make(http.Header)
	headers.Set("Authorization", "Bearer "+f.token)
	headers.Set(sessionHeader, contextProxySession)
	headers.Set("session_id", contextProxySession+"::main::ws")
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/responses", &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	turn := func(key string) string {
		t.Helper()
		frame := fmt.Sprintf(`{"type":"response.create","model":"gpt-5.5","prompt_cache_key":%q,"input":[]}`, key)
		if err := c.Write(ctx, websocket.MessageText, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if codexEventType(data) == "response.completed" {
				for _, id := range []string{"codex-a", "codex-b"} {
					if bytes.Contains(data, []byte("local mock: "+id+" (WebSocket)")) {
						return id
					}
				}
				t.Fatal("no upstream label in response")
			}
		}
	}
	// Connection establishment and other turns on the same socket are not
	// proof that the main conversation is assigned to an account.
	f.check(t, f.token, contextProxySession, "codex", "")
	turn(secondSession + "::main::gptws")
	turn(contextProxySession)
	f.check(t, f.token, contextProxySession, "codex", "")
	turn(contextProxySession + "::cf9827aebda1::gptws")
	f.check(t, f.token, contextProxySession, "codex", "")
	f.check(t, f.token, secondSession, "codex", "")
	main := contextProxySession + "::main::gptws"
	seat := turn(main)
	f.check(t, f.token, contextProxySession, "codex", seat)
	f.check(t, f.otherToken, contextProxySession, "codex", "")
	turn(contextProxySession + "::other::gptws")
	f.turn(t, f.token, contextProxySession, "/responses", strings.ReplaceAll(sessionCodexBody, "opaque-prefix:thread-a", contextProxySession+"::aux::gptws"), true)
	f.check(t, f.token, contextProxySession, "codex", seat)
	// A disabled seat is still the pin until the next main turn actually
	// moves it. Exercise that move on the same open socket.
	old := f.h.pool.getLocked(seat)
	old.mu.Lock()
	old.Disabled = true
	old.mu.Unlock()
	f.check(t, f.token, contextProxySession, "codex", seat)
	next := turn(main)
	if next == seat {
		t.Fatal("expected WebSocket failover")
	}
	f.check(t, f.token, contextProxySession, "codex", next)
	// No key on this frame: the relay can still route it, but must not
	// associate the inherited key with a new session observation.
	turn("")
	f.check(t, f.token, contextProxySession, "codex", "")
}

func TestSessionAccountConcurrentTurns(t *testing.T) {
	f := newSessionFixture(t)
	ids := []string{contextProxySession, secondSession}
	var seats [2]string
	t.Run("turns", func(t *testing.T) {
		for i, id := range ids {
			t.Run(id, func(t *testing.T) {
				t.Parallel()
				body := strings.ReplaceAll(sessionCodexBody, "thread-a", id)
				seats[i] = f.turn(t, f.token, id, "/responses", body, i == 0)
			})
		}
	})
	for i, id := range ids {
		f.check(t, f.token, id, "codex", seats[i])
		f.check(t, f.otherToken, id, "codex", "")
	}
}

func TestSessionAccountClaudeCollision(t *testing.T) {
	f := newSessionFixture(t)
	f.turn(t, f.token, contextProxySession, "/v1/messages", sessionClaudeBody, false)
	if f.h.pool.convPin["shared-opaque-value"] != "claude-a" {
		t.Fatal("Claude routing key changed")
	}
	f.check(t, f.token, contextProxySession, "claude", "claude-a")
	f.check(t, f.otherToken, contextProxySession, "claude", "")
	f.turn(t, f.otherToken, contextProxySession, "/v1/messages", sessionClaudeBody, false)
	f.check(t, f.token, contextProxySession, "claude", "")
	f.check(t, f.otherToken, contextProxySession, "claude", "claude-a")
	f.turn(t, f.token, "", "/v1/messages", sessionClaudeBody, false)
	f.check(t, f.otherToken, contextProxySession, "claude", "")
	f.turn(t, f.token, contextProxySession, "/v1/messages", sessionClaudeBody, false)
	f.turn(t, f.token, contextProxySession, "/v1/messages", strings.ReplaceAll(sessionClaudeBody, "opaque", "other"), false)
	f.check(t, f.token, contextProxySession, "claude", "")
}

func TestSessionAccountGuards(t *testing.T) {
	f := newSessionFixture(t)
	for _, tc := range []struct {
		name   string
		code   int
		change func(*http.Request)
	}{
		{"missing auth", 401, func(r *http.Request) { r.Header.Del("Authorization") }},
		{"operator", 401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer poolop_invalid") }},
		{"invalid", 401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer invalid") }},
		{"cookie", 401, func(r *http.Request) { r.Header.Del("Authorization"); r.Header.Set("Cookie", "pool_session=fake") }},
		{"duplicate auth", 400, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+f.otherToken) }},
		{"mixed", 400, func(r *http.Request) { r.Header.Set("X-Api-Key", f.otherToken) }},
		{"query", 400, func(r *http.Request) { r.URL.RawQuery = "key=secret" }},
		{"duplicate session", 400, func(r *http.Request) { r.Header.Add(sessionHeader, secondSession) }},
		{"missing session", 400, func(r *http.Request) { r.Header.Del(sessionHeader) }},
		{"invalid session", 400, func(r *http.Request) { r.Header.Set(sessionHeader, "secret") }},
		{"duplicate provider", 400, func(r *http.Request) { r.Header.Add(providerHeader, "claude") }},
		{"unsupported provider", 400, func(r *http.Request) { r.Header.Set(providerHeader, "gemini") }},
		{"method", 405, func(r *http.Request) { r.Method = "POST" }},
		{"subpath", 404, func(r *http.Request) { r.URL.Path += "/oops" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sessionLookup(f.token, contextProxySession, "codex")
			tc.change(r)
			w := httptest.NewRecorder()
			f.h.ServeHTTP(w, r)
			if w.Code != tc.code || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), contextProxySession) || strings.Contains(w.Body.String(), f.token) || f.calls.Load() != 0 {
				t.Fatalf("response %d %v %s", w.Code, w.Header(), w.Body)
			}
		})
	}
	f.turn(t, f.token, contextProxySession, "/responses", sessionCodexBody, false)
	if err := f.h.passport.revokeClient("operator", f.client.PrincipalID, f.client.ID); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, sessionLookup(f.token, contextProxySession, "codex"))
	if w.Code != 403 {
		t.Fatalf("revoked credential: %d", w.Code)
	}
	if _, err := f.h.passport.setPrincipalStatus("operator", f.client.PrincipalID, PrincipalSuspended); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	f.h.ServeHTTP(w, sessionLookup(f.otherToken, contextProxySession, "codex"))
	if w.Code != 403 {
		t.Fatalf("suspended principal: %d", w.Code)
	}
}

func TestSessionAccountLifecycle(t *testing.T) {
	a, b := contextTestAccount("a", "a"), contextTestAccount("b", "b")
	p := newPoolState([]*Account{a, b}, false)
	r := sessionLookup("mock", contextProxySession, "codex")
	r.Method, r.URL.Path = "POST", "/responses"
	s := p.httpPinSession(r, "one", AccountTypeCodex, contextProxySession)
	check := func(want string) {
		t.Helper()
		if got := p.sessionAccount(s.owner, AccountTypeCodex); got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	now := time.Now()
	key := "codex:demo"
	p.commitSessionPin(key, b, now, s)
	p.commitPin(key, a, now.Add(-time.Second))
	check("b")
	p.pinWithSession(key, a.ID, s)
	check("a")
	if p.sessionAccount(s.owner, AccountTypeClaude) != "" {
		t.Fatal("wrong provider")
	}
	p.pin(key, a.ID)
	check("")
	p.commitSessionPin(key, b, time.Now(), s)
	p.pinTimes[key] = pinTime{now, now}
	check("")
	if p.convPin[key] != "b" {
		t.Fatal("read deleted expired pin")
	}
	p.commitSessionPin(key, a, time.Now(), s)
	entry := p.sessions.byOwner[s.owner]
	entry.expires = now
	p.sessions.byOwner[s.owner] = entry
	check("")
	p.commitSessionPin(key, a, time.Now(), s)
	check("a")
	if err := p.replaceWithAntigravityRegistry([]*Account{a, b}); err != nil {
		t.Fatal(err)
	}
	check("")
	p.commitSessionPin(key, b, time.Now(), s)
	check("")
	s = p.httpPinSession(r, "one", AccountTypeCodex, contextProxySession)
	p.commitSessionPin(key, b, time.Now(), s)
	check("b")
	p.replace([]*Account{a})
	check("")
}

func TestSessionAccountBounds(t *testing.T) {
	a := &Account{ID: "a", Type: AccountTypeClaude}
	p := newPoolState([]*Account{a}, false)
	r := httptest.NewRequest("POST", "/v1/messages", nil)
	r.Header.Set(sessionHeader, contextProxySession)
	owner := func(i int) pinSession { return p.httpPinSession(r, fmt.Sprint(i), AccountTypeClaude, "key") }
	for i := range maxSessionBindings + 1 {
		p.pinWithSession(fmt.Sprint(i), a.ID, owner(i))
	}
	if len(p.sessions.byOwner) != maxSessionBindings || len(p.sessions.byRoute) != maxSessionBindings || len(p.convPin) != maxSessionBindings+1 {
		t.Fatal("binding cap failed or changed routing")
	}
	last := owner(maxSessionBindings)
	if p.sessionAccount(last.owner, AccountTypeClaude) != "" {
		t.Fatal("unexpected binding past cap")
	}
	first := owner(0)
	p.pinWithSession(strings.Repeat("x", maxSessionRouteBytes+1), a.ID, first)
	if p.sessionAccount(first.owner, AccountTypeClaude) != "" || len(p.sessions.byRoute) != maxSessionBindings-1 {
		t.Fatal("oversized key retained or previous association leaked")
	}
	entry := p.sessions.byOwner[first.owner]
	entry.expires = time.Now().Add(-time.Second)
	p.sessions.byOwner[first.owner] = entry
	p.sessions.nextSweep = time.Time{}
	p.pinWithSession("new", a.ID, last)
	if p.sessionAccount(last.owner, AccountTypeClaude) != "a" {
		t.Fatal("expired entry not reclaimed")
	}
}

func TestSessionAccountConcurrentReload(t *testing.T) {
	a := contextTestAccount("a", "a")
	p := newPoolState([]*Account{a}, false)
	r := httptest.NewRequest("POST", "/responses", nil)
	r.Header.Set(sessionHeader, contextProxySession)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for range 200 {
				s := p.httpPinSession(r, fmt.Sprint(i), AccountTypeCodex, contextProxySession)
				p.commitSessionPin("codex:test", a, time.Now(), s)
				if id := p.sessionAccount(s.owner, AccountTypeCodex); id != "" && id != "a" {
					t.Errorf("unexpected account %q", id)
				}
			}
		})
	}
	for range 50 {
		p.replace([]*Account{a})
	}
	wg.Wait()
}
