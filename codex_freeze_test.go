package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func primeOverloads(a *Account, now time.Time) {
	a.freeze.observe(a.ID, "first", "one", true, now.Add(-30*time.Minute))
	a.freeze.observe(a.ID, "second", "two", true, now.Add(-15*time.Minute))
}
func freezeForTest(a *Account) {
	now := time.Now()
	primeOverloads(a, now)
	a.freeze.observe(a.ID, "third", "three", true, now)
}

func TestCodexFreezeLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.db")
	open := func() (*usageStore, *poolState, *Account, *Account, *Account) {
		store, err := newUsageStore(path, 1)
		if err != nil {
			t.Fatal(err)
		}
		a, copy, b := contextTestAccount("a", "one"), contextTestAccount("renamed", "one"), contextTestAccount("b", "two")
		p := newPoolState([]*Account{a, copy, b}, false)
		if err = p.freezes.restore(store.db); err != nil {
			t.Fatal(err)
		}
		return store, p, a, copy, b
	}
	store, _, a, _, _ := open()
	now := time.Now().UTC()
	primeOverloads(a, now)
	if a.frozen() {
		t.Fatal("premature freeze")
	}
	store.Close()
	store, p, a, copy, b := open()
	defer store.Close()
	copy.freeze.observe(copy.ID, "first", "one", true, now)
	if a.frozen() {
		t.Fatal("counted duplicate after restart")
	}
	copy.freeze.observe(copy.ID, "third", "three", true, now)
	if !a.frozenUntil().Equal(now.Add(120*time.Hour)) || !copy.frozen() || b.frozen() {
		t.Fatal("wrong seat/deadline")
	}
	p.pin("chat", a.ID)
	if p.clearRateLimits() != 0 {
		t.Fatal("reported clearing a frozen seat")
	}
	if p.candidate("chat", nil, AccountTypeCodex, "pro", "") != b || p.candidate("", map[string]bool{b.ID: true}, AccountTypeCodex, "pro", "") != nil || p.candidateByID(a.ID, AccountTypeCodex, "pro", "") != nil {
		t.Fatal("freeze bypassed")
	}
	restored := newPoolState([]*Account{contextTestAccount("fresh", "one")}, false)
	if err := restored.freezes.restore(store.db); err != nil {
		t.Fatal(err)
	}
	fresh := restored.accounts[0]
	if !fresh.frozen() {
		t.Fatal("lost freeze on restart")
	}
	if accountCoolingDownLocked(fresh, now.Add(120*time.Hour)) || !accountCoolingDownLocked(fresh, now.Add(120*time.Hour-time.Nanosecond)) {
		t.Fatal("wrong expiry boundary")
	}
	expiry := now.Add(codexFreezeDuration)
	fresh.freeze.observe(fresh.ID, "new", "", true, expiry)
	if fresh.frozenUntil().After(expiry) {
		t.Fatal("old history caused immediate refreeze")
	}
}

func TestCodexFreezeFailover(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, mode := range []string{"http", "spooled", "sse", "spooled-sse", "ws"} {
		t.Run(mode, func(t *testing.T) {
			a, b := contextTestAccount("first", "u1"), contextTestAccount("spare", "u2")
			var rejected, completed atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				var c *websocket.Conn
				if isWebSocketUpgradeRequest(r) {
					var err error
					c, err = websocket.Accept(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer c.CloseNow()
					if _, _, err = c.Read(ctx); err != nil {
						return
					}
				}
				reply := persistentOK
				if r.Header.Get("Authorization") == "Bearer "+a.AccessToken {
					rejected.Add(1)
					reply = shortShed
				} else {
					completed.Add(1)
				}
				if c != nil {
					_ = c.Write(ctx, websocket.MessageText, []byte(reply))
					_, _, _ = c.Read(ctx)
					return
				}
				if reply == shortShed && !strings.Contains(mode, "sse") {
					w.WriteHeader(503)
					fmt.Fprint(w, reply)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "data: "+reply+"\n\n")
			}))
			defer server.Close()
			h, p := contextProxyFixture(t, server.URL, a, b)
			primeOverloads(a, time.Now())
			h.cfg.websocketReadLimit = 1 << 20
			h.cfg.maxSpoolBodyBytes = 1 << 20
			h.cfg.maxInMemoryBodyBytes = 1 << 20
			if strings.HasPrefix(mode, "spooled") {
				h.cfg.maxInMemoryBodyBytes = 128
			}
			h.pool.pin(codexPinKey("test", "freeze-chat"), a.ID)
			body := `{"model":"gpt-6.3-astra","stream":true,"store":false,"prompt_cache_key":"freeze-chat","input":[{"role":"user","content":"` + strings.Repeat("hello", 80) + `"}]}`
			for range 2 {
				headers := http.Header{"Session_id": {"freeze-chat"}}
				var result []byte
				if mode == "ws" {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					headers.Set("Authorization", "Bearer "+generateClaudePoolToken("context-proxy-secret", "test"))
					c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(p.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: headers})
					if err != nil {
						t.Fatal(err)
					}
					defer c.CloseNow()
					if err = c.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create",`+body[1:])); err != nil {
						t.Fatal(err)
					}
					_, result, err = c.Read(ctx)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					_, result = contextProxyCall(t, p, http.MethodPost, "/v1/responses", "test", []byte(body), headers)
				}
				if !strings.Contains(string(result), "response.completed") {
					t.Fatalf("%s", result)
				}
			}
			if rejected.Load() != 1 || completed.Load() != 2 || !a.frozen() || b.frozen() {
				t.Fatalf("rejected %d completed %d freeze %v/%v", rejected.Load(), completed.Load(), a.frozen(), b.frozen())
			}
		})
	}
}

func TestCodexFreezeNoTraffic(t *testing.T) {
	a := contextTestAccount("seat", "u1")
	a.CyberAccess = true
	p := newPoolState([]*Account{a}, false)
	freezeForTest(a)
	base, _ := url.Parse("https://example.test")
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent upstream traffic while frozen")
		return nil, errCodexFrozen
	})
	provider := NewCodexProvider(base, base, base)
	h := &proxyHandler{pool: p, cfg: &config{whamBase: base, usageRefresh: time.Minute}, transport: transport, registry: NewProviderRegistry(provider, nil, nil)}
	h.pollUpstreamUsage()
	if h.fetchCodexResetCredits(a) != errCodexFrozen || h.fetchCodexUsage(time.Now(), a) != errCodexFrozen {
		t.Fatal("usage poll did not honor freeze")
	}
	if _, _, err := h.consumeCodexResetCredit(a, RateLimitResetCredit{}); err != errCodexFrozen {
		t.Fatal(err)
	}
	if _, err := h.fetchDailyBreakdownData(a); err != errCodexFrozen {
		t.Fatal(err)
	}
	if _, err := fetchProviderModels(context.Background(), transport, provider, a); err != errCodexFrozen {
		t.Fatal(err)
	}
	if err := provider.RefreshToken(context.Background(), a, transport); err != errCodexFrozen {
		t.Fatal(err)
	}
	if p.proCandidate("") != nil || p.candidateWithCyberAccess(nil, AccountTypeCodex, "pro", "") != nil || p.imageFanoutCandidate(0, nil, "pro", "") != nil {
		t.Fatal("alternate selection bypassed freeze")
	}
	if _, _, err := contextIdentity(a); err == nil {
		t.Fatal("native context bypassed freeze")
	}
	writer := &webSocketWriter{seat: a}
	if writer.Write(context.Background(), websocket.MessageText, nil) != errCodexFrozen {
		t.Fatal("queued write escaped")
	}
	if err := writer.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCodexFreezeCounts(t *testing.T) {
	a := contextTestAccount("a", "first")
	newPoolState([]*Account{a}, false)
	for _, d := range []string{quotaFrame, seatQuota, `{"type":"error","error":{"message":"An error occurred while processing your request"}}`} {
		var sample codexTurnOutcomes
		sample.shed(a, "chat", nil, []byte(d))
	}
	if len(a.freeze.window.Minutes) != 0 {
		t.Fatal("ordinary failures counted as overloads")
	}
	for range 9 {
		var s codexTurnOutcomes
		s.record(a, "chat", "", false)
	}
	var turn codexTurnOutcomes
	turn.shed(a, "chat", nil, []byte(shortShed))
	turn.shed(a, "chat", nil, []byte(shedFrame))
	turn.record(a, "chat", "", false)
	var other codexTurnOutcomes
	other.shed(a, "", nil, []byte(shedFailed))
	var turns, sheds int
	for _, b := range a.freeze.window.Minutes {
		turns += b.Turns
		sheds += b.Overloads
	}
	if turns != 11 || sheds != 2 || a.frozen() {
		t.Fatalf("turns=%d overloads=%d frozen=%v", turns, sheds, a.frozen())
	}
}

func TestCodexFreezeExactThreshold(t *testing.T) {
	a := contextTestAccount("a", "first")
	newPoolState([]*Account{a}, false)
	now := time.Now()
	for _, offset := range []int{30, 15, 0} {
		at := now.Add(-time.Duration(offset) * time.Minute)
		for range 9 {
			a.freeze.observe(a.ID, "other", "", false, at)
		}
		a.freeze.observe(a.ID, "chat", "", true, at)
	}
	if a.frozen() || !a.freeze.window.Since.IsZero() {
		t.Fatal("10% qualifies")
	}
}

func TestCodexFreezeStatus(t *testing.T) {
	a := contextTestAccount("seat", "one")
	h := &proxyHandler{cfg: &config{}, pool: newPoolState([]*Account{a}, false), startTime: time.Now()}
	freezeForTest(a)
	until := a.frozenUntil().Format(time.RFC3339)
	rec := httptest.NewRecorder()
	h.serveStatusPage(rec, httptest.NewRequest("GET", "/status", nil))
	if !strings.Contains(rec.Body.String(), "overload freeze until "+until) {
		t.Fatal("missing freeze deadline on status page")
	}
	rec = httptest.NewRecorder()
	h.serveAccounts(rec, httptest.NewRequest("GET", "/admin/accounts", nil))
	if !strings.Contains(rec.Body.String(), `"frozen_until":"`+until+`"`) || !strings.Contains(rec.Body.String(), `"is_primary":false`) {
		t.Fatal("frozen account not marked in operator response")
	}
}

func TestCodexFreezeHTTPBurst(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	a := contextTestAccount("first", "first")
	b := contextTestAccount("second", "second")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+a.AccessToken && calls.Add(1) >= 10 {
			w.WriteHeader(503)
			fmt.Fprint(w, shedFrame)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: "+persistentOK+"\n\n")
	}))
	defer upstream.Close()
	h, proxy := contextProxyFixture(t, upstream.URL, a, b)
	h.cfg.maxInMemoryBodyBytes = 1 << 20
	for i := 1; i <= 11; i++ {
		h.pool.pin(codexPinKey("test", "boundary"), a.ID)
		body := fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":true,"prompt_cache_key":"boundary","input":"ping","client_metadata":{"turn_id":"turn-%d"}}`, i)
		status, result := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "test", []byte(body), nil)
		if status != 200 || !strings.Contains(string(result), "response.completed") || a.frozen() || b.frozen() {
			t.Fatalf("turn %d status=%d calls=%d frozen=%v spare=%v", i, status, calls.Load(), a.frozen(), b.frozen())
		}
		if i == 10 {
			// End only the ordinary short overload cooldown so the next
			// call exercises the same seat without a five-minute wait.
			h.pool.clearRateLimits()
		}
	}
}

// Minutes relative to the start of an observation trace. Negative values
// are completions, positive values are explicit overloads.
func TestCodexFreezeSustained(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events []int
		freeze bool
	}{
		{"Max incident spacing", []int{0, -1, 1, -2, -22, -22, 34, -45, 48}, true},
		{"failed probes", []int{1, 3, 7, 15, 23, 31}, true},
		{"burst", []int{1, 1, 2, 3, -10, -20, -31, 32}, false},
		{"idle", []int{1, 31, 61}, false},
		{"recovered", []int{1, -2, -3, -4, -5, -6, -7, -8, -9, -10, 15, 31}, false},
		{"too early", []int{1, 11, 21, 30}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := contextTestAccount("a", "one")
			newPoolState([]*Account{a}, false)
			start := time.Now().Add(-time.Hour * 2)
			for i, m := range tc.events {
				shed := m > 0
				if m < 0 {
					m = -m
				}
				a.freeze.observe(a.ID, fmt.Sprint(i), "", shed, start.Add(time.Duration(m)*time.Minute))
				if a.frozen() != (tc.freeze && i == len(tc.events)-1) {
					t.Fatalf("unexpected freeze state at minute %d", m)
				}
			}
		})
	}
}
