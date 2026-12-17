package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Assert the actual upstream seat, not just the last entry in convPin.
func TestCodexAffinity(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, tc := range []struct {
		name, key string
		ws, spool bool
		want      string
	}{
		{"buffered", "body", false, false, "AAAAAA"},
		{"large", "body", false, true, "AAAAAA"},
		{"large-header", "header", false, true, "AAAAAA"},
		{"large-meta", "meta", false, true, "AAAAAA"},
		{"growing", "body", false, false, "AAAAAA"},
		{"large-entitlement", "body", false, true, "BBBBBB"},
		{"reconnect", "body", true, false, "AAAAAA"},
		{"reconnect-meta", "meta", true, false, "AAAAAA"},
		{"reconnect-nested", "nested", true, false, "AAAAAA"},
		{"reconnect-header", "header", true, false, "AAAAAA"},
		{"principals", "body", false, false, "ABABAB"},
		{"failed", "body", false, false, "ABABAB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := contextTestAccount("a", "first"), contextTestAccount("b", "second")
			if tc.name == "large-entitlement" {
				b.Models = map[string]DiscoveredModel{astraSlug: {ID: astraSlug}}
				a.Models = map[string]DiscoveredModel{"other": {ID: "other"}}
			}
			seats := make(chan string, 12)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := "?"
				switch r.Header.Get("Authorization") {
				case "Bearer " + a.AccessToken:
					id = "A"
				case "Bearer " + b.AccessToken:
					id = "B"
				}
				if isWebSocketUpgradeRequest(r) {
					ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
					defer cancel()
					c, err := websocket.Accept(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer c.CloseNow()
					if _, _, err = c.Read(ctx); err != nil {
						return
					}
					seats <- id
					_ = c.Write(ctx, websocket.MessageText, []byte(persistentOK))
					_, _, _ = c.Read(ctx)
					return
				}
				seats <- id
				w.Header().Set("Content-Type", "text/event-stream")
				reply := persistentOK
				if tc.name == "failed" {
					reply = `{"type":"error","error":{"type":"invalid_request_error","message":"no"}}`
				}
				fmt.Fprint(w, "data: "+reply+"\n\n")
			}))
			defer upstream.Close()
			h, p := contextProxyFixture(t, upstream.URL, a, b)
			h.cfg.websocketReadLimit = 1 << 20
			h.cfg.maxSpoolBodyBytes = 1 << 20
			h.cfg.maxInMemoryBodyBytes = 1 << 20
			var seq string
			for i := 0; i < 6; i++ {
				if tc.spool || tc.name == "growing" && i >= 3 {
					h.cfg.maxInMemoryBodyBytes = 128
				}
				headers := http.Header{}
				key := `"prompt_cache_key":"` + contextProxySession + `",`
				switch tc.key {
				case "header":
					key = ""
					headers.Set("session_id", contextProxySession)
				case "meta":
					key = `"client_metadata":{"session_id":"` + contextProxySession + `"},`
				}
				body := `{` + key + `"model":"gpt-6.3-astra","stream":true,"store":false,"input":[{"role":"user","content":"` + strings.Repeat("test", 300) + `"}]}`
				if tc.ws {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					headers.Set("Authorization", "Bearer "+generateClaudePoolToken("context-proxy-secret", "test"))
					c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(p.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: headers})
					if err != nil {
						t.Fatal(err)
					}
					frame := `{"type":"response.create",` + body[1:]
					if tc.key == "nested" {
						frame = `{"type":"response.create","response":` + body + `}`
					}
					if err = c.Write(ctx, websocket.MessageText, []byte(frame)); err != nil {
						t.Fatal(err)
					}
					_, out, err := c.Read(ctx)
					c.CloseNow()
					if err != nil || !strings.Contains(string(out), "resp_lite") {
						t.Fatal(err, string(out))
					}
					waitForZeroInflight(t, h, []*Account{a, b})
				} else {
					user := "test"
					if tc.name == "principals" && i%2 == 1 {
						user = "other"
					}
					status, out := contextProxyCall(t, p, http.MethodPost, "/v1/responses", user, []byte(body), headers)
					if status != 200 || tc.name != "failed" && !strings.Contains(string(out), "resp_lite") {
						t.Fatalf("%d %.120s", status, out)
					}
				}
				select {
				case hit := <-seats:
					seq += hit
				default:
					t.Fatal("no dispatch")
				}
			}
			if seq != tc.want {
				t.Fatalf("dispatched %s, want %s", seq, tc.want)
			}
		})
	}
}

func TestCodexAffinityLiveSeat(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, mode := range []string{"disabled", "exhausted", "frozen", "reloaded", "unchanged"} {
		t.Run(mode, func(t *testing.T) {
			a, b := contextTestAccount("a", "first"), contextTestAccount("b", "second")
			a.ChatGPTUserID = "first"
			b.ChatGPTUserID = "second"
			used := make(chan string, 8)
			u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
				defer cancel()
				c, err := websocket.Accept(w, r, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer c.CloseNow()
				id := "B"
				if r.Header.Get("Authorization") == "Bearer "+a.AccessToken {
					id = "A"
				}
				for n := 1; n < 5; n++ {
					if _, _, err = c.Read(ctx); err != nil {
						return
					}
					used <- id
					c.Write(ctx, websocket.MessageText, []byte(fmt.Sprintf(`{"type":"response.completed","response":{"id":"resp_%d","output":[],"status":"completed"}}`, n)))
				}
			}))
			defer u.Close()
			h, p := contextProxyFixture(t, u.URL, a, b)
			h.cfg.websocketReadLimit = 1 << 20
			if mode == "frozen" {
				primeOverloads(a, time.Now())
			}
			h.pool.pin(codexPinKey("test", "warm"), "a")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			headers := http.Header{}
			headers.Set("Authorization", "Bearer "+generateClaudePoolToken("context-proxy-secret", "test"))
			headers.Set("session_id", "warm")
			c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(p.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: headers})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			seq := ""
			fresh := ""
			for i := 0; i < 2; i++ {
				if i == 1 {
					if mode == "reloaded" {
						reloadRoutingPool(t, h.pool)
						h.pool.accountByID("b").AccessToken = b.AccessToken
					}
					x := h.pool.accountByID("a")
					x.mu.Lock()
					switch mode {
					case "frozen":
						x.freeze.observe(x.ID, "other-chat", "turn", true, time.Now())
					case "exhausted":
						x.Usage.SecondaryUsedPercent = 1
					case "disabled", "reloaded":
						x.Disabled = true
					}
					x.mu.Unlock()
					fresh = h.pool.candidate(codexPinKey("test", "warm"), nil, AccountTypeCodex, "pro", "").ID
				}
				if err := c.Write(ctx, websocket.MessageText, []byte(fmt.Sprintf(`{"type":"response.create","model":"gpt-6.3-astra","input":"turn %d"}`, i))); err != nil {
					t.Fatal(err)
				}
				_, reply, err := c.Read(ctx)
				if err != nil || !strings.Contains(string(reply), "resp_") {
					t.Fatal(err, string(reply))
				}
				seq += <-used
			}
			want := "AB"
			if mode == "unchanged" {
				want = "AA"
			}
			if seq != want || strings.ToUpper(fresh) != want[1:] {
				t.Fatalf("%s got %s, fresh=%s, want %s", mode, seq, fresh, want)
			}
		})
	}
}

func TestCodexAffinityOrdering(t *testing.T) {
	a, b := contextTestAccount("a", "first"), contextTestAccount("b", "second")
	p := newPoolState([]*Account{a, b}, false)
	h := &proxyHandler{pool: p, cfg: &config{}}
	key := codexPinKey("user", "c")
	now := time.Now()
	p.commitPin(key, b, now)
	p.commitPin(key, a, now.Add(-time.Second))
	h.applyWebSocketStatusEffects("req", a, key, false, false, 101)
	if got := p.candidate(key, nil, AccountTypeCodex, "pro", ""); got != b {
		t.Fatal("stale request replaced newer owner")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if got := p.pinOwnerLocked(key, now.Add(2*codexTurnStateProvenanceTTL)); got != "" {
		t.Fatal("idle pin survived expiry")
	}
}
