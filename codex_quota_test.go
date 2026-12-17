package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const seatQuota = `{"type":"error","status":429,"error":{"type":"usage_limit_reached","message":"You've hit your usage limit. Try again later.","resets_in_seconds":3600}}`
const seatQuotaFailed = `{"type":"response.failed","response":{"id":"resp_limit","error":{"code":"usage_limit_reached","message":"You've hit your usage limit. Try again later."}}}`

func TestCodexSeatQuotaFailover(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, mode := range []string{"ws", "ws-failed", "sse", "spooled-sse", "spooled-429", "http-429", "nonstream"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			var first atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				var conn *websocket.Conn
				if isWebSocketUpgradeRequest(r) {
					var err error
					conn, err = websocket.Accept(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.CloseNow()
					if _, _, err = conn.Read(ctx); err != nil {
						t.Error(err)
						return
					}
				}
				reply := persistentOK
				if calls.Add(1) == 1 {
					first.Store(r.Header.Get("Authorization"))
					reply = seatQuota
					if mode == "ws-failed" {
						reply = seatQuotaFailed
					}
				} else if first.Load() == r.Header.Get("Authorization") {
					t.Error("retried exhausted seat")
				}
				if conn != nil {
					_ = conn.Write(ctx, websocket.MessageText, []byte(reply))
					_, _, _ = conn.Read(ctx)
					return
				}
				if reply == seatQuota && strings.HasSuffix(mode, "429") {
					w.WriteHeader(429)
					fmt.Fprint(w, reply)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: %s\n\n", reply)
			}))
			defer server.Close()
			a, b := contextTestAccount("one", "user1"), contextTestAccount("two", "user2")
			h, proxy := contextProxyFixture(t, server.URL, a, b)
			h.cfg.websocketReadLimit = 1 << 20
			h.cfg.maxSpoolBodyBytes = 1 << 20
			if strings.HasPrefix(mode, "spooled") {
				h.cfg.maxInMemoryBodyBytes = 128
			}
			body := `{"model":"gpt-6.3-astra","stream":true,"store":false,"input":[{"role":"user","content":"` + strings.Repeat("hello", 80) + `"}]}`
			if mode == "nonstream" {
				body = strings.Replace(body, `"stream":true`, `"stream":false`, 1)
			}
			var result []byte
			if strings.HasPrefix(mode, "ws") {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(proxy.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("context-proxy-secret", "test")}}})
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
				_, result = contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "test", []byte(body), nil)
			}
			if calls.Load() != 2 || !bytes.Contains(result, []byte("resp_lite")) || bytes.Contains(result, []byte("usage_limit")) || quotaHeld(a) == quotaHeld(b) {
				t.Fatalf("attempts=%d, reply=%s", calls.Load(), result)
			}
		})
	}
}

func quotaHeld(a *Account) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return accountCoolingDownLocked(a, time.Now())
}

func TestCodexQuotaBoundaries(t *testing.T) {
	for _, data := range []string{quotaFrame, shortShed, `{"type":"response.output_text.delta","delta":"You've hit your usage limit"}`} {
		if codexSeatQuota([]byte(data)) {
			t.Errorf("not an exhausted seat: %s", data)
		}
	}
	for _, partial := range []bool{true, false} {
		a, b := contextTestAccount("first", "one"), contextTestAccount("second", "two")
		b.Disabled = !partial
		p := newPoolState([]*Account{a, b}, false)
		turn := &codexRelayTurn{model: astraSlug, outputStarted: partial, account: a}
		state := &codexRelayState{h: &proxyHandler{pool: p}, activeAccount: a, turns: []*codexRelayTurn{turn}}
		out, err := state.inspectUpstream([]byte(seatQuota))
		if err != nil || string(out) != seatQuota {
			t.Fatalf("partial=%v replayed or hid terminal error: %s %v", partial, out, err)
		}
		reloadRoutingPool(t, p)
		if p.accountByID(a.ID).upstreamWait() < 59*time.Minute {
			t.Fatal("lost quota deadline across reload")
		}
	}
}
