package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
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
	for _, mode := range []string{"ws", "ws-failed", "ws-429", "sse", "sse-delayed", "spooled-delayed", "spooled-sse", "spooled-429", "http-429", "nonstream"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			var first atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				if mode == "ws-429" && calls.Load() == 0 {
					first.Store(r.Header.Get("Authorization"))
					calls.Add(1)
					w.WriteHeader(429)
					fmt.Fprint(w, seatQuota)
					return
				}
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
				if strings.HasSuffix(mode, "delayed") && reply == seatQuota {
					fmt.Fprint(w, `data: {"type":"response.created","response":{"id":"abandoned"}}`+"\n\n")
					w.(http.Flusher).Flush()
					time.Sleep(100 * time.Millisecond)
					fmt.Fprint(w, "data: "+reply[:13])
					w.(http.Flusher).Flush()
					fmt.Fprint(w, reply[13:]+"\n\n")
					return
				}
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
			if calls.Load() != 2 || !bytes.Contains(result, []byte("resp_lite")) || bytes.Contains(result, []byte("usage_limit")) || bytes.Contains(result, []byte("abandoned")) || quotaHeld(a) == quotaHeld(b) {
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

func TestCodexSlowPreamble(t *testing.T) {
	preamble := `data: {"type":"response.created","response":{"id":"valid"}}` + "\n\n"
	rest := "data: " + persistentOK + "\n\n"
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	go func() { _, _ = io.WriteString(w, preamble) }()
	ready := make(chan io.ReadCloser, 1)
	go func() { body, _ := stageCodexSSE(r, ""); ready <- body }()
	var body io.ReadCloser
	select {
	case body = <-ready:
	case <-time.After(time.Second):
		t.Fatal("preamble stalled waiting for output")
	}
	go func() { _, _ = io.WriteString(w, rest); w.Close() }()
	got, err := io.ReadAll(body)
	if err != nil || string(got) != preamble+rest {
		t.Fatalf("slow valid stream: %q, %v", got, err)
	}
}

func TestCodexHandshakeNoQuota(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, status := range []int{http.StatusTooManyRequests, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(status)
				fmt.Fprint(w, quotaFrame)
			}))
			defer upstream.Close()
			_, p := contextProxyFixture(t, upstream.URL, contextTestAccount("one", "a"), contextTestAccount("two", "b"))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, r, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(p.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("context-proxy-secret", "test")}}})
			if c != nil {
				c.CloseNow()
			}
			if err == nil || r == nil || r.StatusCode != status || calls.Load() != 1 {
				t.Fatalf("rejection %d calls=%d err=%v", status, calls.Load(), err)
			}
		})
	}
}

func TestCodexPreambleClose(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	go func() { _, _ = io.WriteString(w, "data: {\"type\":\"response.created\"}\n\n") }()
	body, _ := stageCodexSSE(r, "")
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("unreachable")); err == nil {
		t.Fatal("closed stage left upstream open")
	}
}
