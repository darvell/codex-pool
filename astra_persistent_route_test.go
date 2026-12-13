package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const persistent400 = `{"type":"error","status":400,"error":{"code":"unsupported_value","type":"invalid_request_error","param":"reasoning.effort","message":"Unsupported value: 'disabled' is not supported with the 'gpt-6.3-astra' model. Supported values are: 'none', 'low', 'medium', 'high', 'xhigh', and 'max'."}}`
const persistentOK = `{"type":"response.completed","response":{"id":"resp_lite","status":"completed","output":[]}}`

func TestPersistentRejectionScope(t *testing.T) {
	for _, tc := range []struct {
		model, frame string
		want         bool
	}{
		{astraSlug, persistent400, true},
		{"gpt-6.2-sol", persistent400, false},
		{astraSlug, strings.Replace(persistent400, "reasoning.effort", "input[0].reasoning.effort", 1), false},
		{astraSlug, strings.Replace(persistent400, "disabled", "minimal", 1), false},
		{astraSlug, strings.Replace(persistent400, "unsupported_value", "invalid_request", 1), false},
	} {
		if got := astraPersistentRejected(tc.model, []byte(tc.frame)); got != tc.want {
			t.Errorf("%s %s: %t", tc.model, tc.frame, got)
		}
	}
}

func TestPersistentAccountExhaustion(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(400)
		io.WriteString(w, persistent400)
	}))
	defer server.Close()
	h, proxy := contextProxyFixture(t, server.URL, contextTestAccount("one", "token1"), contextTestAccount("two", "token2"))
	h.cfg.maxSpoolBodyBytes = 1 << 20
	for _, limit := range []int64{1 << 20, 128} {
		h.cfg.maxInMemoryBodyBytes = limit
		calls.Store(0)
		status, result := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "test", []byte(astraBody(persistentUpdate, "")), nil)
		if calls.Load() != 2 || status != 400 || !bytes.Contains(result, []byte("unsupported_value")) {
			t.Fatalf("attempts=%d status=%d %s", calls.Load(), status, result)
		}
	}
}

func TestAstraPersistentAccount(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	for _, transport := range []string{"http", "spooled", "ws"} {
		t.Run(transport, func(t *testing.T) {
			var calls atomic.Int32
			var first atomic.Value
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				var data []byte
				var err error
				var ws *websocket.Conn
				if isWebSocketUpgradeRequest(r) {
					ws, err = websocket.Accept(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer ws.CloseNow()
					_, data, err = ws.Read(ctx)
				} else {
					data, err = io.ReadAll(r.Body)
				}
				if err != nil {
					t.Error(err)
					return
				}
				var payload struct{ Reasoning map[string]string }
				if json.Unmarshal(data, &payload) != nil || payload.Reasoning["effort"] != "disabled" || payload.Reasoning["context"] != "all_turns" || !bytes.Contains(data, []byte("persistent_mode")) {
					t.Error("lost Persistent request")
				}
				auth := r.Header.Get("Authorization")
				n := calls.Add(1)
				reply := persistentOK
				if n == 1 {
					first.Store(auth)
					reply = persistent400
				} else if auth == first.Load() {
					t.Error("retried incompatible account")
				}
				if ws != nil {
					_ = ws.Write(ctx, websocket.MessageText, []byte(reply))
					_, _, _ = ws.Read(ctx)
					return
				}
				if n == 1 {
					w.WriteHeader(400)
					io.WriteString(w, reply)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "data: "+reply+"\n\n")
			}))
			defer upstream.Close()
			a, b := contextTestAccount("one", "token1"), contextTestAccount("two", "token2")
			h, proxy := contextProxyFixture(t, upstream.URL, a, b)
			h.cfg.maxSpoolBodyBytes = 1 << 20
			h.cfg.websocketReadLimit = 1 << 20
			body := `{"model":"gpt-6.3-astra","input":[` + astraPrompt + `],"store":false,"stream":true,"parallel_tool_calls":false,"reasoning":{"effort":"disabled","context":"all_turns"},"client_metadata":{"session_id":"` + contextProxySession + `","ws_request_header_x_openai_internal_codex_responses_lite":"true"}}`
			if transport == "spooled" {
				h.cfg.maxInMemoryBodyBytes = 256
			}
			if transport == "ws" {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(proxy.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("context-proxy-secret", "test")}}})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.CloseNow()
				if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create",`+body[1:])); err != nil {
					t.Fatal(err)
				}
				_, reply, err := conn.Read(ctx)
				if err != nil || string(reply) != persistentOK {
					t.Fatalf("ws %s %v", reply, err)
				}
			} else {
				status, result := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "test", []byte(body), http.Header{"X-OpenAI-Internal-Codex-Responses-Lite": {"true"}})
				if status != 200 || !bytes.Contains(result, []byte(persistentOK)) {
					t.Fatalf("http %d %s", status, result)
				}
			}
			if calls.Load() != 2 || accountCooling(a) || accountCooling(b) {
				t.Fatal("expected two attempts and no general cooldown")
			}
		})
	}
}
