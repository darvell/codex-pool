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

const (
	shortShed  = `{"type":"error","error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded.","headers":{"retry-after-ms":"1","x-request-id":"req_123"}}}`
	shedFrame  = `{"type":"error","headers":{"retry-after":"326"},"error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded.","headers":{"retry-after":"326","retry-after-ms":"326000","x-request-id":"req_123"},"resets_in_seconds":326}}`
	shedFailed = `{"type":"response.failed","response":{"id":"resp_shed","status":"failed","error":{"code":"slow_down","message":"Our servers are currently overloaded.","headers":{"Retry-After":"326"},"retry_after_ms":326000}}}`
	quotaFrame = `{"type":"error","error":{"code":"rate_limit_exceeded","message":"Retry in 326 seconds.","headers":{"retry-after":"326"},"resets_in_seconds":326}}`
)

func TestCodexHTTPStreamOverload(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")
	for _, tc := range []struct {
		name      string
		output    string
		failure   string
		wantCalls int32
	}{
		{"preamble can retry", "", shortShed, 2},
		{"partial answer cannot retry", `{"type":"response.output_text.delta","delta":"partial answer"}`, shedFailed, 1},
		{"quota is unchanged", "", quotaFrame, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Retry-After-Ms", "1")
				if calls.Add(1) > 1 {
					fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ok\"}}\n\n")
					return
				}
				fmt.Fprint(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_shed\"}}\n\n")
				if tc.output != "" {
					fmt.Fprintf(w, "data: %s\n\n", tc.output)
				}
				fmt.Fprintf(w, "data: %s\n\n", tc.failure)
			}))
			defer upstream.Close()
			acc := &Account{Type: AccountTypeCodex, ID: "solo", AccessToken: "token", PlanType: "pro", AccountID: "acct_solo"}
			proxy := newOverloadFailoverHandler(t, upstream, []*Account{acc})
			status, body := postPoolResponses(t, proxy, `{"model":"gpt-5.6-sol","stream":true,"input":"hello"}`)
			if status != http.StatusOK || calls.Load() != tc.wantCalls {
				t.Fatalf("HTTP %d, %d upstream calls: %s", status, calls.Load(), body)
			}
			switch {
			case tc.wantCalls == 2:
				if !bytes.Contains(body, []byte("resp_ok")) || bytes.Contains(body, []byte("resp_shed")) {
					t.Fatalf("client got abandoned preamble: %s", body)
				}
			case tc.failure == quotaFrame:
				if !bytes.Contains(body, []byte(quotaFrame)) {
					t.Fatalf("quota signal changed: %s", body)
				}
			default:
				if !bytes.Contains(body, []byte(tc.output)) {
					t.Fatalf("partial output lost: %s", body)
				}
				assertRetryableShed(t, body)
			}
		})
	}
}

func TestCodexWSOverloadAfterOutput(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")
	var requests atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
			var frames []string
			switch requests.Add(1) {
			case 1:
				frames = []string{
					`{"type":"response.created","response":{"id":"resp_shed"}}`,
					`{"type":"response.output_text.delta","delta":"partial answer"}`,
					shedFrame,
				}
			case 2:
				frames = []string{`{"type":"response.completed","response":{"id":"resp_next"}}`}
			default:
				frames = []string{shortShed}
			}
			for _, frame := range frames {
				if err := conn.Write(ctx, websocket.MessageText, []byte(frame)); err != nil {
					return
				}
			}
		}
	}))
	defer upstream.Close()
	acc := &Account{Type: AccountTypeCodex, ID: "solo", AccessToken: "token", PlanType: "pro", AccountID: "acct_solo"}
	proxy := newOverloadFailoverHandler(t, upstream, []*Account{acc})
	client, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(proxy.URL, "http")+"/responses", &websocket.DialOptions{HTTPHeader: http.Header{
		"Authorization": {"Bearer " + generateClaudePoolToken("test-secret", "overload-user")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	read := func() []byte {
		t.Helper()
		_, frame, err := client.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	send := func() {
		t.Helper()
		if err := client.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create","model":"gpt-5.6-sol","input":"hello"}`)); err != nil {
			t.Fatal(err)
		}
	}
	send()
	if kind := codexEventType(read()); kind != "response.created" {
		t.Fatalf("first event: %s", kind)
	}
	if output := read(); !bytes.Contains(output, []byte("partial answer")) {
		t.Fatalf("partial output lost: %s", output)
	}
	errorFrame := read()
	assertRetryableShed(t, errorFrame)
	if !accountCooling(acc) {
		t.Fatal("partial output followed by overload did not cool the account")
	}
	if acc.upstreamWait() < 325*time.Second {
		t.Fatal("lost upstream wait")
	}
	send()
	if blocked := read(); string(rawJSONField(blocked, "status")) != "503" || requests.Load() != 1 {
		t.Fatalf("socket bypassed wait: %s", blocked)
	}
	acc.mu.Lock()
	acc.routing.mu.Lock()
	acc.routing.recovery.retryAt = time.Now().Add(-time.Second)
	acc.routing.recovery.until = time.Now().Add(-time.Second)
	acc.routing.mu.Unlock()
	acc.mu.Unlock()
	if string(rawJSONField(errorFrame, "status")) != "503" {
		t.Fatalf("bare WebSocket error has no retryable status: %s", errorFrame)
	}
	if !bytes.Contains(errorFrame, []byte(`"x-request-id":"req_123"`)) {
		t.Fatalf("request ID lost: %s", errorFrame)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("partial turn replayed: %d upstream requests", got)
	}
	send()
	if next := read(); !bytes.Contains(next, []byte("resp_next")) {
		t.Fatalf("next turn on the same socket failed: %s", next)
	}
	acc.mu.Lock()
	steps := acc.recoveryLocked().steps
	acc.mu.Unlock()
	if steps != 2 {
		t.Fatalf("successful WebSocket turn left %d recovery steps, want 2", steps)
	}
	send()
	assertRetryableShed(t, read())
	if got := requests.Load(); got != 3+maxOverloadRetries {
		t.Fatalf("upstream attempts = %d, want %d", got, 3+maxOverloadRetries)
	}
}

func assertRetryableShed(t *testing.T, payload []byte) {
	t.Helper()
	if !bytes.Contains(payload, []byte(`"code":"server_error"`)) || !bytes.Contains(payload, []byte("Our servers are currently overloaded.")) {
		t.Fatalf("missing retryable overload: %s", payload)
	}
	for _, field := range []string{"server_is_overloaded", "slow_down", "retry-after", "retry_after", "resets_in_seconds"} {
		if bytes.Contains(payload, []byte(field)) {
			t.Fatalf("%s leaked to the client: %s", field, payload)
		}
	}
}
