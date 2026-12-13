package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const observedShed = `{"type":"error","error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later.","headers":{"retry-after":"310","retry-after-ms":"310000"}}}`

func TestUpstreamWait(t *testing.T) {
	p, a, b := recoveryPool()
	start := time.Now()
	a.observeCodexStreamOutcome(start, map[string]any{"type": "error"}, []byte(observedShed), nil)
	a.mu.Lock()
	delay := a.recoveryLocked().until.Sub(start)
	a.mu.Unlock()
	if delay < 310*time.Second {
		t.Errorf("would return traffic after %v; upstream requested 310s", delay)
	}
	if got := p.candidate("", map[string]bool{b.ID: true}, AccountTypeCodex, "pro", ""); got != nil {
		t.Errorf("last-resort routing ignored the explicit wait")
	}
}

func TestUpstreamWaitSingleAccount(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")
	for _, stream := range []bool{true, false} {
		var calls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Retry-After-Ms", "1")
			fmt.Fprintf(w, "data: %s\n\n", observedShed)
		}))
		defer upstream.Close()
		a, _ := overloadSplitAccounts()
		proxy := newOverloadFailoverHandler(t, upstream, []*Account{a})
		status, body := postPoolResponses(t, proxy, fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":%t,"input":"ping"}`, stream))
		if calls.Load() != 1 || len(body) == 0 || a.upstreamWait() < 309*time.Second {
			t.Fatalf("stream=%t status=%d calls=%d delay=%s body=%s", stream, status, calls.Load(), a.upstreamWait(), body)
		}
		applyOverloadWait(a, time.Second)
		if a.upstreamWait() < 309*time.Second {
			t.Fatal("shorter concurrent hint erased deadline")
		}
	}
}
