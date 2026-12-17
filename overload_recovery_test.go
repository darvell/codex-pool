package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func recoveryPool() (*poolState, *Account, *Account) {
	max := &Account{ID: "a", Type: AccountTypeCodex, PlanType: "promax"}
	pro := &Account{ID: "b", Type: AccountTypeCodex, PlanType: "pro"}
	return newPoolState([]*Account{max, pro}, false), max, pro
}

func recoverySamples(t *testing.T, p *poolState, max *Account) (int, int) {
	t.Helper()
	n, run, longest := 0, 0, 0
	for range 240 {
		a := p.candidate("", nil, AccountTypeCodex, "pro", "")
		if a == nil {
			t.Fatal("lost eligible account")
		}
		if a == max {
			n++
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	return n, longest
}

func TestRecoveryBurst(t *testing.T) {
	p, a, _ := recoveryPool()
	n, run := recoverySamples(t, p, a)
	if n != 171 || run > 3 {
		t.Fatalf("healthy Pro Max got %d of 240, longest streak %d; want 5:2 with at most three consecutive turns", n, run)
	}
}

func TestRecoveryShare(t *testing.T) {
	p, a, _ := recoveryPool()
	applyServerOverloadCooldown(a)
	a.routing.recovery.until = time.Now().Add(-time.Second)
	n, run := recoverySamples(t, p, a)
	if n == 0 || n >= 120 || run > 1 {
		t.Fatalf("freshly cooled Pro Max got %d of 240, longest streak %d; want spaced probes below the healthy peer", n, run)
	}
}

func TestRecoveryBackoffAndReload(t *testing.T) {
	p, a, pro := recoveryPool()
	now := time.Now()
	for _, want := range []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 8 * time.Minute} {
		a.coolOverloadLocked(now, 0)
		a.coolOverloadLocked(now.Add(time.Second), 0)
		if got := a.recoveryLocked().until.Sub(now); got != want {
			t.Fatalf("cooldown=%s want %s", got, want)
		}
		if got := p.candidate("", nil, AccountTypeCodex, "pro", ""); got != pro {
			t.Fatal("failed to move to healthy account")
		}
		if got := p.candidate("", map[string]bool{pro.ID: true}, AccountTypeCodex, "pro", ""); got != a {
			t.Fatal("last eligible account blocked")
		}
		now = a.recoveryLocked().until
		a.completedCodexTurn(now.Add(-time.Nanosecond))
		if a.recoveryLocked().steps != 3 {
			t.Fatal("old work restored weight")
		}
	}
	copyAccount := &Account{ID: a.ID, Type: a.Type}
	preserveUsageSnapshots([]*Account{a}, []*Account{copyAccount})
	if a.recoveryLocked() != copyAccount.recoveryLocked() {
		t.Fatal("lost cooldown or ramp on reload")
	}
	for range 3 {
		a.completedCodexTurn(now)
	}
	a.coolOverloadLocked(now.Add(time.Hour), 0)
	if a.recoveryLocked().until.Sub(now.Add(time.Hour)) != serverOverloadCooldown {
		t.Fatal("healthy account retained escalation")
	}
	if p.clearRateLimits() != 1 || a.recoveringOverload() {
		t.Fatal("operator reset left account in recovery")
	}
}

func TestRecoveryRamp(t *testing.T) {
	p, a, _ := recoveryPool()
	a.coolOverloadLocked(time.Now().Add(-time.Hour), 0)
	old := 0
	for step := 0; step <= 3; step++ {
		n, run := recoverySamples(t, p, a)
		t.Logf("completed=%d Pro Max=%d/240 longest=%d", step, n, run)
		if n <= old || (step == 3 && n != 171) {
			t.Fatalf("weight did not ramp: %d to %d", old, n)
		}
		old = n
		a.completedCodexTurn(time.Now())
	}
}

func TestRecoveryTerminalEvents(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")
	_, a, _ := recoveryPool()
	a.AccessToken = "test"
	a.coolOverloadLocked(time.Now().Add(-time.Hour), 0)
	const done = `{"type":"response.completed","response":{"id":"ok","status":"completed","output":[]}}`
	const progress = `{"type":"response.output_text.delta","delta":"partial"}`
	events := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: "+progress+"\n\n")
		w.(http.Flusher).Flush()
		if ev := <-events; ev != "" {
			fmt.Fprint(w, "data: "+ev+"\n\n")
		}
	}))
	defer upstream.Close()
	proxy := newOverloadFailoverHandler(t, upstream, []*Account{a})
	for _, tc := range []struct {
		event  string
		stream bool
		steps  int
	}{{"", true, 3}, {done, true, 2}, {done, false, 1}, {shedFailed, true, 3}} {
		events <- tc.event
		status, _ := postPoolResponses(t, proxy, fmt.Sprintf(`{"model":"gpt-6.3-astra","stream":%t,"input":"hello"}`, tc.stream))
		a.mu.Lock()
		got := a.recoveryLocked().steps
		a.mu.Unlock()
		if status != 200 || got != tc.steps {
			t.Fatalf("HTTP %d, event=%s steps=%d want=%d", status, tc.event, got, tc.steps)
		}
	}
	if !accountCooling(a) {
		t.Fatal("late overload did not cool the account")
	}
}
