package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reloadRoutingPool(t *testing.T, p *poolState) {
	t.Helper()
	old := p.allAccounts()
	var fresh []*Account
	for _, a := range old {
		fresh = append(fresh, &Account{ID: a.ID, Type: a.Type, PlanType: a.PlanType, AccountID: a.AccountID, ChatGPTUserID: a.ChatGPTUserID})
	}
	preserveUsageSnapshots(old, fresh)
	if err := p.replaceWithAntigravityRegistry(fresh); err != nil {
		t.Fatal(err)
	}
}

func TestCodexRoutingReloadFairness(t *testing.T) {
	for plan, want := range map[string]int{"pro": 10, "promax": 14} {
		p, a, _ := recoveryPool()
		a.PlanType = plan
		counts := map[string]int{}
		for range 20 {
			got := p.candidate("", nil, AccountTypeCodex, "pro", "")
			counts[got.ID]++
			reloadRoutingPool(t, p)
		}
		if counts[a.ID] != want {
			t.Fatalf("%s vs pro across reloads: %v, want %d/20 for %s", plan, counts, want, a.ID)
		}
	}
}

func TestCodexRoutingProbeAfterCooldown(t *testing.T) {
	p, a, b := recoveryPool()
	applyOverloadWait(a, 310*time.Second)
	if got := p.candidate("", nil, AccountTypeCodex, "pro", ""); got != b {
		t.Fatal("probe bypassed upstream wait")
	}
	// Simulate a completed wait, including local backoff.
	p, a, b = recoveryPool()
	a.coolOverloadLocked(time.Now().Add(-time.Hour), 0)
	p.pin("warm", b.ID)
	if got := p.candidate("warm", nil, AccountTypeCodex, "pro", ""); got != b {
		t.Fatal("probe displaced a healthy pin")
	}
	if got := p.candidate("", map[string]bool{a.ID: true}, AccountTypeCodex, "pro", ""); got != b {
		t.Fatal("probe bypassed exclusions")
	}
	reloadRoutingPool(t, p)
	if got := p.candidate("", nil, AccountTypeCodex, "pro", ""); got.ID != a.ID {
		t.Fatal("first eligible assignment did not test the recovered account")
	}
	reloadRoutingPool(t, p)
	if got := p.candidate("", nil, AccountTypeCodex, "pro", ""); got.ID != b.ID {
		t.Fatal("reload issued duplicate probe")
	}
}

func TestCodexRoutingNewSeat(t *testing.T) {
	old := &Account{Type: AccountTypeCodex, ID: "same", AccountID: "workspace", ChatGPTUserID: "first"}
	fresh := &Account{Type: AccountTypeCodex, ID: "same", AccountID: "workspace", ChatGPTUserID: "second"}
	applyOverloadWait(old, 310*time.Second)
	preserveUsageSnapshots([]*Account{old}, []*Account{fresh})
	if fresh.recoveringOverload() || fresh.routing == old.routing {
		t.Fatal("new seat inherited old account's recovery")
	}
}

func TestCodexRoutingStreamDuringReload(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	var watcher *poolWatcher
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer before" {
			t.Error("wrong probe account")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\"}\n\n")
		w.(http.Flusher).Flush()
		watcher.reloadPool()
		_, _ = io.WriteString(w, preflightResponse)
	}))
	defer upstream.Close()
	old := contextTestAccount("reload", "user")
	old.ChatGPTUserID = "user"
	old.IDToken = old.AccessToken
	old.AccessToken = "before"
	old.coolOverloadLocked(time.Now().Add(-time.Hour), 0)
	h, proxy := contextProxyFixture(t, upstream.URL, old, contextTestAccount("other", "other"))
	h.cfg.poolDir = t.TempDir()
	dir := filepath.Join(h.cfg.poolDir, "codex")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{"access_token": "after", "id_token": old.IDToken, "account_id": old.AccountID}
	if err := atomicWriteJSON(filepath.Join(dir, "reload.json"), map[string]any{"tokens": tokens}); err != nil {
		t.Fatal(err)
	}
	watcher = &poolWatcher{handler: h}
	status, body := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "user", []byte(`{"model":"gpt-6.3-astra","stream":true,"input":"test"}`), nil)
	if status != 200 || !bytes.Contains(body, []byte("response.completed")) {
		t.Fatalf("HTTP %d %s", status, body)
	}
	current := h.pool.accountByID("reload")
	if current == nil || current == old || current.AccessToken != "after" {
		t.Fatal("expected the new credential")
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if r := current.recoveryLocked(); r.steps != 2 || r.probePending {
		t.Fatalf("completion did not reach new credential: %+v", r)
	}
}

func TestCodexRoutingProbeOrder(t *testing.T) {
	p, a, b := recoveryPool()
	now := time.Now()
	a.coolOverloadLocked(now.Add(-time.Hour), 0)
	b.coolOverloadLocked(now.Add(-2*time.Hour), 0)
	if got := p.candidate("", nil, AccountTypeCodex, "pro", ""); got != b {
		t.Fatal("oldest eligible probe should go first")
	}
	applyOverloadWait(b, 310*time.Second)
	reloadRoutingPool(t, p)
	if got := p.candidate("", nil, AccountTypeCodex, "pro", ""); got.ID != a.ID {
		t.Fatal("second recovering seat did not get its chance")
	}
	if p.accountByID(b.ID).upstreamWait() < 309*time.Second {
		t.Fatal("failed probe lost new deadline")
	}
}

func TestCodexRoutingLateOutcome(t *testing.T) {
	p, old, _ := recoveryPool()
	old.coolOverloadLocked(time.Now().Add(-time.Hour), 0)
	started := time.Now()
	reloadRoutingPool(t, p)
	reloadRoutingPool(t, p)
	current := p.accountByID(old.ID)
	old.completedCodexTurn(started)
	if steps := current.recoveryLocked().steps; steps != 2 {
		t.Errorf("successful pre-reload turn left %d steps", steps)
	}
	applyOverloadWait(old, 310*time.Second)
	if current.upstreamWait() < 309*time.Second {
		t.Error("old socket's upstream wait did not reach the current scheduler")
	}
}

func TestCodexRoutingReloadPins(t *testing.T) {
	p, max, pro := recoveryPool()
	pro.AccountID, pro.ChatGPTUserID = "workspace", "user"
	max.AccountID, max.ChatGPTUserID = "workspace", "other"
	p.pin("warm", pro.ID)
	reloadRoutingPool(t, p)
	if got := p.candidate("warm", nil, AccountTypeCodex, "pro", ""); got.ID != pro.ID {
		t.Fatalf("reload moved warm conversation to %s", got.ID)
	}
	fresh := []*Account{{ID: pro.ID, Type: AccountTypeCodex, PlanType: "pro", AccountID: "workspace", ChatGPTUserID: "replacement"}}
	preserveUsageSnapshots(p.allAccounts(), fresh)
	if err := p.replaceWithAntigravityRegistry(fresh); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.convPin["warm"]; ok {
		t.Fatal("replacement user inherited a conversation pin")
	}
}

func TestCodexRoutingLiveLoadReload(t *testing.T) {
	a, b := contextTestAccount("a", "u1"), contextTestAccount("b", "u2")
	a.ChatGPTUserID = "u1"
	b.ChatGPTUserID = "u2"
	p := newPoolState([]*Account{a, b}, false)
	h := &proxyHandler{pool: p, cfg: &config{}}
	a.changeInflight(8)
	reloadRoutingPool(t, p)
	reloadRoutingPool(t, p)
	current := p.accountByID("a")
	if current.liveInflight() != 8 {
		t.Fatal("lost reservations")
	}
	n := 0
	for range 100 {
		if p.candidate("", nil, AccountTypeCodex, "pro", "") == current {
			n++
		}
	}
	if n != 10 {
		t.Fatalf("busy account got %d/100", n)
	}
	a.changeInflight(-8)
	a.observeHealth(healthFailure, 0)
	h.recordUsage(a, RequestUsage{InputTokens: 100, Timestamp: time.Now()})
	if current.liveInflight() != 0 || current.Totals.TotalInputTokens != 100 || healthFactorLocked(current, time.Now()) >= 1 {
		t.Fatal("lost late result")
	}
	replacement := &Account{ID: a.ID, Type: AccountTypeCodex, AccountID: a.AccountID, ChatGPTUserID: "other"}
	preserveUsageSnapshots(p.allAccounts(), []*Account{replacement})
	if err := p.replaceWithAntigravityRegistry([]*Account{replacement}); err != nil {
		t.Fatal(err)
	}
	a.changeInflight(1)
	defer a.changeInflight(-1)
	if p.currentCodexSeat(a) != nil || replacement.liveInflight() != 0 {
		t.Fatal("replacement inherited live connection")
	}
}

func TestCodexRoutingPinnedProbe(t *testing.T) {
	p, a, b := recoveryPool()
	a.coolOverloadLocked(time.Now().Add(-time.Hour), 0)
	p.pin("first", a.ID)
	p.pin("other", a.ID)
	if p.candidate("first", nil, AccountTypeCodex, "pro", "") != a || a.recoveryLocked().probePending {
		t.Fatal("warm reconnect didn't consume recovery probe")
	}
	a.changeInflight(1)
	defer a.changeInflight(-1)
	for _, key := range []string{"other", ""} {
		for range 20 {
			if got := p.candidate(key, nil, AccountTypeCodex, "pro", ""); got != b {
				t.Fatal("more work arrived before recovery probe completed")
			}
		}
	}
	if p.candidate("other", map[string]bool{b.ID: true}, AccountTypeCodex, "pro", "") != a {
		t.Fatal("probe blocked last resort")
	}
	a.completedCodexTurn(time.Now())
	if p.candidate("other", nil, AccountTypeCodex, "pro", "") != a {
		t.Fatal("warm owner not restored")
	}
}

func TestCodexRoutingWeightTrace(t *testing.T) {
	a := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax", Usage: UsageSnapshot{SecondaryUsedPercent: .4}}
	now := time.Now()
	for i, want := range []string{"New chat weight: 3.000", "New chat weight: 1.500"} {
		trace := scoreTooltipFromBreakdownLocked(a, now, scoreAccountBreakdownLocked(a, now))
		if !strings.Contains(trace, want) {
			t.Fatalf("load %d: %s", i, trace)
		}
		a.changeInflight(1)
	}
}
