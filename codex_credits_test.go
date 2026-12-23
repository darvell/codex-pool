package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestCodexCreditsShareNewWork(t *testing.T) {
	now := time.Now()
	max := &Account{Type: AccountTypeCodex, ID: "max", PlanType: "promax", Usage: UsageSnapshot{SecondaryUsedPercent: .87, SecondaryResetAt: now.Add(75 * time.Hour)}}
	accounts := []*Account{max}
	for i, balance := range []float64{1200.375, 250, 3700, 0} {
		a := &Account{Type: AccountTypeCodex, ID: fmt.Sprint(i), PlanType: "pro", Usage: UsageSnapshot{SecondaryUsedPercent: .99, SecondaryResetAt: now.Add(75 * time.Hour)}}
		a.Usage.setCodexCredits(map[string]any{"has_credits": balance > 0, "balance": balance}, now)
		accounts = append(accounts, a)
	}
	p := newPoolState(accounts, false)
	counts := map[string]int{}
	for range 1000 {
		counts[p.candidate("", nil, AccountTypeCodex, "pro", "").ID]++
	}
	t.Logf("new conversations: %v", counts)
	if counts["max"] < 325 || counts["max"] > 328 || counts["3"] != 0 {
		t.Fatalf("unexpected shares: %v", counts)
	}
	for _, a := range accounts[1:4] {
		if counts[a.ID] < 223 || counts[a.ID] > 226 {
			t.Fatalf("uneven credit shares: %v", counts)
		}
	}
	a := accounts[1]
	a.Usage.SecondaryUsedPercent = 1
	p.pin("warm", a.ID)
	if p.candidate("warm", nil, AccountTypeCodex, "pro", "") != a || !p.codexTurnEligible(a, "pro", "", true) {
		t.Fatal("lost credit-backed pin")
	}
	a.holdCodexQuota(nil, []byte(seatQuota))
	if p.candidate("warm", nil, AccountTypeCodex, "pro", "") == a || p.codexTurnEligible(a, "pro", "", true) {
		t.Fatal("ignored explicit provider rejection")
	}
}

func TestCodexCreditsEligibility(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		credits map[string]any
		want    bool
	}{
		{"fractional", map[string]any{"has_credits": true, "balance": "0.003"}, true},
		{"unlimited", map[string]any{"unlimited": true}, true},
		{"missing", nil, false},
		{"flag only", map[string]any{"has_credits": true}, false},
		{"empty", map[string]any{"has_credits": true, "balance": 0}, false},
		{"negative", map[string]any{"has_credits": true, "balance": "-3"}, false},
		{"invalid", map[string]any{"has_credits": true, "balance": "+Inf"}, false},
		{"denied", map[string]any{"has_credits": false, "balance": 900}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Account{Type: AccountTypeCodex, Usage: UsageSnapshot{PrimaryUsedPercent: .95}}
			a.Usage.setCodexCredits(tc.credits, now)
			if !accountUsageExhaustedLocked(a) || accountAvailableForRoutingLocked(a, now) != tc.want || (codexCapacityLocked(a, now) > 0) != tc.want {
				t.Fatalf("unexpected availability: %+v", a.Usage)
			}
			a.Usage = mergeUsage(a.Usage, UsageSnapshot{Source: "headers", PrimaryUsedPercent: 1, RetrievedAt: now.Add(codexCreditMaxAge)})
			if accountAvailableForRoutingLocked(a, now.Add(codexCreditMaxAge)) {
				t.Fatal("windows extended credit lifetime")
			}
			a.Type = AccountTypeClaude
			if accountAvailableForRoutingLocked(a, now) {
				t.Fatal("Codex credits lifted another provider's quota")
			}
		})
	}
}

func TestCodexCreditsProxy(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backend-api/wham/usage" {
			fmt.Fprint(w, `{"plan_type":"pro","rate_limit":{"allowed":true,"primary_window":{"used_percent":100,"limit_window_seconds":604800}},"credits":{"has_credits":true,"balance":"1200.375"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: "+`{"type":"codex.rate_limits","credits":{"has_credits":false,"balance":"0"}}`+"\n\ndata: "+persistentOK+"\n\n")
	}))
	defer upstream.Close()
	a := contextTestAccount("one", "user")
	h, proxy := contextProxyFixture(t, upstream.URL, a)
	h.cfg.whamBase, _ = url.Parse(upstream.URL + "/backend-api")
	h.cfg.usageRefresh = 5 * time.Minute
	a.ResetCreditsRetrievedAt = time.Now()
	a.Usage = UsageSnapshot{SecondaryUsedPercent: 1, RetrievedAt: time.Now()}
	h.pollUpstreamUsage()
	if allowed, reached := h.pool.codexQuotaStatus(time.Now()); !allowed || reached {
		t.Fatal("no credit capacity")
	}
	rec := httptest.NewRecorder()
	h.handlePoolStats(rec, httptest.NewRequest("GET", "/api/pool/stats", nil))
	var stats PoolStats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	got := stats.Accounts[0]
	if stats.ActiveAccounts != 1 || !got.CreditBacked || !got.CreditsAvailable || got.CreditsBalance != 1200.375 || got.CreditsAsOf == "" || got.SecondaryWindowUsed != 100 || got.ResetCreditsAvailable != 0 {
		t.Fatalf("credit-backed stats: %+v", got)
	}
	code, reply := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "test", []byte(`{"model":"gpt-6.3-astra","stream":true,"store":false,"input":[{"role":"user","content":"hello"}]}`), nil)
	if code != 200 || !bytes.Contains(reply, []byte("resp_lite")) {
		t.Fatalf("request failed: %d %s", code, reply)
	}
	if allowed, reached := h.pool.codexQuotaStatus(time.Now()); allowed || !reached || h.pool.candidate("", nil, AccountTypeCodex, "pro", "") != nil {
		t.Fatal("still routed after the last credit was used")
	}
}

func TestCodexCreditsWindowAndCooldown(t *testing.T) {
	now := time.Now()
	a := contextTestAccount("one", "user")
	a.Usage = UsageSnapshot{SecondaryUsedPercent: 1, RetrievedAt: now}
	a.Usage.setCodexCredits(map[string]any{"has_credits": true, "balance": 100}, now)
	p := newPoolState([]*Account{a}, false)
	if p.candidateByID(a.ID, AccountTypeCodex, "pro", "") != a || p.getPoolUtilization()[0].AvailableAccounts != 1 {
		t.Fatal("credit-backed seat missing")
	}
	a.RateLimitUntil = now.Add(time.Hour)
	if p.candidateByID(a.ID, AccountTypeCodex, "pro", "") != nil || p.getPoolUtilization()[0].AvailableAccounts != 0 {
		t.Fatal("ignored cooldown")
	}
	a.RateLimitUntil = time.Time{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"credits":{"has_credits":false,"balance":"0"}}`)
	}))
	defer server.Close()
	h, _ := contextProxyFixture(t, server.URL, a)
	h.cfg.whamBase, _ = url.Parse(server.URL)
	if err := h.fetchCodexUsage(time.Now(), a); err == nil {
		t.Fatal("missing limits treated as a complete usage snapshot")
	}
	if accountAvailableForRoutingLocked(a, time.Now()) || a.Usage.SecondaryUsedPercent != 1 || !a.Usage.RetrievedAt.Equal(now) {
		t.Fatal("credit-only poll lost the plan window or ignored depletion")
	}
}

func TestCodexCreditsSources(t *testing.T) {
	a := contextTestAccount("one", "user")
	state := &codexRelayState{activeAccount: a, h: &proxyHandler{}, opts: codexCyberSwapOptions{Provider: &CodexProvider{}}}
	state.recordCompletedUsage([]byte(`{"type":"codex.rate_limits","rate_limits":{"primary":{"window_minutes":10080,"used_percent":100}},"credits":{"has_credits":true,"balance":"44.3"}}`), nil)
	state.recordCompletedUsage([]byte(`{"type":"codex.rate_limits","metered_limit_name":"other","credits":{"has_credits":false,"balance":"0"}}`), nil)
	if a.Usage.CreditsBalance != 44.3 || !accountAvailableForRoutingLocked(a, time.Now()) || !accountUsageExhaustedLocked(a) {
		t.Fatal("lost default credits")
	}
	older := a.Usage
	(&CodexProvider{}).ParseUsageHeaders(a, mapToHeader(map[string]string{"X-Codex-Credits-Has-Credits": "false", "X-Codex-Credits-Balance": "0"}))
	a.Usage = mergeUsage(a.Usage, older)
	if accountAvailableForRoutingLocked(a, time.Now()) || a.Usage.CreditsBalance != 0 || a.Usage.SecondaryUsedPercent != 1 {
		t.Fatal("zero credit header overwritten by older poll or lost window")
	}
	for _, payload := range []string{
		`{"rate_limit":{"primary_window":{"used_percent":100,"limit_window_seconds":604800}}}`,
		`{"rate_limit":{"allowed":false,"primary_window":{"used_percent":100,"limit_window_seconds":604800}},"credits":{"has_credits":true,"balance":"123"}}`,
		`{"rate_limit":{"allowed":true,"primary_window":{"used_percent":100,"limit_window_seconds":604800}},"spend_control":{"reached":true},"credits":{"has_credits":true,"balance":"123"}}`,
	} {
		var data map[string]any
		if err := json.Unmarshal([]byte(payload), &data); err != nil {
			t.Fatal(err)
		}
		snap, ok := parseWhamUsage(data, time.Now())
		a.Usage = mergeUsage(older, snap)
		if !ok || accountAvailableForRoutingLocked(a, time.Now()) {
			t.Fatalf("ignored denial or missing credits: %s", payload)
		}
	}
}
