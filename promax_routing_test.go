package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestProMaxHasProAccess(t *testing.T) {
	for _, plan := range []string{"promax", "PROMAX", " ProMax "} {
		if !isCodexProAccessPlan(plan) || !planMatchesRequired(plan, "pro") || accountTier(AccountTypeCodex, plan) != 1 {
			t.Fatalf("Pro Max plan %q lacks Pro routing eligibility", plan)
		}
	}
}

func TestProMaxRequestRouting(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "promax-test-secret")
	for _, mode := range []string{"buffered", "chunked"} {
		t.Run(mode, func(t *testing.T) {
			var dispatched string
			h := preflightHandler(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				dispatched = req.Header.Get("ChatGPT-Account-ID")
				return preflightReply(), nil
			}))
			h.cfg.maxSpoolBodyBytes = 1 << 20
			h.pool = newPoolState([]*Account{
				{ID: "pro", Type: AccountTypeCodex, PlanType: "pro", AccessToken: "fixture-pro", AccountID: "pro-seat", CyberAccess: true},
				{ID: "max", Type: AccountTypeCodex, PlanType: "promax", AccessToken: "fixture-max", AccountID: "max-seat", CyberAccess: true},
			}, false)
			for _, used := range []float64{0, 0.15} {
				max := h.pool.accounts[1]
				max.Usage = UsageSnapshot{SecondaryUsedPercent: used, SecondaryWindowMinutes: codexWeeklyWindowMinutes,
					SecondaryResetAt: time.Now().Add(6*24*time.Hour + time.Hour)}
				h.pool.pin(codexPinKey("promax-user", "paced-conversation"), max.ID)
				req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-5.5","stream":true,"input":"Reply OK","conversation_id":"paced-conversation"}`))
				req.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("promax-test-secret", "promax-user"))
				req.Header.Set("Content-Type", "application/json")
				if mode == "chunked" {
					req.ContentLength = -1
				}
				w := httptest.NewRecorder()
				h.proxyRequest(w, req, "promax-routing")
				wantSeat := "max-seat"
				if w.Code != http.StatusOK || dispatched != wantSeat || !strings.Contains(w.Body.String(), "response.completed") {
					t.Fatalf("usage=%v status=%d seat=%q want=%q body=%s", used, w.Code, dispatched, wantSeat, w.Body.String())
				}
			}
		})
	}
}

func TestProMaxWebSocketRouting(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "promax-test-secret")
	var dispatched string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched = r.Header.Get("ChatGPT-Account-ID")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer upstream.Close()
	base, _ := url.Parse(upstream.URL)
	h := preflightHandler(http.DefaultTransport)
	h.registry = NewProviderRegistry(NewCodexProvider(base, base, nil), nil, nil)
	h.pool = newPoolState([]*Account{
		{ID: "pro", Type: AccountTypeCodex, PlanType: "pro", AccessToken: "fixture-pro", AccountID: "pro-seat"},
		{ID: "max", Type: AccountTypeCodex, PlanType: "promax", AccessToken: "fixture-max", AccountID: "max-seat"},
	}, false)
	for _, used := range []float64{0, 0.15} {
		max := h.pool.accounts[1]
		max.Usage = UsageSnapshot{SecondaryUsedPercent: used, SecondaryWindowMinutes: codexWeeklyWindowMinutes,
			SecondaryResetAt: time.Now().Add(6*24*time.Hour + time.Hour)}
		h.pool.pin(codexPinKey("promax-user", "paced-conversation"), max.ID)
		r := httptest.NewRequest(http.MethodGet, "/v1/responses?session_id=paced-conversation", nil).WithContext(context.Background())
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("promax-test-secret", "promax-user"))
		w := httptest.NewRecorder()
		h.proxyRequest(w, r, "promax-ws")
		wantSeat := "max-seat"
		if dispatched != wantSeat || w.Code != http.StatusBadRequest {
			t.Fatalf("usage=%v handshake status=%d seat=%q want=%q", used, w.Code, dispatched, wantSeat)
		}
	}
}

func TestMixedPlanFairShare(t *testing.T) {
	accounts := []*Account{{ID: "one", Type: AccountTypeCodex, PlanType: "promax"}, {ID: "two", Type: AccountTypeCodex, PlanType: "pro"}, {ID: "three", Type: AccountTypeCodex, PlanType: "prolite"}, {ID: "four", Type: AccountTypeCodex, PlanType: "self_serve_business_prolite", CyberAccess: true}}
	p := newPoolState(accounts, false)
	verifyTestAstraSeats(accounts...)
	counts := map[*Account]int{}
	for range 270 {
		counts[p.candidateForModel("", nil, AccountTypeCodex, "pro", "", astraSlug)]++
	}
	for i, want := range []int{150, 60, 30, 30} {
		a := accounts[i]
		if counts[a] != want {
			t.Fatalf("%s got %d/270, want %d", a.PlanType, counts[a], want)
		}
	}
}

func TestProMaxGetsWeightedLoadAwareShare(t *testing.T) {
	pro := &Account{ID: "pro", Type: AccountTypeCodex, PlanType: "pro"}
	max := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax"}
	p := newPoolState([]*Account{pro, max}, false)

	count := func() (int, int) {
		maxN, proN := 0, 0
		for range 42 {
			switch p.candidate("", nil, AccountTypeCodex, "pro", "") {
			case max:
				maxN++
			case pro:
				proN++
			}
		}
		return maxN, proN
	}

	if maxN, proN := count(); maxN != 30 || proN != 12 {
		t.Fatalf("idle split max=%d pro=%d, want 30 and 12", maxN, proN)
	}

	// A busy Pro Max sheds new work to the idle account.
	max.changeInflight(5)
	if maxN, proN := count(); proN <= maxN {
		t.Fatalf("busy split max=%d pro=%d, want new work moved to the idle account", maxN, proN)
	}
}

func TestProMaxDoesNotOverrideHealthForCyberFailover(t *testing.T) {
	pro := &Account{ID: "pro", Type: AccountTypeCodex, PlanType: "pro", CyberAccess: true}
	max := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax", CyberAccess: true,
		Usage: UsageSnapshot{SecondaryUsedPercent: 0.7, SecondaryWindowMinutes: codexWeeklyWindowMinutes,
			SecondaryResetAt: time.Now().Add(time.Hour)}}
	p := newPoolState([]*Account{pro, max}, false)
	if got := p.candidateWithCyberAccess(nil, AccountTypeCodex, "pro", ""); got != pro {
		t.Fatalf("expected healthier eligible account; got %v", got)
	}
}

func TestProMaxKeepsConversationPins(t *testing.T) {
	pro := &Account{ID: "pro", Type: AccountTypeCodex, PlanType: "pro"}
	max := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax"}
	p := newPoolState([]*Account{pro, max}, false)
	p.pin("existing-pro", pro.ID)
	p.pin("existing-max", max.ID)
	if got := p.candidate("existing-pro", nil, AccountTypeCodex, "pro", ""); got != pro {
		t.Fatalf("priority broke the existing Pro conversation: %v", got)
	}
	if got := p.candidate("existing-max", nil, AccountTypeCodex, "pro", ""); got != max {
		t.Fatalf("Pro Max conversation lost its account: %v", got)
	}
}

func TestProMaxUnavailableFallsBack(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Account)
	}{
		{"dead", func(a *Account) { a.Dead = true }},
		{"disabled", func(a *Account) { a.Disabled = true }},
		{"cooldown", func(a *Account) { a.RateLimitUntil = time.Now().Add(time.Hour) }},
		{"primary exhausted", func(a *Account) { a.Usage.PrimaryUsedPercent = primaryHardExcludeThreshold }},
		{"weekly exhausted", func(a *Account) { a.Usage.SecondaryUsedPercent = secondaryHardExcludeThreshold }},
		{"IP restricted", func(a *Account) { a.AllowedSourceIPs = []string{"192.0.2.2"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pro := &Account{ID: "pro", Type: AccountTypeCodex, PlanType: "pro", CyberAccess: true}
			max := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax", CyberAccess: true}
			tc.mutate(max)
			p := newPoolState([]*Account{max, pro}, false)
			if got := p.candidate("", nil, AccountTypeCodex, "pro", "192.0.2.1"); got != pro {
				t.Fatalf("unavailable Pro Max prevented ordinary fallback: %v", got)
			}
			if got := p.candidateWithCyberAccess(nil, AccountTypeCodex, "pro", "192.0.2.1"); got != pro {
				t.Fatalf("unavailable Pro Max prevented cyber fallback: %v", got)
			}
		})
	}
}

func TestProMaxRespectsModelAndExclusions(t *testing.T) {
	model := "fixture-discovered-model"
	pro := &Account{ID: "pro", Type: AccountTypeCodex, PlanType: "pro", Models: map[string]DiscoveredModel{model: {ID: model}}}
	max := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax", Models: map[string]DiscoveredModel{"other": {ID: "other"}}}
	p := newPoolState([]*Account{max, pro}, false)
	if got := p.candidateForModel("", nil, AccountTypeCodex, "pro", "", model); got != pro {
		t.Fatalf("Pro Max bypassed model eligibility: %v", got)
	}
	if got := p.candidate("", map[string]bool{max.ID: true}, AccountTypeCodex, "pro", ""); got != pro {
		t.Fatalf("Pro Max bypassed the retry exclusion: %v", got)
	}
}
