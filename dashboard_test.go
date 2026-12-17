package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestDashboardAvailability(t *testing.T) {
	a, b, c, d := contextTestAccount("a", "1"), contextTestAccount("b", "2"), contextTestAccount("c", "3"), contextTestAccount("d", "4")
	h := &proxyHandler{pool: newPoolState([]*Account{a, b, c, d}, false), cfg: &config{}}
	freezeForTest(a)
	b.Disabled = true
	h.pool.chatGPTReservations = map[string]chatGPTReservation{c.ID: {Alias: c.ID, Enabled: true}}
	rec := httptest.NewRecorder()
	h.handlePoolStats(rec, httptest.NewRequest("GET", "/api/pool/stats", nil))
	var stats PoolStats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, row := range stats.Accounts {
		states[row.Status]++
		if row.Status == "frozen" && row.FrozenUntil == "" {
			t.Fatal("missing expiry")
		}
	}
	if stats.ActiveAccounts != 1 || states["frozen"] != 1 || states["disabled"] != 1 || states["reserved"] != 1 {
		t.Fatal(states)
	}
	if _, n, _ := poolModelAvailability(h.pool, AccountTypeCodex); n != 1 {
		t.Fatal(n)
	}
}

func TestDashboardHourlyThroughput(t *testing.T) {
	store := testUsageStore(t)
	now := time.Now().UTC().Truncate(time.Hour)
	for i, provider := range []AccountType{AccountTypeCodex, AccountTypeClaude, AccountTypeCodex} {
		when := now
		if i == 2 {
			when = now.Add(-2 * time.Hour)
		}
		if err := store.record(RequestUsage{AccountID: "a", UserID: "user", AccountType: provider, Timestamp: when, RequestID: string(rune('a' + i)), InputTokens: 10, CachedInputTokens: 7, OutputTokens: 2}); err != nil {
			t.Fatal(err)
		}
	}
	h := &proxyHandler{pool: newPoolState([]*Account{contextTestAccount("a", "1")}, false), cfg: &config{}, store: store}
	rec := httptest.NewRecorder()
	h.handlePoolStats(rec, httptest.NewRequest("GET", "/api/pool/stats", nil))
	var stats PoolStats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.ProviderRequests["codex"][now.Format("2006-01-02T15")] != 1 || len(stats.ProviderRequests["codex"]) != 2 || len(stats.ProviderRequests["claude"]) != 1 {
		t.Fatal(stats.ProviderRequests)
	}
	if stats.ProviderTokens["codex"] != 24 || stats.ProviderTokens["claude"] != 19 {
		t.Fatal(stats.ProviderTokens)
	}
	if len(stats.HourlyTokens) != 2 || stats.HourlyTokens[now.Format("2006-01-02T15")] != 31 || stats.Last24hTokens != 43 {
		t.Fatalf("hourly %v, total %d", stats.HourlyTokens, stats.Last24hTokens)
	}
}

func TestDashboardProviderRanking(t *testing.T) {
	h, passport, operator, session := testOperatorAPI(t)
	guest := addAuthorityPrincipal(t, passport, "visitor", PrincipalGuest)
	duck, err := newDuckAnalytics(filepath.Join(t.TempDir(), "provider.duckdb"), h.store.db)
	if err != nil {
		t.Fatal(err)
	}
	defer duck.Close()
	h.duckAnalytics = duck
	now := time.Now().UTC()
	for _, u := range []RequestUsage{
		{Timestamp: now, UserID: operator.ID, AccountType: AccountTypeClaude, Model: "opus", ProxyRequestID: "client", BillableTokens: 30},
		{Timestamp: now, UserID: operator.ID, AccountType: AccountTypeClaude, Model: "sonnet", ProxyRequestID: "client", UsageSequence: 1, BillableTokens: 10},
		{Timestamp: now, UserID: operator.ID, AccountType: AccountTypeCodex, Model: "astra", ProxyRequestID: "other", BillableTokens: 90},
		{Timestamp: now.Add(-48 * time.Hour), UserID: operator.ID, AccountType: AccountTypeClaude, Model: "old", ProxyRequestID: "past", BillableTokens: 80},
	} {
		u.AccountID = "a"
		if err := h.store.recordWithCost(u, 0.25); err != nil {
			t.Fatal(err)
		}
	}
	if err := duck.drain(10); err != nil {
		t.Fatal(err)
	}
	path := "/api/console/principals?hours=24&provider=claude"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authorityRequest("GET", path, guest, ""))
	if rec.Code != 403 {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authorityRequest("GET", path, session, ""))
	var body struct {
		Principals []ConsolePrincipal
		Models     []ModelUsageSummary
		Provider   string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Provider != "claude" || len(body.Models) != 2 || body.Models[0].Model != "opus" || len(body.Principals) == 0 {
		t.Fatalf("%d %+v", rec.Code, body)
	}
	p := body.Principals[0]
	if p.ID != operator.ID || p.BillableTokens != 40 || p.RequestCount != 1 || p.APIEquivalentCostUSD != .5 {
		t.Fatal(p)
	}
	// A pool-wide comparison excludes the unfinished hour, but retains older models.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authorityRequest("GET", "/api/console/principals?hours=168&complete_hours=1", session, ""))
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Provider != "" || len(body.Models) != 1 || body.Models[0].Model != "old" || len(body.Principals) == 0 || body.Principals[0].BillableTokens != 80 {
		t.Fatalf("complete pool hours: %d %+v", rec.Code, body)
	}
}

func TestDashboardGuestCatalog(t *testing.T) {
	t.Setenv("POOL_AUTH_ENCRYPTION_KEY", "test-passport-encryption-key")
	store := testUsageStore(t)
	p, err := newPassportStore(store.db, nil, passportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	guest := addAuthorityPrincipal(t, p, "guest", PrincipalGuest)
	h := &proxyHandler{cfg: &config{}, passport: p, pool: newPoolState([]*Account{contextTestAccount("a", "one")}, false), metrics: newMetrics()}
	for _, s := range []authoritySession{{}, guest} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authorityRequest("GET", "/api/me/models", s, ""))
		if s.token == "" {
			if rec.Code != 401 {
				t.Fatal(rec.Code)
			}
			continue
		}
		var response struct {
			Models []poolModelDescriptor `json:"models"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &response) != nil || len(response.Models) == 0 {
			t.Fatal(rec.Code)
		}
		for _, m := range response.Models {
			if m.SupportingAccounts != 0 || m.AvailableAccounts != 0 || m.UpstreamID != "" || m.QuotaRemaining != nil {
				t.Fatal(m.ID)
			}
		}
	}
}

func TestDashboardPromptTotals(t *testing.T) {
	store := testUsageStore(t)
	a := &Account{ID: "mixed", Type: AccountTypeKimi}
	for _, mode := range []string{"exclusive", "inclusive"} {
		u := RequestUsage{AccountID: a.ID, AccountType: a.Type, Timestamp: time.Now(), RequestID: mode, InputTokenMode: mode, InputTokens: 10, CachedInputTokens: 8}
		if mode == "exclusive" {
			u.CacheCreationTokens = 2
		}
		a.applyRequestUsage(u)
		if err := store.record(u); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := store.loadAccountUsage(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Totals.promptTokens(a.Type) != 30 || saved.promptTokens(a.Type) != 30 || saved.TotalInputTokens != 20 || saved.TotalCachedTokens != 16 {
		t.Fatal(saved)
	}
	legacy := AccountUsage{TotalInputTokens: 100, TotalCachedTokens: 90}
	if legacy.promptTokens(AccountTypeCodex) != 100 || legacy.promptTokens(AccountTypeClaude) != 190 {
		t.Fatal("wrong historical cache convention")
	}
}

func TestDashboardOperatorNames(t *testing.T) {
	t.Setenv("POOL_AUTH_ENCRYPTION_KEY", "test-passport-encryption-key")
	store := testUsageStore(t)
	p, err := newPassportStore(store.db, nil, passportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := &proxyHandler{cfg: &config{}, passport: p, pool: newPoolState([]*Account{contextTestAccount("seat-name", "one")}, false), metrics: newMetrics()}
	for _, kind := range []PrincipalKind{PrincipalMember, PrincipalOperator} {
		s := addAuthorityPrincipal(t, p, string(kind), kind)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authorityRequest("GET", "/api/pool/stats", s, ""))
		var stats PoolStats
		if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
			t.Fatal(err)
		}
		if len(stats.Accounts) != 1 || (stats.Accounts[0].Alias == "seat-name") != (kind == PrincipalOperator) {
			t.Fatal(kind)
		}
	}
}
