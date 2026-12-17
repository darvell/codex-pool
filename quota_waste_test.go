package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readQuotaSamples(store *AnalyticsStore) ([]quotaWasteObservation, error) {
	var rows []quotaWasteObservation
	err := store.scanQuotaWaste(context.Background(), time.Now().UTC(), 1, func(row quotaWasteObservation) { rows = append(rows, row) })
	return rows, err
}

func sampleHistory(rows []quotaWasteObservation) *quotaHistory {
	h := newQuotaHistory()
	for _, r := range rows {
		h.add(r)
	}
	return h
}

func TestQuotaWasteSnapshotPersistsExplicitZeroAndOpaque(t *testing.T) {
	store, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	accounts := []*Account{
		{ID: "zero", Type: AccountTypeCodex, PlanType: "pro", Usage: UsageSnapshot{PrimaryUsed: 0, RetrievedAt: now, Source: "wham", primarySet: true}},
		{ID: "opaque", Type: AccountTypeMistral, Usage: UsageSnapshot{RetrievedAt: now, Source: "request"}},
	}
	h := &proxyHandler{analyticsStore: store, pool: newPoolState(accounts, false)}
	if err := h.recordQuotaWasteSnapshot(now); err != nil {
		t.Fatal(err)
	}
	rows, err := readQuotaSamples(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d, want 2", len(rows))
	}
	byID := make(map[string]quotaWasteObservation, len(rows))
	for _, row := range rows {
		byID[row.AccountID] = row
	}
	zero, ok := byID[hashAccountID("zero")]
	if !ok || zero.Used == nil || *zero.Used != 0 || zero.WindowKey != "primary" || zero.WindowKind != "scheduled" || !zero.Fresh {
		t.Fatalf("explicit zero observation=%+v", zero)
	}
	opaque, ok := byID[hashAccountID("opaque")]
	if !ok || opaque.Used != nil || opaque.WindowKey != "opaque" || opaque.WindowKind != "opaque" || !opaque.Fresh {
		t.Fatalf("opaque observation=%+v", opaque)
	}
}

func TestQuotaWasteDisplayRowsOnlySummarizeConfirmedClosedWindows(t *testing.T) {
	used := 0.60
	reset := "2024-01-02T00:00:00Z"
	nextReset := "2024-01-03T00:00:00Z"
	rows := []quotaWasteObservation{
		{ObservedAt: "2024-01-01T23:55:00Z", SourceObservedAt: "2024-01-01T23:55:00Z", AccountID: "a", SeatID: "s", Provider: "codex", Plan: "pro", WindowKey: "primary", WindowKind: "scheduled", Used: &used, ResetAt: &reset, Source: "provider", Fresh: true, Health: "healthy"},
		{ObservedAt: "2024-01-02T00:05:00Z", SourceObservedAt: "2024-01-02T00:05:00Z", AccountID: "a", SeatID: "s", Provider: "codex", Plan: "pro", WindowKey: "primary", WindowKind: "scheduled", Used: func() *float64 { v := 0.0; return &v }(), ResetAt: &nextReset, Source: "provider", Fresh: true, Health: "healthy"},
	}
	accounts := sampleHistory(rows).displayRows()
	if len(accounts) != 1 || len(accounts[0].Windows) != 1 {
		t.Fatalf("bounded windows=%+v", accounts)
	}
	window := accounts[0].Windows[0]
	if window.UnusedPercent != nil {
		t.Fatalf("open current window was labelled waste: %+v", window)
	}
	if window.Status != "open" || window.ClosedWindowCount != 1 || window.LastClosedUnusedPercent == nil || *window.LastClosedUnusedPercent != 40 {
		t.Fatalf("closed evidence=%+v", window)
	}
}

func TestQuotaWasteCandidatesRejectStaleEvidence(t *testing.T) {
	used := .50
	accounts := []quotaWasteAccount{
		{ID: "a", SeatID: "seat-a", Provider: "codex", Plan: "pro", Health: "healthy"},
		{ID: "b", SeatID: "seat-b", Provider: "codex", Plan: "pro", Health: "healthy"},
		{ID: "c", SeatID: "seat-c", Provider: "codex", Plan: "pro", Health: "healthy"},
	}
	rows := []quotaWasteObservation{
		{SeatID: "seat-a", Provider: "codex", Plan: "pro", Used: &used, Fresh: false, ObservedAt: "2024-01-01T00:00:00Z"},
		{SeatID: "seat-b", Provider: "codex", Plan: "pro", Used: &used, Fresh: true, ObservedAt: "2024-01-01T00:00:00Z"},
		{SeatID: "seat-c", Provider: "codex", Plan: "pro", Used: &used, Fresh: true, ObservedAt: "2024-01-01T00:00:00Z"},
	}
	candidates := sampleHistory(rows).candidates(accounts)
	if len(candidates) != len(accounts) {
		t.Fatalf("candidates=%+v, want a scenario for each of %d seats", candidates, len(accounts))
	}
	for _, candidate := range candidates {
		if candidate.Eligibility != "insufficient_evidence" || candidate.ProjectedPeakLoad != nil {
			t.Fatalf("stale evidence passed: %+v", candidate)
		}
	}
}

func TestQuotaWasteCandidatesUseReviewBurdenAsSafeTieBreak(t *testing.T) {
	used := .50
	accounts := []quotaWasteAccount{{ID: "healthy", SeatID: "seat-healthy", Provider: "codex", Plan: "pro", Health: "healthy"}, {ID: "review", SeatID: "seat-review", Provider: "codex", Plan: "pro", Health: "degraded"}, {ID: "reserve", SeatID: "seat-reserve", Provider: "codex", Plan: "pro", Health: "healthy"}}
	rows := []quotaWasteObservation{{SeatID: "seat-healthy", Provider: "codex", Plan: "pro", Used: &used, Fresh: true}, {SeatID: "seat-review", Provider: "codex", Plan: "pro", Used: &used, Fresh: true}, {SeatID: "seat-reserve", Provider: "codex", Plan: "pro", Used: &used, Fresh: true}}
	candidates := sampleHistory(rows).candidates(accounts)
	if len(candidates) != 3 || candidates[0].Eligibility != "modelled_safe" {
		t.Fatalf("candidates=%+v", candidates)
	}
	if candidates[0].ReviewBurden <= candidates[1].ReviewBurden || candidates[0].ReviewBurden != 1 {
		t.Fatalf("review burden tie-break=%+v", candidates)
	}
	if !strings.Contains(strings.Join(candidates[0].Rationale, " "), "not a safety pass") {
		t.Fatalf("rationale=%v", candidates[0].Rationale)
	}
}

func TestQuotaWasteCandidatesAllowOneSeatWhenRemainingReserveHolds(t *testing.T) {
	accounts := []quotaWasteAccount{
		{ID: "a", SeatID: "seat-a", Provider: "codex", Plan: "pro", Health: "healthy"},
		{ID: "b", SeatID: "seat-b", Provider: "codex", Plan: "pro", Health: "healthy"},
		{ID: "c", SeatID: "seat-c", Provider: "codex", Plan: "pro", Health: "healthy"},
	}
	used := .50
	rows := make([]quotaWasteObservation, 0, 3)
	for _, seat := range []string{"seat-a", "seat-b", "seat-c"} {
		rows = append(rows, quotaWasteObservation{SeatID: seat, Provider: "codex", Plan: "pro", Used: &used, Fresh: true})
	}
	candidates := sampleHistory(rows).candidates(accounts)
	if len(candidates) != len(accounts) {
		t.Fatalf("candidates=%+v, want a scenario for each of %d seats", candidates, len(accounts))
	}
	expected := map[string]bool{"a": true, "b": true, "c": true}
	for _, c := range candidates {
		if c.Eligibility != "modelled_safe" || c.ProjectedPeakLoad == nil || *c.ProjectedPeakLoad != .75 || !c.Independent || len(c.RemovesAccounts) != 1 {
			t.Fatalf("candidate=%+v", c)
		}
		removed := c.RemovesAccounts[0]
		if !expected[removed] {
			t.Fatalf("duplicate or unexpected removal=%s", removed)
		}
		delete(expected, removed)
	}
	if len(expected) != 0 {
		t.Fatalf("missing scenarios=%v", expected)
	}
}

func TestQuotaWasteObservationUsesManualSubscriptionLinks(t *testing.T) {
	store, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.db.Exec(`INSERT INTO subscription_rates(account_id,start_at,monthly_usd,known,source,subscription_id) VALUES (?, ?, ?, 1, 'manual', ?)`, "login-a", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano), 100, "shared-seat"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	h := &proxyHandler{analyticsStore: store, pool: newPoolState([]*Account{{
		ID: "login-a", Type: AccountTypeCodex,
		Usage: UsageSnapshot{PrimaryUsed: .2, primarySet: true, RetrievedAt: now},
	}}, false)}
	if err := h.recordQuotaWasteSnapshot(now); err != nil {
		t.Fatal(err)
	}
	rows, err := readQuotaSamples(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].AccountID != hashAccountID("login-a") || rows[0].SeatID != hashAccountID("shared-seat") || rows[0].Used == nil || *rows[0].Used != .2 {
		t.Fatalf("manual seat grouping = %+v", rows)
	}
}

func TestQuotaWasteCandidatesRedistributeCompatibleSeats(t *testing.T) {
	accounts := []quotaWasteAccount{
		{ID: "a", SeatID: "seat-a", Provider: "codex", Plan: "pro", Health: "healthy"},
		{ID: "b", SeatID: "seat-b", Provider: "codex", Plan: "pro", Health: "healthy"},
	}
	used := .60
	rows := []quotaWasteObservation{
		{SeatID: "seat-a", Provider: "codex", Plan: "pro", Used: &used},
		{SeatID: "seat-b", Provider: "codex", Plan: "pro", Used: &used},
	}
	candidates := sampleHistory(rows).candidates(accounts)
	if len(candidates) != 2 {
		t.Fatalf("candidates=%d, want independent scenarios for both seats", len(candidates))
	}
	for _, c := range candidates {
		if c.Eligibility != "insufficient_evidence" {
			t.Fatalf("candidate=%+v", c)
		}
		if c.ProjectedPeakLoad == nil || *c.ProjectedPeakLoad != 1.2 {
			t.Fatalf("projected load=%v, want 1.2", c.ProjectedPeakLoad)
		}
	}
}

func TestCodexQuotaStartup(t *testing.T) {
	store, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	a := &Account{ID: "old", Type: AccountTypeCodex, AccountID: "workspace", ChatGPTUserID: "user", PlanType: "pro"}
	b := &Account{ID: "spare", Type: AccountTypeCodex, AccountID: "workspace", ChatGPTUserID: "other", PlanType: "pro"}
	h := &proxyHandler{cfg: &config{usageRefresh: 5 * time.Minute}, analyticsStore: store, pool: newPoolState([]*Account{a, b}, false)}
	record := func(at time.Time, used float64) {
		a.Usage = UsageSnapshot{RetrievedAt: at, SecondaryUsed: used, SecondaryResetAt: now.Add(time.Hour), secondarySet: true, Source: "wham"}
		if err := h.recordQuotaWasteSnapshot(at); err != nil {
			t.Fatal(err)
		}
		a.Usage = UsageSnapshot{}
	}
	record(now.Add(-time.Minute), 1)
	restore := func() {
		if err := h.restoreCodexQuotaHolds(now); err != nil {
			t.Fatal(err)
		}
	}
	a.ChatGPTUserID = "replacement"
	restore()
	if quotaHeld(a) {
		t.Fatal("carried over another user's quota")
	}
	a.ChatGPTUserID = "user"
	restore()
	if !quotaHeld(a) || quotaHeld(b) || !a.Usage.RetrievedAt.IsZero() {
		t.Fatal("expected temporary hold only on exhausted seat")
	}
	if got := h.pool.candidate("", nil, AccountTypeCodex, "pro", ""); got != b {
		t.Fatal("routed to exhausted seat at startup")
	}
	a.mu.Lock()
	held := accountCoolingDownLocked(a, now.Add(6*time.Minute))
	a.mu.Unlock()
	if held {
		t.Fatal("temporary hold outlived next poll")
	}
	h.pool.clearRateLimits()
	record(now.Add(-time.Second), 0)
	restore()
	if quotaHeld(a) {
		t.Fatal("ignored newer reset")
	}
}

func TestQuotaWasteReadsEntirePeriod(t *testing.T) {
	store, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC().Truncate(time.Second)
	// A day's SQL datetime string has a space where persisted UTC timestamps have T.
	// Include an old row on the boundary date, and a reset beyond the former row cap.
	_, err = store.db.Exec(`WITH RECURSIVE seq(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM seq WHERE n<100001)
	INSERT INTO quota_waste_observations
	SELECT CASE WHEN n=0 THEN ? ELSE strftime('%Y-%m-%dT%H:%M:%SZ', ?, (n-100001)||' seconds') END,
	'a','seat','codex','pro','secondary','scheduled',CASE WHEN n=100001 THEN 0 ELSE .75 END,
	CASE WHEN n=100001 THEN ? ELSE ? END,'wham',strftime('%Y-%m-%dT%H:%M:%SZ', ?, (n-100001)||' seconds'),'healthy',1,1 FROM seq`,
		now.Add(-30*24*time.Hour-time.Minute).Format(time.RFC3339), now.Format(time.RFC3339), now.Add(7*24*time.Hour).Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	h := &proxyHandler{analyticsStore: store}
	res := httptest.NewRecorder()
	h.handleQuotaWaste(res, httptest.NewRequest("GET", "/api/pool/quota-waste?days=30", nil))
	var report quotaWasteResponse
	if err := json.Unmarshal(res.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Accounts) != 1 || len(report.Accounts[0].Windows) != 1 {
		t.Fatalf("unexpected report: %s", res.Body.String())
	}
	w := report.Accounts[0].Windows[0]
	if report.Coverage["observations"] != float64(100001) || w.LastObservedAt != now.Format(time.RFC3339) || w.ClosedWindowCount != 1 || w.LastClosedUnusedPercent == nil || *w.LastClosedUnusedPercent != 25 {
		t.Fatalf("coverage=%v latest=%v resets=%d", report.Coverage, w.LastObservedAt, w.ClosedWindowCount)
	}
}

func TestQuotaWasteReadFractionalBoundary(t *testing.T) {
	store, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC().Truncate(time.Second).Add(500 * time.Millisecond)
	start := now.AddDate(0, 0, -1)
	var rows []quotaWasteObservation
	for _, at := range []time.Time{start.Add(-time.Nanosecond), start, now.Truncate(time.Second), now.Add(time.Nanosecond)} {
		rows = append(rows, quotaWasteObservation{ObservedAt: at.Format(time.RFC3339Nano), AccountID: "demo"})
	}
	if err := store.recordQuotaWasteObservations(rows, nil); err != nil {
		t.Fatal(err)
	}
	var got []string
	err = store.scanQuotaWaste(context.Background(), now, 1, func(r quotaWasteObservation) { got = append(got, r.ObservedAt) })
	if err != nil || len(got) != 2 || got[0] != rows[1].ObservedAt || got[1] != rows[2].ObservedAt {
		t.Fatalf("%v, %v", got, err)
	}
}

func TestQuotaWasteResetNeedsReadingsOnBothSides(t *testing.T) {
	used := 1.0
	reset, next := "2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z"
	a := quotaWasteObservation{AccountID: "a", SeatID: "one", WindowKind: "scheduled", Used: &used, Fresh: true, ResetAt: &reset, SourceObservedAt: "2025-12-31T23:58:00Z"}
	b := a
	b.ResetAt = &next
	for _, when := range []string{"2025-12-31T23:59:00Z", "2026-01-01T00:30:00Z"} {
		b.SourceObservedAt = when
		if w := sampleHistory([]quotaWasteObservation{a, b}).displayRows()[0].Windows[0]; w.ClosedWindowCount != 0 {
			t.Fatalf("unconfirmed reset at %s: %+v", when, w)
		}
	}
	b.SourceObservedAt = "2026-01-01T00:02:00Z"
	w := sampleHistory([]quotaWasteObservation{a, b}).displayRows()[0].Windows[0]
	if len(w.RecentResets) != 1 || w.RecentResets[0].Unused != 0 || w.ClosedMeanUnusedPercent == nil || *w.ClosedMeanUnusedPercent != 0 {
		t.Fatalf("zero lost: %+v", w)
	}
}

func TestQuotaWasteHistoricalSeatDoesNotProvideReserve(t *testing.T) {
	used := .2
	a := quotaWasteObservation{ObservedAt: "2026-01-01T00:00:00Z", AccountID: "old", SeatID: "one", Provider: "codex", Plan: "pro", Used: &used, Fresh: true, WindowKind: "scheduled"}
	b := a
	b.AccountID, b.SeatID, b.ObservedAt = "current", "two", "2026-01-02T00:00:00Z"
	h := sampleHistory([]quotaWasteObservation{a, b})
	accounts := h.displayRows()
	if len(accounts) != 2 || len(h.candidates(accounts)) != 0 || accounts[1].Windows[0].Status != "stale" {
		t.Fatalf("retired seat counted: %+v", accounts)
	}
}

func TestQuotaWasteShowsMeasuredPeakWithoutApprovingSparseHistory(t *testing.T) {
	zero, full := 0.0, 1.0
	at := "2026-01-01T00:00:00Z"
	good := quotaWasteObservation{ObservedAt: at, SourceObservedAt: at, AccountID: "a", SeatID: "one", Provider: "codex", Plan: "pro", WindowKey: "secondary", WindowKind: "scheduled", Fresh: true, Used: &zero, Health: "healthy"}
	stale := good
	stale.ObservedAt = "2026-01-01T00:05:00Z"
	stale.Fresh = false
	stale.Used = &full
	opaque := stale
	opaque.AccountID, opaque.SeatID = "b", "two"
	opaque.WindowKind, opaque.WindowKey, opaque.Used = "opaque", "opaque", nil
	h := sampleHistory([]quotaWasteObservation{good, stale, opaque})
	seats := h.candidates(h.displayRows())
	if len(seats) != 2 {
		t.Fatal(seats)
	}
	for _, s := range seats {
		if s.ProjectedPeakLoad != nil || s.Eligibility == "modelled_safe" {
			t.Fatal(s)
		}
		if s.RemovesAccounts[0] == "a" && (s.ObservedPeak == nil || *s.ObservedPeak != 0 || s.UsableSamples != 1 || s.ObservationCount != 2) {
			t.Fatal(s)
		}
		if s.RemovesAccounts[0] == "b" && s.ObservedPeak != nil {
			t.Fatal(s)
		}
	}
}
