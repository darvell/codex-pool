package main

import (
	"database/sql"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func TestCodexRouteVelocity(t *testing.T) {
	s, err := newAnalyticsStore(filepath.Join(t.TempDir(), "routes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC().Truncate(time.Second)
	a := &Account{ID: "a", Type: AccountTypeCodex, PlanType: "pro", Usage: UsageSnapshot{SecondaryUsed: .2, secondarySet: true, RetrievedAt: now, SecondaryResetAt: now.Add(time.Hour)}}
	b := &Account{ID: "b", Type: AccountTypeCodex, PlanType: "promax"}
	p := newPoolState([]*Account{a, b}, false)
	h := proxyHandler{pool: p, analyticsStore: s}
	flush := func() {
		t.Helper()
		if err := h.recordQuotaWasteSnapshot(a.Usage.RetrievedAt); err != nil {
			t.Fatal(err)
		}
	}
	flush()
	p.candidate("", map[string]bool{"b": true}, AccountTypeCodex, "pro", "")
	p.pin("chat", "a")
	p.candidate("chat", nil, AccountTypeCodex, "pro", "")
	p.candidate("chat", map[string]bool{"a": true}, AccountTypeCodex, "pro", "")
	if h.recordQuotaWasteSnapshot(now) == nil {
		t.Fatal("duplicate interval unexpectedly committed")
	}
	a.Usage.RetrievedAt = now.Add(5 * time.Minute)
	a.Usage.SecondaryUsed = .21
	flush()
	var n, hits, f int
	var rate sql.NullFloat64
	if err := s.db.QueryRow(`SELECT sum(new_picks),sum(affinity_hits),sum(fallbacks),max(weekly_points_per_hour) FROM codex_route_velocity`).Scan(&n, &hits, &f, &rate); err != nil || n != 1 || hits != 1 || f != 1 || !rate.Valid || math.Abs(rate.Float64-12) > .001 {
		t.Fatalf("counts %d %d %d rate %v err %v", n, hits, f, rate, err)
	}
	a.Usage.RetrievedAt = now.Add(10 * time.Minute)
	a.Usage.SecondaryResetAt = now.Add(168 * time.Hour)
	a.Usage.SecondaryUsed = .3
	flush()
	if err := s.db.QueryRow(`SELECT weekly_points_per_hour FROM codex_route_velocity WHERE account_id=? ORDER BY observed_at DESC LIMIT 1`, hashAccountID("a")).Scan(&rate); err != nil || rate.Valid {
		t.Fatalf("reset %v %v", rate, err)
	}
}
