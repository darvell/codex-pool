package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"
)

// Measure authorization across cached principals to expose per-request database
// work through its latency and allocations.
func BenchmarkAuthorizePrincipal(b *testing.B) {
	b.Setenv("POOL_AUTH_ENCRYPTION_KEY", "bench-passport-encryption-key")
	store, err := newUsageStore(filepath.Join(b.TempDir(), "proxy.db"), 30)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })
	passport, err := newPassportStore(store.db, nil, passportOptions{})
	if err != nil {
		b.Fatal(err)
	}

	const principals = 200
	identities := make([]string, 0, principals)
	for i := 0; i < principals; i++ {
		pr, _, client, _, err := passport.createGuest("operator", fmt.Sprintf("bench principal %d", i), "", nil)
		if err != nil {
			b.Fatal(err)
		}
		identities = append(identities, pr.ID+"-c-"+client.ID)
	}

	issuedAt := time.Now().Add(-time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		identity := identities[i%len(identities)]
		if _, _, ok := passport.authorizeIssuedCredential(identity, issuedAt); !ok {
			b.Fatalf("authorization denied for %s", identity)
		}
	}
}

// Set ANALYTICS_BENCH_ROWS to measure query latency with a staging-sized ledger.
// The allocator can exceed a development machine's memory budget.
func BenchmarkSQLiteUsageQueries(b *testing.B) {
	if os.Getenv("ANALYTICS_BENCH_ROWS") == "" {
		b.Skip("skipped locally; set ANALYTICS_BENCH_ROWS to run on staging hardware")
	}
	b.Setenv("POOL_AUTH_ENCRYPTION_KEY", "bench-passport-encryption-key")
	store, err := newUsageStore(filepath.Join(b.TempDir(), "proxy.db"), 30)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })
	analytics, err := newTestLedger(filepath.Join(b.TempDir(), "usage.sqlite"), store.db)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = analytics.Close() })

	seedAnalyticsFacts(b, analytics, analyticsBenchRows(b))

	ctx := context.Background()
	selfSince := time.Now().Add(-30 * 24 * time.Hour)
	operatorSince := time.Now().Add(-365 * 24 * time.Hour)

	b.Run("self-30d", func(b *testing.B) {
		b.ReportAllocs()
		samples := make([]time.Duration, 0, b.N)
		defer func() {
			b.StopTimer()
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			if len(samples) > 0 {
				b.ReportMetric(float64(samples[(len(samples)*95-1)/100].Microseconds())/1000, "ms-p95")
			}
		}()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			points, err := analytics.UserHourly(ctx, "principal-0", selfSince)
			if err != nil {
				b.Fatal(err)
			}
			samples = append(samples, time.Since(start))
			if len(points) == 0 {
				b.Fatal("self query returned no points")
			}
		}
	})

	b.Run("operator-1y", func(b *testing.B) {
		b.ReportAllocs()
		samples := make([]time.Duration, 0, b.N)
		defer func() {
			b.StopTimer()
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			if len(samples) > 0 {
				b.ReportMetric(float64(samples[(len(samples)*95-1)/100].Microseconds())/1000, "ms-p95")
			}
		}()
		for i := 0; i < b.N; i++ {
			start := time.Now()
			ranking, err := analytics.PrincipalRanking(ctx, operatorSince)
			if err != nil {
				b.Fatal(err)
			}
			samples = append(samples, time.Since(start))
			if len(ranking) == 0 {
				b.Fatal("operator ranking returned no rows")
			}
		}
	})
}

func analyticsBenchRows(b *testing.B) int {
	raw := os.Getenv("ANALYTICS_BENCH_ROWS")
	if raw == "" {
		return 50_000
	}
	rows, err := strconv.Atoi(raw)
	if err != nil || rows <= 0 {
		b.Fatalf("ANALYTICS_BENCH_ROWS=%q is not a positive integer", raw)
	}
	return rows
}

// seedAnalyticsFacts writes representative facts straight into SQLite using the
// same column order the outbox drain uses. Routing millions of rows through the
// Bolt outbox would measure the outbox rather than the query shapes under test.
// Inserts run in batches to stay within the SQLite memory budget.
func seedAnalyticsFacts(b *testing.B, a *AnalyticsLedger, rows int) {
	b.Helper()
	now := time.Now().UTC().UnixNano()
	start := time.Now()
	for i := 0; i < rows; i += 10000 {
		n := min(10000, rows-i)
		_, err := a.db.Exec(`WITH RECURSIVE seq(i) AS (VALUES(?1) UNION ALL SELECT i+1 FROM seq WHERE i+1<?2)
 INSERT INTO usage_events SELECT 'event-'||i,'request-'||i,1,'upstream-'||i,1,?3-i*?4,
 'principal-'||(i%50),'client-'||(i%3),'origin-'||(i%97),'account-'||(i%9),
 CASE i%5 WHEN 0 THEN 'codex' WHEN 1 THEN 'claude' WHEN 2 THEN 'gemini' WHEN 3 THEN 'kimi' ELSE 'minimax' END,
 'pro','model-'||(i%5),'model-'||(i%5),'model-id-v1',1200+i%800,i%5000,i%300,400+i%600,i%200,1600+i%1400,0.0042,'v1','complete','bench','request','default','default' FROM seq`, i, i+n, now, int64(365*24*time.Hour)/int64(rows))
		if err != nil {
			b.Fatal(err)
		}
	}
	log.Printf("seeded %d rows in %s", rows, time.Since(start))
}
