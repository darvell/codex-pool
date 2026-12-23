package main

import (
	"context"
	"database/sql"
	"go.etcd.io/bbolt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeOldLedger(t *testing.T, path string, n int) {
	t.Helper()
	db, err := sql.Open("duckdb", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS usage_events (
 event_id VARCHAR PRIMARY KEY, proxy_request_id VARCHAR NOT NULL, usage_sequence INTEGER NOT NULL,
 upstream_request_id VARCHAR, attempt_number INTEGER NOT NULL, observed_at TIMESTAMPTZ NOT NULL,
 principal_id VARCHAR NOT NULL, client_credential_id VARCHAR NOT NULL, origin_id VARCHAR,
 account_id VARCHAR NOT NULL, account_type VARCHAR NOT NULL, plan_type VARCHAR,
 model_reported VARCHAR, model_normalized VARCHAR, normalization_version VARCHAR NOT NULL,
 input_tokens BIGINT NOT NULL, cache_read_tokens BIGINT NOT NULL, cache_creation_tokens BIGINT NOT NULL,
 output_tokens BIGINT NOT NULL, reasoning_tokens BIGINT NOT NULL, billable_tokens BIGINT NOT NULL,
 api_equivalent_cost_usd DECIMAL(18,9) NOT NULL, pricing_version VARCHAR NOT NULL,
 usage_completeness VARCHAR NOT NULL, source VARCHAR NOT NULL, source_grain VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS pool_failure_attempts (
 event_id VARCHAR PRIMARY KEY, request_id VARCHAR NOT NULL, account_id VARCHAR NOT NULL,
 provider VARCHAR NOT NULL, model VARCHAR, attempt INTEGER NOT NULL, observed_at TIMESTAMPTZ NOT NULL,
 error_class VARCHAR NOT NULL, error_domain VARCHAR NOT NULL, error_code VARCHAR NOT NULL,
 http_status INTEGER, outcome VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pool_failure_attempts_observed ON pool_failure_attempts(observed_at);
`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO usage_events SELECT 'id-'||i, 'req-'||floor(i/2), 1,NULL,1, TIMESTAMPTZ '2026-11-01 10:15:00+00'+i*INTERVAL 1 MICROSECOND,'user','cli',NULL,'a','codex','pro','model','model','v1',10,3,2,4,1,11,0.025,'v1','complete','live','request' FROM range(?) r(i)`, n); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO pool_failure_attempts VALUES ('e','r','a','codex','model',1,TIMESTAMPTZ '2026-11-01 10:15:00+00','limit','api','busy',429,'failed')`); err != nil {
		t.Fatal(err)
	}
}
func TestLedgerMigrationResumesAndDoesNotRebill(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "usage.duckdb")
	makeOldLedger(t, legacy, 5000)
	b := testUsageStore(t)
	s, err := newAnalyticsStore(filepath.Join(dir, "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.db.Exec(ledgerSchema + `CREATE TRIGGER interrupt BEFORE INSERT ON usage_events WHEN NEW.event_id='id-4100' BEGIN SELECT RAISE(ABORT,'interrupt');END`); err != nil {
		t.Fatal(err)
	}
	a, err := startLedger(s.db, b.db, legacy)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.done:
	case <-time.After(10 * time.Second):
		t.Fatal("missing migration failure")
	}
	a.Close()
	var n int
	if err = s.db.QueryRow(`SELECT count(*) FROM usage_events`).Scan(&n); err != nil || n != 4096 {
		t.Fatal(n, err, a.Health())
	}
	if _, err = s.db.Exec(`DROP TRIGGER interrupt`); err != nil {
		t.Fatal(err)
	}
	a, err = startLedger(s.db, b.db, legacy)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for until := time.Now().Add(10 * time.Second); a.migrating.Load(); {
		if time.Now().After(until) || a.Health().Fault != "" {
			t.Fatal(a.Health())
		}
		time.Sleep(time.Millisecond * 5)
	}
	since := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	hours, err := a.UserHourly(context.Background(), "user", since)
	if err != nil || len(hours) != 1 || hours[0].RequestCount != 2500 || hours[0].InputTokens != 50000 {
		t.Fatal(hours, err)
	}
	partial, err := a.UserHourly(context.Background(), "user", since.Add(75*time.Minute+2500*time.Microsecond))
	if err != nil || len(partial) != 1 || partial[0].RequestCount != 1250 {
		t.Fatal(partial, err)
	}
	_, total, err := a.FailureInsights(context.Background(), since, since.Add(2*time.Hour), 5)
	if err != nil || total != 1 {
		t.Fatal(total, err)
	}
	if err = s.db.QueryRow(`SELECT count(*) FROM request_costs`).Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
func TestLedgerCrashBetweenCommitAndAck(t *testing.T) {
	b := testUsageStore(t)
	s, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, err := startLedger(s.db, b.db, "")
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	f := analyticsFactFromUsage(RequestUsage{UserID: "p", Timestamp: time.Now().UTC().Add(-48 * time.Hour), AccountID: "seat", AccountType: AccountTypeCodex, Model: "m", BillableTokens: 10, RequestedTier: "default", ReportedTier: "default"}, .21)
	if err = b.db.Update(func(tx *bbolt.Tx) error { return putAnalyticsOutbox(tx, f) }); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(insertUsageFactSQL)
	if err != nil {
		t.Fatal(err)
	}
	if err = projectUsage(tx, stmt, f); err != nil {
		t.Fatal(err)
	}
	stmt.Close()
	if _, err = tx.Exec(`UPDATE analytics_metadata SET value='1' WHERE key='committed_sequence'`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	a, err = startLedger(s.db, b.db, "")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err = a.drain(10); err != nil {
		t.Fatal(err)
	}
	if err = s.rollupDue(time.Now().UTC().Format("2006-01-02")); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`SELECT COUNT(*) FROM usage_events WHERE requested_tier='default' AND reported_tier='default'`, `SELECT COUNT(*) FROM request_costs WHERE requested_tier='default' AND reported_tier='default'`, `SELECT sum(requests) FROM usage_hourly`, `SELECT sum(request_count) FROM daily_costs`} {
		var n int
		if err = s.db.QueryRow(q).Scan(&n); err != nil || n != 1 {
			t.Fatal(q, n, err)
		}
	}
}

func TestLedgerArchiveAndBackup(t *testing.T) {
	dir := t.TempDir()
	boltPath := filepath.Join(dir, "proxy.db")
	dbPath := filepath.Join(dir, "analytics.db")
	root := filepath.Join(dir, "parquet")
	b, err := newUsageStore(boltPath, 30)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newAnalyticsStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err := startLedger(s.db, b.db, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	day := now.Add(-48 * time.Hour)
	for i := 1; i <= 2; i++ {
		if err = b.recordWithCost(RequestUsage{Timestamp: day.Add(time.Duration(i)), UserID: "member", AccountID: "one", InputTokens: 81, AccountType: AccountTypeCodex}, .012); err != nil {
			t.Fatal(err)
		}
		if err = a.drain(10); err != nil {
			t.Fatal(err)
		}
		if ok, err := a.archiveNext(context.Background(), root, now); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if ok, err := a.archiveNext(context.Background(), root, now); err != nil || ok {
			t.Fatal(ok, err)
		}
		db, err := sql.Open("duckdb", "")
		if err != nil {
			t.Fatal(err)
		}
		var n, ns int64
		err = db.QueryRow(`SELECT SUM(input_tokens),MAX(observed_at) FROM read_parquet(?)`, filepath.Join(root, "usage_events", "date=*", "part.parquet")).Scan(&n, &ns)
		db.Close()
		if err != nil || n != int64(i*81) || ns != day.UnixNano()+int64(i) {
			t.Fatal(n, ns, err)
		}
	}
	a.Close()
	s.Close()
	b.Close()
	manifest, err := createPairedBackup(boltPath, dbPath, filepath.Join(dir, "backup"))
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(dir, "restored.db")
	if err = restorePairedBackup(manifest, filepath.Join(dir, "restored.bolt"), filepath.Join(dir, "old.duckdb"), restored); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", restored)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err = db.QueryRow(`SELECT count(*) FROM usage_events`).Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
}

func TestLedgerCrossDayRequestCounts(t *testing.T) {
	b := testUsageStore(t)
	a, err := newTestLedger(filepath.Join(t.TempDir(), "db"), b.db)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	base := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	for i, m := range []string{"m1", "m2", "m1", "m1"} {
		if err = b.recordWithCost(RequestUsage{UserID: "p", ProxyRequestID: "r", Timestamp: base.Add(time.Duration(i) * 24 * time.Hour), AccountType: AccountTypeCodex, AccountID: "a", Model: m, BillableTokens: 3}, .5); err != nil {
			t.Fatal(err)
		}
	}
	if err = a.drain(10); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lo, hi time.Duration
		tokens int64
	}{{0, 96 * time.Hour, 12}, {time.Minute, 72 * time.Hour, 6}, {23 * time.Hour, 25 * time.Hour, 3}} {
		p, m, err := a.ProviderRanking(context.Background(), base.Add(tc.lo), base.Add(tc.hi), "codex")
		if err != nil || len(p) != 1 || p[0].RequestCount != 1 || p[0].BillableTokens != tc.tokens || len(m) == 0 || m[0].RequestCount != 1 {
			t.Fatalf("%+v: %v %v %v", tc, p, m, err)
		}
	}
}

func TestLedgerRejectsMissingPair(t *testing.T) {
	b := testUsageStore(t)
	a, err := newTestLedger(filepath.Join(t.TempDir(), "first.db"), b.db)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if err = b.recordWithCost(RequestUsage{Timestamp: time.Now(), UserID: "p", AccountID: "a"}, 1); err != nil {
		t.Fatal(err)
	}
	if second, err := newTestLedger(filepath.Join(t.TempDir(), "second.db"), b.db); err == nil {
		second.Close()
		t.Fatal("consumed outbox against empty replacement")
	}
	if n := a.Health().OutboxDepth; n != 1 {
		t.Fatalf("pending=%d", n)
	}
}

func TestLedgerFirstBootWithPendingUsage(t *testing.T) {
	b := testUsageStore(t)
	if err := b.recordWithCost(RequestUsage{UserID: "p", Timestamp: time.Now(), AccountID: "a", BillableTokens: 1}, 1); err != nil {
		t.Fatal(err)
	}
	a, err := newTestLedger(filepath.Join(t.TempDir(), "pending.db"), b.db)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err = a.drain(10); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = a.db.QueryRow(`SELECT COUNT(*) FROM usage_events`).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestLedgerRejectsReplacedBoltAtZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "analytics.db")
	first := testUsageStore(t)
	a, err := newTestLedger(path, first.db)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	replacement := testUsageStore(t)
	if second, err := newTestLedger(path, replacement.db); err == nil {
		second.Close()
		t.Fatal("unrelated Bolt adopted existing SQLite ledger")
	}
}

func TestLedgerRejectsOutstandingWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.duckdb")
	makeOldLedger(t, path, 10)
	if err := os.WriteFile(path+".wal", []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	a := &AnalyticsLedger{legacy: path}
	if err := a.importDuckDB(); err == nil || !strings.Contains(err.Error(), "WAL") {
		t.Fatal(err)
	}
}

func TestLedgerLateCostAfterPrune(t *testing.T) {
	b := testUsageStore(t)
	s, err := newAnalyticsStore(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, err := startLedger(s.db, b.db, "")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	u := RequestUsage{Timestamp: time.Now().UTC().AddDate(0, 0, -40), UserID: "p", AccountID: "a", Model: "m", InputTokens: 20}
	if err = s.recordRequest(u, 1.25); err != nil {
		t.Fatal(err)
	}
	s.runDailyRollup()
	u.Timestamp = u.Timestamp.Add(time.Nanosecond)
	if err = b.recordWithCost(u, .75); err != nil {
		t.Fatal(err)
	}
	if err = a.drain(10); err != nil {
		t.Fatal(err)
	}
	s.runDailyRollup()
	var n, tokens int
	var cost float64
	if err = s.db.QueryRow(`SELECT request_count,input_tokens,cost_usd FROM daily_costs WHERE account_id='a'`).Scan(&n, &tokens, &cost); err != nil || n != 2 || tokens != 40 || cost != 2 {
		t.Fatal(n, tokens, cost, err)
	}
}
