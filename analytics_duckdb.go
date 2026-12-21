package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/duckdb/duckdb-go/v2"
	"github.com/google/uuid"
	"go.etcd.io/bbolt"
)

const (
	bucketAnalyticsOutbox   = "analytics_outbox"
	bucketAnalyticsState    = "analytics_state"
	analyticsAckKey         = "acknowledged_sequence"
	analyticsHourlyStartKey = "hourly_reconciliation_v1_started_at"
)

var errHourlyReconciliationNotReady = errors.New("hourly reconciliation aggregate is not ready")

type AnalyticsFact struct {
	EventID              string    `json:"event_id"`
	ProxyRequestID       string    `json:"proxy_request_id"`
	UsageSequence        int       `json:"usage_sequence"`
	AttemptNumber        int       `json:"attempt_number"`
	ObservedAt           time.Time `json:"observed_at"`
	PrincipalID          string    `json:"principal_id"`
	ClientCredentialID   string    `json:"client_credential_id"`
	OriginID             string    `json:"origin_id,omitempty"`
	UpstreamRequestID    string    `json:"upstream_request_id,omitempty"`
	AccountID            string    `json:"account_id"`
	AccountType          string    `json:"account_type"`
	PlanType             string    `json:"plan_type,omitempty"`
	ModelReported        string    `json:"model_reported,omitempty"`
	ModelNormalized      string    `json:"model_normalized,omitempty"`
	NormalizationVersion string    `json:"normalization_version"`
	InputTokens          int64     `json:"input_tokens"`
	CacheReadTokens      int64     `json:"cache_read_tokens"`
	CacheCreationTokens  int64     `json:"cache_creation_tokens"`
	OutputTokens         int64     `json:"output_tokens"`
	ReasoningTokens      int64     `json:"reasoning_tokens"`
	BillableTokens       int64     `json:"billable_tokens"`
	APIEquivalentCostUSD float64   `json:"api_equivalent_cost_usd"`
	PricingVersion       string    `json:"pricing_version"`
	UsageCompleteness    string    `json:"usage_completeness"`
	Source               string    `json:"source"`
	SourceGrain          string    `json:"source_grain"`
}

const insertUsageFactSQL = `INSERT OR IGNORE INTO usage_events (event_id, proxy_request_id, usage_sequence, upstream_request_id, attempt_number, observed_at, principal_id, client_credential_id, origin_id, account_id, account_type, plan_type, model_reported, model_normalized, normalization_version, input_tokens, cache_read_tokens, cache_creation_tokens, output_tokens, reasoning_tokens, billable_tokens, api_equivalent_cost_usd, pricing_version, usage_completeness, source, source_grain) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`

func insertUsageFact(stmt *sql.Stmt, f AnalyticsFact) error {
	_, err := stmt.Exec(f.EventID, f.ProxyRequestID, f.UsageSequence, f.UpstreamRequestID, f.AttemptNumber, f.ObservedAt,
		f.PrincipalID, f.ClientCredentialID, f.OriginID, f.AccountID, f.AccountType, f.PlanType, f.ModelReported,
		f.ModelNormalized, f.NormalizationVersion, f.InputTokens, f.CacheReadTokens, f.CacheCreationTokens,
		f.OutputTokens, f.ReasoningTokens, f.BillableTokens, f.APIEquivalentCostUSD, f.PricingVersion,
		f.UsageCompleteness, f.Source, f.SourceGrain)
	return err
}

func analyticsFactFromUsage(ru RequestUsage, cost float64) AnalyticsFact {
	ru = resolveUsageIdentity(ru)
	proxyID := ru.ProxyRequestID
	if proxyID == "" {
		proxyID = ru.RequestID
	}
	if proxyID == "" {
		proxyID = uuid.NewString()
	}
	completeness := ru.UsageCompleteness
	if completeness == "" {
		completeness = "complete"
	}
	return AnalyticsFact{
		EventID: analyticsEventID(), ProxyRequestID: proxyID, UsageSequence: ru.UsageSequence,
		AttemptNumber: ru.AttemptNumber, ObservedAt: ru.Timestamp.UTC(), PrincipalID: ru.UserID,
		ClientCredentialID: ru.ClientCredentialID, OriginID: ru.OriginID, UpstreamRequestID: ru.RequestID,
		AccountID: ru.AccountID, AccountType: string(ru.AccountType), PlanType: ru.PlanType,
		ModelReported: ru.Model, ModelNormalized: ru.Model, NormalizationVersion: "model-id-v1",
		InputTokens: ru.InputTokens, CacheReadTokens: ru.CachedInputTokens,
		CacheCreationTokens: ru.CacheCreationTokens, OutputTokens: ru.OutputTokens,
		ReasoningTokens: ru.ReasoningTokens, BillableTokens: ru.BillableTokens,
		APIEquivalentCostUSD: cost, PricingVersion: analyticsPricingVersion, UsageCompleteness: completeness,
		Source: "live", SourceGrain: "request",
	}
}

func putAnalyticsOutbox(tx *bbolt.Tx, fact AnalyticsFact) error {
	b := tx.Bucket([]byte(bucketAnalyticsOutbox))
	if b == nil {
		return errors.New("analytics outbox bucket missing")
	}
	seq, err := b.NextSequence()
	if err != nil {
		return err
	}
	data, err := json.Marshal(fact)
	if err != nil {
		return err
	}
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], seq)
	return b.Put(key[:], data)
}

// Ordered keys keep new writes on the hot edge of DuckDB's primary-key index.
// The ID is generated once before enqueue and survives all outbox replays.
func analyticsEventID() string { return uuid.Must(uuid.NewV7()).String() }

type DuckAnalytics struct {
	readers           sync.RWMutex
	path, limit       string
	lowMemory, reopen bool

	db             *sql.DB
	bolt           *bbolt.DB
	stop           chan struct{}
	done           chan struct{}
	wake           chan struct{}
	lag            atomic.Int64
	fault          atomic.Value
	reconciliation atomic.Value
	closeOnce      sync.Once
	ledgerMu       sync.Mutex
}

func openLedger(path, limit string, lowMemory bool) (*sql.DB, error) {
	db, err := sql.Open("duckdb", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if limit != "" {
		if _, err := db.Exec("SET memory_limit='" + limit + "'"); err != nil {
			db.Close()
			return nil, fmt.Errorf("set duckdb memory limit: %w", err)
		}
	}
	if lowMemory {
		db.SetMaxOpenConns(1)
		if _, err := db.Exec("SET threads=1; SET preserve_insertion_order=false"); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// DuckDB cannot evict all resident ART pages. Reopening the file releases
// them without changing the ledger, its unique constraints or the Bolt ack.
// The caller owns ledgerMu, so only external readers can still be active.
func (a *DuckAnalytics) reopenLedger() error {
	a.readers.Lock()
	defer a.readers.Unlock()
	a.reopen = true
	if err := a.db.Close(); err != nil {
		return err
	}
	db, err := openLedger(a.path, a.limit, a.lowMemory)
	if err != nil {
		return err
	}
	a.db = db
	a.reopen = false
	return nil
}

func newDuckAnalytics(path string, bolt *bbolt.DB) (*DuckAnalytics, error) {
	if bolt == nil {
		return nil, errors.New("bolt store required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	limit, lowMemory := os.Getenv("DUCKDB_MEMORY_LIMIT"), os.Getenv("DUCKDB_LOW_MEMORY") != ""
	db, err := openLedger(path, limit, lowMemory)
	if err != nil {
		return nil, err
	}
	schema := `
CREATE TABLE IF NOT EXISTS usage_events (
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
`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create duckdb schema: %w", err)
	}
	a := &DuckAnalytics{db: db, path: path, lowMemory: lowMemory, limit: limit, bolt: bolt, stop: make(chan struct{}), done: make(chan struct{}), wake: make(chan struct{}, 1)}
	if err := a.importLegacyBolt(); err != nil {
		db.Close()
		return nil, fmt.Errorf("import legacy analytics: %w", err)
	}
	go a.run()
	return a, nil
}

func (a *DuckAnalytics) importLegacyBolt() error {
	const markerKey = "legacy_bolt_import_v1"
	if os.Getenv("DUCKDB_LOW_MEMORY") != "" {
		// On memory-constrained hosts DuckDB's default allocation plus the
		// legacy import exceeds the cgroup limit. The SQLite analytics.db
		// already holds the historical data; skip the import and let the
		// outbox accumulate new facts going forward.
		return a.bolt.Update(func(tx *bbolt.Tx) error {
			return tx.Bucket([]byte(bucketAnalyticsState)).Put([]byte(markerKey), []byte("skipped_low_memory"))
		})
	}
	alreadyImported := false
	if err := a.bolt.View(func(tx *bbolt.Tx) error {
		alreadyImported = tx.Bucket([]byte(bucketAnalyticsState)).Get([]byte(markerKey)) != nil
		return nil
	}); err != nil || alreadyImported {
		return err
	}

	duckTx, err := a.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := duckTx.Prepare(insertUsageFactSQL)
	if err != nil {
		_ = duckTx.Rollback()
		return err
	}
	defer stmt.Close()

	earliestRaw := map[string]time.Time{}
	rawCount, hourlyCount := 0, 0
	err = a.bolt.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket([]byte(bucketUsageRequests))
		if raw != nil {
			if err := raw.ForEach(func(key, value []byte) error {
				var usage RequestUsage
				if decodeRequestUsage(value, &usage) != nil || usage.UserID == "" {
					return nil
				}
				usage = resolveUsageIdentity(usage)
				principalID, clientID := usage.UserID, usage.ClientCredentialID
				if first, ok := earliestRaw[principalID]; !ok || usage.Timestamp.Before(first) {
					earliestRaw[principalID] = usage.Timestamp
				}
				proxyID := usage.ProxyRequestID
				if proxyID == "" {
					proxyID = usage.RequestID
				}
				if proxyID == "" {
					proxyID = "bolt:" + string(key)
				}
				completeness := usage.UsageCompleteness
				if completeness == "" {
					completeness = "complete"
				}
				fact := AnalyticsFact{EventID: uuid.NewSHA1(uuid.NameSpaceOID, append([]byte("bolt|"), key...)).String(), ProxyRequestID: proxyID, UsageSequence: usage.UsageSequence, AttemptNumber: usage.AttemptNumber, ObservedAt: usage.Timestamp.UTC(), PrincipalID: principalID, ClientCredentialID: clientID, OriginID: usage.OriginID, UpstreamRequestID: usage.RequestID, AccountID: usage.AccountID, AccountType: string(usage.AccountType), PlanType: usage.PlanType, ModelReported: usage.Model, ModelNormalized: usage.Model, NormalizationVersion: "legacy-v1", InputTokens: usage.InputTokens, CacheReadTokens: usage.CachedInputTokens, CacheCreationTokens: usage.CacheCreationTokens, OutputTokens: usage.OutputTokens, ReasoningTokens: usage.ReasoningTokens, BillableTokens: usage.BillableTokens, PricingVersion: "legacy-unavailable", UsageCompleteness: completeness, Source: "bolt_import", SourceGrain: "request"}
				if err := insertUsageFact(stmt, fact); err != nil {
					return err
				}
				rawCount++
				return nil
			}); err != nil {
				return err
			}
		}
		hourly := tx.Bucket([]byte(bucketUserHourlyUsage))
		if hourly == nil {
			return nil
		}
		return hourly.ForEach(func(key, value []byte) error {
			parts := strings.Split(string(key), "|")
			if len(parts) != 3 {
				return nil
			}
			hour, err := time.Parse("2006-01-02T15", parts[1])
			if err != nil {
				return nil
			}
			if first, ok := earliestRaw[parts[0]]; ok && !hour.Before(first.UTC().Truncate(time.Hour)) {
				return nil
			}
			var aggregate UserHourlyUsage
			if json.Unmarshal(value, &aggregate) != nil {
				return nil
			}
			fact := AnalyticsFact{EventID: uuid.NewSHA1(uuid.NameSpaceOID, append([]byte("bolt-hour|"), key...)).String(), ProxyRequestID: "legacy-hour:" + string(key), ObservedAt: hour.UTC(), PrincipalID: parts[0], ClientCredentialID: "legacy-" + parts[0], AccountID: "legacy-aggregate", AccountType: parts[2], NormalizationVersion: "legacy-v1", InputTokens: aggregate.InputTokens, CacheReadTokens: aggregate.CachedTokens, OutputTokens: aggregate.OutputTokens, ReasoningTokens: aggregate.ReasoningTokens, BillableTokens: aggregate.BillableTokens, PricingVersion: "legacy-unavailable", UsageCompleteness: "estimated", Source: "bolt_import", SourceGrain: "hour"}
			if err := insertUsageFact(stmt, fact); err != nil {
				return err
			}
			hourlyCount++
			return nil
		})
	})
	if err != nil {
		_ = duckTx.Rollback()
		return err
	}
	if err := duckTx.Commit(); err != nil {
		return err
	}
	report, _ := json.Marshal(map[string]any{"completed_at": time.Now().UTC(), "request_facts": rawCount, "hour_facts": hourlyCount, "sqlite_policy": "SQLite overlaps retained Bolt request facts and is not imported independently; historical cost remains unavailable where Bolt did not store it."})
	return a.bolt.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketAnalyticsState)).Put([]byte(markerKey), report)
	})
}

func (a *DuckAnalytics) Notify() {
	if a == nil {
		return
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *DuckAnalytics) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() { close(a.stop); <-a.done })
	a.readers.Lock()
	defer a.readers.Unlock()
	return a.db.Close()
}

func (a *DuckAnalytics) run() {
	defer close(a.done)
	const interval = 250 * time.Millisecond
	delay := interval
	t := time.NewTicker(interval)
	reconcileTicker := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	defer reconcileTicker.Stop()
	var lastReconciledEnd time.Time
	for {
		select {
		case <-a.stop:
			_ = a.drain(512)
			return
		case <-t.C:
			select {
			case <-a.wake:
			default:
			}
			if err := a.drain(512); err != nil {
				delay *= 2
				if delay > 30*time.Second {
					delay = 30 * time.Second
				}
			} else {
				delay = interval
			}
			t.Reset(delay)
		case <-reconcileTicker.C:
			now := time.Now().UTC().Truncate(time.Hour)
			if now.Equal(lastReconciledEnd) {
				continue
			}
			result, err := a.Reconcile(now.Add(-time.Hour), now)
			if (err == nil && result.Clean) || errors.Is(err, errHourlyReconciliationNotReady) {
				lastReconciledEnd = now
			}
		}
	}
}

type outboxRow struct {
	seq     uint64
	fact    AnalyticsFact
	failure *PoolFailureAttempt
}

func (a *DuckAnalytics) drain(limit int) (err error) {
	a.ledgerMu.Lock()
	defer a.ledgerMu.Unlock()

	defer func() {
		if err != nil {
			a.setFault(err)
			if a.lowMemory && (strings.Contains(err.Error(), "Out of Memory") || strings.Contains(err.Error(), "failed to pin block")) {
				a.reopen = true
			}
		} else {
			a.fault.Store("")
		}
	}()
	if a.reopen {
		if err := a.reopenLedger(); err != nil {
			return err
		}
	}
	// Each INSERT OR IGNORE retains transaction-local state until commit.
	// Reserve room for both that state and random legacy UUID index probes.
	if a.lowMemory {
		limit = min(limit, 64)
	}
	rows := make([]outboxRow, 0, limit)
	err = a.bolt.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketAnalyticsOutbox))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(rows) < limit; k, v = c.Next() {
			var envelope struct {
				Type string             `json:"type"`
				Data PoolFailureAttempt `json:"data"`
			}
			if err := json.Unmarshal(v, &envelope); err != nil {
				return err
			}
			if envelope.Type == "pool_failure_attempt" {
				rows = append(rows, outboxRow{seq: binary.BigEndian.Uint64(k), failure: &envelope.Data})
				continue
			}
			var f AnalyticsFact
			if err := json.Unmarshal(v, &f); err != nil {
				return err
			}
			rows = append(rows, outboxRow{seq: binary.BigEndian.Uint64(k), fact: f})
		}
		return nil
	})
	if err != nil || len(rows) == 0 {
		return err
	}
	if a.lowMemory {
		var resident int64
		if err := a.db.QueryRow(`SELECT coalesce(sum(memory_usage_bytes),0) FROM duckdb_memory() WHERE tag='ART_INDEX'`).Scan(&resident); err != nil {
			return err
		}
		if resident >= 96<<20 {
			if err := a.reopenLedger(); err != nil {
				return err
			}
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	usageStmt, err := tx.Prepare(insertUsageFactSQL)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	failureStmt, err := tx.Prepare(`INSERT OR IGNORE INTO pool_failure_attempts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		_ = usageStmt.Close()
		_ = tx.Rollback()
		return err
	}
	for _, r := range rows {
		if r.failure != nil {
			f := r.failure
			_, err = failureStmt.Exec(f.EventID, f.RequestID, f.AccountID, f.Provider, f.Model, f.Attempt, f.ObservedAt, f.ErrorClass, f.ErrorDomain, f.ErrorCode, f.HTTPStatus, f.Outcome)
		} else {
			err = insertUsageFact(usageStmt, r.fact)
		}
		if err != nil {
			break
		}
	}
	_ = usageStmt.Close()
	_ = failureStmt.Close()
	if err == nil {
		err = tx.Commit()
	} else {
		_ = tx.Rollback()
	}
	if err != nil {
		return err
	}
	last := rows[len(rows)-1].seq
	err = a.bolt.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketAnalyticsOutbox))
		state := tx.Bucket([]byte(bucketAnalyticsState))
		c := b.Cursor()
		for k, _ := c.First(); k != nil && binary.BigEndian.Uint64(k) <= last; k, _ = c.First() {
			if err := c.Delete(); err != nil {
				return err
			}
		}
		var v [8]byte
		binary.BigEndian.PutUint64(v[:], last)
		return state.Put([]byte(analyticsAckKey), v[:])
	})
	if err != nil {
		return err
	}
	return nil
}

func (a *DuckAnalytics) setFault(err error) {
	if err != nil {
		a.fault.Store(err.Error())
		log.Printf("analytics duckdb: %v", err)
	}
}

type analyticsTotals struct {
	Events        int64 `json:"events"`
	Input         int64 `json:"input_tokens"`
	CacheRead     int64 `json:"cache_read_tokens"`
	CacheCreation int64 `json:"cache_creation_tokens"`
	Output        int64 `json:"output_tokens"`
	Reasoning     int64 `json:"reasoning_tokens"`
	Billable      int64 `json:"billable_tokens"`
}

type AnalyticsReconciliation struct {
	StartedAt time.Time       `json:"started_at"`
	EndedAt   time.Time       `json:"ended_at"`
	CheckedAt time.Time       `json:"checked_at"`
	Bolt      analyticsTotals `json:"bolt"`
	Ledger    analyticsTotals `json:"ledger_and_outbox"`
	Clean     bool            `json:"clean"`
	Detail    string          `json:"detail,omitempty"`
}

type AnalyticsHealth struct {
	State              string                   `json:"state"`
	OutboxDepth        int                      `json:"outbox_depth"`
	OldestOutboxAt     *time.Time               `json:"oldest_outbox_at,omitempty"`
	Fault              string                   `json:"fault,omitempty"`
	LastReconciliation *AnalyticsReconciliation `json:"last_reconciliation,omitempty"`
}

func addFactTotals(total *analyticsTotals, fact AnalyticsFact) {
	total.Events++
	total.Input += fact.InputTokens
	total.CacheRead += fact.CacheReadTokens
	total.CacheCreation += fact.CacheCreationTokens
	total.Output += fact.OutputTokens
	total.Reasoning += fact.ReasoningTokens
	total.Billable += fact.BillableTokens
}

func totalsEqual(a, b analyticsTotals) bool {
	return a == b
}

func hourlyReconciliationRange(start, end time.Time) bool {
	start = start.UTC()
	end = end.UTC()
	return start.Equal(start.Truncate(time.Hour)) && end.Equal(start.Add(time.Hour))
}

func hourlyBoltTotals(tx *bbolt.Tx, start time.Time) (analyticsTotals, error) {
	state := tx.Bucket([]byte(bucketAnalyticsState))
	if state == nil {
		return analyticsTotals{}, errHourlyReconciliationNotReady
	}
	startedRaw := state.Get([]byte(analyticsHourlyStartKey))
	startedAt, err := time.Parse(time.RFC3339Nano, string(startedRaw))
	if err != nil {
		return analyticsTotals{}, errHourlyReconciliationNotReady
	}
	firstCompleteHour := startedAt.UTC().Truncate(time.Hour).Add(time.Hour)
	if start.Before(firstCompleteHour) {
		return analyticsTotals{}, errHourlyReconciliationNotReady
	}

	var totals analyticsTotals
	prefix := []byte(start.UTC().Format("2006-01-02T15") + "|")
	bucket := tx.Bucket([]byte(bucketGlobalHourlyUsage))
	if bucket == nil {
		return analyticsTotals{}, errHourlyReconciliationNotReady
	}
	cursor := bucket.Cursor()
	for key, value := cursor.Seek(prefix); key != nil && bytes.HasPrefix(key, prefix); key, value = cursor.Next() {
		var usage UserHourlyUsage
		if err := json.Unmarshal(value, &usage); err != nil {
			return analyticsTotals{}, err
		}
		totals.Events += usage.RequestCount
		totals.Input += usage.InputTokens
		totals.CacheRead += usage.CachedTokens
		totals.CacheCreation += usage.CacheCreationTokens
		totals.Output += usage.OutputTokens
		totals.Reasoning += usage.ReasoningTokens
		totals.Billable += usage.BillableTokens
	}
	return totals, nil
}

func (a *DuckAnalytics) Reconcile(start, end time.Time) (*AnalyticsReconciliation, error) {
	// Keep ledger reads and the outbox snapshot on the same side of a drain.
	a.ledgerMu.Lock()
	defer a.ledgerMu.Unlock()

	result := &AnalyticsReconciliation{StartedAt: start.UTC(), EndedAt: end.UTC(), CheckedAt: time.Now().UTC()}
	err := a.db.QueryRow(`SELECT COUNT(*),
 COALESCE(SUM(input_tokens),0),COALESCE(SUM(cache_read_tokens),0),COALESCE(SUM(cache_creation_tokens),0),
 COALESCE(SUM(output_tokens),0),COALESCE(SUM(reasoning_tokens),0),COALESCE(SUM(billable_tokens),0)
 FROM usage_events WHERE observed_at>=? AND observed_at<?`, start.UTC(), end.UTC()).Scan(
		&result.Ledger.Events, &result.Ledger.Input, &result.Ledger.CacheRead, &result.Ledger.CacheCreation,
		&result.Ledger.Output, &result.Ledger.Reasoning, &result.Ledger.Billable,
	)
	if err != nil {
		return nil, err
	}
	pending := make([]AnalyticsFact, 0)
	err = a.bolt.View(func(tx *bbolt.Tx) error {
		if hourlyReconciliationRange(start, end) {
			totals, err := hourlyBoltTotals(tx, start.UTC())
			if err != nil {
				return err
			}
			result.Bolt = totals
		} else if bucket := tx.Bucket([]byte(bucketUsageRequests)); bucket != nil {
			if err := bucket.ForEach(func(_, value []byte) error {
				var usage RequestUsage
				if decodeRequestUsage(value, &usage) != nil || usage.UserID == "" || usage.Timestamp.Before(start) || !usage.Timestamp.Before(end) {
					return nil
				}
				result.Bolt.Events++
				result.Bolt.Input += usage.InputTokens
				result.Bolt.CacheRead += usage.CachedInputTokens
				result.Bolt.CacheCreation += usage.CacheCreationTokens
				result.Bolt.Output += usage.OutputTokens
				result.Bolt.Reasoning += usage.ReasoningTokens
				result.Bolt.Billable += usage.BillableTokens
				return nil
			}); err != nil {
				return err
			}
		}
		if bucket := tx.Bucket([]byte(bucketAnalyticsOutbox)); bucket != nil {
			return bucket.ForEach(func(_, value []byte) error {
				// Failure events share this outbox but are not usage facts and
				// must not participate in token-accounting reconciliation.
				var envelope struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(value, &envelope) == nil && envelope.Type == "pool_failure_attempt" {
					return nil
				}
				var fact AnalyticsFact
				if json.Unmarshal(value, &fact) == nil && !fact.ObservedAt.Before(start) && fact.ObservedAt.Before(end) {
					pending = append(pending, fact)
				}
				return nil
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, fact := range pending {
		var committed bool
		if err := a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM usage_events WHERE event_id=?)`, fact.EventID).Scan(&committed); err != nil {
			return nil, err
		}
		if !committed {
			addFactTotals(&result.Ledger, fact)
		}
	}
	result.Clean = totalsEqual(result.Bolt, result.Ledger)
	if !result.Clean {
		result.Detail = "closed-hour Bolt totals do not match DuckDB plus the durable outbox"
	}
	encoded, _ := json.Marshal(result)
	_ = a.bolt.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketAnalyticsState)).Put([]byte("last_reconciliation"), encoded)
	})
	a.reconciliation.Store(*result)
	return result, nil
}

func (a *DuckAnalytics) Health() AnalyticsHealth {
	health := AnalyticsHealth{State: "CURRENT"}
	_ = a.bolt.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketAnalyticsOutbox))
		if bucket == nil {
			return nil
		}
		health.OutboxDepth = bucket.Stats().KeyN
		_, value := bucket.Cursor().First()
		if value != nil {
			var fact AnalyticsFact
			if json.Unmarshal(value, &fact) == nil {
				observed := fact.ObservedAt.UTC()
				health.OldestOutboxAt = &observed
			}
		}
		return nil
	})
	if value := a.fault.Load(); value != nil {
		health.Fault, _ = value.(string)
	}
	if value := a.reconciliation.Load(); value != nil {
		if reconciliation, ok := value.(AnalyticsReconciliation); ok {
			health.LastReconciliation = &reconciliation
		}
	} else {
		_ = a.bolt.View(func(tx *bbolt.Tx) error {
			if raw := tx.Bucket([]byte(bucketAnalyticsState)).Get([]byte("last_reconciliation")); raw != nil {
				var reconciliation AnalyticsReconciliation
				if json.Unmarshal(raw, &reconciliation) == nil {
					health.LastReconciliation = &reconciliation
				}
			}
			return nil
		})
	}
	switch {
	case health.Fault != "" || (health.LastReconciliation != nil && !health.LastReconciliation.Clean):
		health.State = "FAULTED"
	case health.OutboxDepth > 0 && health.OldestOutboxAt != nil && time.Since(*health.OldestOutboxAt) > 30*time.Second:
		health.State = "LAGGING"
	}
	return health
}

type AnalyticsPoint struct {
	Hour                 string  `json:"hour"`
	AccountType          string  `json:"account_type"`
	ClientCredentialID   string  `json:"client_credential_id"`
	InputTokens          int64   `json:"input_tokens"`
	CachedTokens         int64   `json:"cached_tokens"`
	OutputTokens         int64   `json:"output_tokens"`
	ReasoningTokens      int64   `json:"reasoning_tokens"`
	BillableTokens       int64   `json:"billable_tokens"`
	RequestCount         int64   `json:"request_count"`
	APIEquivalentCostUSD float64 `json:"api_equivalent_cost_usd"`
}

type PrincipalUsageSummary struct {
	PrincipalID          string    `json:"principal_id"`
	BillableTokens       int64     `json:"billable_tokens"`
	RequestCount         int64     `json:"request_count"`
	APIEquivalentCostUSD float64   `json:"api_equivalent_cost_usd"`
	LastUsedAt           time.Time `json:"last_used_at,omitempty"`
}

func (a *DuckAnalytics) PrincipalRanking(ctx context.Context, since time.Time) ([]PrincipalUsageSummary, error) {
	a.readers.RLock()
	defer a.readers.RUnlock()
	rows, err := a.db.QueryContext(ctx, `SELECT principal_id, SUM(billable_tokens), COUNT(DISTINCT proxy_request_id),
 CAST(SUM(api_equivalent_cost_usd) AS DOUBLE), MAX(observed_at)
 FROM usage_events WHERE observed_at>=? GROUP BY principal_id ORDER BY SUM(billable_tokens) DESC`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PrincipalUsageSummary
	for rows.Next() {
		var item PrincipalUsageSummary
		if err := rows.Scan(&item.PrincipalID, &item.BillableTokens, &item.RequestCount, &item.APIEquivalentCostUSD, &item.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

type ModelUsageSummary struct {
	Model                string  `json:"model"`
	BillableTokens       int64   `json:"billable_tokens"`
	RequestCount         int64   `json:"request_count"`
	APIEquivalentCostUSD float64 `json:"api_equivalent_cost_usd"`
}

// Aggregate each dimension independently: a retry can touch more than one model.
func (a *DuckAnalytics) ProviderRanking(ctx context.Context, since, until time.Time, provider string) ([]PrincipalUsageSummary, []ModelUsageSummary, error) {
	a.readers.RLock()
	defer a.readers.RUnlock()
	rows, err := a.db.QueryContext(ctx, `SELECT GROUPING(principal_id), COALESCE(principal_id, ''), COALESCE(model_normalized, ''),
 SUM(billable_tokens), COUNT(DISTINCT proxy_request_id), CAST(SUM(api_equivalent_cost_usd) AS DOUBLE), MAX(observed_at)
 FROM usage_events WHERE observed_at >= ? AND observed_at < ? AND (? = '' OR account_type = ?)
 GROUP BY GROUPING SETS ((principal_id), (model_normalized)) ORDER BY SUM(billable_tokens) DESC`, since.UTC(), until.UTC(), provider, provider)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var people []PrincipalUsageSummary
	models := make([]ModelUsageSummary, 0)
	for rows.Next() {
		var item PrincipalUsageSummary
		var model string
		var byModel int
		if err := rows.Scan(&byModel, &item.PrincipalID, &model, &item.BillableTokens, &item.RequestCount, &item.APIEquivalentCostUSD, &item.LastUsedAt); err != nil {
			return nil, nil, err
		}
		if byModel == 1 {
			models = append(models, ModelUsageSummary{Model: model, BillableTokens: item.BillableTokens, RequestCount: item.RequestCount, APIEquivalentCostUSD: item.APIEquivalentCostUSD})
		} else {
			people = append(people, item)
		}
	}
	return people, models, rows.Err()
}

func (a *DuckAnalytics) UserHourly(ctx context.Context, principalID string, since time.Time) ([]AnalyticsPoint, error) {
	a.readers.RLock()
	defer a.readers.RUnlock()
	rows, err := a.db.QueryContext(ctx, `SELECT strftime(observed_at, '%Y-%m-%dT%H'), account_type, client_credential_id,
 SUM(input_tokens),SUM(cache_read_tokens),SUM(output_tokens),SUM(reasoning_tokens),SUM(billable_tokens),
 COUNT(DISTINCT proxy_request_id),CAST(SUM(api_equivalent_cost_usd) AS DOUBLE)
 FROM usage_events WHERE principal_id=? AND observed_at>=? GROUP BY 1,2,3 ORDER BY 1,2,3`, principalID, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AnalyticsPoint, 0)
	for rows.Next() {
		var p AnalyticsPoint
		if err := rows.Scan(&p.Hour, &p.AccountType, &p.ClientCredentialID, &p.InputTokens, &p.CachedTokens, &p.OutputTokens, &p.ReasoningTokens, &p.BillableTokens, &p.RequestCount, &p.APIEquivalentCostUSD); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
