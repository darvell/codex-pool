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
	ProjectCost          bool      `json:"project_cost,omitempty"`
	RequestedTier        string    `json:"requested_tier,omitempty"`
	ReportedTier         string    `json:"reported_tier,omitempty"`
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

const insertFailureSQL = `INSERT INTO pool_failure_attempts VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING`
const insertUsageFactSQL = `INSERT INTO usage_events (event_id, proxy_request_id, usage_sequence, upstream_request_id, attempt_number, observed_at, principal_id, client_credential_id, origin_id, account_id, account_type, plan_type, model_reported, model_normalized, normalization_version, input_tokens, cache_read_tokens, cache_creation_tokens, output_tokens, reasoning_tokens, billable_tokens, api_equivalent_cost_usd, pricing_version, usage_completeness, source, source_grain, requested_tier, reported_tier) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING`

func insertUsageFact(stmt *sql.Stmt, f AnalyticsFact) (sql.Result, error) {
	return stmt.Exec(f.EventID, f.ProxyRequestID, f.UsageSequence, f.UpstreamRequestID, f.AttemptNumber, f.ObservedAt.UnixNano(),
		f.PrincipalID, f.ClientCredentialID, f.OriginID, f.AccountID, f.AccountType, f.PlanType, f.ModelReported,
		f.ModelNormalized, f.NormalizationVersion, f.InputTokens, f.CacheReadTokens, f.CacheCreationTokens,
		f.OutputTokens, f.ReasoningTokens, f.BillableTokens, f.APIEquivalentCostUSD, f.PricingVersion,
		f.UsageCompleteness, f.Source, f.SourceGrain, f.RequestedTier, f.ReportedTier)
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
		ProjectCost: true, RequestedTier: ru.RequestedTier, ReportedTier: ru.ReportedTier, EventID: analyticsEventID(), ProxyRequestID: proxyID, UsageSequence: ru.UsageSequence,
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

// Ordered keys keep new writes on the hot edge of the primary-key index.
// The ID is generated once before enqueue and survives all outbox replays.
func analyticsEventID() string { return uuid.Must(uuid.NewV7()).String() }

type AnalyticsLedger struct {
	ownsDB       bool
	migrating    atomic.Bool
	archiveFault atomic.Bool
	legacy       string

	db   *sql.DB
	bolt *bbolt.DB
	stop chan struct{}
	done chan struct{}
	wake chan struct{}

	fault          atomic.Value
	reconciliation atomic.Value
	closeOnce      sync.Once
	ledgerMu       sync.Mutex
}

const ledgerSchema = `CREATE TABLE IF NOT EXISTS usage_events (
 event_id TEXT NOT NULL PRIMARY KEY, proxy_request_id VARCHAR NOT NULL, usage_sequence INTEGER NOT NULL,
 upstream_request_id VARCHAR, attempt_number INTEGER NOT NULL, observed_at INTEGER NOT NULL,
 principal_id VARCHAR NOT NULL, client_credential_id VARCHAR NOT NULL, origin_id VARCHAR,
 account_id VARCHAR NOT NULL, account_type VARCHAR NOT NULL, plan_type VARCHAR,
 model_reported VARCHAR, model_normalized VARCHAR, normalization_version VARCHAR NOT NULL,
 input_tokens BIGINT NOT NULL, cache_read_tokens BIGINT NOT NULL, cache_creation_tokens BIGINT NOT NULL,
 output_tokens BIGINT NOT NULL, reasoning_tokens BIGINT NOT NULL, billable_tokens BIGINT NOT NULL,
 api_equivalent_cost_usd REAL NOT NULL, pricing_version VARCHAR NOT NULL,
 usage_completeness VARCHAR NOT NULL, source VARCHAR NOT NULL, source_grain VARCHAR NOT NULL,
 requested_tier TEXT NOT NULL DEFAULT '', reported_tier TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pool_failure_attempts (
 event_id TEXT NOT NULL PRIMARY KEY, request_id VARCHAR NOT NULL, account_id VARCHAR NOT NULL,
 provider VARCHAR NOT NULL, model VARCHAR, attempt INTEGER NOT NULL, observed_at INTEGER NOT NULL,
 error_class VARCHAR NOT NULL, error_domain VARCHAR NOT NULL, error_code VARCHAR NOT NULL,
 http_status INTEGER, outcome VARCHAR NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pool_failure_attempts_observed ON pool_failure_attempts(observed_at);
CREATE INDEX IF NOT EXISTS usage_by_time ON usage_events(observed_at,event_id);
CREATE INDEX IF NOT EXISTS usage_by_person ON usage_events(principal_id,observed_at);
CREATE INDEX IF NOT EXISTS usage_by_request ON usage_events(proxy_request_id);
CREATE TABLE IF NOT EXISTS usage_rank_days(
 day_ns INTEGER NOT NULL, principal_id TEXT NOT NULL, account_type TEXT NOT NULL, model TEXT NOT NULL,
 tokens INTEGER NOT NULL, events INTEGER NOT NULL, cost REAL NOT NULL, last_ns INTEGER NOT NULL,
 PRIMARY KEY(day_ns,principal_id,account_type,model)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS repeated_requests(request_id TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS usage_hourly (
 hour_ns INTEGER NOT NULL, principal_id TEXT NOT NULL, account_type TEXT NOT NULL, client_credential_id TEXT NOT NULL,
 input_tokens INTEGER NOT NULL, cache_read_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
 reasoning_tokens INTEGER NOT NULL, billable_tokens INTEGER NOT NULL, requests INTEGER NOT NULL, cost REAL NOT NULL,
 PRIMARY KEY(principal_id,hour_ns,account_type,client_credential_id)
) WITHOUT ROWID;
-- A retry may produce more than one usage event for a single request.
CREATE TRIGGER IF NOT EXISTS usage_rollup AFTER INSERT ON usage_events WHEN NEW.principal_id <> '' BEGIN
 INSERT INTO repeated_requests SELECT NEW.proxy_request_id WHERE EXISTS(
 SELECT 1 FROM usage_events WHERE proxy_request_id=NEW.proxy_request_id AND rowid<>NEW.rowid)
 ON CONFLICT DO NOTHING;
 INSERT INTO usage_rank_days VALUES(NEW.observed_at-NEW.observed_at%86400000000000,NEW.principal_id,NEW.account_type,COALESCE(NEW.model_normalized,''),NEW.billable_tokens,1,NEW.api_equivalent_cost_usd,NEW.observed_at)
 ON CONFLICT DO UPDATE SET tokens=tokens+excluded.tokens,events=events+1,cost=cost+excluded.cost,last_ns=MAX(last_ns,excluded.last_ns);
 INSERT INTO usage_hourly VALUES(NEW.observed_at - NEW.observed_at % 3600000000000, NEW.principal_id, NEW.account_type, NEW.client_credential_id,
 NEW.input_tokens,NEW.cache_read_tokens,NEW.output_tokens,NEW.reasoning_tokens,NEW.billable_tokens,
 NOT EXISTS(SELECT 1 FROM usage_events WHERE proxy_request_id=NEW.proxy_request_id AND rowid<>NEW.rowid
 AND principal_id=NEW.principal_id AND account_type=NEW.account_type AND client_credential_id=NEW.client_credential_id
 AND observed_at / 3600000000000 = NEW.observed_at / 3600000000000), NEW.api_equivalent_cost_usd)
 ON CONFLICT DO UPDATE SET input_tokens=input_tokens+excluded.input_tokens,cache_read_tokens=cache_read_tokens+excluded.cache_read_tokens,
 output_tokens=output_tokens+excluded.output_tokens,reasoning_tokens=reasoning_tokens+excluded.reasoning_tokens,
 billable_tokens=billable_tokens+excluded.billable_tokens,requests=requests+excluded.requests,cost=cost+excluded.cost;
END;
`

var errMigrating = errors.New("historical ledger import in progress")

func startLedger(db *sql.DB, bolt *bbolt.DB, legacy string) (*AnalyticsLedger, error) {
	if bolt == nil {
		return nil, errors.New("bolt store required")
	}
	if _, err := db.Exec(ledgerSchema); err != nil {
		return nil, fmt.Errorf("create ledger: %w", err)
	}
	if err := installArchiveTriggers(db); err != nil {
		return nil, err
	}
	a := &AnalyticsLedger{db: db, bolt: bolt, legacy: legacy, stop: make(chan struct{}), done: make(chan struct{}), wake: make(chan struct{}, 1)}
	var migrated bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM analytics_metadata WHERE key='ledger_initialized')`).Scan(&migrated); err != nil {
		return nil, err
	}
	if err := a.verifyPair(migrated); err != nil {
		return nil, err
	}
	if !migrated {
		if _, err := os.Stat(legacy); legacy != "" && err == nil {
			a.migrating.Store(true)
		} else {
			if legacy != "" && !os.IsNotExist(err) {
				return nil, err
			}
			var partial bool
			if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM analytics_metadata WHERE key='legacy_source')`).Scan(&partial); err != nil {
				return nil, err
			}
			if partial {
				return nil, errors.New("missing DuckDB source for unfinished migration")
			}
			if legacy != "" {
				if err := bolt.View(func(tx *bbolt.Tx) error {
					if tx.Bucket([]byte(bucketAnalyticsState)).Get([]byte(analyticsAckKey)) != nil {
						return errors.New("missing acknowledged ledger: restore paired backup or provide DUCKDB_PATH")
					}
					return nil
				}); err != nil {
					return nil, err
				}
			}
			if err := a.importLegacyBolt(); err != nil {
				return nil, err
			}
			if _, err := db.Exec(`INSERT INTO analytics_metadata VALUES ('ledger_initialized','bolt')`); err != nil {
				return nil, err
			}
		}
	}
	if !a.migrating.Load() {
		if err := a.bindPair(); err != nil {
			return nil, err
		}
	}
	go a.run()
	return a, nil
}

// Older queue envelopes already had a separate cost writer. Only events born
// after cutover own their projection, and only the first insertion may charge it.
func projectUsage(tx *sql.Tx, stmt *sql.Stmt, f AnalyticsFact) error {
	result, err := insertUsageFact(stmt, f)
	if err != nil || !f.ProjectCost {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	// After retention has removed a day's detail, a new partial rollup
	// would overwrite the original total. Add only the newly inserted fact.
	day := f.ObservedAt.UTC().Format("2006-01-02")
	if day < time.Now().UTC().AddDate(0, 0, -30).Format("2006-01-02") {
		var retained bool
		err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM request_costs WHERE timestamp>=? AND timestamp<?)`, day, f.ObservedAt.UTC().AddDate(0, 0, 1).Format("2006-01-02")).Scan(&retained)
		if err != nil {
			return err
		}
		if !retained {
			_, err = tx.Exec(`INSERT INTO daily_costs(date,account_id,account_type,model,input_tokens,cached_tokens,cache_creation_tokens,output_tokens,reasoning_tokens,request_count,cost_usd)
 VALUES(?,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(date,account_id,model) DO UPDATE SET
 input_tokens=input_tokens+excluded.input_tokens, cached_tokens=cached_tokens+excluded.cached_tokens,
 cache_creation_tokens=cache_creation_tokens+excluded.cache_creation_tokens, output_tokens=output_tokens+excluded.output_tokens,
 reasoning_tokens=reasoning_tokens+excluded.reasoning_tokens, request_count=request_count+1,cost_usd=cost_usd+excluded.cost_usd`, day, f.AccountID, f.AccountType, f.ModelReported, f.InputTokens, f.CacheReadTokens, f.CacheCreationTokens, f.OutputTokens, f.ReasoningTokens, f.APIEquivalentCostUSD)
			return err
		}
	}
	_, err = tx.Exec(insertCostSQL, f.ObservedAt.UTC().Format(time.RFC3339), f.AccountID, f.AccountType, f.PrincipalID, f.ModelReported, f.InputTokens, f.CacheReadTokens, f.CacheCreationTokens, f.OutputTokens, f.ReasoningTokens, f.APIEquivalentCostUSD, f.OriginID, f.RequestedTier, f.ReportedTier)
	return err
}

func (a *AnalyticsLedger) importLegacyBolt() error {
	const markerKey = "legacy_bolt_import_v1"
	alreadyImported := false
	if err := a.bolt.View(func(tx *bbolt.Tx) error {
		alreadyImported = tx.Bucket([]byte(bucketAnalyticsState)).Get([]byte(markerKey)) != nil
		return nil
	}); err != nil || alreadyImported {
		return err
	}

	ledgerTx, err := a.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := ledgerTx.Prepare(insertUsageFactSQL)
	if err != nil {
		_ = ledgerTx.Rollback()
		return err
	}
	defer stmt.Close()

	earliestRaw := map[string]time.Time{}
	rawCount, hourlyCount := 0, 0
	err = a.bolt.View(func(tx *bbolt.Tx) error {
		// A new pool may already have queued work if SQLite was unavailable
		// on first boot. Those raw rows will arrive with their original event IDs.
		type queuedKey struct {
			at                       int64
			account, person, request string
		}
		queued := make(map[queuedKey]struct{})
		if q := tx.Bucket([]byte(bucketAnalyticsOutbox)); q != nil {
			if err := q.ForEach(func(_, v []byte) error {
				var f AnalyticsFact
				if err := json.Unmarshal(v, &f); err != nil {
					return err
				}
				if f.PrincipalID != "" {
					queued[queuedKey{f.ObservedAt.UnixNano(), f.AccountID, f.PrincipalID, f.UpstreamRequestID}] = struct{}{}
				}
				return nil
			}); err != nil {
				return err
			}
		}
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
				if _, ok := queued[queuedKey{usage.Timestamp.UnixNano(), usage.AccountID, usage.UserID, usage.RequestID}]; ok {
					return nil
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
				if _, err := insertUsageFact(stmt, fact); err != nil {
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
			if _, err := insertUsageFact(stmt, fact); err != nil {
				return err
			}
			hourlyCount++
			return nil
		})
	})
	if err != nil {
		_ = ledgerTx.Rollback()
		return err
	}
	if err := ledgerTx.Commit(); err != nil {
		return err
	}
	report, _ := json.Marshal(map[string]any{"completed_at": time.Now().UTC(), "request_facts": rawCount, "hour_facts": hourlyCount, "sqlite_policy": "SQLite overlaps retained Bolt request facts and is not imported independently; historical cost remains unavailable where Bolt did not store it."})
	return a.bolt.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketAnalyticsState)).Put([]byte(markerKey), report)
	})
}

func (a *AnalyticsLedger) Notify() {
	if a == nil {
		return
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *AnalyticsLedger) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() { close(a.stop); <-a.done })
	if a.ownsDB {
		return a.db.Close()
	}
	return nil
}

func (a *AnalyticsLedger) run() {
	defer close(a.done)
	if a.migrating.Load() {
		if err := a.importDuckDB(); err != nil {
			a.setFault(err)
			return
		}
		if err := a.bindPair(); err != nil {
			a.setFault(err)
			return
		}
		a.migrating.Store(false)
	}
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

func (a *AnalyticsLedger) drain(limit int) (err error) {
	a.ledgerMu.Lock()
	defer a.ledgerMu.Unlock()

	defer func() {
		if err != nil {
			a.setFault(err)
		} else {
			a.fault.Store("")
		}
	}()
	if a.migrating.Load() {
		return errMigrating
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
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	usageStmt, err := tx.Prepare(insertUsageFactSQL)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	failureStmt, err := tx.Prepare(insertFailureSQL)
	if err != nil {
		_ = usageStmt.Close()
		_ = tx.Rollback()
		return err
	}
	for _, r := range rows {
		if r.failure != nil {
			f := r.failure
			_, err = failureStmt.Exec(f.EventID, f.RequestID, f.AccountID, f.Provider, f.Model, f.Attempt, f.ObservedAt.UnixNano(), f.ErrorClass, f.ErrorDomain, f.ErrorCode, f.HTTPStatus, f.Outcome)
		} else {
			err = projectUsage(tx, usageStmt, r.fact)
		}
		if err != nil {
			break
		}
	}
	_ = usageStmt.Close()
	_ = failureStmt.Close()
	last := rows[len(rows)-1].seq
	if err == nil {
		_, err = tx.Exec(`INSERT INTO analytics_metadata VALUES('committed_sequence',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, last)
	}
	if err == nil {
		err = tx.Commit()
	} else {
		_ = tx.Rollback()
	}
	if err != nil {
		return err
	}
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

func (a *AnalyticsLedger) setFault(err error) {
	if err != nil {
		a.fault.Store(err.Error())
		log.Printf("analytics ledger: %v", err)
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

func (a *AnalyticsLedger) Reconcile(start, end time.Time) (*AnalyticsReconciliation, error) {
	// Keep ledger reads and the outbox snapshot on the same side of a drain.
	a.ledgerMu.Lock()
	defer a.ledgerMu.Unlock()

	result := &AnalyticsReconciliation{StartedAt: start.UTC(), EndedAt: end.UTC(), CheckedAt: time.Now().UTC()}
	err := a.db.QueryRow(`SELECT COUNT(*),
 COALESCE(SUM(input_tokens),0),COALESCE(SUM(cache_read_tokens),0),COALESCE(SUM(cache_creation_tokens),0),
 COALESCE(SUM(output_tokens),0),COALESCE(SUM(reasoning_tokens),0),COALESCE(SUM(billable_tokens),0)
 FROM usage_events WHERE principal_id<>'' AND observed_at>=? AND observed_at<?`, start.UnixNano(), end.UnixNano()).Scan(
		&result.Ledger.Events, &result.Ledger.Input, &result.Ledger.CacheRead, &result.Ledger.CacheCreation,
		&result.Ledger.Output, &result.Ledger.Reasoning, &result.Ledger.Billable,
	)
	if err != nil {
		return nil, err
	}
	pending := make(map[string]AnalyticsFact)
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
				if json.Unmarshal(value, &fact) == nil && fact.PrincipalID != "" && !fact.ObservedAt.Before(start) && fact.ObservedAt.Before(end) {
					pending[fact.EventID] = fact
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
		result.Detail = "closed-hour Bolt totals do not match SQLite plus the durable outbox"
	}
	encoded, _ := json.Marshal(result)
	_ = a.bolt.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketAnalyticsState)).Put([]byte("last_reconciliation"), encoded)
	})
	a.reconciliation.Store(*result)
	return result, nil
}

func (a *AnalyticsLedger) Health() AnalyticsHealth {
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
				if observed.IsZero() {
					var envelope struct {
						Data PoolFailureAttempt `json:"data"`
					}
					if json.Unmarshal(value, &envelope) == nil {
						observed = envelope.Data.ObservedAt.UTC()
					}
				}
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
	case a.migrating.Load():
		health.State = "MIGRATING"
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

func (a *AnalyticsLedger) PrincipalRanking(ctx context.Context, since time.Time) ([]PrincipalUsageSummary, error) {
	if a.migrating.Load() {
		return nil, errMigrating
	}
	people, _, err := a.ProviderRanking(ctx, since, time.Unix(0, 1<<63-1), "")
	return people, err
}

type ModelUsageSummary struct {
	Model                string  `json:"model"`
	BillableTokens       int64   `json:"billable_tokens"`
	RequestCount         int64   `json:"request_count"`
	APIEquivalentCostUSD float64 `json:"api_equivalent_cost_usd"`
}

// Aggregate each dimension independently: a retry can touch more than one model.
func (a *AnalyticsLedger) ProviderRanking(ctx context.Context, since, until time.Time, provider string) ([]PrincipalUsageSummary, []ModelUsageSummary, error) {
	if a.migrating.Load() {
		return nil, nil, errMigrating
	}
	// Sum whole days plus only the partial edges. Correct event counts for
	// non-unique request IDs in this exact interval, independently by dimension.
	lo, hi := since.UnixNano(), until.UnixNano()
	first := since.UTC().Truncate(24 * time.Hour)
	if first.Before(since) {
		first = first.Add(24 * time.Hour)
	}
	left, right := first.UnixNano(), until.UTC().Truncate(24*time.Hour).UnixNano()
	if left > right {
		left = hi
		right = hi
	}
	rows, err := a.db.QueryContext(ctx, `WITH totals(person,model,tokens,events,cost,last_ns) AS (
 SELECT principal_id,model,tokens,events,cost,last_ns FROM usage_rank_days WHERE day_ns>=?3 AND day_ns<?4 AND (?5='' OR account_type=?5)
 UNION ALL SELECT principal_id,COALESCE(model_normalized,''),billable_tokens,1,api_equivalent_cost_usd,observed_at FROM usage_events WHERE observed_at>=?1 AND observed_at<?3 AND principal_id<>'' AND (?5='' OR account_type=?5)
 UNION ALL SELECT principal_id,COALESCE(model_normalized,''),billable_tokens,1,api_equivalent_cost_usd,observed_at FROM usage_events WHERE observed_at>=?4 AND observed_at<?2 AND principal_id<>'' AND (?5='' OR account_type=?5)),
 repeated AS (SELECT principal_id,COALESCE(model_normalized,'') model,proxy_request_id FROM repeated_requests CROSS JOIN usage_events ON proxy_request_id=request_id WHERE observed_at>=?1 AND observed_at<?2 AND principal_id<>'' AND (?5='' OR account_type=?5)),
 dimensions(kind,name,tokens,events,cost,last_ns) AS (
 SELECT 0,person,tokens,events,cost,last_ns FROM totals UNION ALL SELECT 1,model,tokens,events,cost,last_ns FROM totals
 UNION ALL SELECT 0,principal_id,0,1-COUNT(*),0,NULL FROM repeated GROUP BY principal_id,proxy_request_id HAVING COUNT(*)>1
 UNION ALL SELECT 1,model,0,1-COUNT(*),0,NULL FROM repeated GROUP BY model,proxy_request_id HAVING COUNT(*)>1)
 SELECT kind,name,name,SUM(tokens),SUM(events),SUM(cost),MAX(last_ns) FROM dimensions GROUP BY kind,name ORDER BY SUM(tokens) DESC`, lo, hi, left, right, provider)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var people []PrincipalUsageSummary
	models := make([]ModelUsageSummary, 0)
	for rows.Next() {
		var item PrincipalUsageSummary
		var timestamp int64
		var model string
		var byModel int
		if err := rows.Scan(&byModel, &item.PrincipalID, &model, &item.BillableTokens, &item.RequestCount, &item.APIEquivalentCostUSD, &timestamp); err != nil {
			return nil, nil, err
		}
		if byModel == 1 {
			models = append(models, ModelUsageSummary{Model: model, BillableTokens: item.BillableTokens, RequestCount: item.RequestCount, APIEquivalentCostUSD: item.APIEquivalentCostUSD})
		} else {
			item.LastUsedAt = ledgerTime(timestamp)
			people = append(people, item)
		}
	}
	return people, models, rows.Err()
}

func (a *AnalyticsLedger) UserHourly(ctx context.Context, principalID string, since time.Time) ([]AnalyticsPoint, error) {
	if a.migrating.Load() {
		return nil, errMigrating
	}
	// Only the first, possibly partial hour needs to scan individual events.
	first := since.UTC().Truncate(time.Hour)
	next := first.Add(time.Hour).UnixNano()
	rows, err := a.db.QueryContext(ctx, `SELECT ?,account_type,client_credential_id,SUM(input_tokens),SUM(cache_read_tokens),SUM(output_tokens),SUM(reasoning_tokens),SUM(billable_tokens),COUNT(DISTINCT proxy_request_id),SUM(api_equivalent_cost_usd)
 FROM usage_events WHERE principal_id=? AND observed_at>=? AND observed_at<? GROUP BY account_type,client_credential_id
 UNION ALL SELECT hour_ns,account_type,client_credential_id,input_tokens,cache_read_tokens,output_tokens,reasoning_tokens,billable_tokens,requests,cost FROM usage_hourly WHERE principal_id=? AND hour_ns>=? ORDER BY 1,2,3`, first.UnixNano(), principalID, since.UnixNano(), next, principalID, next)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AnalyticsPoint, 0)
	for rows.Next() {
		var p AnalyticsPoint
		var hour int64
		if err := rows.Scan(&hour, &p.AccountType, &p.ClientCredentialID, &p.InputTokens, &p.CachedTokens, &p.OutputTokens, &p.ReasoningTokens, &p.BillableTokens, &p.RequestCount, &p.APIEquivalentCostUSD); err != nil {
			return nil, err
		}
		p.Hour = ledgerTime(hour).Format("2006-01-02T15")
		out = append(out, p)
	}
	return out, rows.Err()
}
