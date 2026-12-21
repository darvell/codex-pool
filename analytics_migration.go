package main

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/google/uuid"
	"go.etcd.io/bbolt"
)

// The old writer must be offline. Open read-only, never checkpoint or change
// the source. Progress and rows commit together, before the new worker starts.
func (a *AnalyticsLedger) importDuckDB() error {
	if info, err := os.Stat(a.legacy + ".wal"); err == nil && info.Size() > 0 {
		return errors.New("legacy DuckDB has an outstanding WAL; recover and checkpoint it offline before importing")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	stat, err := os.Stat(a.legacy)
	if err != nil {
		return err
	}
	sourceID := fmt.Sprintf("%d:%d", stat.Size(), stat.ModTime().UnixNano())
	if _, err = a.db.Exec(`INSERT INTO analytics_metadata VALUES('legacy_source',?) ON CONFLICT DO NOTHING`, sourceID); err != nil {
		return err
	}
	var previous string
	if err = a.db.QueryRow(`SELECT value FROM analytics_metadata WHERE key='legacy_source'`).Scan(&previous); err != nil {
		return err
	}
	if previous != sourceID {
		return errors.New("legacy ledger changed during migration; reconcile the source before resuming")
	}
	src, err := sql.Open("duckdb", a.legacy+"?access_mode=read_only&threads=1&memory_limit=128MB")
	if err != nil {
		return err
	}
	defer src.Close()
	src.SetMaxOpenConns(1)
	for _, table := range []string{"usage_events", "pool_failure_attempts"} {
		if err = a.importTable(src, table); err != nil {
			return fmt.Errorf("migrate %s: %w", table, err)
		}
	}
	_, err = a.db.Exec(`INSERT INTO analytics_metadata VALUES('ledger_initialized','duckdb')`)
	return err
}

func (a *AnalyticsLedger) importTable(src *sql.DB, table string) error {
	// Both schemas are append-only. Physical row ids are used only within this
	// frozen source, never as the identity of a request or replay.
	var end, next int64
	if err := src.QueryRow("SELECT COALESCE(MAX(rowid),-1) FROM " + table).Scan(&end); err != nil {
		return err
	}
	key := "migration_next_" + table
	if err := a.db.QueryRow(`SELECT value FROM analytics_metadata WHERE key=?`, key).Scan(&next); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	columns := "event_id,request_id,account_id,provider,model,attempt,epoch_ns(observed_at),error_class,error_domain,error_code,http_status,outcome"
	insert := insertFailureSQL
	if table == "usage_events" {
		columns = `event_id,proxy_request_id,usage_sequence,upstream_request_id,attempt_number,epoch_ns(observed_at),principal_id,client_credential_id,origin_id,account_id,account_type,plan_type,model_reported,model_normalized,normalization_version,input_tokens,cache_read_tokens,cache_creation_tokens,output_tokens,reasoning_tokens,billable_tokens,CAST(api_equivalent_cost_usd AS DOUBLE),pricing_version,usage_completeness,source,source_grain,'' AS requested_tier,'' AS reported_tier`
		insert = insertUsageFactSQL
	}
	for next <= end {
		select {
		case <-a.stop:
			return errors.New("ledger import interrupted")
		default:
		}
		upper := next + 4096
		rows, err := src.Query("SELECT "+columns+" FROM "+table+" WHERE rowid>=? AND rowid<?", next, upper)
		if err != nil {
			return err
		}
		err = a.copyPage(rows, insert, key, upper)
		rows.Close()
		if err != nil {
			return err
		}
		next = upper
	}
	query := "SELECT COUNT(*), 0 FROM " + table
	if table == "usage_events" {
		query = "SELECT COUNT(*), COALESCE(SUM(billable_tokens),0) FROM usage_events"
	}
	var want, got [2]int64
	if err := src.QueryRow(query).Scan(&want[0], &want[1]); err != nil {
		return err
	}
	if err := a.db.QueryRow(query).Scan(&got[0], &got[1]); err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("ledger totals mismatch: source %v destination %v", want, got)
	}
	log.Printf("analytics: verified %d %s rows", got[0], table)
	return nil
}

func (a *AnalyticsLedger) copyPage(rows *sql.Rows, insert, key string, next int64) error {
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(insert)
	if err != nil {
		return err
	}
	defer stmt.Close()
	vals := make([]any, len(cols))
	ptr := make([]any, len(cols))
	for i := range vals {
		ptr[i] = &vals[i]
	}
	for rows.Next() {
		if err = rows.Scan(ptr...); err != nil {
			return err
		}
		if _, err = stmt.Exec(vals...); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO analytics_metadata VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, strconv.FormatInt(next, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

// Use a single timestamp representation in SQLite for exact cursor boundaries.
func ledgerTime(ns int64) time.Time { return time.Unix(0, ns).UTC() }

// Refuse to consume an outbox against another pool's database or a copy
// older than the last acknowledged batch. A commit ahead of Bolt is valid
// only while its sequence still belongs to this queue.
func (a *AnalyticsLedger) verifyPair(initialized bool) error {
	var id, pending string
	var ack, high uint64
	if err := a.bolt.View(func(tx *bbolt.Tx) error {
		state := tx.Bucket([]byte(bucketAnalyticsState))
		if state == nil || tx.Bucket([]byte(bucketAnalyticsOutbox)) == nil {
			return errors.New("missing Bolt analytics state")
		}
		pending = string(state.Get([]byte("pending_ledger_id")))
		id = string(state.Get([]byte("sqlite_ledger_id")))
		if raw := state.Get([]byte(analyticsAckKey)); len(raw) == 8 {
			ack = binary.BigEndian.Uint64(raw)
		}
		high = tx.Bucket([]byte(bucketAnalyticsOutbox)).Sequence()
		return nil
	}); err != nil {
		return err
	}
	var other string
	var committed uint64
	if err := a.db.QueryRow(`SELECT COALESCE((SELECT value FROM analytics_metadata WHERE key='ledger_id'),''),COALESCE((SELECT value FROM analytics_metadata WHERE key='committed_sequence'),'0')`).Scan(&other, &committed); err != nil {
		return err
	}
	if id != "" && (!initialized || id != other) || committed > high || id != "" && committed < ack || id == "" && other != "" && (pending != other || committed != ack) {
		return errors.New("mismatched analytics stores; restore a paired backup")
	}
	return nil
}

func (a *AnalyticsLedger) bindPair() error {
	var ack uint64
	var bound bool
	var pending string
	if err := a.bolt.View(func(tx *bbolt.Tx) error {
		state := tx.Bucket([]byte(bucketAnalyticsState))
		pending = string(state.Get([]byte("pending_ledger_id")))
		bound = state.Get([]byte("sqlite_ledger_id")) != nil
		if raw := state.Get([]byte(analyticsAckKey)); len(raw) == 8 {
			ack = binary.BigEndian.Uint64(raw)
		}
		return nil
	}); err != nil || bound {
		return err
	}
	// Persist the intent before SQLite so only this Bolt file can finish a
	// bind interrupted between the two commits, even with zero events.
	if pending == "" {
		pending = uuid.NewString()
		if err := a.bolt.Update(func(tx *bbolt.Tx) error {
			return tx.Bucket([]byte(bucketAnalyticsState)).Put([]byte("pending_ledger_id"), []byte(pending))
		}); err != nil {
			return err
		}
	}
	if _, err := a.db.Exec(`INSERT OR IGNORE INTO analytics_metadata VALUES('ledger_id',?),('committed_sequence',?)`, pending, ack); err != nil {
		return err
	}
	var id string
	if err := a.db.QueryRow(`SELECT value FROM analytics_metadata WHERE key='ledger_id'`).Scan(&id); err != nil {
		return err
	}
	return a.bolt.Update(func(tx *bbolt.Tx) error {
		state := tx.Bucket([]byte(bucketAnalyticsState))
		if err := state.Delete([]byte("pending_ledger_id")); err != nil {
			return err
		}
		return state.Put([]byte("sqlite_ledger_id"), []byte(id))
	})
}
