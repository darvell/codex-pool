package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Archive derived, immutable snapshots only. Never remove the original ledger
// or hold up outbox acknowledgement for compression or historical queries.
const archiveSchema = `CREATE TABLE IF NOT EXISTS archive_days(
 dataset TEXT NOT NULL, day_ns INTEGER NOT NULL, revision INTEGER NOT NULL,
 PRIMARY KEY(dataset,day_ns)) WITHOUT ROWID;`

func installArchiveTriggers(db *sql.DB) error {
	if _, err := db.Exec(archiveSchema); err != nil {
		return err
	}
	for _, table := range []string{"usage_events", "pool_failure_attempts"} {
		if _, err := db.Exec(fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS archive_%[1]s AFTER INSERT ON %[1]s BEGIN
 INSERT INTO archive_days VALUES('%[1]s',NEW.observed_at-NEW.observed_at%%86400000000000,NEW.rowid)
 ON CONFLICT(dataset,day_ns) DO UPDATE SET revision=excluded.revision;END;`, table)); err != nil {
			return err
		}
	}
	return nil
}

func (a *AnalyticsLedger) archiveLoop(ctx context.Context, root string) {
	delay := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if a.migrating.Load() {
			delay = 10 * time.Second
			continue
		}
		ok, err := a.archiveNext(ctx, root, time.Now().UTC())
		a.archiveFault.Store(err != nil)
		delay = time.Second
		if err != nil {
			log.Printf("analytics archive: %v", err)
			delay = time.Minute
		} else if !ok {
			delay = 10 * time.Minute
		}
	}
}

func (a *AnalyticsLedger) archiveNext(ctx context.Context, root string, now time.Time) (bool, error) {
	var table string
	var day, rev int64
	err := a.db.QueryRowContext(ctx, `SELECT dataset,day_ns,revision FROM archive_days WHERE day_ns<? ORDER BY day_ns LIMIT 1`, now.UTC().Truncate(24*time.Hour).UnixNano()).Scan(&table, &day, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if table != "usage_events" && table != "pool_failure_attempts" {
		return false, errors.New("invalid archive dataset")
	}
	dir := filepath.Join(root, table, "date="+ledgerTime(day).Format("2006-01-02"))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return false, err
	}
	// The temporary directory is outside the Parquet glob. A late event advances
	// revision, so the older snapshot cannot clear its pending export.
	stage, err := os.MkdirTemp(root, ".building-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(stage)
	input := filepath.Join(stage, "data.ndjson")
	output := filepath.Join(stage, "part.tmp")
	count, schema, err := a.writeArchiveRows(ctx, input, table, day, rev)
	if err != nil {
		return false, err
	}
	if count == 0 {
		return false, errors.New("empty archive partition")
	}
	db, err := sql.Open("duckdb", "?threads=1&memory_limit=64MB")
	if err != nil {
		return false, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	query := `COPY (SELECT * FROM read_json(` + quote(input) + `,format='newline_delimited',columns={` + schema + `},maximum_object_size=1048576)) TO ` + quote(output) + ` (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 8192)`
	if _, err = db.ExecContext(ctx, query); err != nil {
		return false, err
	}
	var got int64
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM read_parquet(?)`, output).Scan(&got); err != nil {
		return false, err
	}
	if got != count {
		return false, fmt.Errorf("archive expected %d rows, read %d", count, got)
	}
	if err = os.Chmod(output, 0600); err != nil {
		return false, err
	}
	if err = os.Rename(output, filepath.Join(dir, "part.parquet")); err != nil {
		return false, err
	}
	_, err = a.db.ExecContext(ctx, `DELETE FROM archive_days WHERE dataset=? AND day_ns=? AND revision=?`, table, day, rev)
	return true, err
}

func (a *AnalyticsLedger) writeArchiveRows(ctx context.Context, path, table string, day, rev int64) (int64, string, error) {
	rows, err := a.db.QueryContext(ctx, `SELECT * FROM `+table+` WHERE observed_at>=? AND observed_at<? AND rowid<=?`, day, day+int64(24*time.Hour), rev)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	cols, err := rows.ColumnTypes()
	if err != nil {
		return 0, "", err
	}
	types := make([]string, len(cols))
	values := make([]any, len(cols))
	args := make([]any, len(cols))
	obj := make(map[string]any, len(cols))
	for i, c := range cols {
		kind := "VARCHAR"
		switch c.DatabaseTypeName() {
		case "INTEGER", "BIGINT":
			kind = "BIGINT"
		case "REAL":
			kind = "DOUBLE"
		}
		types[i] = "'" + c.Name() + "':'" + kind + "'"
		args[i] = &values[i]
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	buf := bufio.NewWriterSize(f, 65536)
	enc := json.NewEncoder(buf)
	var n int64
	for rows.Next() {
		if err = rows.Scan(args...); err != nil {
			return 0, "", err
		}
		for i, c := range cols {
			obj[c.Name()] = values[i]
		}
		if err = enc.Encode(obj); err != nil {
			return 0, "", err
		}
		n++
	}
	if err = rows.Err(); err != nil {
		return 0, "", err
	}
	if err = buf.Flush(); err != nil {
		return 0, "", err
	}
	return n, strings.Join(types, ","), f.Close()
}

func (a *AnalyticsLedger) startArchive(root string) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.archiveLoop(ctx, root) }()
	return func() { cancel(); <-done }
}
