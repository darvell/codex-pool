package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"go.etcd.io/bbolt"
)

func activePassportSessions(passport *PassportStore) int {
	if passport == nil {
		return 0
	}
	now := time.Now()
	count := 0
	_ = passport.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketPassportSessions)).ForEach(func(_, value []byte) error {
			var session passportSession
			if json.Unmarshal(value, &session) == nil && now.Before(session.ExpiresAt) {
				count++
			}
			return nil
		})
	})
	return count
}

func fileBytes(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func (h *proxyHandler) serveOperationalMetrics(w http.ResponseWriter, r *http.Request) {
	h.metrics.serve(w, r)
	h.codexRequests.writeMetrics(w)
	fmt.Fprintf(w, "codexpool_active_sessions %d\n", activePassportSessions(h.passport))
	if h.ledger != nil {
		migrating, archiveFault := 0, 0
		if h.ledger.migrating.Load() {
			migrating = 1
		}
		if h.ledger.archiveFault.Load() {
			archiveFault = 1
		}
		fmt.Fprintf(w, "codexpool_analytics_migrating %d\ncodexpool_analytics_archive_faulted %d\n", migrating, archiveFault)
		health := h.ledger.Health()
		fmt.Fprintf(w, "codexpool_analytics_outbox_depth %d\n", health.OutboxDepth)
		age := 0.0
		if health.OldestOutboxAt != nil {
			age = time.Since(*health.OldestOutboxAt).Seconds()
			if age < 0 {
				age = 0
			}
		}
		fmt.Fprintf(w, "codexpool_analytics_outbox_oldest_age_seconds %.3f\n", age)
		faulted := 0
		if health.State == "FAULTED" {
			faulted = 1
		}
		fmt.Fprintf(w, "codexpool_analytics_faulted %d\n", faulted)
	} else if h.store != nil {
		fmt.Fprintln(w, "codexpool_analytics_faulted 1")
	}
	if h.store != nil {
		_, active, _ := h.store.accountingGaps()
		open := 0
		if active != nil {
			open = 1
		}
		fmt.Fprintf(w, "codexpool_accounting_gap_open %d\n", open)
		stats := h.store.db.Stats()
		fmt.Fprintf(w, "codexpool_bolt_free_bytes %d\n", stats.FreeAlloc)
		fmt.Fprintf(w, "codexpool_bolt_pending_pages %d\n", stats.PendingPageN)
		fmt.Fprintf(w, "codexpool_bolt_open_read_transactions %d\n", stats.OpenTxN)
	}
	if h.cfg != nil {
		fmt.Fprintf(w, "codexpool_bolt_database_bytes %d\n", fileBytes(h.cfg.storePath))
		fmt.Fprintf(w, "codexpool_analytics_database_bytes %d\n", fileBytes(h.cfg.analyticsPath))
	}
}
