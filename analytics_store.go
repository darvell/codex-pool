package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"
	_ "modernc.org/sqlite"
)

// AnalyticsStore persists request cost data in SQLite for analytics queries.
type AnalyticsStore struct {
	db          *sql.DB
	mu          sync.Mutex // serialize maintenance transactions
	writeCh     chan analyticsWrite
	writeDone   chan struct{}
	dropped     atomic.Uint64
	asyncWrites atomic.Bool
}

type analyticsWrite struct {
	ru      RequestUsage
	costUSD float64
}

// DailyCostEntry represents one day of cost data for a provider.
type DailyCostEntry struct {
	Date         string  `json:"date"`
	AccountType  string  `json:"account_type"`
	CostUSD      float64 `json:"cost_usd"`
	RequestCount int64   `json:"request_count"`
}

// ModelDailyUsageEntry is the public, aggregated model mix used by the signal
// room. It intentionally contains no user or account identifiers.
type ModelDailyUsageEntry struct {
	Date                string  `json:"date"`
	AccountType         string  `json:"account_type"`
	Model               string  `json:"model"`
	InputTokens         int64   `json:"input_tokens"`
	CachedTokens        int64   `json:"cached_tokens"`
	CacheCreationTokens int64   `json:"cache_creation_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	ReasoningTokens     int64   `json:"reasoning_tokens"`
	RequestCount        int64   `json:"request_count"`
	CostUSD             float64 `json:"cost_usd"`
}

// AccountDailyCostEntry keeps account attribution so cumulative value charts
// can compare the current pool's API-equivalent value with matching spend.
type AccountDailyCostEntry struct {
	Tokens       int64   `json:"tokens"`
	Date         string  `json:"date"`
	AccountID    string  `json:"account_id"`
	AccountType  string  `json:"account_type"`
	CostUSD      float64 `json:"cost_usd"`
	RequestCount int64   `json:"request_count"`
}

// AccountCostSummary holds cost totals for a single account.
type AccountCostSummary struct {
	AccountID   string  `json:"account_id"`
	AccountType string  `json:"account_type"`
	CostUSD     float64 `json:"cost_usd"`
}

// AccountCostStats pairs all-time API-equivalent cost with the beginning of
// that measurement period so subscription spend uses the same time horizon.
type AccountCostStats struct {
	CostUSD   float64
	FirstSeen time.Time
}

// ProviderCostSummary holds aggregated cost data for a provider type.
type ProviderCostSummary struct {
	APICost                 float64 `json:"api_cost"`
	SubscriptionCost        float64 `json:"subscription_cost"`
	MonthlySubscriptionCost float64 `json:"monthly_subscription_cost"`
	AccountCount            int     `json:"account_count"`
	ROI                     float64 `json:"roi"`
}

func newAnalyticsStore(dbPath string) (*AnalyticsStore, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create analytics dir: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("open analytics db: %w", err)
	}

	// Set connection pool to 1 for writes (SQLite limitation)
	db.SetMaxOpenConns(4)

	if err := createAnalyticsTables(db); err != nil {
		db.Close()
		return nil, err
	}

	store := &AnalyticsStore{db: db, writeCh: make(chan analyticsWrite, 8192), writeDone: make(chan struct{})}
	return store, nil
}

func createAnalyticsTables(db *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS request_costs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp TEXT NOT NULL,
		account_id TEXT NOT NULL,
		account_type TEXT NOT NULL,
		user_id TEXT,
		model TEXT,
		input_tokens INTEGER DEFAULT 0,
		cached_tokens INTEGER DEFAULT 0,
		cache_creation_tokens INTEGER DEFAULT 0,
		output_tokens INTEGER DEFAULT 0,
		reasoning_tokens INTEGER DEFAULT 0,
		cost_usd REAL DEFAULT 0
	);

	DROP INDEX IF EXISTS idx_request_costs_account_ts;
	DROP INDEX IF EXISTS idx_request_costs_type_ts;
	CREATE INDEX IF NOT EXISTS idx_request_costs_ts ON request_costs(timestamp);

	CREATE TABLE IF NOT EXISTS subscription_rates (
        account_id TEXT NOT NULL, start_at TEXT NOT NULL, end_at TEXT,
        monthly_usd REAL NOT NULL CHECK(monthly_usd >= 0), known INTEGER NOT NULL,
        source TEXT NOT NULL, PRIMARY KEY(account_id, start_at)
    );
    CREATE TABLE IF NOT EXISTS subscription_payments (
        account_id TEXT NOT NULL, cycle_at TEXT NOT NULL, amount_usd REAL NOT NULL CHECK(amount_usd >= 0),
        note TEXT NOT NULL DEFAULT '', PRIMARY KEY(account_id, cycle_at)
    );
    CREATE TABLE IF NOT EXISTS analytics_metadata (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS daily_costs (
		date TEXT NOT NULL,
		account_id TEXT NOT NULL,
		account_type TEXT NOT NULL,
		model TEXT NOT NULL DEFAULT '',
		input_tokens INTEGER DEFAULT 0,
		cached_tokens INTEGER DEFAULT 0,
		cache_creation_tokens INTEGER DEFAULT 0,
		output_tokens INTEGER DEFAULT 0,
		reasoning_tokens INTEGER DEFAULT 0,
		request_count INTEGER DEFAULT 0,
		cost_usd REAL DEFAULT 0,
		PRIMARY KEY (date, account_id, model)
	);
	`
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	for _, table := range []string{"request_costs", "daily_costs"} {
		if err := ensureAnalyticsColumn(db, table, "cache_creation_tokens", "INTEGER DEFAULT 0"); err != nil {
			return err
		}
	}
	// Empty means the account is its own subscription (rows written before
	// subscriptions were tracked).
	if err := ensureAnalyticsColumn(db, "subscription_rates", "subscription_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	for _, column := range []string{"origin_id", "requested_tier", "reported_tier"} {
		if err := ensureAnalyticsColumn(db, "request_costs", column, "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	return createQuotaWasteTables(db)
}

func (s *AnalyticsStore) quotaWasteSubscriptionSeats() (map[string]string, error) {
	seats := make(map[string]string)
	if s == nil || s.db == nil {
		return seats, fmt.Errorf("analytics unavailable")
	}
	rows, err := s.db.Query(`SELECT account_id, ` + subscriptionGroupSQL + ` FROM subscription_rates WHERE end_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var accountID, seatID string
		if err := rows.Scan(&accountID, &seatID); err != nil {
			return nil, err
		}
		seats[accountID] = seatID
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return seats, nil
}

func ensureAnalyticsColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = db.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition)
	return err
}

const insertCostSQL = `INSERT INTO request_costs (timestamp, account_id, account_type, user_id, model, input_tokens, cached_tokens, cache_creation_tokens, output_tokens, reasoning_tokens, cost_usd, origin_id, requested_tier, reported_tier) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

func costArgs(ru RequestUsage, costUSD float64) []any {
	return []any{ru.Timestamp.UTC().Format(time.RFC3339), ru.AccountID, string(ru.AccountType), ru.UserID, ru.Model, ru.InputTokens, ru.CachedInputTokens, ru.CacheCreationTokens, ru.OutputTokens, ru.ReasoningTokens, costUSD, ru.OriginID, ru.RequestedTier, ru.ReportedTier}
}

// enableAsyncWrites removes SQLite from the response critical path. Tests and
// one-off callers retain synchronous recordRequest semantics unless enabled.
func (s *AnalyticsStore) enableAsyncWrites() {
	if s != nil && s.asyncWrites.CompareAndSwap(false, true) {
		go s.runWriter()
	}
}

func (s *AnalyticsStore) recordRequest(ru RequestUsage, costUSD float64) error {
	if s == nil || s.db == nil {
		return nil
	}
	if s.asyncWrites.Load() {
		select {
		case s.writeCh <- analyticsWrite{ru: ru, costUSD: costUSD}:
			return nil
		default:
			dropped := s.dropped.Add(1)
			if dropped == 1 || dropped%1000 == 0 {
				log.Printf("analytics: write queue full, dropped=%d", dropped)
			}
			return nil
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(insertCostSQL, costArgs(ru, costUSD)...)
	return err
}

func (s *AnalyticsStore) runWriter() {
	defer close(s.writeDone)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	batch := make([]analyticsWrite, 0, 256)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.mu.Lock()
		tx, err := s.db.Begin()
		if err == nil {
			var stmt *sql.Stmt
			stmt, err = tx.Prepare(insertCostSQL)
			if err == nil {
				for _, item := range batch {
					_, err = stmt.Exec(costArgs(item.ru, item.costUSD)...)
					if err != nil {
						break
					}
				}
				_ = stmt.Close()
			}
			if err == nil {
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
		}
		s.mu.Unlock()
		if err != nil {
			log.Printf("analytics: batch write failed (rows=%d): %v", len(batch), err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case item, ok := <-s.writeCh:
			if !ok {
				flush()
				return
			}
			batch = append(batch, item)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// getCostByAccount returns total cost per account for the last N days.
func (s *AnalyticsStore) getCostByAccount(days int) (map[string]float64, error) {
	since := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	rows, err := s.db.Query(`
		SELECT account_id, SUM(cost_usd)
		FROM daily_costs
		WHERE date >= ?
		GROUP BY account_id`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]float64)
	for rows.Next() {
		var id string
		var cost float64
		if err := rows.Scan(&id, &cost); err != nil {
			continue
		}
		result[id] = cost
	}

	// Also include today's un-rolled-up request_costs
	todayStart := time.Now().UTC().Format("2006-01-02")
	rows2, err := s.db.Query(`
		SELECT account_id, SUM(cost_usd)
		FROM request_costs
		WHERE timestamp >= ?
		GROUP BY account_id`, todayStart+"T00:00:00Z")
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var id string
			var cost float64
			if err := rows2.Scan(&id, &cost); err != nil {
				continue
			}
			result[id] += cost
		}
	}

	return result, nil
}

// getCostByProvider returns total cost per provider type for the last N days.
func (s *AnalyticsStore) getCostByProvider(days int) (map[string]float64, error) {
	since := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	rows, err := s.db.Query(`
		SELECT account_type, SUM(cost_usd)
		FROM daily_costs
		WHERE date >= ?
		GROUP BY account_type`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]float64)
	for rows.Next() {
		var accType string
		var cost float64
		if err := rows.Scan(&accType, &cost); err != nil {
			continue
		}
		result[accType] = cost
	}

	// Include today's un-rolled-up data
	todayStart := time.Now().UTC().Format("2006-01-02")
	rows2, err := s.db.Query(`
		SELECT account_type, SUM(cost_usd)
		FROM request_costs
		WHERE timestamp >= ?
		GROUP BY account_type`, todayStart+"T00:00:00Z")
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var accType string
			var cost float64
			if err := rows2.Scan(&accType, &cost); err != nil {
				continue
			}
			result[accType] += cost
		}
	}

	return result, nil
}

// getDailyCosts returns daily cost totals by provider for the last N days (for charting).
func (s *AnalyticsStore) getDailyCosts(days int) ([]DailyCostEntry, error) {
	since := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	rows, err := s.db.Query(`
		SELECT date, account_type, SUM(cost_usd), SUM(request_count)
		FROM daily_costs
		WHERE date >= ?
		GROUP BY date, account_type
		ORDER BY date`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []DailyCostEntry
	for rows.Next() {
		var e DailyCostEntry
		if err := rows.Scan(&e.Date, &e.AccountType, &e.CostUSD, &e.RequestCount); err != nil {
			continue
		}
		result = append(result, e)
	}
	return result, nil
}

// getModelDailyUsage returns rolled-up historical rows plus today's live
// requests. Keeping the date/model/provider grain makes demand anatomy useful
// without exposing individual accounts or users.
func (s *AnalyticsStore) getModelDailyUsage(days int) ([]ModelDailyUsageEntry, error) {
	if days <= 0 {
		days = 30
	}
	today := time.Now().UTC().Format("2006-01-02")
	since := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	rows, err := s.db.Query(`
		SELECT date, account_type, COALESCE(model, ''),
			SUM(input_tokens), SUM(cached_tokens), SUM(cache_creation_tokens), SUM(output_tokens),
			SUM(reasoning_tokens), SUM(request_count), SUM(cost_usd)
		FROM daily_costs
		WHERE date >= ? AND date < ?
		GROUP BY date, account_type, COALESCE(model, '')
		ORDER BY date, account_type, model`, since, today)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]ModelDailyUsageEntry, 0)
	for rows.Next() {
		var entry ModelDailyUsageEntry
		if err := rows.Scan(&entry.Date, &entry.AccountType, &entry.Model,
			&entry.InputTokens, &entry.CachedTokens, &entry.CacheCreationTokens, &entry.OutputTokens,
			&entry.ReasoningTokens, &entry.RequestCount, &entry.CostUSD); err != nil {
			continue
		}
		result = append(result, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	live, err := s.db.Query(`
		SELECT account_type, COALESCE(model, ''),
			SUM(input_tokens), SUM(cached_tokens), SUM(cache_creation_tokens), SUM(output_tokens),
			SUM(reasoning_tokens), COUNT(*), SUM(cost_usd)
		FROM request_costs
		WHERE timestamp >= ?
		GROUP BY account_type, COALESCE(model, '')
		ORDER BY account_type, model`, today+"T00:00:00Z")
	if err != nil {
		return nil, err
	}
	defer live.Close()
	for live.Next() {
		entry := ModelDailyUsageEntry{Date: today}
		if err := live.Scan(&entry.AccountType, &entry.Model,
			&entry.InputTokens, &entry.CachedTokens, &entry.CacheCreationTokens, &entry.OutputTokens,
			&entry.ReasoningTokens, &entry.RequestCount, &entry.CostUSD); err == nil {
			result = append(result, entry)
		}
	}
	if err := live.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// getAllAccountDailyCosts returns all rolled-up history plus today's live rows.
// Callers filter to the current account set before calculating pool ROI.
func (s *AnalyticsStore) getAllAccountDailyCosts() ([]AccountDailyCostEntry, error) {
	rows, err := s.db.Query(`
		SELECT date, account_id, account_type, SUM(cost_usd), SUM(request_count),
			SUM(COALESCE(input_tokens,0) + COALESCE(output_tokens,0) + CASE WHEN account_type='claude' THEN COALESCE(cached_tokens,0) ELSE 0 END)
		FROM daily_costs
		GROUP BY date, account_id, account_type
		ORDER BY date, account_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []AccountDailyCostEntry
	for rows.Next() {
		var entry AccountDailyCostEntry
		if err := rows.Scan(&entry.Date, &entry.AccountID, &entry.AccountType, &entry.CostUSD, &entry.RequestCount, &entry.Tokens); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	today := time.Now().UTC().Format("2006-01-02")
	liveRows, err := s.db.Query(`
		SELECT account_id, account_type, SUM(cost_usd), COUNT(*),
			SUM(COALESCE(input_tokens,0) + COALESCE(output_tokens,0) + CASE WHEN account_type='claude' THEN COALESCE(cached_tokens,0) ELSE 0 END)
		FROM request_costs
		WHERE timestamp >= ?
		GROUP BY account_id, account_type`, today+"T00:00:00Z")
	if err != nil {
		return nil, err
	}
	defer liveRows.Close()
	for liveRows.Next() {
		entry := AccountDailyCostEntry{Date: today}
		if err := liveRows.Scan(&entry.AccountID, &entry.AccountType, &entry.CostUSD, &entry.RequestCount, &entry.Tokens); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	if err := liveRows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// getAllTimeAccountCostStats returns all-time cost and the first date covered
// by that cost for each account.
func (s *AnalyticsStore) getAllTimeAccountCostStats() (map[string]AccountCostStats, error) {
	rows, err := s.db.Query(`
		SELECT account_id, SUM(cost_usd), MIN(date)
		FROM daily_costs
		GROUP BY account_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]AccountCostStats)
	for rows.Next() {
		var id, firstDate string
		var cost float64
		if err := rows.Scan(&id, &cost, &firstDate); err != nil {
			continue
		}
		firstSeen, _ := time.Parse("2006-01-02", firstDate)
		result[id] = AccountCostStats{CostUSD: cost, FirstSeen: firstSeen}
	}

	// Add today's un-rolled-up requests without double-counting older rows that
	// have already been copied into daily_costs.
	todayStart := time.Now().UTC().Format("2006-01-02")
	rows2, err := s.db.Query(`
		SELECT account_id, SUM(cost_usd), MIN(timestamp)
		FROM request_costs
		WHERE timestamp >= ?
		GROUP BY account_id`, todayStart+"T00:00:00Z")
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var id, firstTimestamp string
			var cost float64
			if err := rows2.Scan(&id, &cost, &firstTimestamp); err != nil {
				continue
			}
			stats := result[id]
			stats.CostUSD += cost
			if firstSeen, err := time.Parse(time.RFC3339, firstTimestamp); err == nil &&
				(stats.FirstSeen.IsZero() || firstSeen.Before(stats.FirstSeen)) {
				stats.FirstSeen = firstSeen
			}
			result[id] = stats
		}
	}

	return result, nil
}

// runDailyRollup aggregates yesterday's request_costs into daily_costs and prunes old data.
func (s *AnalyticsStore) runDailyRollup() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")

	// Roll up request_costs for yesterday into daily_costs
	_, err := s.db.Exec(`
		INSERT INTO daily_costs (date, account_id, account_type, model,
			input_tokens, cached_tokens, cache_creation_tokens, output_tokens, reasoning_tokens, request_count, cost_usd)
		SELECT
			? as date,
			account_id,
			account_type,
			COALESCE(model, '') as model,
			SUM(input_tokens),
			SUM(cached_tokens),
			SUM(cache_creation_tokens),
			SUM(output_tokens),
			SUM(reasoning_tokens),
			COUNT(*),
			SUM(cost_usd)
		FROM request_costs
		WHERE timestamp >= ? AND timestamp < ?
		GROUP BY account_id, account_type, COALESCE(model, '')
		ON CONFLICT(date, account_id, model) DO UPDATE SET
			account_type = excluded.account_type,
			input_tokens = excluded.input_tokens,
			cached_tokens = excluded.cached_tokens,
			cache_creation_tokens = excluded.cache_creation_tokens,
			output_tokens = excluded.output_tokens,
			reasoning_tokens = excluded.reasoning_tokens,
			request_count = excluded.request_count,
			cost_usd = excluded.cost_usd`,
		yesterday, yesterday+"T00:00:00Z", now.Format("2006-01-02")+"T00:00:00Z")
	if err != nil {
		log.Printf("analytics: daily rollup failed: %v", err)
		return
	}

	// Prune old request_costs (keep last 30 days)
	cutoff := now.AddDate(0, 0, -30).Format("2006-01-02") + "T00:00:00Z"
	result, err := s.db.Exec(`DELETE FROM request_costs WHERE timestamp < ?`, cutoff)
	if err != nil {
		log.Printf("analytics: prune failed: %v", err)
		return
	}
	if n, _ := result.RowsAffected(); n > 0 {
		log.Printf("analytics: pruned %d old request_costs rows", n)
	}
}

// startDailyRollup runs the rollup once at startup and then daily at midnight UTC.
func (s *AnalyticsStore) startDailyRollup() {
	// Run once at startup to catch up
	go func() {
		time.Sleep(10 * time.Second) // brief delay to let startup finish
		s.runDailyRollup()
	}()

	go func() {
		for {
			// Sleep until next midnight UTC
			now := time.Now().UTC()
			next := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 5, 0, 0, time.UTC)
			time.Sleep(time.Until(next))
			s.runDailyRollup()
		}
	}()
}

// seedFromBoltDB backfills daily_costs from historical BoltDB request data.
// Only runs if daily_costs is empty (first time setup).
func (s *AnalyticsStore) seedFromBoltDB(store *usageStore, pricing *PricingData) {
	if s == nil || store == nil || store.db == nil || pricing == nil {
		return
	}

	// Check if we already have data
	var count int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM daily_costs`).Scan(&count); err != nil || count > 0 {
		return
	}

	log.Printf("analytics: seeding from BoltDB historical data...")

	// Aggregate: date -> accountID -> model -> {tokens, cost}
	type aggKey struct {
		date, accountID, accountType, model string
	}
	type aggVal struct {
		input, cached, cacheCreation, output, reasoning, count int64
		cost                                                   float64
	}
	agg := make(map[aggKey]*aggVal)
	var totalRequests int64

	err := store.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketUsageRequests))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var ru RequestUsage
			if err := decodeRequestUsage(v, &ru); err != nil {
				return nil // skip bad records
			}
			if ru.InputTokens == 0 && ru.OutputTokens == 0 {
				return nil
			}
			totalRequests++

			date := ru.Timestamp.UTC().Format("2006-01-02")
			model := ru.Model
			accType := string(ru.AccountType)

			costUSD := pricing.calculateCost(ru)

			key := aggKey{date, ru.AccountID, accType, model}
			if v, ok := agg[key]; ok {
				v.input += ru.InputTokens
				v.cached += ru.CachedInputTokens
				v.cacheCreation += ru.CacheCreationTokens
				v.output += ru.OutputTokens
				v.reasoning += ru.ReasoningTokens
				v.count++
				v.cost += costUSD
			} else {
				agg[key] = &aggVal{
					input:         ru.InputTokens,
					cached:        ru.CachedInputTokens,
					cacheCreation: ru.CacheCreationTokens,
					output:        ru.OutputTokens,
					reasoning:     ru.ReasoningTokens,
					count:         1,
					cost:          costUSD,
				}
			}
			return nil
		})
	})
	if err != nil {
		log.Printf("analytics: seed scan failed: %v", err)
		return
	}

	if len(agg) == 0 {
		log.Printf("analytics: no historical data to seed")
		return
	}

	// Batch insert into daily_costs
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("analytics: seed transaction failed: %v", err)
		return
	}

	stmt, err := tx.Prepare(`
		INSERT INTO daily_costs (date, account_id, account_type, model,
			input_tokens, cached_tokens, cache_creation_tokens, output_tokens, reasoning_tokens, request_count, cost_usd)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(date, account_id, model) DO UPDATE SET
			input_tokens = input_tokens + excluded.input_tokens,
			cached_tokens = cached_tokens + excluded.cached_tokens,
			cache_creation_tokens = cache_creation_tokens + excluded.cache_creation_tokens,
			output_tokens = output_tokens + excluded.output_tokens,
			reasoning_tokens = reasoning_tokens + excluded.reasoning_tokens,
			request_count = request_count + excluded.request_count,
			cost_usd = cost_usd + excluded.cost_usd`)
	if err != nil {
		tx.Rollback()
		log.Printf("analytics: seed prepare failed: %v", err)
		return
	}
	defer stmt.Close()

	var totalCost float64
	for key, val := range agg {
		_, err := stmt.Exec(key.date, key.accountID, key.accountType, key.model,
			val.input, val.cached, val.cacheCreation, val.output, val.reasoning, val.count, val.cost)
		if err != nil {
			log.Printf("analytics: seed insert failed for %s/%s: %v", key.date, key.accountID, err)
		}
		totalCost += val.cost
	}

	if err := tx.Commit(); err != nil {
		log.Printf("analytics: seed commit failed: %v", err)
		return
	}

	log.Printf("analytics: seeded %d daily aggregates from %d historical requests, total cost $%.2f", len(agg), totalRequests, totalCost)
}

// Close closes the underlying database connection.
func (s *AnalyticsStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if s.writeCh != nil && s.asyncWrites.Load() {
		close(s.writeCh)
		<-s.writeDone
		s.writeCh = nil
	}
	return s.db.Close()
}
