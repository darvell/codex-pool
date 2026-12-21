package main

// Quota-waste insights deliberately consume provider-owned UsageSnapshot values.
// They never make a provider request and are independent from quota intelligence.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	quotaWasteObservationInterval = 5 * time.Minute
	quotaWasteRetentionDays       = 180
	quotaWasteSchemaVersion       = 1
	quotaWasteReserve             = 0.20
)

type quotaWasteObservation struct {
	ObservedAt       string
	SourceObservedAt string
	AccountID        string
	SeatID           string
	Provider         string
	Plan             string
	WindowKey        string
	WindowKind       string
	Used             *float64
	ResetAt          *string
	Source           string
	Health           string
	Fresh            bool
}

type quotaResetBound struct {
	At     string  `json:"at"`
	Unused float64 `json:"unused_percent"`
}

type quotaWasteWindow struct {
	Key            string   `json:"key"`
	Kind           string   `json:"kind"`
	UsedFraction   *float64 `json:"used_fraction,omitempty"`
	Remaining      *float64 `json:"remaining_fraction,omitempty"`
	ResetAt        *string  `json:"reset_at,omitempty"`
	LastObservedAt string   `json:"last_observed_at"`
	Status         string   `json:"status"`
	// UnusedPercent is only populated for a confirmed, closed window. The
	// current window's remaining quota is deliberately not called waste.
	UnusedPercent           *float64          `json:"unused_percent,omitempty"`
	ClosedWindowCount       int               `json:"closed_window_count,omitempty"`
	LastClosedAt            *string           `json:"last_closed_at,omitempty"`
	ClosedMeanUnusedPercent *float64          `json:"closed_mean_unused_percent,omitempty"`
	RecentResets            []quotaResetBound `json:"recent_resets,omitempty"`
	LastClosedUnusedPercent *float64          `json:"last_closed_unused_percent,omitempty"`
	Confidence              string            `json:"confidence"`
	Source                  string            `json:"source"`
}

type quotaWasteAccount struct {
	ID       string             `json:"id"`
	SeatID   string             `json:"seat_id,omitempty"`
	Provider string             `json:"provider"`
	Plan     string             `json:"plan,omitempty"`
	Status   string             `json:"status"`
	Health   string             `json:"health"`
	Windows  []quotaWasteWindow `json:"windows"`
}

type quotaWasteCandidate struct {
	UsableSamples      int      `json:"usable_samples"`
	ObservationCount   int      `json:"observation_count"`
	ObservedPeak       *float64 `json:"observed_peak,omitempty"`
	SeatID             string   `json:"seat_id"`
	Provider           string   `json:"provider"`
	Plan               string   `json:"plan"`
	RemovesAccounts    []string `json:"removes_accounts"`
	Eligibility        string   `json:"eligibility"`
	Rationale          []string `json:"rationale"`
	Confidence         string   `json:"confidence"`
	ProjectedPeakLoad  *float64 `json:"projected_peak_load,omitempty"`
	MonthlySavingKnown bool     `json:"monthly_saving_known"`
	Independent        bool     `json:"independent_scenario"`
	ReviewBurden       float64  `json:"review_burden"`
}

type quotaWasteResponse struct {
	SchemaVersion int                   `json:"schema_version"`
	GeneratedAt   time.Time             `json:"generated_at"`
	Days          int                   `json:"days"`
	Accounts      []quotaWasteAccount   `json:"accounts"`
	Candidates    []quotaWasteCandidate `json:"candidates"`
	Coverage      map[string]any        `json:"coverage"`
	Gaps          []string              `json:"gaps"`
	Confidence    string                `json:"confidence"`
	Methodology   string                `json:"methodology"`
	Warning       string                `json:"warning"`
}

func createQuotaWasteTables(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS quota_waste_observations (
		observed_at TEXT NOT NULL, account_id TEXT NOT NULL, seat_id TEXT NOT NULL,
		provider TEXT NOT NULL, plan TEXT NOT NULL, window_key TEXT NOT NULL,
		window_kind TEXT NOT NULL, used_fraction REAL, reset_at TEXT, source TEXT NOT NULL,
		source_observed_at TEXT, health TEXT NOT NULL, fresh INTEGER NOT NULL, schema_version INTEGER NOT NULL,
		PRIMARY KEY (observed_at, account_id, window_key)
	);
	CREATE TABLE IF NOT EXISTS codex_route_intervals (
        observed_at TEXT NOT NULL, account_id TEXT NOT NULL, new_picks INTEGER NOT NULL,
        affinity_hits INTEGER NOT NULL, fallbacks INTEGER NOT NULL, PRIMARY KEY(observed_at,account_id)
    );
    CREATE VIEW IF NOT EXISTS codex_route_velocity AS
    WITH samples AS (
        SELECT observed_at,account_id,plan,health,used_fraction,source_observed_at,reset_at,
          lag(used_fraction) OVER w AS prev_used,lag(reset_at) OVER w AS prev_reset,
          lag(source_observed_at) OVER w AS prev_source
        FROM quota_waste_observations WHERE provider='codex' AND window_key='secondary' AND fresh=1
        WINDOW w AS (PARTITION BY account_id,seat_id,plan ORDER BY observed_at)
    ) SELECT r.*,s.plan,s.health,s.used_fraction,
        CASE WHEN abs(unixepoch(reset_at)-unixepoch(prev_reset)) <= 5 AND used_fraction >= prev_used
          AND unixepoch(source_observed_at)>unixepoch(prev_source)
        THEN (used_fraction-prev_used)*360000.0/(unixepoch(source_observed_at)-unixepoch(prev_source)) END AS weekly_points_per_hour
      FROM codex_route_intervals r LEFT JOIN samples s USING(observed_at,account_id);
	CREATE INDEX IF NOT EXISTS idx_quota_waste_observed ON quota_waste_observations(observed_at);
	CREATE INDEX IF NOT EXISTS idx_quota_waste_account ON quota_waste_observations(account_id, observed_at);`)
	if err != nil {
		return err
	}
	return ensureAnalyticsColumn(db, "quota_waste_observations", "source_observed_at", "TEXT")
}

func (s *AnalyticsStore) recordQuotaWasteObservations(rows []quotaWasteObservation, picks map[string]codexRouteCounts) error {
	if s == nil || s.db == nil || len(rows) == 0 {
		return fmt.Errorf("analytics unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for id, c := range picks {
		if _, err = tx.Exec(`INSERT INTO codex_route_intervals VALUES(?,?,?,?,?)`, rows[0].ObservedAt, hashAccountID(id), c.New, c.Affinity, c.Fallback); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if _, err = tx.Exec(`DELETE FROM codex_route_intervals WHERE observed_at < datetime('now', ?)`, fmt.Sprintf("-%d days", quotaWasteRetentionDays)); err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, row := range rows {
		_, err = tx.Exec(`INSERT OR IGNORE INTO quota_waste_observations
		(observed_at,account_id,seat_id,provider,plan,window_key,window_kind,used_fraction,reset_at,source,source_observed_at,health,fresh,schema_version)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, row.ObservedAt, row.AccountID, row.SeatID, row.Provider, row.Plan,
			row.WindowKey, row.WindowKind, row.Used, row.ResetAt, row.Source, row.SourceObservedAt, row.Health, boolInt(row.Fresh), quotaWasteSchemaVersion)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if _, err = tx.Exec(`DELETE FROM quota_waste_observations WHERE observed_at < datetime('now', ?)`, fmt.Sprintf("-%d days", quotaWasteRetentionDays)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// Missing usage remains NULL; zero is retained only when the provider explicitly
// supplied that field. Idle, disabled, and dead accounts are included.
func quotaWasteObservationRowsWithSeats(accounts []*Account, now time.Time, linkedSeats map[string]string) []quotaWasteObservation {
	at := now.UTC().Format(time.RFC3339Nano)
	out := make([]quotaWasteObservation, 0, len(accounts)*2)
	for _, a := range accounts {
		if a == nil {
			continue
		}
		a.mu.Lock()
		id, typ, plan := a.ID, a.Type, strings.TrimSpace(a.PlanType)
		seat := subscriptionIdentityLocked(a)
		if linkedSeats != nil {
			if linked, ok := linkedSeats[id]; ok && linked != "" {
				seat = linked
			}
		}
		u := a.Usage
		health := "healthy"
		if a.Disabled {
			health = "disabled"
		} else if a.Dead {
			health = "dead"
		} else if !a.RateLimitUntil.IsZero() && a.RateLimitUntil.After(now) {
			health = "cooldown"
		} else if a.NeedsVerification || a.HealthError != "" || accountOverloadedLocked(a, now) {
			health = "degraded"
		}
		if seat == "" {
			seat = "account:" + id
		}
		a.mu.Unlock()
		id = hashAccountID(id)
		seat = hashAccountID(seat)
		add := func(key, kind string, set bool, used float64, reset time.Time) {
			var p *float64
			if set {
				if used < 0 {
					used = 0
				}
				if used > 1 {
					used = 1
				}
				p = &used
			}
			var rp *string
			if !reset.IsZero() {
				v := reset.UTC().Format(time.RFC3339Nano)
				rp = &v
			}
			fresh := !u.RetrievedAt.IsZero() && now.Sub(u.RetrievedAt) <= 2*quotaWasteObservationInterval
			sourceAt := ""
			if !u.RetrievedAt.IsZero() {
				sourceAt = u.RetrievedAt.UTC().Format(time.RFC3339Nano)
			}
			out = append(out, quotaWasteObservation{ObservedAt: at, SourceObservedAt: sourceAt, AccountID: id, SeatID: seat, Provider: string(typ), Plan: plan, WindowKey: key, WindowKind: kind, Used: p, ResetAt: rp, Source: u.Source, Health: health, Fresh: fresh})
		}
		primary, secondary := u.primarySet, u.secondarySet
		if typ == AccountTypeClaude {
			primary, secondary = u.claudeFiveHour != nil, u.claudeSevenDay != nil
			if primary {
				u.PrimaryUsed, u.PrimaryResetAt = u.claudeFiveHour.used, u.claudeFiveHour.reset
			}
			if secondary {
				u.SecondaryUsed, u.SecondaryResetAt = u.claudeSevenDay.used, u.claudeSevenDay.reset
			}
		}
		if primary {
			add("primary", "scheduled", true, u.PrimaryUsed, u.PrimaryResetAt)
		}
		if secondary {
			add("secondary", "scheduled", true, u.SecondaryUsed, u.SecondaryResetAt)
		}
		if !primary && !secondary {
			add("opaque", "opaque", false, 0, time.Time{})
		}
	}
	return out
}

func (h *proxyHandler) recordQuotaWasteSnapshot(now time.Time) error {
	if h == nil || h.analyticsStore == nil || h.pool == nil {
		return nil
	}
	accounts := h.pool.allAccounts()
	linkedSeats, err := h.analyticsStore.quotaWasteSubscriptionSeats()
	if err != nil {
		return fmt.Errorf("resolve quota subscription seats: %w", err)
	}
	rows := quotaWasteObservationRowsWithSeats(accounts, now, linkedSeats)
	p := h.pool
	p.mu.Lock()
	picks := p.routeCounts
	p.routeCounts = make(map[string]codexRouteCounts, len(accounts))
	p.mu.Unlock()
	for _, a := range accounts {
		if a != nil && a.Type == AccountTypeCodex {
			if _, ok := picks[a.ID]; !ok {
				if picks == nil {
					picks = make(map[string]codexRouteCounts)
				}
				picks[a.ID] = codexRouteCounts{}
			}
		}
	}
	if err = h.analyticsStore.recordQuotaWasteObservations(rows, picks); err != nil {
		p.mu.Lock()
		for id, c := range picks {
			v := p.routeCounts[id]
			v.New += c.New
			v.Affinity += c.Affinity
			v.Fallback += c.Fallback
			p.routeCounts[id] = v
		}
		p.mu.Unlock()
	}
	return err
}

func (h *proxyHandler) startQuotaWasteObserver() {
	if h == nil || h.analyticsStore == nil {
		return
	}
	go func() {
		observe := func(now time.Time) {
			if err := h.recordQuotaWasteSnapshot(now); err != nil {
				log.Printf("analytics: quota observation failed: %v", err)
			}
		}
		observe(time.Now())
		t := time.NewTicker(quotaWasteObservationInterval)
		defer t.Stop()
		for now := range t.C {
			observe(now)
		}
	}()
}

func (s *AnalyticsStore) quotaWasteSeatHashes() (map[string]string, error) {
	aliases := map[string]string{}
	if s == nil || s.db == nil {
		return aliases, fmt.Errorf("analytics unavailable")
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
		aliases[hashAccountID(accountID)] = hashAccountID(seatID)
	}
	return aliases, rows.Err()
}

func (s *AnalyticsStore) scanQuotaWaste(ctx context.Context, now time.Time, days int, visit func(quotaWasteObservation)) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("analytics unavailable")
	}
	since := now.AddDate(0, 0, -days)
	// RFC3339Nano omits trailing zeroes. Search whole UTC seconds using the index,
	// then parse the two boundary seconds to avoid sorting Z after the fraction.
	const second = "2006-01-02T15:04:05"
	start, end := since.Format(second), now.Format(second)
	rows, err := s.db.QueryContext(ctx, `SELECT observed_at,account_id,seat_id,provider,plan,window_key,window_kind,used_fraction,reset_at,source,COALESCE(source_observed_at,''),health,fresh
		FROM quota_waste_observations WHERE observed_at >= ? AND observed_at < ? ORDER BY observed_at,account_id,window_key`, start, now.Add(time.Second).Format(second))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r quotaWasteObservation
		var used sql.NullFloat64
		var reset sql.NullString
		var fresh int
		if err := rows.Scan(&r.ObservedAt, &r.AccountID, &r.SeatID, &r.Provider, &r.Plan, &r.WindowKey, &r.WindowKind, &used, &reset, &r.Source, &r.SourceObservedAt, &r.Health, &fresh); err != nil {
			return err
		}
		if strings.HasPrefix(r.ObservedAt, start) || strings.HasPrefix(r.ObservedAt, end) {
			at, err := time.Parse(time.RFC3339Nano, r.ObservedAt)
			if err != nil || at.Before(since) || at.After(now) {
				continue
			}
		}
		if used.Valid {
			v := used.Float64
			r.Used = &v
		}
		if reset.Valid {
			v := reset.String
			r.ResetAt = &v
		}
		r.Fresh = fresh != 0
		visit(r)
	}
	return rows.Err()
}

type quotaWindowHistory struct {
	latest quotaWasteObservation
	closed int
	sum    float64
	recent []quotaResetBound
}

type quotaSeatKey struct{ id, provider, plan string }
type quotaSeatSamples struct {
	load                   float64
	samples, reviewSamples int
	observations, usable   int
	observedPeak           float64
	stale                  bool
}

type quotaHistory struct {
	first, last  string
	count, fresh int
	windows      map[[2]string]*quotaWindowHistory
	seats        map[quotaSeatKey]*quotaSeatSamples
	latest       map[string]quotaWasteObservation
}

func newQuotaHistory() *quotaHistory {
	return &quotaHistory{windows: make(map[[2]string]*quotaWindowHistory), seats: make(map[quotaSeatKey]*quotaSeatSamples), latest: make(map[string]quotaWasteObservation)}
}

func (h *quotaHistory) add(r quotaWasteObservation) {
	if h.count == 0 {
		h.first = r.ObservedAt
	}
	h.last = r.ObservedAt
	h.count++
	if r.Fresh {
		h.fresh++
	}
	h.latest[r.AccountID] = r
	key := quotaSeatKey{r.SeatID, r.Provider, r.Plan}
	s := h.seats[key]
	if s == nil {
		s = &quotaSeatSamples{}
		h.seats[key] = s
	}
	s.observations++
	if r.Fresh && r.Used != nil && r.WindowKind == "scheduled" && r.SourceObservedAt != "" {
		s.usable++
		s.observedPeak = max(s.observedPeak, *r.Used)
	} else if r.ObservedAt != "" {
		s.stale = true
	}
	if r.Used != nil {
		s.load = max(s.load, *r.Used)
		s.samples++
		if r.Health != "" && r.Health != "healthy" {
			s.reviewSamples++
		}
	}
	windowID := [2]string{r.AccountID, r.WindowKey}
	w := h.windows[windowID]
	if w == nil {
		w = &quotaWindowHistory{}
		h.windows[windowID] = w
	}
	prev := w.latest
	w.latest = r
	if r.ObservedAt != "" && !s.stale {
		if prev.ObservedAt == "" {
			s.stale = r.ObservedAt != h.first
		} else {
			last, e1 := time.Parse(time.RFC3339Nano, prev.ObservedAt)
			now, e2 := time.Parse(time.RFC3339Nano, r.ObservedAt)
			s.stale = e1 != nil || e2 != nil || now.Sub(last) > 3*quotaWasteObservationInterval || prev.SeatID != r.SeatID || prev.Plan != r.Plan
		}
	}
	if prev.WindowKind != "scheduled" || r.WindowKind != "scheduled" || prev.SeatID != r.SeatID || prev.Provider != r.Provider || prev.Plan != r.Plan || !prev.Fresh || !r.Fresh || prev.Used == nil || r.Used == nil || prev.ResetAt == nil || r.ResetAt == nil || *prev.ResetAt == *r.ResetAt {
		return
	}
	before, e1 := time.Parse(time.RFC3339Nano, prev.SourceObservedAt)
	after, e2 := time.Parse(time.RFC3339Nano, r.SourceObservedAt)
	reset, e3 := time.Parse(time.RFC3339Nano, *prev.ResetAt)
	next, e4 := time.Parse(time.RFC3339Nano, *r.ResetAt)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || !before.Before(reset) || after.Before(reset) || !next.After(after) || after.Sub(before) > 3*quotaWasteObservationInterval {
		return
	}
	// Usage may have increased between the final reading and reset. This is an upper bound.
	bound := (1 - *prev.Used) * 100
	w.closed++
	w.sum += bound
	if len(w.recent) == 8 {
		w.recent = w.recent[1:]
	}
	w.recent = append(w.recent, quotaResetBound{At: *prev.ResetAt, Unused: bound})
}

func (h *quotaHistory) displayRows() []quotaWasteAccount {
	accounts := map[string]*quotaWasteAccount{}
	for id, r := range h.latest {
		accounts[id] = &quotaWasteAccount{ID: id, SeatID: r.SeatID, Provider: r.Provider, Plan: r.Plan, Health: r.Health, Status: "gathering"}
	}
	for _, history := range h.windows {
		r := history.latest
		a := accounts[r.AccountID]
		w := quotaWasteWindow{Key: r.WindowKey, Kind: r.WindowKind, LastObservedAt: r.ObservedAt, Status: "gathering", Confidence: "low", Source: r.Source, ClosedWindowCount: history.closed, RecentResets: history.recent}
		if history.closed > 0 {
			last := history.recent[len(history.recent)-1]
			mean := history.sum / float64(history.closed)
			w.LastClosedAt = &last.At
			w.LastClosedUnusedPercent = &last.Unused
			w.ClosedMeanUnusedPercent = &mean
		}
		if r.ObservedAt == h.last && r.Used != nil {
			if r.Fresh && r.WindowKind == "scheduled" {
				a.Status = "open"
			} else if a.Status != "open" {
				a.Status = "stale"
			}
		}
		if r.Used != nil {
			v := *r.Used
			w.UsedFraction = &v
			rem := 1 - v
			w.Remaining = &rem
		}
		if r.ResetAt != nil {
			v := *r.ResetAt
			w.ResetAt = &v
		}
		if r.Used == nil {
			w.Status = "gathering"
		} else if !r.Fresh || r.ObservedAt != h.last {
			w.Status = "stale"
		} else if r.WindowKind != "scheduled" {
			w.Status = "gathering"
		} else {
			w.Status = "open"
			w.Confidence = "medium"
		}
		// A reset starts a new open window. Never label its current remaining
		// quota as unused; only the bounded closed summary carries waste.
		a.Windows = append(a.Windows, w)
	}
	out := make([]quotaWasteAccount, 0, len(accounts))
	for _, a := range accounts {
		sort.Slice(a.Windows, func(i, j int) bool { return a.Windows[i].Key < a.Windows[j].Key })
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (h *quotaHistory) candidates(accounts []quotaWasteAccount) []quotaWasteCandidate {
	type seat struct {
		provider, plan, key string
		ids                 []string
		quotaSeatSamples
		unhealthy bool
	}
	seats := map[quotaSeatKey]*seat{}
	for _, a := range accounts {
		// Retain historical logins in reset history, not as spare capacity today.
		if r, ok := h.latest[a.ID]; ok && r.ObservedAt != h.last {
			continue
		}
		k := quotaSeatKey{a.SeatID, a.Provider, a.Plan}
		s := seats[k]
		if s == nil {
			s = &seat{key: strings.Join([]string{k.id, k.provider, k.plan}, "\x00"), provider: a.Provider, plan: a.Plan}
			if samples := h.seats[k]; samples != nil {
				s.quotaSeatSamples = *samples
			}
			if k.id == "" || k.plan == "" {
				s.stale = true
			}
			seats[k] = s
		}
		if latest, ok := h.latest[a.ID]; ok && (latest.Used == nil || h.first == h.last) {
			s.stale = true
		}
		s.ids = append(s.ids, a.ID)
		if a.Health == "disabled" || a.Health == "dead" || a.Health == "cooldown" {
			s.stale = true
		}
		if a.Health != "healthy" {
			s.unhealthy = true
		}
	}
	for _, s := range seats {
		if s.unhealthy && s.samples > 0 && s.reviewSamples == 0 {
			s.reviewSamples = s.samples
		}
	}
	// Compatibility pool is provider + plan. Each output remains an independent
	// one-seat scenario and therefore is never combinable with another output.
	pools := map[string][]*seat{}
	for _, s := range seats {
		pools[s.provider+"\x00"+s.plan] = append(pools[s.provider+"\x00"+s.plan], s)
	}
	out := []quotaWasteCandidate{}
	for _, pool := range pools {
		if len(pool) < 2 {
			continue
		}
		total, known := 0.0, true
		for _, s := range pool {
			total += s.load
			known = known && s.samples > 0 && !s.stale
		}
		for _, removed := range pool {
			reviewBurden := 0.0
			if removed.samples > 0 {
				reviewBurden = float64(removed.reviewSamples) / float64(removed.samples)
			}
			c := quotaWasteCandidate{SeatID: hashAccountID(removed.key), Provider: removed.provider, Plan: removed.plan, RemovesAccounts: append([]string(nil), removed.ids...), Independent: true, Eligibility: "insufficient_evidence", Confidence: "low", ReviewBurden: reviewBurden, Rationale: []string{"each scenario removes one paid seat, not one login; scenarios are not additive", "modelled from the maximum observed quota sample with a 20% reserve; this is not a peak-tested replay"}}
			c.ObservationCount = removed.observations
			c.UsableSamples = removed.usable
			if removed.usable > 0 {
				c.ObservedPeak = &removed.observedPeak
			}
			if !known {
				c.Rationale = append(c.Rationale, "complete quota history is unavailable")
				out = append(out, c)
				continue
			}
			remaining := len(pool) - 1
			// Removing a seat does not remove the demand it was serving. The
			// candidate's observed load must be redistributed across the
			// remaining seats, so total demand stays constant.
			peak := total / float64(remaining)
			c.ProjectedPeakLoad = &peak
			if peak > 1-quotaWasteReserve {
				c.Rationale = append(c.Rationale, "observed load would exceed the 20% reserve after redistribution")
				out = append(out, c)
				continue
			}
			c.Eligibility = "modelled_safe"
			c.Confidence = "medium"
			if reviewBurden > 0 {
				c.Rationale = append(c.Rationale, fmt.Sprintf("%d/%d observed samples require review; this health evidence is not a safety pass", removed.reviewSamples, removed.samples))
			} else {
				c.Rationale = append(c.Rationale, "observed samples support a conservative single-seat redistribution within the 20% reserve")
			}
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Eligibility == "modelled_safe" && out[j].Eligibility == "modelled_safe" && out[i].ReviewBurden != out[j].ReviewBurden {
			return out[i].ReviewBurden > out[j].ReviewBurden
		}
		return out[i].SeatID < out[j].SeatID
	})
	return out
}

func (h *proxyHandler) handleQuotaWaste(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.analyticsStore == nil || h.analyticsStore.db == nil {
		respondJSONError(w, http.StatusServiceUnavailable, "quota-waste analytics unavailable")
		return
	}
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 90 {
			respondJSONError(w, http.StatusBadRequest, "days must be between 1 and 90")
			return
		}
		days = n
	}
	seatHashes, err := h.analyticsStore.quotaWasteSeatHashes()
	if err != nil {
		respondJSONError(w, http.StatusServiceUnavailable, "quota-waste analytics unavailable")
		return
	}
	now := time.Now().UTC()
	history := newQuotaHistory()
	err = h.analyticsStore.scanQuotaWaste(r.Context(), now, days, func(row quotaWasteObservation) {
		if seat := seatHashes[row.AccountID]; seat != "" {
			row.SeatID = seat
		}
		history.add(row)
	})
	if err != nil {
		respondJSONError(w, http.StatusServiceUnavailable, "quota-waste analytics unavailable")
		return
	}
	accounts := history.displayRows()
	last, _ := time.Parse(time.RFC3339Nano, history.last)
	stopped := history.count > 0 && now.Sub(last) > 3*quotaWasteObservationInterval
	if stopped {
		for _, sample := range history.seats {
			sample.stale = true
		}
		for i := range accounts {
			accounts[i].Status = "stale"
			for j := range accounts[i].Windows {
				w := &accounts[i].Windows[j]
				w.Status = "stale"
				w.Confidence = "low"
			}
		}
	}
	candidates := history.candidates(accounts)
	coverage := map[string]any{"observations": history.count, "fresh_observations": history.fresh, "accounts": len(accounts), "days": days, "first_observed_at": history.first, "last_observed_at": history.last}
	gaps := []string{}
	if stopped {
		gaps = append(gaps, "the latest sample is more than 15 minutes old")
	}
	if history.count == 0 {
		gaps = append(gaps, "history is still gathering; no observations are available")
	}
	if history.fresh < history.count {
		gaps = append(gaps, "some provider snapshots are stale")
	}
	if history.count < 2 {
		gaps = append(gaps, "startup/restart or partial windows are unknown")
	}
	respondJSON(w, quotaWasteResponse{SchemaVersion: quotaWasteSchemaVersion, GeneratedAt: now, Days: days, Accounts: accounts, Candidates: candidates, Coverage: coverage, Gaps: gaps, Confidence: func() string {
		if len(gaps) == 0 {
			return "medium"
		}
		return "low"
	}(), Methodology: "Independent five-minute observations of provider-owned snapshots. Expired unused quota is bounded only at a confirmed scheduled reset; sliding, opaque and unmetered limits are not converted to tokens or dollars.", Warning: "Candidate scenarios are independent and not additive. Removing an account does not cure load-induced risk; review and health evidence remain operator decisions."})
}
