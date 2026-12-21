package main

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type impactSample struct {
	at, reset time.Time
	used      float64
	plan      string
}
type impactSpan struct {
	start, end int64
	points     float64
	active     map[*impactRow]bool
}
type impactKey struct{ kind, person, label string }
type impactRow struct {
	Kind      string  `json:"kind"`
	Person    string  `json:"person,omitempty"`
	Label     string  `json:"label"`
	Only      float64 `json:"only"`
	Shared    float64 `json:"shared"`
	Events    int     `json:"events"`
	Billable  int64   `json:"billable"`
	Cached    int64   `json:"cached"`
	Output    int64   `json:"output"`
	Reasoning int64   `json:"reasoning"`
	Value     float64 `json:"value"`
	Last      int64   `json:"last"`
}
type impactSeat struct {
	Accounts []string           `json:"accounts"`
	Plan     string             `json:"plan"`
	Points   float64            `json:"points"`
	Mixed    map[string]float64 `json:"mixed"`
	Steps    int                `json:"steps"`
	Seconds  int64              `json:"seconds"`
	Latest   int64              `json:"latest"`
	Breaks   int                `json:"breaks"`
	Rows     []*impactRow       `json:"rows"`
	samples  []impactSample
	spans    []impactSpan
	rows     map[impactKey]*impactRow
}

// Flat samples do not mean free requests. Retain the whole run until the
// next tick; never assign a rounded tick to the request that exposed it.
func (s *impactSeat) intervals() {
	sort.Slice(s.samples, func(i, j int) bool { return s.samples[i].at.Before(s.samples[j].at) })
	var last impactSample
	var start int64
	for _, x := range s.samples {
		if x.at.Equal(last.at) {
			continue
		}
		if last.at.IsZero() || x.plan != last.plan || x.at.Sub(last.at) > 3*quotaWasteObservationInterval || x.reset.Sub(last.reset).Abs() > 5*time.Second || !x.at.Before(last.reset) || x.used < last.used {
			if !last.at.IsZero() {
				s.Breaks++
			}
			start = x.at.UnixNano()
		} else {
			s.Seconds += int64(x.at.Sub(last.at) / time.Second)
			if x.used > last.used {
				points := (x.used - last.used) * 100
				s.spans = append(s.spans, impactSpan{start, x.at.UnixNano(), points, make(map[*impactRow]bool)})
				s.Points += points
				s.Steps++
				start = x.at.UnixNano()
			}
		}
		last = x
		s.Latest = x.at.UnixMilli()
		s.Plan = x.plan
	}
}

func (s *impactSeat) record(at int64, person, model, origin string, billable, cached, output, reasoning int64, value float64) {
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].end >= at })
	for _, key := range []impactKey{{"login", person, ""}, {"model", "", model}, {"workload", person, model}, {"origin", person, origin}} {
		row := s.rows[key]
		if row == nil {
			row = &impactRow{Kind: key.kind, Person: key.person, Label: key.label}
			s.rows[key] = row
			s.Rows = append(s.Rows, row)
		}
		row.Events++
		row.Billable += billable
		row.Cached += cached
		row.Output += output
		row.Reasoning += reasoning
		row.Value += value
		row.Last = at / 1e6
		if i < len(s.spans) && at > s.spans[i].start {
			s.spans[i].active[row] = true
		}
	}
}
func (s *impactSeat) finish() {
	s.Mixed = make(map[string]float64)
	for _, span := range s.spans {
		counts := map[string]int{}
		for row := range span.active {
			counts[row.Kind]++
			if counts[row.Kind] == 2 {
				s.Mixed[row.Kind] += span.points
			}
		}
		for row := range span.active {
			if row.Kind != "model" && row.Person == "" || row.Kind != "login" && row.Label == "" {
				continue
			}
			if counts[row.Kind] == 1 {
				row.Only += span.points
			} else {
				row.Shared += span.points
			}
		}
	}
	sort.Strings(s.Accounts)
}

type impactReport struct {
	Seats      []*impactSeat     `json:"seats"`
	Names      map[string]string `json:"names"`
	Incomplete bool              `json:"incomplete"`
	AsOf       time.Time         `json:"as_of"`
}

func (h *proxyHandler) quotaImpact(ctx context.Context, now time.Time, provider, window string, hours int) (impactReport, error) {
	out := impactReport{Seats: []*impactSeat{}, Names: map[string]string{}, AsOf: now}
	since := now.Add(-time.Duration(hours) * time.Hour)
	ids, err := h.analyticsStore.quotaWasteSeatHashes()
	if err != nil {
		return out, err
	}
	seats := map[string]*impactSeat{}
	seatFor := func(account string) *impactSeat {
		id := ids[account]
		if id == "" {
			id = account
		}
		s := seats[id]
		if s == nil {
			s = &impactSeat{Rows: []*impactRow{}, rows: map[impactKey]*impactRow{}}
			seats[id] = s
			out.Seats = append(out.Seats, s)
		}
		return s
	}
	var samples []quotaWasteObservation
	seen := map[string]bool{}
	err = h.analyticsStore.scanQuotaWaste(ctx, now, 1, func(r quotaWasteObservation) {
		if r.Provider != provider {
			return
		}
		if observed, err := time.Parse(time.RFC3339Nano, r.ObservedAt); err != nil || observed.Before(since) {
			return
		}
		seen[r.AccountID] = true
		if ids[r.AccountID] == "" {
			ids[r.AccountID] = r.SeatID
		}
		if r.Fresh && r.WindowKey == window && r.WindowKind == "scheduled" && r.Used != nil && r.ResetAt != nil {
			samples = append(samples, r)
		}
	})
	if err != nil {
		return out, err
	}
	accounts := map[string]*impactSeat{}
	add := func(id string) *impactSeat {
		if s := accounts[id]; s != nil {
			return s
		}
		s := seatFor(id)
		accounts[id] = s
		s.Accounts = append(s.Accounts, id)
		return s
	}
	for id := range seen {
		add(id)
	}
	for _, r := range samples {
		at, e := time.Parse(time.RFC3339Nano, r.SourceObservedAt)
		if e != nil || at.Before(since) || at.After(now) {
			continue
		}
		reset, e := time.Parse(time.RFC3339Nano, *r.ResetAt)
		if e != nil || !at.Before(reset) {
			continue
		}
		s := add(r.AccountID)
		s.samples = append(s.samples, impactSample{at, reset, *r.Used, r.Plan})
	}
	for _, s := range seats {
		s.intervals()
	}
	rows, err := h.ledger.db.QueryContext(ctx, `SELECT observed_at,account_id,principal_id,COALESCE(model_normalized,''),COALESCE(origin_id,''),billable_tokens,cache_read_tokens,output_tokens,reasoning_tokens,api_equivalent_cost_usd FROM usage_events WHERE observed_at>? AND observed_at<=? AND account_type=? AND source_grain='request' ORDER BY observed_at`, since.UnixNano(), now.UnixNano(), provider)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	byAccount := map[string]*impactSeat{}
	for rows.Next() {
		var at, b, c, o, r int64
		var account, person, model, origin string
		var value float64
		if err = rows.Scan(&at, &account, &person, &model, &origin, &b, &c, &o, &r, &value); err != nil {
			return out, err
		}
		s := byAccount[account]
		if s == nil {
			s = add(hashAccountID(account))
			byAccount[account] = s
		}
		if person != "" {
			if _, ok := out.Names[person]; !ok {
				name := "Former login"
				if p := h.passport.principal(person); p != nil {
					for _, v := range []string{p.DisplayName, p.Username, p.Note, "Unnamed login"} {
						if strings.TrimSpace(v) != "" {
							name = v
							break
						}
					}
				}
				out.Names[person] = name
			}
		}
		if origin != "" {
			origin = hashAccountID(origin)[:8]
		}
		s.record(at, person, model, origin, b, c, o, r, value)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	for _, s := range seats {
		s.finish()
	}
	sort.Slice(out.Seats, func(i, j int) bool { return out.Seats[i].Accounts[0] < out.Seats[j].Accounts[0] })
	gaps, active, err := h.store.accountingGaps()
	if err != nil {
		return out, err
	}
	out.Incomplete = active != nil || h.ledger.Health().State != "CURRENT"
	for _, gap := range gaps {
		if gap.StartedAt.Before(now) && (gap.EndedAt == nil || gap.EndedAt.After(since)) {
			out.Incomplete = true
		}
	}
	return out, nil
}

func (h *proxyHandler) handleQuotaImpact(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if _, ok := h.requireOperatorAPI(w, r); !ok {
		return
	}
	q := r.URL.Query()
	provider, window := q.Get("provider"), q.Get("window")
	if window == "" {
		window = "secondary"
	}
	hours := 24
	if q.Has("hours") {
		hours, _ = strconv.Atoi(q.Get("hours"))
	}
	if provider != "codex" && provider != "claude" || window != "primary" && window != "secondary" || hours != 1 && hours != 6 && hours != 24 {
		respondJSONError(w, 400, "Choose codex or claude, primary or secondary, and 1, 6 or 24 hours")
		return
	}
	if h.analyticsStore == nil || h.ledger == nil || h.ledger.migrating.Load() || h.store == nil {
		respondJSONError(w, 503, "Quota impact unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	report, err := h.quotaImpact(ctx, time.Now().UTC(), provider, window, hours)
	if err != nil {
		respondJSONError(w, 503, "Quota impact unavailable")
		return
	}
	respondJSON(w, report)
}
