package main

import (
	"database/sql"
	"time"
)

// Subscription history is deliberately sparse: one row per account and rate
// change, not one row per day. A payment replaces the estimate for its cycle.
// Neither an OAuth plan claim nor a published list price is proof of payment.
//
// Several pool accounts can be logins to one paid subscription (a re-login
// creates a new account file). Rows sharing a subscription_id are billed as
// one subscription; rows without one are their own subscription.
type subscriptionRate struct {
	id         string
	start, end time.Time
	monthly    float64
	known      bool
}

const billingCycle = 30 * 24 * time.Hour

// subscriptionGroupSQL names the subscription a subscription_rates row bills.
const subscriptionGroupSQL = `CASE WHEN subscription_id = '' THEN 'account:' || account_id ELSE subscription_id END`

type economicsSummary struct {
	Since                  string  `json:"since"`
	APIValue               float64 `json:"api_value"`
	SubscriptionSpend      float64 `json:"subscription_spend"`
	RecentAPIValue         float64 `json:"recent_api_value"`
	RecentSubscriptionCost float64 `json:"recent_subscription_cost"`
	CurrentMonthly         float64 `json:"current_monthly"`
	EstimatedCycles        int     `json:"estimated_cycles"`
	RecordedCycles         int     `json:"recorded_cycles"`
	UnknownAccounts        int     `json:"unknown_accounts"`
	UncoveredValue         float64 `json:"uncovered_value"`
}

func (s *AnalyticsStore) syncSubscriptionRates(accounts []*Account, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	seen := make(map[string]bool)
	firstUsage, err := s.getAllTimeAccountCostStats()
	if err != nil {
		return err
	}
	for _, a := range accounts {
		a.mu.Lock()
		id, typ, plan, added := a.ID, a.Type, a.PlanType, a.AddedAt
		identity := subscriptionIdentityLocked(a)
		a.mu.Unlock()
		seen[id] = true
		amount, _ := getSubscriptionCost(typ, accountPlanForSubscription(plan))
		// A zero lookup may mean a free plan, an unknown paid tier, or an
		// API-key account with separate billing. None proves zero spend.
		known := amount > 0
		if identity != "" {
			// Rows linked by an operator keep their subscription.
			if _, err := tx.Exec(`UPDATE subscription_rates SET subscription_id = ? WHERE account_id = ? AND subscription_id = ''`, identity, id); err != nil {
				return err
			}
		}
		var start, source, subscription string
		var oldAmount float64
		var oldKnown bool
		err := tx.QueryRow(`SELECT start_at, monthly_usd, known, source, subscription_id FROM subscription_rates WHERE account_id = ? AND end_at IS NULL ORDER BY start_at DESC LIMIT 1`, id).Scan(&start, &oldAmount, &oldKnown, &source, &subscription)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		flag := known
		if err == sql.ErrNoRows {
			if added.IsZero() {
				added = firstUsage[id].FirstSeen
				if added.IsZero() {
					added = now
				}
			}
			if added.After(now) {
				added = now
			}
			_, err = tx.Exec(`INSERT INTO subscription_rates(account_id, start_at, monthly_usd, known, source, subscription_id) VALUES(?, ?, ?, ?, 'plan-estimate', ?)`, id, added.UTC().Format(time.RFC3339Nano), amount, flag, identity)
		} else if source != "manual" && (oldAmount != amount || oldKnown != flag) {
			// Keep the account's original billing anchor: a changed rate applies to
			// the next cycle, not retroactively to already accrued cycles.
			_, err = tx.Exec(`UPDATE subscription_rates SET end_at = ? WHERE account_id = ? AND end_at IS NULL`, now.UTC().Format(time.RFC3339Nano), id)
			if err == nil {
				_, err = tx.Exec(`INSERT INTO subscription_rates(account_id, start_at, monthly_usd, known, source, subscription_id) VALUES(?, ?, ?, ?, 'plan-estimate', ?)`, id, now.UTC().Format(time.RFC3339Nano), amount, flag, subscription)
			}
		}
		if err != nil {
			return err
		}
	}
	// A retired account's ledger survives, but it must not keep accruing bills.
	rows, err := tx.Query(`SELECT account_id FROM subscription_rates WHERE end_at IS NULL`)
	if err != nil {
		return err
	}
	var retired []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		if !seen[id] {
			retired = append(retired, id)
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range retired {
		if _, err = tx.Exec(`UPDATE subscription_rates SET end_at = ? WHERE account_id = ? AND end_at IS NULL`, now.UTC().Format(time.RFC3339Nano), id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// subscriptionIdentityLocked returns the provider identity shared by every
// login to one paid seat, or "" when the credential does not expose one.
// A ChatGPT workspace holds many seats, so the user ID is part of the key.
func subscriptionIdentityLocked(a *Account) string {
	if a.Type == AccountTypeCodex && a.AccountID != "" && a.ChatGPTUserID != "" {
		return "codex:" + a.AccountID + ":" + a.ChatGPTUserID
	}
	return ""
}

// subscriptionRates returns rate history grouped by subscription, each group
// ordered by start.
func (s *AnalyticsStore) subscriptionRates() (map[string][]subscriptionRate, error) {
	rows, err := s.db.Query(`SELECT ` + subscriptionGroupSQL + `, account_id, start_at, end_at, monthly_usd, known FROM subscription_rates ORDER BY start_at, account_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string][]subscriptionRate)
	for rows.Next() {
		var group, id, start string
		var end sql.NullString
		var amount float64
		var known bool
		if err := rows.Scan(&group, &id, &start, &end, &amount, &known); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, start)
		if err != nil {
			return nil, err
		}
		r := subscriptionRate{id: id, start: t, monthly: amount, known: known}
		if end.Valid {
			r.end, err = time.Parse(time.RFC3339Nano, end.String)
			if err != nil {
				return nil, err
			}
		}
		result[group] = append(result[group], r)
	}
	return result, rows.Err()
}

// cycleRate picks the rate that bills a subscription cycle: the interval in
// force at the cycle start, else the first interval that begins within it.
// Concurrent logins to the same seat do not add charges.
func cycleRate(rates []subscriptionRate, cycle, next time.Time) (subscriptionRate, bool) {
	var chosen subscriptionRate
	found := false
	for _, r := range rates {
		covers := !cycle.Before(r.start) && (r.end.IsZero() || cycle.Before(r.end))
		if covers && (!found || !r.start.Before(chosen.start)) {
			chosen, found = r, true
		}
	}
	if found {
		return chosen, true
	}
	for _, r := range rates {
		if r.start.After(cycle) && r.start.Before(next) {
			return r, true
		}
	}
	return subscriptionRate{}, false
}

func lastCoverage(rates []subscriptionRate) (time.Time, bool) {
	var last time.Time
	for _, r := range rates {
		if r.end.IsZero() {
			return time.Time{}, true
		}
		if r.end.After(last) {
			last = r.end
		}
	}
	return last, false
}

// A 30-day cycle follows the subscription's first recorded start. Rates change
// prospectively at the following billing boundary; payment overrides are keyed
// by account ID and cycle start and are never synthesized by OAuth claims.
func (s *AnalyticsStore) economics(now time.Time) ([]SignalEconomicsPoint, economicsSummary, error) {
	var summary economicsSummary
	subscriptions, err := s.subscriptionRates()
	if err != nil {
		return nil, summary, err
	}
	covered := map[string]time.Time{}
	for _, history := range subscriptions {
		for _, r := range history {
			if first, ok := covered[r.id]; !ok || r.start.Before(first) {
				covered[r.id] = r.start
			}
		}
	}
	costs, err := s.getAllAccountDailyCosts()
	if err != nil {
		return nil, summary, err
	}
	payments := map[string]float64{}
	rows, err := s.db.Query(`SELECT account_id, cycle_at, amount_usd FROM subscription_payments`)
	if err != nil {
		return nil, summary, err
	}
	for rows.Next() {
		var id, at string
		var amount float64
		if err = rows.Scan(&id, &at, &amount); err != nil {
			break
		}
		payments[id+"|"+at] = amount
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, summary, err
	}
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	// API costs are daily UTC buckets. Allocate charges over those same dates.
	recentStart := today.AddDate(0, 0, -29)
	value := map[string]float64{}
	providers := map[string]map[string]float64{}
	var first time.Time
	for _, row := range costs {
		day, parseErr := time.Parse("2006-01-02", row.Date)
		if parseErr != nil {
			continue
		}
		if first.IsZero() || day.Before(first) {
			first = day
		}
		value[row.Date] += row.CostUSD
		if providers[row.Date] == nil {
			providers[row.Date] = map[string]float64{}
		}
		providers[row.Date][row.AccountType] += row.CostUSD
		if !day.Before(recentStart) {
			summary.RecentAPIValue += row.CostUSD
		}
		if first, ok := covered[row.AccountID]; !ok || day.Before(time.Date(first.Year(), first.Month(), first.Day(), 0, 0, 0, 0, time.UTC)) {
			summary.UncoveredValue += row.CostUSD
		}
	}
	// Allocate each billed seat once, even when several logins use it. Keep
	// account-day matches private: the signal endpoint only returns pool totals.
	type accountDay struct{ id, day string }
	priced := map[accountDay]bool{}
	allocated := map[string]float64{}
	knownDays, unknownDays := map[string]int{}, map[string]int{}
	spend := map[string]float64{}

	for _, history := range subscriptions {
		anchor := history[0].start
		if first.IsZero() || anchor.Before(first) {
			first = anchor
		}
		last, open := lastCoverage(history)
		var lastKnownDay, lastUnknownDay string
		for cycle := anchor; !cycle.After(now); cycle = cycle.Add(billingCycle) {
			if !open && !cycle.Before(last) {
				break
			}
			r, exists := cycleRate(history, cycle, cycle.Add(billingCycle))
			if !exists {
				continue
			}
			key := cycle.UTC().Format(time.RFC3339Nano)
			charge, recorded := 0.0, false
			for _, member := range history {
				if amount, ok := payments[member.id+"|"+key]; ok {
					charge, recorded = amount, true
					break
				}
			}
			end := cycle.Add(billingCycle)
			if end.After(now) {
				end = now
			}
			if !recorded {
				charge = r.monthly
			}
			// A cycle can start mid-day; split at UTC midnight and stop at now.
			for at := cycle.UTC(); at.Before(end); {
				day := at.Format(time.DateOnly)
				to := at.Truncate(24 * time.Hour).Add(24 * time.Hour)
				if to.After(end) {
					to = end
				}
				if recorded || r.known {
					if lastKnownDay != day {
						knownDays[day]++
						lastKnownDay = day
					}
					allocated[day] += charge * to.Sub(at).Hours() / billingCycle.Hours()
					for _, login := range history {
						if login.start.Before(to) && (login.end.IsZero() || login.end.After(at)) {
							priced[accountDay{login.id, day}] = true
						}
					}
				} else {
					if lastUnknownDay != day {
						unknownDays[day]++
						lastUnknownDay = day
					}
				}
				at = to
			}
			// An unknown rate without an invoice is not a free subscription.
			if !recorded && !r.known {
				summary.UnknownAccounts++
				continue
			}
			if recorded {
				summary.RecordedCycles++
			} else {
				summary.EstimatedCycles++
			}
			spend[cycle.Format("2006-01-02")] += charge

		}
		current := 0.0
		for _, r := range history {
			if r.end.IsZero() && r.known && r.monthly > current {
				current = r.monthly
			}
		}
		summary.CurrentMonthly += current
	}
	matched := map[string]float64{}
	tokens := map[string]int64{}
	for _, row := range costs {
		tokens[row.Date] += row.Tokens
		if priced[accountDay{row.AccountID, row.Date}] {
			matched[row.Date] += row.CostUSD
		}
	}
	if first.IsZero() {
		return []SignalEconomicsPoint{}, summary, nil
	}
	first = time.Date(first.Year(), first.Month(), first.Day(), 0, 0, 0, 0, time.UTC)
	summary.Since = first.Format("2006-01-02")
	points := make([]SignalEconomicsPoint, 0)
	for day := first; !day.After(today); day = day.AddDate(0, 0, 1) {
		key := day.Format("2006-01-02")
		if !day.Before(recentStart) {
			summary.RecentSubscriptionCost += allocated[key]
		}
		summary.APIValue += value[key]
		summary.SubscriptionSpend += spend[key]
		p := providers[key]
		if p == nil {
			p = map[string]float64{}
		}
		points = append(points, SignalEconomicsPoint{
			Date: key, DailyAPIValue: value[key], DailyTokens: tokens[key],
			MatchedAPIValue: matched[key], DailySubscriptionCost: allocated[key],
			PricedSubscriptions: knownDays[key], UnpricedSubscriptions: unknownDays[key],
			CumulativeAPIValue: summary.APIValue, CumulativeSubscriptionSpend: summary.SubscriptionSpend, ProviderAPIValue: p,
		})
	}
	return points, summary, nil
}
