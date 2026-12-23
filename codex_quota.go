package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
)

// Only classify explicit account quota errors, never ordinary request throttles
// or text in a successful response. WS and SSE can wrap the error in response.
func codexSeatQuota(data []byte) bool {
	type detail struct{ Code, Type, Message string }
	var e struct {
		detail
		Error    detail
		Response struct{ Error detail }
	}
	if json.Unmarshal(data, &e) != nil {
		return false
	}
	for _, d := range []detail{e.Error, e.Response.Error, e.detail} {
		if d.Code == "usage_limit_reached" || d.Type == "usage_limit_reached" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(d.Message)), "you've hit your usage limit") {
			return true
		}
	}
	return false
}

func (a *Account) holdCodexQuota(headers http.Header, data []byte) {
	wait, ok := overloadRetryHint(headers, data)
	if !ok {
		wait = resetCreditPollInterval
	}
	until := time.Now().Add(wait)
	a.mu.Lock()
	route := a.routingLocked()
	a.mu.Unlock()
	route.mu.Lock()
	defer route.mu.Unlock()
	if until.After(route.quotaUntil) {
		route.quotaUntil = until
		route.quotaObserved = time.Now()
		log.Printf("codex quota account=%s event=exhausted until=%s", a.ID, until.UTC().Format(time.RFC3339))
	}
}

// Before the asynchronous usage poll, do not mistake a recent quota block
// for unused capacity. Never seed Usage itself: that could trigger redemption.
func (h *proxyHandler) restoreCodexQuotaHolds(now time.Time) error {
	if h.analyticsStore == nil || h.cfg.usageRefresh <= 0 {
		return nil
	}
	cutoff := now.Add(-2 * quotaWasteObservationInterval)
	rows, err := h.analyticsStore.db.Query(`SELECT account_id,seat_id,window_key,used_fraction,reset_at,source_observed_at FROM quota_waste_observations
 WHERE provider='codex' AND observed_at>=? AND window_kind='scheduled' ORDER BY observed_at DESC`, cutoff.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	defer rows.Close()
	seats := make(map[string]*Account)
	for _, a := range h.pool.allAccounts() {
		a.mu.Lock()
		id := subscriptionIdentityLocked(a)
		a.mu.Unlock()
		if id != "" {
			seats[hashAccountID(a.ID)+":"+hashAccountID(id)] = a
		}
	}
	seen := make(map[string]bool)
	for rows.Next() {
		var account, seat, window string
		var used *float64
		var reset, observed *string
		if err := rows.Scan(&account, &seat, &window, &used, &reset, &observed); err != nil {
			return err
		}
		key := account + ":" + seat
		a := seats[key]
		if a == nil || seen[key+window] {
			continue
		}
		seen[key+window] = true
		if used == nil || reset == nil || observed == nil {
			continue
		}
		if !(window == "primary" && *used >= primaryHardExcludeThreshold || window == "secondary" && *used >= secondaryHardExcludeThreshold) {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, *observed)
		if err != nil || at.Before(cutoff) || at.After(now) {
			continue
		}
		until, err := time.Parse(time.RFC3339Nano, *reset)
		if err != nil || !until.After(now) {
			continue
		}
		if next := now.Add(resetCreditPollInterval); until.After(next) {
			until = next
		}
		a.mu.Lock()
		r := a.routingLocked()
		a.mu.Unlock()
		r.mu.Lock()
		if until.After(r.quotaUntil) {
			r.quotaUntil = until
			r.quotaObserved = at
		}
		r.mu.Unlock()
	}
	return rows.Err()
}

// Average utilization is descriptive, not a routing limit. A temporary
// overload may prevent dispatch without exhausting anyone's allowance.
func (p *poolState) codexQuotaStatus(now time.Time) (allowed, limitReached bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	seen, allExhausted := false, true
	for _, a := range p.accounts {
		a.mu.Lock()
		if a.Type != AccountTypeCodex || a.Dead || a.Disabled || p.chatGPTReservedLocked(a) {
			a.mu.Unlock()
			continue
		}
		seen = true
		available := accountAvailableForRoutingLocked(a, now)
		exhausted := accountUsageBlocksRoutingLocked(a, now)
		if !available && !exhausted && a.routing != nil {
			a.routing.mu.Lock()
			exhausted = a.routing.quotaUntil.After(now)
			a.routing.mu.Unlock()
		}
		a.mu.Unlock()
		if available {
			return true, false
		}
		allExhausted = allExhausted && exhausted
	}
	return false, seen && allExhausted
}
