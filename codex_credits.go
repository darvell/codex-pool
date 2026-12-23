package main

import (
	"math"
	"time"
)

// Credits do not reset with the plan. Traffic can keep the windows fresh
// without reporting a balance, so age the two observations independently.
const codexCreditMaxAge = 3 * resetCreditPollInterval

func (a *Account) observeCodexRateLimits(event map[string]any) {
	bucket, _ := event["metered_limit_name"].(string)
	if bucket == "" {
		bucket, _ = event["limit_name"].(string)
	}
	if bucket != "" && bucket != "codex" {
		return
	}
	now := time.Now()
	snap, windows := parseCodexRateLimitMap(firstMap(event, "rate_limits"), now, "body")
	a.mu.Lock()
	defer a.mu.Unlock()
	if windows {
		a.Usage = mergeUsage(a.Usage, snap)
	}
	if credits := firstMap(event, "credits"); credits != nil {
		a.Usage.setCodexCredits(credits, now)
	}
}

func (u *UsageSnapshot) mergeNewerCodexCredits(other *UsageSnapshot) {
	if other.creditsAt.After(u.creditsAt) {
		u.creditsAt, u.creditsSet = other.creditsAt, other.creditsSet
		u.CreditsBalance, u.HasCredits, u.CreditsUnlimited = other.CreditsBalance, other.HasCredits, other.CreditsUnlimited
	}
	if other.creditPolicyAt.After(u.creditPolicyAt) {
		u.creditPolicyAt, u.creditsDenied = other.creditPolicyAt, other.creditsDenied
	}
}

func (u *UsageSnapshot) setCodexCredits(credits map[string]any, at time.Time) {
	// A stream can report a cap before the next poll. Balance-only updates
	// cannot lift it; wait for a newer policy snapshot.
	if capped, _ := readBoolFromMap(credits, "overage_limit_reached"); capped && !at.Before(u.creditPolicyAt) {
		u.creditsDenied, u.creditPolicyAt = true, at
	}
	if at.Before(u.creditsAt) {
		return
	}
	u.creditsAt = at
	u.HasCredits, _ = readBoolFromMap(credits, "has_credits")
	u.CreditsUnlimited, _ = readBoolFromMap(credits, "unlimited")
	balance, ok := readFloatFromMap(credits, "balance")
	if math.IsNaN(balance) || math.IsInf(balance, 0) {
		balance, ok = 0, false
	}
	u.CreditsBalance = balance
	u.creditsSet = ok || u.CreditsUnlimited
}

func codexCreditsAvailableLocked(a *Account, now time.Time) bool {
	if a.Type != AccountTypeCodex {
		return false
	}
	u := &a.Usage
	return u.creditsSet && !u.creditsDenied && !u.creditsAt.IsZero() && now.Sub(u.creditsAt) < codexCreditMaxAge &&
		(u.CreditsUnlimited || (u.HasCredits && u.CreditsBalance > 0))
}

// Banked resets still use the raw window thresholds. Only routing can
// continue past them, and never past a separate provider cooldown.
func accountUsageBlocksRoutingLocked(a *Account, now time.Time) bool {
	return accountUsageExhaustedLocked(a) && !codexCreditsAvailableLocked(a, now)
}
