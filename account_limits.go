package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

func (h *proxyHandler) logRateLimitResponseHeaders(reqID string, accountType AccountType, hdr http.Header) {
	if h == nil || !h.cfg.debug.Load() {
		return
	}
	if hdr == nil {
		return
	}

	keys := []string{
		"anthropic-ratelimit-unified-primary-utilization",
		"anthropic-ratelimit-unified-secondary-utilization",
		"anthropic-ratelimit-unified-tokens-utilization",
		"anthropic-ratelimit-unified-requests-utilization",
		"anthropic-ratelimit-unified-5h-utilization",
		"anthropic-ratelimit-unified-7d-utilization",
		"anthropic-ratelimit-unified-reset",
		"anthropic-ratelimit-unified-primary-reset",
		"anthropic-ratelimit-unified-secondary-reset",
		"anthropic-ratelimit-unified-tokens-reset",
		"anthropic-ratelimit-unified-requests-reset",
		"anthropic-ratelimit-unified-5h-reset",
		"anthropic-ratelimit-unified-7d-reset",
		"anthropic-ratelimit-unified-status",
		"anthropic-ratelimit-unified-5h-status",
		"anthropic-ratelimit-unified-7d-status",
		"x-ratelimit-limit-requests",
		"x-ratelimit-remaining-requests",
		"x-ratelimit-reset-requests",
		"x-ratelimit-limit-tokens",
		"x-ratelimit-remaining-tokens",
		"x-ratelimit-reset-tokens",
		"x-ratelimit-limit",
		"x-ratelimit-remaining",
		"x-ratelimit-reset",
	}

	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		if v := strings.TrimSpace(hdr.Get(key)); v != "" {
			parts = append(parts, key+"="+v)
		}
	}

	if len(parts) == 0 {
		for key := range hdr {
			lower := strings.ToLower(key)
			if strings.Contains(lower, "ratelimit") || strings.Contains(lower, "rate-limit") || strings.Contains(lower, "anthropic-ratelimit") {
				parts = append(parts, key+"="+hdr.Get(key))
			}
		}
	}

	if len(parts) == 0 {
		return
	}
	log.Printf("[%s] upstream %s rate-limit headers: %s", reqID, accountType, strings.Join(parts, ", "))
}

func isRateLimitError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "rate limited") || strings.Contains(msg, "too many requests") || strings.Contains(msg, "429")
}

// isPermanentRefreshTokenError reports auth-server failures that mean the
// refresh token can never recover without a fresh login. OpenAI currently
// returns code refresh_token_invalidated ("Your session has ended") rather
// than classic invalid_grant; both (and reuse) must retire the account.
func isPermanentRefreshTokenError(err error) bool {
	if errors.Is(err, errCodexBlocked) {
		return true
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"invalid_grant",
		"refresh_token_reused",
		"refresh_token_invalidated",
		"session has ended",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// serverOverloadCooldown moves new requests off an account that just
// shed. A shed wave lasts longer than a few seconds, so the next hello
// prefers another account. Unlike a rate limit, the account still serves
// when every other candidate is unavailable.
const serverOverloadCooldown = 2 * time.Minute
const recoveryRampSteps = 3

const (
	maxOverloadRetries    = 6
	maxOverloadRetryDelay = 8 * time.Second
)

// Codex requests may finish after a pool reload. Keep only scheduling state
// shared between generations of the same seat, never credentials or usage.
type codexRouting struct {
	inflight      int64
	health        accountHealth
	credit        float64    // protected by poolState.mu
	mu            sync.Mutex // protects recovery across old and new account locks
	recovery      overloadRecovery
	quotaUntil    time.Time
	quotaObserved time.Time
}

// The caller holds Account.mu. Lock order: pool -> account -> routing.
func (a *Account) routingLocked() *codexRouting {
	if a.routing == nil {
		a.routing = &codexRouting{health: a.health}
	}
	return a.routing
}

func (a *Account) recoveryLocked() overloadRecovery {
	until := a.frozenUntil()
	if a.routing == nil {
		return overloadRecovery{retryAt: until}
	}
	a.routing.mu.Lock()
	defer a.routing.mu.Unlock()
	r := a.routing.recovery
	if until.After(r.retryAt) {
		r.retryAt = until
	}
	if a.routing.quotaUntil.After(r.retryAt) {
		r.retryAt = a.routing.quotaUntil
	}
	return r
}

func (a *Account) clearRecoveryLocked() {
	if a.routing == nil {
		return
	}
	a.routing.mu.Lock()
	defer a.routing.mu.Unlock()
	a.routing.recovery = overloadRecovery{}
	a.routing.quotaUntil = time.Time{}
	a.routing.quotaObserved = time.Time{}
}

type overloadRecovery struct {
	until        time.Time // local preference, including upstream wait
	retryAt      time.Time // mandatory upstream deadline, even for last-resort routing
	backoff      int
	probePending bool
	steps        int // remaining successful turns; 1/8, 1/4, 1/2, then full weight
}

func (route *codexRouting) takeProbe(now time.Time) bool {
	route.mu.Lock()
	defer route.mu.Unlock()
	r := &route.recovery
	if !r.probePending || r.until.After(now) {
		return false
	}
	r.probePending = false
	return true
}

func applyServerOverloadCooldown(account *Account) {
	applyOverloadWait(account, 0)
}

func applyOverloadWait(account *Account, hint time.Duration) {
	if account == nil {
		return
	}
	account.mu.Lock()
	defer account.mu.Unlock()
	account.coolOverloadLocked(time.Now(), hint)
}

func (a *Account) upstreamWait() time.Duration {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Until(a.recoveryLocked().retryAt)
}

func (a *Account) coolOverloadLocked(now time.Time, hint time.Duration) {
	route := a.routingLocked()
	route.mu.Lock()
	defer route.mu.Unlock()
	r := &route.recovery
	// Count a concurrent wave once. A failed probe backs off 2, 4, then 8 minutes.
	previousUntil := r.until
	if !r.until.After(now) {
		if r.steps > 0 {
			r.backoff = min(r.backoff+1, 2)
		}
		r.probePending = true
		r.steps = recoveryRampSteps
		r.until = now.Add(serverOverloadCooldown << r.backoff)
	}
	if until := now.Add(hint); hint > 0 && until.After(r.retryAt) {
		r.retryAt = until
		if until.After(r.until) {
			r.until = until
		}
	}
	if r.until.After(previousUntil) {
		log.Printf("codex recovery account=%s event=cooldown upstream_wait=%s eligible_after=%s", a.ID, hint, r.until.UTC().Format(time.RFC3339Nano))
	}
}

// Don't let old in-flight work, a 200 preamble, or an idle timer certify
// recovery. Only completed turns dispatched after the last cooldown count.
func (a *Account) completedCodexTurn(started time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.routing == nil {
		return
	}
	a.routing.mu.Lock()
	defer a.routing.mu.Unlock()
	r := &a.routing.recovery
	if r.steps == 0 || started.Before(r.until) {
		return
	}
	r.probePending = false
	r.steps--
	log.Printf("codex recovery account=%s event=completed steps_remaining=%d", a.ID, r.steps)
	if r.steps == 0 {
		*r = overloadRecovery{}
	}
}

// Observe upstream terminal events before translation. Successful HTTP
// headers alone are not evidence: an SSE error can arrive after a 200.
func (a *Account) observeCodexStreamOutcome(started time.Time, obj map[string]any, data []byte, headers http.Header) {
	switch obj["type"] {
	case "codex.rate_limits":
		a.observeCodexRateLimits(obj)
	case "response.completed", "response.done":
		a.completedCodexTurn(started)
	case "error", "response.failed":
		if codexSeatQuota(data) {
			a.holdCodexQuota(headers, data)
		} else if isServerOverloadedError(data) {
			hint, _ := overloadRetryHint(headers, data)
			applyOverloadWait(a, hint)
		}
	}
}

// serverOverloadRetryDelay paces a retry after a capacity shed. The
// provider's hint wins when present, from the Retry-After or Retry-After-Ms
// header or the headers it echoes inside the error body; otherwise the delay
// doubles from 500ms. Either way the wait stays under maxDelay so one shed
// cannot park a request for minutes.
func serverOverloadRetryDelay(h http.Header, body []byte, retry int) time.Duration {
	const baseDelay = 500 * time.Millisecond
	if retry < 1 {
		retry = 1
	}
	if delay, ok := overloadRetryHint(h, body); ok {
		if delay > maxOverloadRetryDelay {
			return maxOverloadRetryDelay
		}
		return delay
	}
	delay := baseDelay << uint(retry-1)
	if delay > maxOverloadRetryDelay || delay <= 0 {
		return maxOverloadRetryDelay
	}
	return delay
}

func overloadRetryHint(h http.Header, body []byte) (time.Duration, bool) {
	// Never let a short proxy header override a longer upstream instruction.
	longest, _ := parseRetryAfter(h)
	consider := func(key string, raw any) {
		var unit time.Duration
		switch strings.ToLower(strings.ReplaceAll(key, "_", "-")) {
		case "retry-after", "resets-in-seconds":
			unit = time.Second
		case "retry-after-ms":
			unit = time.Millisecond
		default:
			return
		}
		val := fmt.Sprint(raw)
		if delay, ok := parseRetryDuration(val, unit); ok && delay > longest {
			longest = delay
		}
	}
	for key, values := range h {
		for _, value := range values {
			consider(key, value)
		}
	}
	var envelope map[string]any
	if len(body) > 0 && json.Unmarshal(body, &envelope) == nil {
		detail, _ := envelope["error"].(map[string]any)
		response, _ := envelope["response"].(map[string]any)
		failed, _ := response["error"].(map[string]any)
		for _, event := range []map[string]any{envelope, detail, failed} {
			headers, _ := event["headers"].(map[string]any)
			for key, value := range headers {
				consider(key, value)
			}
			for key, value := range event {
				consider(key, value)
			}
		}
	}
	return longest, longest > 0
}

func parseRetryDuration(raw string, unit time.Duration) (time.Duration, bool) {
	n, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return time.Duration(n * float64(unit)), true
}

func parseRetryAfter(h http.Header) (time.Duration, bool) {
	if h == nil {
		return 0, false
	}
	val := strings.TrimSpace(h.Get("Retry-After"))
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if when, err := http.ParseTime(val); err == nil {
		wait := time.Until(when)
		if wait <= 0 {
			return 0, false
		}
		return wait, true
	}
	return 0, false
}

func backoffDuration(level int) time.Duration {
	const base = 1 * time.Second
	const maxBackoff = 30 * time.Minute
	d := base << uint(level)
	if d > maxBackoff || d <= 0 {
		return maxBackoff
	}
	return d
}

func (h *proxyHandler) applyRateLimit(a *Account, hdr http.Header) time.Duration {
	if a == nil {
		return 0
	}

	wait := time.Duration(0)
	gotPreciseReset := false

	if hdr != nil {
		// Prefer the latest explicit reset. A 429 can exhaust more than one
		// request or token window, and retrying at the earlier boundary just
		// produces another 429.
		var preciseReset time.Time
		for _, key := range []string{
			"anthropic-ratelimit-unified-reset",
			"anthropic-ratelimit-unified-primary-reset",
			"anthropic-ratelimit-unified-5h-reset",
			"x-ratelimit-reset-requests",
			"x-ratelimit-reset-tokens",
			"x-ratelimit-reset",
		} {
			if resetStr := hdr.Get(key); resetStr != "" {
				if resetAt, ok := parseRateLimitReset(resetStr); ok && resetAt.After(time.Now()) && resetAt.After(preciseReset) {
					preciseReset = resetAt
				}
			}
		}
		if !preciseReset.IsZero() {
			wait = time.Until(preciseReset)
			gotPreciseReset = true
		}
	}

	if !gotPreciseReset {
		if w, ok := parseRetryAfter(hdr); ok {
			wait = w
		} else {
			a.mu.Lock()
			wait = backoffDuration(a.BackoffLevel)
			a.mu.Unlock()
		}
	}

	a.mu.Lock()
	a.BackoffLevel++
	a.mu.Unlock()

	if hdr != nil {
		snap, ok := parseClaudeResponseRateLimits(hdr)
		if ok {
			a.mu.Lock()
			a.Usage = mergeUsage(a.Usage, snap)
			a.mu.Unlock()
		}
	}

	until := time.Now().Add(wait)
	if wait <= 0 {
		return 0
	}

	a.mu.Lock()
	if a.RateLimitUntil.Before(until) {
		a.RateLimitUntil = until
	}
	a.mu.Unlock()
	if h.cfg.debug.Load() {
		log.Printf("rate-limit backoff: account=%s level=%d wait=%s precise=%v", a.ID, a.BackoffLevel, wait, gotPreciseReset)
	}
	return wait
}
