package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func requestConversationID(obj map[string]any, headers http.Header) string {
	if id := extractConversationIDFromObject(obj); id != "" {
		return id
	}
	if id := extractConversationIDFromHeaders(headers); id != "" {
		return id
	}
	return strings.TrimSpace(headers.Get("X-Claude-Code-Session-Id"))
}

// Only internal state sees this key. Never rewrite the client's cache key.
func codexPinKey(user, id string) string {
	if id == "" || user == "" {
		return id
	}
	return fmt.Sprintf("codex:%x", sha256.Sum256([]byte(codexTurnStateSeed(user, id))))
}

type pinTime struct{ started, expires time.Time }

func (p *poolState) pinExpiredLocked(key string, now time.Time) bool {
	t, ok := p.pinTimes[key]
	return ok && !now.Before(t.expires)
}

func (p *poolState) pinOwnerLocked(key string, now time.Time) string {
	if p.pinExpiredLocked(key, now) {
		p.sessions.forgetRoute(key)
		delete(p.pinTimes, key)
		delete(p.convPin, key)
	}
	return p.convPin[key]
}

func (p *poolState) setPinLocked(key, id string, started time.Time, session pinSession) {
	now := time.Now()
	if strings.HasPrefix(key, "codex:") {
		if p.pinTimes == nil {
			p.pinTimes = map[string]pinTime{}
		}
		if !now.Before(p.pinSweep) {
			for k, v := range p.pinTimes {
				if !now.Before(v.expires) || p.convPin[k] == "" {
					p.sessions.forgetRoute(k)
					delete(p.pinTimes, k)
					delete(p.convPin, k)
				}
			}
			p.pinSweep = now.Add(time.Minute)
		}
		if p.pinTimes[key].started.After(started) {
			return
		}
		p.pinTimes[key] = pinTime{started, now.Add(codexTurnStateProvenanceTTL)}
	}
	p.convPin[key] = id
	p.recordPinSessionLocked(key, session, started, now)
}

func (p *poolState) commitPin(key string, a *Account, started time.Time) {
	p.commitSessionPin(key, a, started, pinSession{})
}

func (p *poolState) commitSessionPin(key string, a *Account, started time.Time, session pinSession) {
	if key == "" || a == nil || a.ID == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.Type == AccountTypeCodex && p.currentCodexSeatLocked(a) == nil {
		return
	}
	p.setPinLocked(key, a.ID, started, session)
}

func codexFailedEvent(obj map[string]any) bool {
	return obj["type"] == "error" || obj["type"] == "response.failed"
}

// Check the published roster on every independent dispatch, not the stale
// account snapshot held by a long-lived socket. Soft preferences only apply
// when choosing a different socket, not to an existing response chain.
func (p *poolState) codexSupportsTurn(a *Account, model, tier string) bool {
	return !a.blocksCodexModel(model) && (!p.discoveredModelRequiresEntitlement(AccountTypeCodex, model) || accountSupportsDiscoveredModel(a, model)) && accountSupportsTier(a, model, tier)
}

func (p *poolState) codexTurnEligible(a *Account, plan, ip string, warm bool) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.getLocked(a.ID) != a {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if a.Type != AccountTypeCodex || p.chatGPTReservedLocked(a) || !accountAvailableForRoutingLocked(a, now) || !planMatchesRequired(a.PlanType, plan) || !accountAllowsClientIPLocked(a, ip) {
		return false
	}
	return !warm || (isCodexProAccessPlan(a.PlanType) && !healthEscapesStickyLocked(a, now) && !accountOverloadedLocked(a, now) && !a.probeBusyLocked(a.recoveryLocked()) && (a.ExpiresAt.IsZero() || a.ExpiresAt.After(now)))
}

func (p *poolState) warmCodexOwner(key, plan, ip, model, tier string) *Account {
	p.mu.Lock()
	id := p.pinOwnerLocked(key, time.Now())
	a := p.getLocked(id)
	p.mu.Unlock()
	if id == "" || a == nil || !p.codexTurnEligible(a, plan, ip, true) || !p.codexSupportsTurn(a, model, tier) {
		return nil
	}
	return a
}
