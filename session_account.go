package main

import (
	"crypto/sha256"
	"net/http"
	"strings"
	"time"
)

const (
	sessionAccountPath   = "/api/pool/session-account"
	sessionHeader        = "X-Claude-Code-Session-Id"
	providerHeader       = "X-Pool-Provider"
	maxSessionBindings   = 4096
	maxSessionRouteBytes = 1024
)

// A client identity (not just its Passport principal) may have several sessions.
// The session UUID is fixed width and the provider is one of two constants.
type sessionOwner [sha256.Size]byte

func clientSessionID(headers http.Header) string {
	ids := headers.Values(sessionHeader)
	if len(ids) != 1 || !validContextSession(ids[0]) {
		return ""
	}
	return ids[0]
}

func sessionOwnerFor(sessionID, identity string, provider AccountType) sessionOwner {
	if sessionID == "" || identity == "" || (provider != AccountTypeCodex && provider != AccountTypeClaude) {
		return sessionOwner{}
	}
	return sha256.Sum256([]byte(string(provider) + "\x00" + sessionID + "\x00" + identity))
}

type pinSession struct {
	owner      sessionOwner
	generation uint64
}

// Observe only incoming model turns. Never change the router's choice of key:
// a body field can take precedence over the UUID in the incoming header.
func (p *poolState) httpPinSession(r *http.Request, identity string, provider AccountType, route string) pinSession {
	if r.Method != http.MethodPost {
		return pinSession{}
	}
	switch normalizeNoopPath(r.URL.Path) {
	case "/responses", "/v1/responses", "/backend-api/codex/responses", "/api/codex/responses", "/v1/messages":
	default:
		return pinSession{}
	}
	id := clientSessionID(r.Header)
	// Cute Code shares the header with auxiliary requests. Only its main
	// thread may establish a binding in the scoped GPT key namespace.
	if provider == AccountTypeCodex && (strings.HasSuffix(route, "::gptws") || strings.HasPrefix(route, id+"::")) && !mainCodexTurn(id, route) {
		return pinSession{}
	}
	return p.pinSessionFor(id, identity, provider)
}

// A socket may carry multiple conversations. Match the explicit frame key,
// never the last active turn, handshake key alone, or a UUID substring.
func mainCodexTurn(id, route string) bool {
	return id != "" && route == id+"::main::gptws"
}

func (p *poolState) pinSessionFor(id, identity string, provider AccountType) pinSession {
	owner := sessionOwnerFor(id, identity, provider)
	if owner == (sessionOwner{}) {
		return pinSession{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return pinSession{owner, p.generation}
}

// Protected by poolState.mu. The routing map remains the sole source of account
// IDs. These indexes only prove which session established the current entry.
type sessionBindings struct {
	byOwner   map[sessionOwner]sessionBinding
	byRoute   map[string]sessionOwner
	nextSweep time.Time
}

type sessionBinding struct {
	route            string // empty means more than one routing key was observed
	started, expires time.Time
}

func (b *sessionBindings) forgetRoute(route string) {
	if owner, ok := b.byRoute[route]; ok {
		delete(b.byOwner, owner)
		delete(b.byRoute, route)
	}
}

// Called only for accepted writes, including writes without a session. A new
// writer invalidates the old proof even when it writes the very same account.
func (p *poolState) recordPinSessionLocked(route string, session pinSession, started, now time.Time) {
	b := &p.sessions
	owner := session.owner
	prev, exists := b.byOwner[owner]
	b.forgetRoute(route)
	if owner == (sessionOwner{}) || session.generation != p.generation {
		return
	}
	if b.byOwner == nil {
		b.byOwner = make(map[sessionOwner]sessionBinding)
		b.byRoute = make(map[string]sessionOwner)
	}
	if !now.Before(b.nextSweep) {
		for id, entry := range b.byOwner {
			if !now.Before(entry.expires) {
				delete(b.byOwner, id)
				delete(b.byRoute, entry.route)
			}
		}
		b.nextSweep = now.Add(time.Minute)
	}
	if exists {
		delete(b.byRoute, prev.route)
		delete(b.byOwner, owner)
	}
	if len(b.byOwner) >= maxSessionBindings {
		return
	}
	entry := sessionBinding{started: started, expires: now.Add(codexTurnStateProvenanceTTL)}
	// Do not resolve competing keys by completion order. Claude can also
	// accept a late write that Codex's ordering guard would have rejected.
	conflict := now.Before(prev.expires) && (prev.route != route || started.Before(prev.started))
	if !conflict && len(route) <= maxSessionRouteBytes {
		entry.route = strings.Clone(route)
		b.byRoute[entry.route] = owner
	}
	b.byOwner[owner] = entry
}

func (p *poolState) sessionAccount(owner sessionOwner, provider AccountType) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	entry := p.sessions.byOwner[owner]
	if entry.route == "" || !now.Before(entry.expires) || p.sessions.byRoute[entry.route] != owner || p.pinExpiredLocked(entry.route, now) {
		return ""
	}
	id := p.convPin[entry.route]
	if id == "" {
		return ""
	}
	found := ""
	for _, a := range p.accounts {
		if a.ID == id {
			if a.Type != provider || found != "" {
				return ""
			}
			found = id
		}
	}
	return found
}

func (h *proxyHandler) handleSessionAccount(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != sessionAccountPath {
		respondJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		respondJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// The shared parser also understands query credentials and provider key
	// headers. This endpoint has exactly one credential source.
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) > 1 ||
		r.Header.Values("X-Api-Key") != nil || r.Header.Values("X-Goog-Api-Key") != nil {
		respondJSONError(w, http.StatusBadRequest, "invalid request")
		return
	}
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !bearer || token == "" || strings.ContainsAny(token, " ,\t") {
		respondJSONError(w, http.StatusUnauthorized, "pool credential required")
		return
	}
	identity, _, _, kind, allowed := h.authorizePoolCredentialRequest(r)
	if kind == "" || identity == "" {
		respondJSONError(w, http.StatusUnauthorized, "invalid pool credential")
		return
	}
	if !allowed {
		respondJSONError(w, http.StatusForbidden, "pool credential rejected")
		return
	}
	provider := AccountType(r.Header.Get(providerHeader))
	owner := sessionOwnerFor(clientSessionID(r.Header), identity, provider)
	if len(r.Header.Values(providerHeader)) != 1 || owner == (sessionOwner{}) {
		respondJSONError(w, http.StatusBadRequest, "invalid provider or session")
		return
	}
	id := h.pool.sessionAccount(owner, provider)
	var label *string
	if id != "" {
		label = &id
	}
	respondJSON(w, map[string]any{"provider": provider, "pinned": label != nil, "account_id": label})
}
