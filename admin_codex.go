package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Codex OAuth constants (from codex-rs/login/src/server.rs)
const (
	CodexOAuthClientID     = "app_EMoamEEZ73f0CkXaXp7hrann"
	CodexOAuthRedirectURI  = "http://localhost:1455/auth/callback"
	CodexOAuthTokenURL     = "https://auth.openai.com/oauth/token"
	CodexOAuthAuthorizeURL = "https://auth.openai.com/oauth/authorize"
)

// CodexOAuthSession stores pending OAuth state
type CodexOAuthSession struct {
	ActorID   string
	AccountID string
	Verifier  string
	Challenge string
	State     string
	CreatedAt time.Time
}

// In-memory store for pending Codex OAuth sessions
var codexOAuthSessions = struct {
	sync.RWMutex
	sessions map[string]*CodexOAuthSession
}{sessions: make(map[string]*CodexOAuthSession)}

// CodexTokenResponse is the response from the token endpoint
type CodexTokenResponse struct {
	AccountID    string `json:"account_id,omitempty"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

// serveCodexAdmin routes Codex admin requests
func (h *proxyHandler) serveCodexAdmin(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/admin/codex")
	if path == "" {
		path = "/"
	}

	switch {
	case path == "/" && r.Method == http.MethodGet:
		h.handleCodexList(w, r)

	case path == "/add" && r.Method == http.MethodPost:
		h.handleCodexAdd(w, r)

	case path == "/exchange" && r.Method == http.MethodPost:
		h.handleCodexExchange(w, r)

	default:
		http.NotFound(w, r)
	}
}

// GET /admin/codex - list all Codex accounts
func (h *proxyHandler) handleCodexList(w http.ResponseWriter, r *http.Request) {
	accounts := h.pool.allAccounts()

	type accountInfo struct {
		ID          string    `json:"id"`
		PlanType    string    `json:"plan_type"`
		Dead        bool      `json:"dead"`
		Disabled    bool      `json:"disabled"`
		CyberAccess bool      `json:"cyber_access,omitempty"`
		ExpiresAt   time.Time `json:"expires_at,omitempty"`
		LastRefresh time.Time `json:"last_refresh,omitempty"`
	}

	var result []accountInfo
	for _, acc := range accounts {
		if acc.Type == AccountTypeCodex {
			result = append(result, accountInfo{
				ID:          acc.ID,
				PlanType:    acc.PlanType,
				Dead:        acc.Dead,
				Disabled:    acc.Disabled,
				CyberAccess: acc.CyberAccess,
				ExpiresAt:   acc.ExpiresAt,
				LastRefresh: acc.LastRefresh,
			})
		}
	}

	respondJSON(w, map[string]any{
		"accounts": result,
		"count":    len(result),
	})
}

// POST /admin/codex/add - start OAuth flow
func (h *proxyHandler) handleCodexAdd(w http.ResponseWriter, r *http.Request) {
	// Generate PKCE verifier and challenge
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		respondJSONError(w, http.StatusInternalServerError, "failed to generate verifier")
		return
	}
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)

	challengeHash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeHash[:])

	// Generate state
	stateBytes := make([]byte, 32)
	if _, err := rand.Read(stateBytes); err != nil {
		respondJSONError(w, http.StatusInternalServerError, "failed to generate state")
		return
	}
	state := base64.RawURLEncoding.EncodeToString(stateBytes)

	// Build OAuth URL
	u, _ := url.Parse(CodexOAuthAuthorizeURL)
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", CodexOAuthClientID)
	q.Set("redirect_uri", CodexOAuthRedirectURI)
	q.Set("scope", "openid profile email offline_access")
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("id_token_add_organizations", "true")
	q.Set("codex_cli_simplified_flow", "true")
	q.Set("state", state)
	q.Set("originator", "codex_cli_rs")
	u.RawQuery = q.Encode()

	// Store session
	session := &CodexOAuthSession{
		ActorID:   providerContributionActor(r),
		Verifier:  verifier,
		Challenge: challenge,
		State:     state,
		CreatedAt: time.Now(),
	}

	codexOAuthSessions.Lock()
	codexOAuthSessions.sessions[verifier] = session
	codexOAuthSessions.Unlock()

	// Clean up old sessions
	go cleanupOldCodexSessions()

	respondJSON(w, map[string]any{
		"oauth_url": u.String(),
		"verifier":  verifier,
		"state":     state,
	})
}

// POST /admin/codex/exchange - exchange OAuth code for tokens
func (h *proxyHandler) handleCodexExchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}

	if r.Header.Get("Content-Type") == "application/json" {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			respondJSONError(w, http.StatusBadRequest, "invalid json: "+err.Error())
			return
		}
	} else {
		req.Code = r.FormValue("code")
		req.Verifier = r.FormValue("verifier")
	}

	code := strings.TrimSpace(req.Code)
	verifier := strings.TrimSpace(req.Verifier)

	if code == "" || verifier == "" {
		respondJSONError(w, http.StatusBadRequest, "code and verifier are required")
		return
	}

	// Look up session
	codexOAuthSessions.RLock()
	session, ok := codexOAuthSessions.sessions[verifier]
	codexOAuthSessions.RUnlock()

	if !ok {
		respondJSONError(w, http.StatusBadRequest, "invalid or expired session")
		return
	}
	if session.ActorID != "" && session.ActorID != providerContributionActor(r) {
		respondJSONError(w, http.StatusForbidden, "OAuth session belongs to another principal")
		return
	}

	// Exchange code for tokens
	tokens, err := codexExchangeCode(h.refreshTransport, code, verifier)
	if err != nil {
		log.Printf("Codex token exchange failed: %v", err)
		respondJSONError(w, http.StatusInternalServerError, "token exchange failed: "+err.Error())
		return
	}

	canReplace := h.signedInOperator(r) || (h.cfg.adminToken != "" && r.Header.Get("X-Admin-Token") == h.cfg.adminToken)
	accountID, replaced, err := saveCodexLogin(r.Context(), filepath.Join(h.cfg.poolDir, "codex"), tokens, canReplace)
	if errors.Is(err, errCodexLoginConflict) {
		respondJSONError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		respondJSONError(w, http.StatusInternalServerError, "failed to save Codex login")
		return
	}

	// Remove session
	codexOAuthSessions.Lock()
	delete(codexOAuthSessions.sessions, verifier)
	codexOAuthSessions.Unlock()

	// Reload accounts
	h.reloadAccounts()
	if replaced {
		if err := h.passport.recordAudit(providerContributionActor(r), "provider.account_reconnected", accountID, "codex"); err != nil {
			log.Printf("record Codex reconnect audit: %v", err)
		}
	} else {
		h.auditProviderContribution(r, "codex", accountID)
	}

	respondJSON(w, map[string]any{
		"success":    true,
		"account_id": accountID,
	})
}

// codexExchangeCode exchanges an authorization code for tokens
func codexExchangeCode(transport http.RoundTripper, code, verifier string) (*CodexTokenResponse, error) {
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("client_id", CodexOAuthClientID)
	data.Set("code", code)
	data.Set("redirect_uri", CodexOAuthRedirectURI)
	data.Set("code_verifier", verifier)

	req, err := http.NewRequest(http.MethodPost, CodexOAuthTokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	applyCodexClientIdentity(req.Header)

	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange failed: %s: %s", resp.Status, string(body))
	}

	var tokens CodexTokenResponse
	if err := json.Unmarshal(body, &tokens); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}

	if tokens.AccessToken == "" {
		return nil, fmt.Errorf("empty access token in response")
	}

	return &tokens, nil
}

func generateCodexAccountID(email string) string {
	if email == "" || strings.ContainsAny(email, "/\\\x00") || strings.HasPrefix(email, "@") {
		return fmt.Sprintf("codex_%d", time.Now().Unix())
	}

	// Extract meaningful part from email
	// e.g., "dlssnetsec+1@gmail.com" -> "dlss_1"
	// e.g., "foo@bar.com" -> "foo"
	localPart := strings.Split(email, "@")[0]

	// Handle plus aliases: user+alias -> user_alias
	localPart = strings.ReplaceAll(localPart, "+", "_")

	// Truncate long prefixes, keep suffix
	// e.g., "dlssnetsec_1" -> "dlss_1"
	re := regexp.MustCompile(`^([a-zA-Z]{1,4})[a-zA-Z]*(_\d+)?$`)
	if matches := re.FindStringSubmatch(localPart); len(matches) > 0 {
		result := matches[1]
		if len(matches) > 2 && matches[2] != "" {
			result += matches[2]
		}
		return result
	}

	// Fallback: just use first 8 chars of local part
	if len(localPart) > 8 {
		localPart = localPart[:8]
	}
	return localPart
}

var errCodexLoginConflict = errors.New("cannot replace this Codex login automatically; ask an operator to check the account")

// Match the complete login, never the alias, plan, or email alone.
func findCodexLogin(dir string, identity codexLoginIdentity) (string, *codexLoginIdentity, error) {
	if identity.email == "" || identity.workspace == "" {
		return "", nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, err
	}
	var name string
	var previous *codexLoginIdentity
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return "", nil, err
		}
		var auth CodexAuthJSON
		if err := json.Unmarshal(raw, &auth); err != nil {
			return "", nil, err
		}
		if auth.Tokens == nil {
			continue
		}
		old := auth.Tokens.loginIdentity()
		if old.workspace != identity.workspace || !strings.EqualFold(old.email, identity.email) {
			continue
		}
		if previous != nil || (old.user != "" && identity.user != "" && old.user != identity.user) {
			return "", nil, errCodexLoginConflict
		}
		name, previous = entry.Name(), &old
	}
	return name, previous, nil
}

// Serialize lookup and allocation across exchanges, even when two aliases differ.
// Refresh and metadata writers also take the selected file's lock below.
func saveCodexLogin(ctx context.Context, dir string, tokens *CodexTokenResponse, canReplace bool) (string, bool, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", false, err
	}
	unlockDir, err := lockCodexFile(ctx, dir)
	if err != nil {
		return "", false, err
	}
	defer unlockDir()

	identity := codexIdentity(tokens.IDToken, tokens.AccessToken, tokens.AccountID)
	name, previous, err := findCodexLogin(dir, identity)
	if err != nil {
		return "", false, err
	}
	if previous != nil && !canReplace {
		return "", false, errCodexLoginConflict
	}
	if previous == nil {
		base := generateCodexAccountID(identity.email)
		name = base + ".json"
		for n := 2; ; n++ {
			_, err := os.Lstat(filepath.Join(dir, name))
			if os.IsNotExist(err) {
				break
			}
			if err != nil {
				return "", false, err
			}
			name = fmt.Sprintf("%s_%d.json", base, n)
		}
	}
	path := filepath.Join(dir, name)
	unlock, err := lockCodexFile(ctx, path)
	if err != nil {
		return "", false, err
	}
	defer unlock()
	root := map[string]any{"added_at": time.Now().UTC()}
	if previous != nil {
		current, auth, err := readCodexFile(path)
		if err != nil {
			return "", false, err
		}
		if auth.Tokens.loginIdentity() != *previous {
			return "", false, errCodexStale
		}
		root = current
		if _, ok := root["added_at"]; !ok {
			info, err := os.Stat(path)
			if err != nil {
				return "", false, err
			}
			root["added_at"] = info.ModTime().UTC()
		}
		for _, key := range []string{"dead", "refresh_guard", "last_refresh", "cookies"} {
			delete(root, key)
		}
	}
	fresh := map[string]string{"id_token": tokens.IDToken, "access_token": tokens.AccessToken, "refresh_token": tokens.RefreshToken}
	if identity.workspace != "" {
		fresh["account_id"] = identity.workspace
	}
	root["tokens"] = fresh
	if err := writeCodexFile(path, root); err != nil {
		return "", false, err
	}
	return strings.TrimSuffix(name, ".json"), previous != nil, nil
}

func cleanupOldCodexSessions() {
	codexOAuthSessions.Lock()
	defer codexOAuthSessions.Unlock()

	now := time.Now()
	for verifier, session := range codexOAuthSessions.sessions {
		if now.Sub(session.CreatedAt) > 10*time.Minute {
			delete(codexOAuthSessions.sessions, verifier)
		}
	}
}
