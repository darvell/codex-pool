package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loginFixture(email, workspace, user, version string) *CodexTokenResponse {
	jwt := func(claims map[string]any) string {
		claims["https://api.openai.com/auth"] = map[string]string{"chatgpt_account_id": workspace, "chatgpt_user_id": user}
		raw, _ := json.Marshal(claims)
		return "test." + base64.RawURLEncoding.EncodeToString(raw) + "." + version
	}
	return &CodexTokenResponse{
		IDToken:      jwt(map[string]any{"email": email}),
		AccessToken:  jwt(map[string]any{"https://api.openai.com/profile": map[string]string{"email": email}}),
		RefreshToken: "refresh-" + version,
	}
}

func TestCodexLoginExchange(t *testing.T) {
	h, passport, operator, session := testOperatorAPI(t)
	h.cfg.poolDir = t.TempDir()
	h.registry = NewProviderRegistry(&CodexProvider{}, nil, nil)
	const email, workspace = "taylor+ops@example.test", "workspace-blue"
	tokens := loginFixture(email, workspace, "person", "first")
	h.refreshTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != CodexOAuthTokenURL {
			t.Fatalf("unexpected upstream %s", req.URL)
		}
		raw, _ := json.Marshal(tokens)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	request := func(req *http.Request, want int) string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s: %d want %d", req.URL, rec.Code, want)
		}
		body := rec.Body.String()
		for _, secret := range []string{tokens.IDToken, tokens.AccessToken, tokens.RefreshToken} {
			if secret != "" && strings.Contains(body, secret) {
				t.Fatalf("credentials in %s", req.URL)
			}
		}
		return body
	}
	login := func(actor authoritySession, want int) string {
		t.Helper()
		const path = "/api/pool/accounts/codex/"
		var flow struct {
			Verifier string `json:"verifier"`
		}
		if err := json.Unmarshal([]byte(request(authorityRequest("POST", path+"add", actor, "{}"), 200)), &flow); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{"code": "example", "verifier": flow.Verifier})
		result := request(authorityRequest("POST", path+"exchange", actor, string(body)), want)
		var saved struct {
			ID string `json:"account_id"`
		}
		if err := json.Unmarshal([]byte(result), &saved); err != nil {
			t.Fatal(err)
		}
		return saved.ID
	}
	id := login(session, 200)
	first := h.pool.accountByID(id)
	if first == nil {
		t.Fatal("saved alias not loaded")
	}
	const accounts = "/admin/accounts"
	full := request(authorityRequest("GET", accounts, session, ""), 200)
	if !strings.Contains(full, `"email":"`+email+`"`) || !strings.Contains(full, `"account_id":"`+workspace+`"`) {
		t.Fatal("operator identity missing")
	}
	member := addAuthorityPrincipal(t, passport, "contributor", PrincipalMember)
	guest := addAuthorityPrincipal(t, passport, "guest", PrincipalGuest)
	request(authorityRequest("GET", accounts, member, ""), 403)
	request(authorityRequest("GET", accounts, guest, ""), 403)
	request(httptest.NewRequest("GET", accounts, nil), 403)
	_, secret, err := passport.createOperatorToken(operator.ID, operator.ID, "read", operatorScopeRead, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{operatorBearerRequest("GET", accounts, secret), authorityRequest("GET", "/api/pool/stats", session, "")} {
		redacted := request(req, 200)
		if strings.Contains(redacted, email) || strings.Contains(redacted, workspace) {
			t.Fatalf("identity in %s", req.URL)
		}
	}
	h.cfg.adminToken = "test-admin"
	legacy := httptest.NewRequest("GET", accounts, nil)
	legacy.Header.Set("X-Admin-Token", h.cfg.adminToken)
	if body := request(legacy, 200); strings.Contains(body, email) || !strings.Contains(body, workspace) {
		t.Fatal("unexpected legacy identity fields")
	}
	root, _, err := readCodexFile(first.File)
	if err != nil {
		t.Fatal(err)
	}
	root["added_at"] = "2025-01-01T00:00:00Z"
	root["dead"], root["disabled"], root["allowed_ip"] = true, true, "192.0.2.1"
	root["cookies"] = map[string]string{"old": "value"}
	root["refresh_guard"] = codexRefreshGuard{Blocked: true}
	if err := writeCodexFile(first.File, root); err != nil {
		t.Fatal(err)
	}
	tokens = loginFixture(strings.ToUpper(email), workspace, "person", "second")
	tokens.IDToken = "opaque"
	if login(member, 409) != "" {
		t.Fatal("member received existing alias")
	}
	if _, auth, err := readCodexFile(first.File); err != nil || !auth.Dead || auth.Tokens.RefreshToken != "refresh-first" {
		t.Fatal("member overwrote account")
	}
	if login(session, 200) != id {
		t.Fatal("alias changed")
	}
	if err := saveCodexAccount(first); !errors.Is(err, errCodexStale) {
		t.Fatal("stale save was accepted")
	}
	loaded := h.pool.accountByID(id)
	if len(h.pool.allAccounts()) != 1 || loaded == nil || loaded.RefreshToken != tokens.RefreshToken || loaded.Dead || !loaded.Disabled || loaded.AccountID != workspace || len(loaded.AllowedSourceIPs) != 1 || loaded.AddedAt.Year() != 2025 || len(loaded.CodexCookies) != 0 {
		t.Fatal("login or operator settings did not survive reload")
	}
	if _, auth, err := readCodexFile(first.File); err != nil || auth.RefreshGuard != nil {
		t.Fatal("stale refresh guard")
	}
	if !strings.Contains(request(authorityRequest("GET", accounts, session, ""), 200), strings.ToUpper(email)) {
		t.Fatal("profile fallback missing")
	}
	tokens = loginFixture(email, "workspace-green", "person", "third")
	other := login(session, 200)
	if other == id || h.pool.accountByID(other) == nil || login(session, 200) != other {
		t.Fatal("second workspace did not keep its own alias")
	}
	tokens = loginFixture("taylor+ops@other.test", workspace, "other", "fourth")
	if third := login(session, 200); third == id || third == other || len(h.pool.allAccounts()) != 3 {
		t.Fatal("shared workspace or filename collision merged distinct logins")
	}
}

func TestCodexLoginConcurrent(t *testing.T) {
	dir := t.TempDir()
	login := loginFixture("alex@example.test", "blue", "a", "one")
	results := make(chan error, 8)
	for range cap(results) {
		go func() { _, _, err := saveCodexLogin(context.Background(), dir, login, true); results <- err }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("concurrent login duplicated")
	}
	if err := os.Rename(filepath.Join(dir, "alex.json"), filepath.Join(dir, "custom.json")); err != nil {
		t.Fatal(err)
	}
	if id, replaced, err := saveCodexLogin(t.Context(), dir, login, true); err != nil || !replaced || id != "custom" {
		t.Fatal("lost custom alias")
	}
	for _, incomplete := range []*CodexTokenResponse{loginFixture("alex@example.test", "", "a", "two"), loginFixture("", "blue", "a", "three")} {
		if _, replaced, err := saveCodexLogin(t.Context(), dir, incomplete, true); err != nil || replaced {
			t.Fatal("partial match replaced login")
		}
	}
	if _, _, err := saveCodexLogin(t.Context(), dir, loginFixture("alex@example.test", "blue", "b", "other"), true); !errors.Is(err, errCodexLoginConflict) {
		t.Fatal("conflicting user accepted")
	}
}

func TestCodexLoginLegacyWorkspace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.json")
	login := loginFixture("sam@example.test", "", "person", "first")
	login.AccountID = "workspace-from-file"
	if err := atomicWriteJSON(path, map[string]any{"tokens": login}); err != nil {
		t.Fatal(err)
	}
	added := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, added, added); err != nil {
		t.Fatal(err)
	}
	next := loginFixture("sam@example.test", login.AccountID, "person", "next")
	if id, replaced, err := saveCodexLogin(t.Context(), dir, next, true); err != nil || !replaced || id != "legacy" {
		t.Fatal("explicit workspace was not matched")
	}
	root, _, err := readCodexFile(path)
	if err != nil || root["added_at"] != added.Format(time.RFC3339Nano) {
		t.Fatal("legacy admission changed")
	}
	if err := atomicWriteJSON(filepath.Join(dir, "another.json"), root); err != nil {
		t.Fatal(err)
	}
	if _, _, err := saveCodexLogin(t.Context(), dir, login, true); !errors.Is(err, errCodexLoginConflict) {
		t.Fatal("ambiguous login did not fail closed")
	}
	for _, file := range []string{"legacy.json", "another.json"} {
		if _, auth, err := readCodexFile(filepath.Join(dir, file)); err != nil || auth.Tokens.RefreshToken != next.RefreshToken {
			t.Fatal("ambiguous login changed a file")
		}
	}
}
