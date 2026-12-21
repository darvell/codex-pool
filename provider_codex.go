package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CodexProvider handles OpenAI Codex accounts.
type CodexProvider struct {
	responsesBase *url.URL
	realtimeBase  *url.URL
	whamBase      *url.URL
	refreshBase   *url.URL
}

// NewCodexProvider creates a new Codex provider.
func NewCodexProvider(responsesBase, whamBase, refreshBase *url.URL) *CodexProvider {
	realtimeBase, _ := url.Parse("https://api.openai.com")
	return NewCodexProviderWithRealtime(responsesBase, realtimeBase, whamBase, refreshBase)
}

// NewCodexProviderWithRealtime allows Realtime v2 to use its own public API
// origin. GPT Live remains on the ChatGPT Codex backend because it uses that
// backend's OAuth call shape.
func NewCodexProviderWithRealtime(responsesBase, realtimeBase, whamBase, refreshBase *url.URL) *CodexProvider {
	return &CodexProvider{
		responsesBase: responsesBase,
		realtimeBase:  realtimeBase,
		whamBase:      whamBase,
		refreshBase:   refreshBase,
	}
}

func (p *CodexProvider) Type() AccountType {
	return AccountTypeCodex
}

func (p *CodexProvider) LoadAccount(name, path string, data []byte) (*Account, error) {
	var aj CodexAuthJSON
	if err := json.Unmarshal(data, &aj); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if aj.Tokens == nil {
		return nil, nil
	}
	acc := &Account{
		Type:         AccountTypeCodex,
		ID:           strings.TrimSuffix(name, filepath.Ext(name)),
		File:         path,
		AccessToken:  aj.Tokens.AccessToken,
		RefreshToken: aj.Tokens.RefreshToken,
		IDToken:      aj.Tokens.IDToken,
	}
	if aj.Tokens.AccountID != nil {
		acc.AccountID = strings.TrimSpace(*aj.Tokens.AccountID)
	}
	if ip := strings.TrimSpace(aj.AllowedIP); ip != "" {
		acc.AllowedSourceIPs = append(acc.AllowedSourceIPs, ip)
	}
	for _, ip := range aj.AllowedSourceIPs {
		if ip = strings.TrimSpace(ip); ip != "" {
			acc.AllowedSourceIPs = append(acc.AllowedSourceIPs, ip)
		}
	}
	claims := parseCodexClaims(aj.Tokens.IDToken)
	acc.IDTokenChatGPTAccountID = claims.ChatGPTAccountID
	acc.ChatGPTUserID = claims.ChatGPTUserID
	if acc.AccountID == "" && acc.IDTokenChatGPTAccountID != "" {
		acc.AccountID = acc.IDTokenChatGPTAccountID
	}
	acc.PlanType = claims.PlanType
	acc.ExpiresAt = parseCodexClaims(aj.Tokens.AccessToken).ExpiresAt
	if acc.ExpiresAt.IsZero() {
		acc.ExpiresAt = claims.ExpiresAt
	}
	if acc.ExpiresAt.IsZero() && aj.LastRefresh != nil {
		acc.ExpiresAt = aj.LastRefresh.Add(20 * time.Hour)
	}
	if aj.LastRefresh != nil {
		acc.LastRefresh = *aj.LastRefresh
	}
	acc.Dead = aj.Dead
	acc.Disabled = aj.Disabled
	applyCodexGuard(acc, aj)
	acc.CyberAccess = aj.CyberAccess
	if len(aj.CodexCookies) > 0 {
		acc.CodexCookies = aj.CodexCookies
	}
	return acc, nil
}

func (p *CodexProvider) SetAuthHeaders(req *http.Request, acc *Account) {
	acc.mu.Lock()
	access := acc.AccessToken
	chatgptAccID := acc.AccountID
	if chatgptAccID == "" {
		chatgptAccID = acc.IDTokenChatGPTAccountID
	}
	acc.mu.Unlock()
	req.Header.Set("Authorization", "Bearer "+access)
	if chatgptAccID != "" {
		req.Header.Set("ChatGPT-Account-ID", chatgptAccID)
	}
	applyCodexRequestFingerprint(req, acc)
}

func (p *CodexProvider) RefreshToken(ctx context.Context, acc *Account, transport http.RoundTripper) error {
	if acc.frozen() {
		return errCodexFrozen
	}
	ctx, cancel := context.WithTimeout(ctx, codexRefreshTimeout)
	defer cancel()
	unlock, err := lockCodexFile(ctx, acc.File)
	if err != nil {
		return err
	}
	defer unlock()
	root, auth, err := readCodexFile(acc.File)
	if err != nil {
		return err
	}
	acc.mu.Lock()
	unavailable := acc.frozen() || acc.Dead || acc.Disabled || auth.Dead || auth.Disabled
	matches := codexFileMatches(acc, auth)
	acc.mu.Unlock()
	if unavailable {
		return errors.New("Codex account is retired or disabled")
	}
	if !matches {
		// Another request already rotated, or this path received a fresh login.
		// Adopt only the same seat; never send the stale object's refresh token.
		return adoptCodexAuth(acc, auth)
	}
	guard := auth.RefreshGuard
	if guard != nil && guard.TokenHash == codexTokenHash(auth.Tokens) {
		if guard.Blocked {
			return errCodexBlocked
		}
		if time.Since(guard.AttemptAt) < refreshPerAccountInterval {
			return errors.New("Codex account refresh rate limited")
		}
	}
	refreshTok := auth.Tokens.RefreshToken
	if refreshTok == "" {
		return errors.New("no refresh token")
	}
	// A transport failure or crash may lose the rotated token. Record the
	// one-use boundary before sending; only a definitive retryable HTTP error
	// clears the block. A fresh credential file naturally resets this guard.
	guard = &codexRefreshGuard{TokenHash: codexTokenHash(auth.Tokens), AttemptAt: time.Now().UTC(), Blocked: true}
	root["refresh_guard"] = guard
	if err := writeCodexFile(acc.File, root); err != nil {
		return err
	}
	acc.mu.Lock()
	acc.RefreshBlocked, acc.refreshAttemptAt = true, guard.AttemptAt
	acc.mu.Unlock()

	// Match Codex behavior: JSON body, Content-Type: application/json
	body := map[string]string{
		"client_id":     "app_EMoamEEZ73f0CkXaXp7hrann",
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
		"scope":         "openid profile email",
	}
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return err
	}
	refreshURL := p.refreshBase.ResolveReference(&url.URL{Path: "/oauth/token"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, refreshURL.String(), bytes.NewReader(bodyJSON))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyCodexClientIdentity(req.Header)

	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		if len(bytes.TrimSpace(msg)) > 0 {
			return fmt.Errorf("refresh unauthorized: %s: %s", resp.Status, safeText(msg))
		}
		return fmt.Errorf("refresh unauthorized: %s", resp.Status)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode == http.StatusTooManyRequests {
			current, currentAuth, err := readCodexFile(acc.File)
			if err != nil {
				return err
			}
			if codexTokenHash(currentAuth.Tokens) != guard.TokenHash {
				return errCodexStale
			}
			guard.Blocked = false
			current["refresh_guard"] = guard
			if err := writeCodexFile(acc.File, current); err != nil {
				return err
			}
			acc.mu.Lock()
			acc.RefreshBlocked = false
			acc.mu.Unlock()
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		if len(bytes.TrimSpace(msg)) > 0 {
			return fmt.Errorf("refresh failed: %s: %s", resp.Status, safeText(msg))
		}
		return fmt.Errorf("refresh failed: %s", resp.Status)
	}

	var payload struct {
		IDToken      string `json:"id_token"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return err
	}
	if payload.AccessToken == "" {
		return errors.New("empty access token after refresh")
	}

	current, currentAuth, err := readCodexFile(acc.File)
	if err != nil {
		return err
	}
	if codexTokenHash(currentAuth.Tokens) != guard.TokenHash || currentAuth.Dead || currentAuth.Disabled {
		return errCodexStale
	}
	tokens := current["tokens"].(map[string]any)
	tokens["access_token"] = payload.AccessToken
	if payload.RefreshToken != "" {
		tokens["refresh_token"] = payload.RefreshToken
	}
	if payload.IDToken != "" {
		tokens["id_token"] = payload.IDToken
	}
	current["last_refresh"] = time.Now().UTC().Format(time.RFC3339Nano)
	delete(current, "refresh_guard")
	// Publish credentials to disk before any account pointer can expose them.
	// A failed commit leaves the old token blocked rather than replaying it.
	if err := writeCodexFile(acc.File, current); err != nil {
		return err
	}
	_, committed, err := readCodexFile(acc.File)
	if err != nil {
		return err
	}
	return adoptCodexAuth(acc, committed)
}

func (p *CodexProvider) ParseUsage(obj map[string]any) *RequestUsage {
	ru := p.parseTokenCountEvent(obj)
	if ru == nil {
		ru = p.parseResponseUsage(obj)
	}
	if ru != nil {
		tier, _ := obj["service_tier"].(string)
		if resp, ok := obj["response"].(map[string]any); ok {
			if value, ok := resp["service_tier"].(string); ok && value != "" {
				tier = value
			}
		}
		ru.ReportedTier = accountingTier(tier)
	}
	return ru
}

func accountingTier(tier string) string {
	switch value := strings.ToLower(strings.TrimSpace(tier)); value {
	case "", "default", "standard", "auto", "priority", "fast", "ultrafast", "flex", "scale":
		return value
	default:
		return "other"
	}
}

// parseTokenCountEvent delegates to the shared implementation in usage.go.
func (p *CodexProvider) parseTokenCountEvent(obj map[string]any) *RequestUsage {
	return parseTokenCountEvent(obj)
}

// parseResponseUsage extracts usage from Codex SSE response events.
func (p *CodexProvider) parseResponseUsage(obj map[string]any) *RequestUsage {
	usageMap, ok := obj["usage"].(map[string]any)
	if !ok || usageMap == nil {
		if resp, ok := obj["response"].(map[string]any); ok {
			usageMap, ok = resp["usage"].(map[string]any)
			if !ok || usageMap == nil {
				return nil
			}
		} else {
			return nil
		}
	}

	ru := &RequestUsage{Timestamp: time.Now(), InputTokenMode: "inclusive"}
	ru.InputTokens = readInt64(usageMap, "input_tokens")
	ru.OutputTokens = readInt64(usageMap, "output_tokens")

	if details, ok := usageMap["input_tokens_details"].(map[string]any); ok {
		ru.CachedInputTokens = readInt64(details, "cached_tokens")
		ru.CacheCreationTokens = readInt64(details, "cache_write_tokens")
	}
	if ru.CachedInputTokens == 0 {
		ru.CachedInputTokens = readInt64(usageMap, "cache_read_input_tokens")
	}

	if details, ok := usageMap["output_tokens_details"].(map[string]any); ok {
		ru.ReasoningTokens = readInt64(details, "reasoning_tokens")
	}

	ru.BillableTokens = ru.InputTokens - ru.CachedInputTokens + ru.OutputTokens

	if ru.InputTokens == 0 && ru.OutputTokens == 0 {
		return nil
	}

	if v, ok := obj["prompt_cache_key"].(string); ok {
		ru.PromptCacheKey = v
	}

	// Extract model from response object or top-level
	if m, ok := obj["model"].(string); ok && m != "" {
		ru.Model = m
	} else if resp, ok := obj["response"].(map[string]any); ok {
		if m, ok := resp["model"].(string); ok && m != "" {
			ru.Model = m
		}
	}

	return ru
}

func (p *CodexProvider) ParseUsageHeaders(acc *Account, headers http.Header) {
	if acc == nil {
		return
	}
	primary := codexUsageWindowFromHeaders(headers, "Primary")
	secondary := codexUsageWindowFromHeaders(headers, "Secondary")
	snap, ok := normalizeCodexUsageWindows(primary, secondary, time.Now(), "headers")
	if !ok {
		return
	}

	if headers.Get("X-Codex-Credits-Has-Credits") != "" ||
		headers.Get("X-Codex-Credits-Unlimited") != "" ||
		headers.Get("X-Codex-Credits-Balance") != "" {
		snap.creditsSet = true
		snap.HasCredits = strings.EqualFold(headers.Get("X-Codex-Credits-Has-Credits"), "true")
		snap.CreditsUnlimited = strings.EqualFold(headers.Get("X-Codex-Credits-Unlimited"), "true")
		if balance := headers.Get("X-Codex-Credits-Balance"); balance != "" {
			snap.CreditsBalance, _ = strconv.ParseFloat(balance, 64)
		}
	}

	acc.mu.Lock()
	acc.Usage = mergeUsage(acc.Usage, snap)
	acc.mu.Unlock()
}

func codexUsageWindowFromHeaders(headers http.Header, slot string) *codexUsageWindow {
	used, _ := strconv.ParseFloat(headers.Get("X-Codex-"+slot+"-Used-Percent"), 64)
	minutes, _ := strconv.Atoi(headers.Get("X-Codex-" + slot + "-Window-Minutes"))
	resetUnix, _ := strconv.ParseInt(headers.Get("X-Codex-"+slot+"-Reset-At"), 10, 64)
	if used == 0 && minutes == 0 && resetUnix == 0 {
		return nil
	}
	window := &codexUsageWindow{
		UsedPercent:   used / 100.0,
		WindowMinutes: minutes,
	}
	if resetUnix > 0 {
		window.ResetAt = time.Unix(resetUnix, 0)
	}
	return window
}

const codexSkydivePath = "/realtime/sd"

func (p *CodexProvider) UpstreamURL(path string) *url.URL {
	if normalizeNoopPath(path) == codexSkydivePath {
		// Skydive lives at the ChatGPT origin root, not under /backend-api/codex
		// or on the public Realtime API host.
		return p.responsesBase.ResolveReference(&url.URL{Path: "/"})
	}
	if contextRoute(path) {
		return p.responsesBase
	}
	if isCodexLegacyLiveCallCreatePath(path) {
		// Codex creates Frameless WebRTC calls through the ChatGPT backend, but
		// joins their sideband sockets through the direct Realtime origin.
		return p.responsesBase
	}
	if isCodexRealtimePath(path) {
		return p.realtimeBase
	}
	if strings.HasPrefix(path, "/backend-api/") {
		return p.whamBase
	}
	return p.responsesBase
}

// isCodexRealtimePath is intentionally restricted to the native Realtime
// transports so ordinary /v1 requests retain their existing ChatGPT routing.
func isCodexRealtimePath(path string) bool {
	path = normalizeNoopPath(path)
	return path == codexSkydivePath || path == "/v1/realtime" ||
		strings.HasPrefix(path, "/v1/realtime/") ||
		isCodexLivePath(path)
}

func isCodexPublicLivePath(path string) bool {
	path = normalizeNoopPath(path)
	return path == "/live" || strings.HasPrefix(path, "/live/")
}

func isCodexLegacyLivePath(path string) bool {
	path = normalizeNoopPath(path)
	return path == "/v1/live" || strings.HasPrefix(path, "/v1/live/")
}

func isCodexLegacyLiveCallCreatePath(path string) bool {
	return normalizeNoopPath(path) == "/v1/live"
}

func isCodexLivePath(path string) bool {
	return isCodexPublicLivePath(path) || isCodexLegacyLivePath(path)
}

func (p *CodexProvider) MatchesPath(path string) bool {
	return normalizeNoopPath(path) == codexSkydivePath ||
		strings.HasPrefix(path, "/v1/") ||
		strings.HasPrefix(path, "/responses") ||
		strings.HasPrefix(path, "/ws") ||
		strings.HasPrefix(path, "/backend-api/") ||
		strings.HasPrefix(path, "/api/codex/")
}

func (p *CodexProvider) NormalizePath(path string) string {
	if contextRoute(path) {
		return nativeContextPath(path)
	}
	normalized := normalizeNoopPath(path)
	if normalized == codexSkydivePath {
		return codexSkydivePath
	}
	if normalized == "/live" {
		return "/v1/live"
	}
	if strings.HasPrefix(normalized, "/live/") {
		return "/v1/live/" + strings.TrimPrefix(normalized, "/live/")
	}
	if normalized == "/v1/live" {
		return "/realtime/calls"
	}
	if strings.HasPrefix(normalized, "/v1/live/") {
		return normalized
	}
	if mapped := mapResponsesPath(path); mapped != "" {
		return mapped
	}
	if strings.HasPrefix(path, "/v1/responses/") {
		return strings.TrimPrefix(path, "/v1")
	}
	if strings.HasPrefix(path, "/responses/") {
		return path
	}
	if strings.HasPrefix(path, "/v1/models") {
		return "/models"
	}
	// If caller already included /backend-api in the request path, avoid
	// duplicating it when we join against upstreams that also include /backend-api.
	if strings.HasPrefix(path, "/backend-api/") {
		trimmed := strings.TrimPrefix(path, "/backend-api")
		if trimmed == "" {
			return "/"
		}
		return trimmed
	}
	return path
}

func (p *CodexProvider) DetectsSSE(path string, contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/event-stream") {
		return true
	}
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "text/plain") {
		return false
	}
	return path == "/responses" || path == "/v1/responses" || strings.HasPrefix(path, "/responses/compact") || strings.HasPrefix(path, "/v1/responses/compact")
}

// parseCodexClaims reads metadata from a Codex ID or access token.
func parseCodexClaims(idToken string) codexJWTClaims {
	var out codexJWTClaims
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return out
	}
	payloadB64 := parts[1]
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return out
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return out
	}
	out.Email, _ = payload["email"].(string)
	if profile, ok := payload["https://api.openai.com/profile"].(map[string]any); ok && out.Email == "" {
		out.Email, _ = profile["email"].(string)
	}
	out.Email = strings.TrimSpace(out.Email)
	if exp, ok := payload["exp"].(float64); ok {
		out.ExpiresAt = time.Unix(int64(exp), 0)
	}
	if acc, ok := payload["chatgpt_account_id"].(string); ok {
		out.ChatGPTAccountID = acc
	}
	if auth, ok := payload["https://api.openai.com/auth"].(map[string]any); ok {
		if acc, ok := auth["chatgpt_account_id"].(string); ok && acc != "" {
			out.ChatGPTAccountID = acc
		}
		if user, ok := auth["chatgpt_user_id"].(string); ok {
			out.ChatGPTUserID = user
		}
		if plan, ok := auth["chatgpt_plan_type"].(string); ok {
			out.PlanType = normalizeCodexPlanType(plan)
		}
	}
	if out.PlanType == "" {
		out.PlanType = "pro"
	}
	return out
}

type codexJWTClaims struct {
	Email            string
	ExpiresAt        time.Time
	ChatGPTAccountID string
	ChatGPTUserID    string
	PlanType         string
}
