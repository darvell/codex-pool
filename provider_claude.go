package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// ClaudeProvider handles Anthropic Claude accounts.
type ClaudeProvider struct {
	claudeBase *url.URL
}

// NewClaudeProvider creates a new Claude provider.
func NewClaudeProvider(claudeBase *url.URL) *ClaudeProvider {
	return &ClaudeProvider{
		claudeBase: claudeBase,
	}
}

func (p *ClaudeProvider) Type() AccountType {
	return AccountTypeClaude
}

func (p *ClaudeProvider) LoadAccount(name, path string, data []byte) (*Account, error) {
	var cj ClaudeAuthJSON
	if err := json.Unmarshal(data, &cj); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	acc := &Account{
		Type: AccountTypeClaude,
		ID:   strings.TrimSuffix(name, filepath.Ext(name)),
		File: path,
	}

	// Load last_refresh from root level (for rate limiting across restarts)
	var root map[string]any
	if err := json.Unmarshal(data, &root); err == nil {
		if dead, ok := root["dead"].(bool); ok {
			acc.Dead = dead
		}
		if disabled, ok := root["disabled"].(bool); ok {
			acc.Disabled = disabled
		}
		if lr, ok := root["last_refresh"].(string); ok && lr != "" {
			if t, err := time.Parse(time.RFC3339Nano, lr); err == nil {
				acc.LastRefresh = t
			} else if t, err := time.Parse(time.RFC3339, lr); err == nil {
				acc.LastRefresh = t
			}
		}
	}
	if ip := strings.TrimSpace(cj.AllowedIP); ip != "" {
		acc.AllowedSourceIPs = append(acc.AllowedSourceIPs, ip)
	}
	for _, ip := range cj.AllowedSourceIPs {
		if ip = strings.TrimSpace(ip); ip != "" {
			acc.AllowedSourceIPs = append(acc.AllowedSourceIPs, ip)
		}
	}

	// Check for OAuth format first (from Claude Code keychain)
	if cj.ClaudeAiOauth != nil && cj.ClaudeAiOauth.AccessToken != "" {
		acc.AccessToken = cj.ClaudeAiOauth.AccessToken
		acc.RefreshToken = cj.ClaudeAiOauth.RefreshToken
		if cj.ClaudeAiOauth.ExpiresAt > 0 {
			acc.ExpiresAt = time.UnixMilli(cj.ClaudeAiOauth.ExpiresAt)
		}
		acc.PlanType = cj.ClaudeAiOauth.SubscriptionType
		if acc.PlanType == "" {
			acc.PlanType = "claude"
		}
		acc.RateLimitTier = cj.ClaudeAiOauth.RateLimitTier
		acc.AccountUUID = cj.AccountUUID
		return acc, nil
	}

	// Fall back to API key format
	if cj.APIKey == "" {
		return nil, nil
	}
	acc.AccessToken = cj.APIKey
	acc.PlanType = cj.PlanType
	if acc.PlanType == "" {
		acc.PlanType = "claude"
	}
	return acc, nil
}

func (p *ClaudeProvider) SetAuthHeaders(req *http.Request, acc *Account) {
	// OAuth tokens start with sk-ant-oat, API keys with sk-ant-api
	if strings.HasPrefix(acc.AccessToken, "sk-ant-oat") {
		req.Header.Set("Authorization", "Bearer "+acc.AccessToken)
	} else {
		req.Header.Set("X-Api-Key", acc.AccessToken)
	}
}

func (p *ClaudeProvider) RefreshToken(ctx context.Context, acc *Account, transport http.RoundTripper) error {
	// Only OAuth tokens (not API keys) can be refreshed
	if !strings.HasPrefix(acc.AccessToken, "sk-ant-oat") {
		// API keys don't need refresh
		return nil
	}

	return newClaudeAuth(transport).refreshAccount(ctx, acc)
}

func (p *ClaudeProvider) ParseUsage(obj map[string]any) *RequestUsage {
	eventType, _ := obj["type"].(string)

	// Handle message_delta event (has final output tokens)
	if eventType == "message_delta" {
		usageMap, ok := obj["usage"].(map[string]any)
		if !ok || usageMap == nil {
			return nil
		}
		ru := &RequestUsage{Timestamp: time.Now()}
		ru.OutputTokens = readInt64(usageMap, "output_tokens")
		if ru.OutputTokens == 0 {
			return nil
		}
		ru.BillableTokens = ru.OutputTokens
		return ru
	}

	// Handle message_start event (has input tokens)
	if eventType == "message_start" {
		msg, ok := obj["message"].(map[string]any)
		if !ok || msg == nil {
			return nil
		}
		usageMap, ok := msg["usage"].(map[string]any)
		if !ok || usageMap == nil {
			return nil
		}
		ru := &RequestUsage{Timestamp: time.Now()}
		applyAnthropicInputUsage(ru, usageMap)
		if ru.InputTokens == 0 {
			return nil
		}
		// Extract model from message object (e.g., "claude-sonnet-4-5-20250929")
		if model, ok := msg["model"].(string); ok {
			ru.Model = model
		}
		return ru
	}

	return nil
}

func (p *ClaudeProvider) ParseUsageHeaders(acc *Account, headers http.Header) {
	snap, ok := parseClaudeResponseRateLimits(headers)
	if !ok {
		return
	}
	acc.mu.Lock()
	acc.Usage = mergeUsage(acc.Usage, snap)
	acc.mu.Unlock()
	syncUsageCooldown(acc)
}

func (p *ClaudeProvider) UpstreamURL(path string) *url.URL {
	return p.claudeBase
}

func (p *ClaudeProvider) MatchesPath(path string) bool {
	return strings.HasPrefix(path, "/v1/messages")
}

func (p *ClaudeProvider) NormalizePath(path string) string {
	// Claude paths don't need normalization
	return path
}

func (p *ClaudeProvider) DetectsSSE(path string, contentType string) bool {
	// Claude uses text/event-stream content type for SSE
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

type claudeMeter struct {
	used  float64
	reset time.Time
}

func parseClaudeResponseRateLimits(headers http.Header) (UsageSnapshot, bool) {
	if headers == nil {
		return UsageSnapshot{}, false
	}

	snap := UsageSnapshot{
		RetrievedAt: time.Now(),
		Source:      "headers",
	}
	usedPrimary := false
	usedSecondary := false

	primaryKeyChecks := []string{
		"anthropic-ratelimit-unified-5h-utilization",
		"anthropic-ratelimit-unified-primary-utilization",
		"anthropic-ratelimit-unified-tokens-utilization",
		"anthropic-ratelimit-tokens-utilization",
	}
	for _, key := range primaryKeyChecks {
		if pct, ok := parseRateLimitPercent(headers.Get(key)); ok {
			snap.PrimaryUsedPercent = pct
			snap.PrimaryUsed = pct
			if key == primaryKeyChecks[0] || key == primaryKeyChecks[1] {
				if reset, ok := parseRateLimitReset(headers.Get(strings.TrimSuffix(key, "utilization") + "reset")); ok {
					snap.claudeFiveHour = &claudeMeter{pct, reset}
				}
			}
			usedPrimary = true
			break
		}
	}
	if !usedPrimary {
		if pct, ok := parseRateLimitUsageFromRemainingLimit(headers, "anthropic-ratelimit-requests-remaining", "anthropic-ratelimit-requests-limit"); ok {
			snap.PrimaryUsedPercent = pct
			snap.PrimaryUsed = pct
			usedPrimary = true
		}
	}
	if !usedPrimary {
		if pct, ok := parseRateLimitUsageFromRemainingLimit(headers, "x-ratelimit-remaining", "x-ratelimit-limit"); ok {
			snap.PrimaryUsedPercent = pct
			snap.PrimaryUsed = pct
			usedPrimary = true
		}
	}

	secondaryKeyChecks := []string{
		"anthropic-ratelimit-unified-7d-utilization",
		"anthropic-ratelimit-unified-secondary-utilization",
		"anthropic-ratelimit-unified-requests-utilization",
		"anthropic-ratelimit-requests-utilization",
	}
	for _, key := range secondaryKeyChecks {
		if pct, ok := parseRateLimitPercent(headers.Get(key)); ok {
			snap.SecondaryUsedPercent = pct
			snap.SecondaryUsed = pct
			if key == secondaryKeyChecks[0] || key == secondaryKeyChecks[1] {
				if reset, ok := parseRateLimitReset(headers.Get(strings.TrimSuffix(key, "utilization") + "reset")); ok {
					snap.claudeSevenDay = &claudeMeter{pct, reset}
				}
			}
			usedSecondary = true
			break
		}
	}
	if !usedSecondary {
		if pct, ok := parseRateLimitUsageFromRemainingLimit(headers, "anthropic-ratelimit-tokens-remaining", "anthropic-ratelimit-tokens-limit"); ok {
			snap.SecondaryUsedPercent = pct
			snap.SecondaryUsed = pct
			usedSecondary = true
		}
	}
	if !usedSecondary {
		if pct, ok := parseRateLimitUsageFromRemainingLimit(headers, "x-ratelimit-remaining-requests", "x-ratelimit-limit-requests"); ok {
			snap.SecondaryUsedPercent = pct
			snap.SecondaryUsed = pct
			usedSecondary = true
		}
	}
	if !usedSecondary {
		if pct, ok := parseRateLimitUsageFromRemainingLimit(headers, "x-ratelimit-remaining-tokens", "x-ratelimit-limit-tokens"); ok {
			snap.SecondaryUsedPercent = pct
			snap.SecondaryUsed = pct
			usedSecondary = true
		}
	}

	if !usedPrimary && !usedSecondary {
		return UsageSnapshot{}, false
	}

	if resetStr := headers.Get("anthropic-ratelimit-unified-primary-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-unified-5h-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-unified-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-unified-tokens-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-tokens-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-requests-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("x-ratelimit-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.PrimaryResetAt = resetAt
		}
	}

	if resetStr := headers.Get("anthropic-ratelimit-unified-secondary-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.SecondaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-unified-requests-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.SecondaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-unified-7d-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.SecondaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-unified-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.SecondaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("anthropic-ratelimit-requests-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.SecondaryResetAt = resetAt
		}
	} else if resetStr := headers.Get("x-ratelimit-reset"); resetStr != "" {
		if resetAt, ok := parseRateLimitReset(resetStr); ok {
			snap.SecondaryResetAt = resetAt
		}
	}

	return snap, true
}
