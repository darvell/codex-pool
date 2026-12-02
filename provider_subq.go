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

// SubQProvider handles SubQ Savant API-key accounts through the OpenAI-compatible API.
type SubQProvider struct {
	subqBase *url.URL
}

func NewSubQProvider(subqBase *url.URL) *SubQProvider {
	return &SubQProvider{subqBase: subqBase}
}

func (p *SubQProvider) Type() AccountType { return AccountTypeSubQ }

type SubQAuthJSON struct {
	APIKey   string `json:"api_key"`
	Dead     bool   `json:"dead"`
	Disabled bool   `json:"disabled"`
}

func (p *SubQProvider) LoadAccount(name, path string, data []byte) (*Account, error) {
	var auth SubQAuthJSON
	if err := json.Unmarshal(data, &auth); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if strings.TrimSpace(auth.APIKey) == "" {
		return nil, nil
	}
	return &Account{
		Type: AccountTypeSubQ, ID: strings.TrimSuffix(name, filepath.Ext(name)), File: path,
		AccessToken: strings.TrimSpace(auth.APIKey), PlanType: "subq_api",
		Dead: auth.Dead, Disabled: auth.Disabled,
	}, nil
}

func (p *SubQProvider) SetAuthHeaders(req *http.Request, acc *Account) {
	req.Header.Set("Authorization", "Bearer "+acc.AccessToken)
}

func (p *SubQProvider) RefreshToken(context.Context, *Account, http.RoundTripper) error {
	return nil
}

func (p *SubQProvider) ParseUsage(obj map[string]any) *RequestUsage {
	if usage, ok := obj["usage"].(map[string]any); ok {
		if ru := subQUsageFromMap(obj, usage); ru != nil {
			return ru
		}
	}
	if response, ok := obj["response"].(map[string]any); ok {
		if usage, ok := response["usage"].(map[string]any); ok {
			return subQUsageFromMap(response, usage)
		}
	}
	return nil
}

func subQUsageFromMap(obj, usage map[string]any) *RequestUsage {
	ru := &RequestUsage{Timestamp: time.Now(), InputTokenMode: "inclusive"}
	ru.InputTokens = readInt64(usage, "input_tokens")
	if ru.InputTokens == 0 {
		ru.InputTokens = readInt64(usage, "prompt_tokens")
	}
	ru.OutputTokens = readInt64(usage, "output_tokens")
	if ru.OutputTokens == 0 {
		ru.OutputTokens = readInt64(usage, "completion_tokens")
	}
	if details, ok := usage["input_tokens_details"].(map[string]any); ok {
		ru.CachedInputTokens = readInt64(details, "cached_tokens")
	}
	if ru.CachedInputTokens == 0 {
		ru.CachedInputTokens = readInt64(usage, "cached_tokens")
	}
	if ru.InputTokens == 0 && ru.OutputTokens == 0 {
		return nil
	}
	ru.BillableTokens = clampNonNegative(ru.InputTokens-ru.CachedInputTokens) + ru.OutputTokens
	if model, ok := obj["model"].(string); ok {
		ru.Model = model
	}
	return ru
}

func (p *SubQProvider) ParseUsageHeaders(*Account, http.Header) {}

func (p *SubQProvider) UpstreamURL(string) *url.URL { return p.subqBase }
func (p *SubQProvider) MatchesPath(string) bool     { return false }

func (p *SubQProvider) NormalizePath(path string) string {
	trimmed := strings.TrimRight(path, "/")
	for _, suffix := range []string{"/chat/completions", "/responses"} {
		if strings.HasSuffix(trimmed, suffix) {
			return suffix
		}
	}
	if strings.HasPrefix(trimmed, "/v1/") {
		return strings.TrimPrefix(trimmed, "/v1")
	}
	return path
}

func (p *SubQProvider) DetectsSSE(_ string, contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

func parseSubQModels(body []byte) (map[string]DiscoveredModel, error) {
	models, err := parseProviderModels(body)
	if err != nil {
		return nil, err
	}
	for id := range models {
		if !strings.HasPrefix(strings.ToLower(id), "subq-savant-") {
			delete(models, id)
		}
	}
	if len(models) == 0 {
		return nil, fmt.Errorf("model endpoint returned no SubQ text models")
	}
	return models, nil
}

func isSubQModel(model string) bool {
	_, ok := modelForProvider(AccountTypeSubQ, model)
	return ok
}

func subQCanonicalModel(model string) string {
	if found, ok := modelForProvider(AccountTypeSubQ, model); ok {
		return found.ID
	}
	return model
}
