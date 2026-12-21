package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

const codexRoutingHintHeader = "x-codex-routing-hint"

type modelServiceTier struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

func serviceTierFromJSON(body []byte) string {
	var controls struct {
		ServiceTier string `json:"service_tier"`
		Response    struct {
			ServiceTier string `json:"service_tier"`
		} `json:"response"`
	}
	_ = json.Unmarshal(body, &controls)
	if controls.ServiceTier != "" {
		return controls.ServiceTier
	}
	return controls.Response.ServiceTier
}

func forceServiceTier(body []byte, tier string) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	value, err := json.Marshal(tier)
	if err != nil {
		return nil, err
	}
	obj["service_tier"] = value
	if raw, ok := obj["response"]; ok {
		var response map[string]json.RawMessage
		if err := json.Unmarshal(raw, &response); err != nil || response == nil {
			return nil, errInvalidRedirectFrame
		}
		response["service_tier"] = value
		obj["response"], err = json.Marshal(response)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(obj)
}

// Only bounded-cost tiers may leave the pool, even when an account advertises more.
func poolTier(tier string) string {
	switch tier {
	case "", "default", "flex":
		return tier
	}
	return "default"
}

func stripFastBeta(h http.Header) {
	var keep []string
	for _, line := range h.Values("Anthropic-Beta") {
		for _, value := range strings.Split(line, ",") {
			value = strings.TrimSpace(value)
			if value != "" && !strings.HasPrefix(strings.ToLower(value), "fast-mode") {
				keep = append(keep, value)
			}
		}
	}
	h.Del("Anthropic-Beta")
	if len(keep) > 0 {
		h.Set("Anthropic-Beta", strings.Join(keep, ","))
	}
}

func standardControls(body []byte, claude bool) ([]byte, error) {
	if !bytes.Contains(body, []byte("service_tier")) && !bytes.Contains(body, []byte("speed")) && !bytes.Contains(body, []byte(`\`)) {
		return body, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, err
	}
	if !cleanControls(obj, claude, "") {
		return body, nil
	}
	return json.Marshal(obj)
}

func cleanControls(obj map[string]json.RawMessage, claude bool, override string) bool {
	changed := false
	if _, ok := obj["speed"]; ok {
		delete(obj, "speed")
		changed = true
	}
	if raw, ok := obj["service_tier"]; ok || override != "" {
		if claude {
			delete(obj, "service_tier")
			return true
		}
		var tier string
		if json.Unmarshal(raw, &tier) != nil || tier == "" {
			tier = "default"
		}
		if override != "" {
			tier = override
		}
		obj["service_tier"], _ = json.Marshal(poolTier(tier))
		changed = true
	}
	return changed
}

func standardFrame(data []byte, override string) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return nil, errInvalidRedirectFrame
	}
	clean := func(fields map[string]json.RawMessage) bool {
		changed := cleanControls(fields, false, override)
		var model string
		if json.Unmarshal(fields["model"], &model) == nil && strings.HasSuffix(strings.ToLower(model), "-fast") {
			fields["model"], _ = json.Marshal(model[:len(model)-5])
			fields["service_tier"] = json.RawMessage(`"default"`)
			changed = true
		}
		return changed
	}
	changed := clean(obj)
	if raw, ok := obj["response"]; ok {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil || nested == nil {
			return nil, errInvalidRedirectFrame
		}
		if clean(nested) {
			obj["response"], _ = json.Marshal(nested)
			changed = true
		}
	}
	if !changed {
		return data, nil
	}
	return json.Marshal(obj)
}

func tierNeedsDiscovery(tier string) bool {
	// Keep the established API tiers working before discovery completes.
	// New catalog-defined tiers must never fall back to an unentitled account.
	switch tier {
	case "", "default", "auto", "priority", "flex":
		return false
	default:
		return true
	}
}

func accountSupportsTier(account *Account, model, tier string) bool {
	if !tierNeedsDiscovery(tier) {
		return true
	}
	if account == nil {
		return false
	}
	account.mu.Lock()
	defer account.mu.Unlock()
	discovered, ok := accountDiscoveredModel(account, model)
	if !ok {
		return false
	}
	for _, supported := range discovered.ServiceTiers {
		if supported.ID == tier {
			return true
		}
	}
	return false
}

func (p *poolState) tierExclusions(exclude map[string]bool, accountType AccountType, model, tier string) map[string]bool {
	if accountType != AccountTypeCodex || (!tierNeedsDiscovery(tier) && !isGatedCodexModel(model)) {
		return exclude
	}
	filtered := make(map[string]bool, len(exclude))
	for id, blocked := range exclude {
		filtered[id] = blocked
	}
	for _, account := range p.allAccounts() {
		if account.Type == accountType && (account.blocksCodexModel(model) || !accountSupportsTier(account, model, tier)) {
			filtered[account.ID] = true
		}
	}
	return filtered
}

func (p *poolState) candidateForTier(conversationID string, exclude map[string]bool, accountType AccountType, requiredPlan, clientIP, model, tier string) *Account {
	return p.candidateForModelAttempt(conversationID, p.tierExclusions(exclude, accountType, model, tier), accountType, requiredPlan, clientIP, model, len(exclude) > 0)
}

func codexRoutingHint(headers http.Header) (model, tier string) {
	for _, part := range strings.Split(headers.Get(codexRoutingHintHeader), ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "model":
			model = strings.TrimSpace(value)
		case "tier":
			tier = strings.TrimSpace(value)
		}
	}
	return model, tier
}

func mergeCodexServiceTiers(body []byte, pool *poolState) []byte {
	if pool == nil {
		return body
	}
	var catalog struct {
		Models []map[string]json.RawMessage `json:"models"`
	}
	if json.Unmarshal(body, &catalog) != nil {
		return body
	}
	// Aggregate account-specific entitlements, not the randomly selected
	// account's catalog. Disabled/dead accounts cannot provide a tier.
	byModel := make(map[string]map[string]modelServiceTier)
	for _, account := range pool.allAccounts() {
		account.mu.Lock()
		if account.Type == AccountTypeCodex && !account.Dead && !account.Disabled {
			for id, model := range account.Models {
				if account.blocksCodexModel(id) {
					continue
				}
				if byModel[id] == nil {
					byModel[id] = make(map[string]modelServiceTier)
				}
				for _, tier := range model.ServiceTiers {
					if tier.ID != "" && poolTier(tier.ID) == tier.ID {
						byModel[id][tier.ID] = tier
					}
				}
			}
		}
		account.mu.Unlock()
	}
	for _, row := range catalog.Models {
		var slug string
		_ = json.Unmarshal(row["slug"], &slug)
		if upstream, ok := defaultModelAliases[strings.ToLower(slug)]; ok {
			slug = upstream
		}
		tiers, known := byModel[slug]
		if !known {
			// Injected fallback rows may inherit tiers from a different model.
			// Never advertise a catalog-defined tier without discovered support.
			if !strings.HasPrefix(slug, "gpt-") && row["service_tiers"] == nil && row["default_service_tier"] == nil {
				continue
			}
			tiers = make(map[string]modelServiceTier)
			var advertised []modelServiceTier
			_ = json.Unmarshal(row["service_tiers"], &advertised)
			for _, tier := range advertised {
				if !tierNeedsDiscovery(tier.ID) && poolTier(tier.ID) == tier.ID {
					tiers[tier.ID] = tier
				}
			}
		}
		ordered := make([]modelServiceTier, 0, len(tiers))
		for _, tier := range tiers {
			ordered = append(ordered, tier)
		}
		sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
		row["service_tiers"], _ = json.Marshal(ordered)
		var defaultTier string
		if json.Unmarshal(row["default_service_tier"], &defaultTier) == nil && defaultTier != "" {
			if _, supported := tiers[defaultTier]; !supported {
				row["default_service_tier"] = json.RawMessage("null")
			}
		}
	}
	// Preserve top-level fields and every unrelated model field.
	var root map[string]json.RawMessage
	if json.Unmarshal(body, &root) != nil {
		return body
	}
	root["models"], _ = json.Marshal(catalog.Models)
	out, err := json.Marshal(root)
	if err != nil {
		return body
	}
	return out
}
