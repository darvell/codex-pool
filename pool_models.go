package main

import (
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

const poolModelsSchemaVersion = 1

type poolNativeToolDescriptor struct {
	Protocol string `json:"protocol"`
	Endpoint string `json:"endpoint"`
	ToolType string `json:"tool_type"`
}

type poolModelDescriptor struct {
	ID                    string                              `json:"id"`
	Name                  string                              `json:"name,omitempty"`
	Protocol              string                              `json:"protocol"`
	ContextWindow         int                                 `json:"contextWindow,omitempty"`
	MaxContextWindow      int                                 `json:"max_context_window,omitempty"`
	Description           string                              `json:"description,omitempty"`
	Provider              string                              `json:"provider,omitempty"`
	UpstreamID            string                              `json:"upstream_id,omitempty"`
	MaxOutputTokens       int                                 `json:"max_output_tokens,omitempty"`
	Protocols             []string                            `json:"protocols,omitempty"`
	Modalities            []string                            `json:"modalities,omitempty"`
	Capabilities          map[string]bool                     `json:"capabilities,omitempty"`
	NativeTools           map[string]poolNativeToolDescriptor `json:"native_tools,omitempty"`
	SupportedMimeTypes    []string                            `json:"supported_mime_types,omitempty"`
	Recommended           bool                                `json:"recommended,omitempty"`
	QuotaRemaining        *float64                            `json:"quota_remaining_fraction,omitempty"`
	Aliases               []string                            `json:"aliases,omitempty"`
	SupportingAccounts    int                                 `json:"supporting_accounts,omitempty"`
	AvailableAccounts     int                                 `json:"available_accounts,omitempty"`
	AvailableNow          bool                                `json:"available_now"`
	NextResetAt           *time.Time                          `json:"next_reset_at,omitempty"`
	Stale                 bool                                `json:"stale,omitempty"`
	reasoningLevels       []string
	defaultReasoningLevel string
}

func nativeWebSearchTools(accountType AccountType, enabled bool) map[string]poolNativeToolDescriptor {
	if !enabled {
		return nil
	}

	var descriptor poolNativeToolDescriptor
	switch accountType {
	case AccountTypeCodex, AccountTypeGrok, AccountTypeSubQ:
		descriptor = poolNativeToolDescriptor{
			Protocol: "openai-responses",
			Endpoint: "/v1/responses",
			ToolType: "web_search",
		}
	case AccountTypeClaude, AccountTypeKimi, AccountTypeZAI, AccountTypeXiaomi:
		descriptor = poolNativeToolDescriptor{
			Protocol: "anthropic-messages",
			Endpoint: "/v1/messages",
			ToolType: "web_search_20250305",
		}
	case AccountTypeAntigravity:
		descriptor = poolNativeToolDescriptor{
			Protocol: "openai-completions",
			Endpoint: "/v1/chat/completions",
			ToolType: "web_search",
		}
	default:
		return nil
	}
	return map[string]poolNativeToolDescriptor{"web_search": descriptor}
}

func poolModelDescriptors(pools ...*poolState) []poolModelDescriptor {
	var pool *poolState
	if len(pools) > 0 {
		pool = pools[0]
	}
	models := make([]poolModelDescriptor, 0, len(poolModels)+len(grokModelCatalog))
	for _, model := range poolModels {
		supportingAccounts, availableAccounts, availableNow := poolModelAvailability(pool, model.AccountType, model.ID)
		metadata := model.catalogMetadata()
		upstreamID := model.ID
		if model.AccountType == AccountTypeKimi {
			if discovered, ok := discoveredMetadataForPool(pool, model.AccountType, model.ID); ok {
				metadata.DisplayName = discovered.DisplayName
				metadata.ContextWindow = discovered.ContextWindow
				metadata.Reasoning = discovered.Reasoning
				metadata.Modalities = discovered.Modalities
				if discovered.MaxOutputTokens > 0 {
					metadata.MaxOutputTokens = discovered.MaxOutputTokens
				}
			}
		}
		if isMistralType(model.AccountType) {
			upstreamID = mistralCanonicalModel(model.ID)
			metadata.Tools = false
			if discovered, ok := discoveredMetadataForPool(pool, model.AccountType, model.ID); ok {
				metadata.DisplayName = discovered.DisplayName
				metadata.Description = discovered.Description
				metadata.ContextWindow = discovered.ContextWindow
				metadata.Reasoning = discovered.Reasoning
				metadata.Tools = discovered.Tools
				metadata.Modalities = discovered.Modalities
			}
		}
		descriptor := projectModel(model.AccountType, model.ID, upstreamID, metadata)
		descriptor.Aliases = append([]string(nil), model.Aliases...)
		descriptor.SupportingAccounts = supportingAccounts
		descriptor.AvailableAccounts = availableAccounts
		descriptor.AvailableNow = availableNow
		models = append(models, descriptor)
	}
	for _, model := range grokModelCatalog {
		supportingAccounts, availableAccounts, availableNow := poolModelAvailability(pool, AccountTypeGrok)
		descriptor := projectModel(AccountTypeGrok, model.ID, model.ID, DiscoveredModel{
			DisplayName: model.Name, ContextWindow: model.ContextWindow, MaxOutputTokens: model.MaxTokens,
			Reasoning: model.Reasoning, Tools: true, WebSearch: model.WebSearch,
		})
		descriptor.Aliases = grokPublicAliases(model)
		descriptor.SupportingAccounts = supportingAccounts
		descriptor.AvailableAccounts = availableAccounts
		descriptor.AvailableNow = availableNow
		models = append(models, descriptor)
	}
	for _, model := range antigravityListedCatalog(pool) {
		models = append(models, antigravityModelDescriptor(model))
	}
	models = append(models, discoveredModelsForPool(pool)...)
	return models
}

func antigravityModelDescriptor(model AntigravityCatalogModel) poolModelDescriptor {
	modalities := []string{"text"}
	if model.SupportsImages {
		modalities = append(modalities, "image")
	}
	canonicalID := "antigravity/" + model.ID
	aliases := antigravityDescriptorAliases(canonicalID, model.ID, model.Aliases)
	protocol := antigravityClientProtocol(model.ID)
	return poolModelDescriptor{
		ID: canonicalID, Name: model.DisplayName, Protocol: protocol,
		ContextWindow: model.MaxTokens, Provider: string(AccountTypeAntigravity), UpstreamID: model.ID,
		MaxOutputTokens: model.MaxOutputTokens, Protocols: []string{"gemini", "openai", "responses", "anthropic"},
		Modalities: modalities, Capabilities: map[string]bool{"reasoning": model.SupportsThinking, "images": model.SupportsImages, "tools": model.SupportsTools, "web_search": model.WebSearch},
		NativeTools:        nativeWebSearchTools(AccountTypeAntigravity, model.WebSearch),
		SupportedMimeTypes: append([]string(nil), model.SupportedMimeTypes...), Recommended: model.Recommended, QuotaRemaining: model.Quota.RemainingFraction,
		Aliases: aliases, SupportingAccounts: model.SupportingAccounts, AvailableAccounts: model.AvailableAccounts,
		AvailableNow: model.AvailableNow, NextResetAt: optionalModelReset(model.NextResetAt), Stale: model.Stale,
		reasoningLevels: model.ReasoningLevels, defaultReasoningLevel: model.DefaultReasoningLevel,
	}
}

func antigravityClientProtocol(modelID string) string {
	if strings.Contains(strings.ToLower(modelID), "gemini") {
		return "gemini"
	}
	return "openai"
}

func antigravityDescriptorAliases(canonicalID, upstreamID string, aliases []string) []string {
	all := append([]string(nil), aliases...)
	if !poolModelIDExists(upstreamID) {
		all = append(all, upstreamID)
	}
	seen := map[string]bool{strings.ToLower(canonicalID): true}
	out := make([]string, 0, len(all))
	for _, alias := range all {
		alias = strings.TrimSpace(alias)
		key := strings.ToLower(alias)
		if alias == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, alias)
	}
	return out
}

func optionalModelReset(reset time.Time) *time.Time {
	if reset.IsZero() {
		return nil
	}
	return &reset
}

func discoveredMetadataForPool(pool *poolState, accountType AccountType, model string) (DiscoveredModel, bool) {
	if pool == nil {
		return DiscoveredModel{}, false
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	for _, account := range pool.accounts {
		if account.Type != accountType {
			continue
		}
		account.mu.Lock()
		discovered, ok := accountDiscoveredModel(account, model)
		account.mu.Unlock()
		if ok {
			return discovered, true
		}
	}
	return DiscoveredModel{}, false
}

func poolModelAvailability(pool *poolState, accountType AccountType, modelIDs ...string) (int, int, bool) {
	if pool == nil {
		return 0, 0, true
	}
	var model poolModel
	if len(modelIDs) > 0 {
		model, _ = modelForProvider(accountType, modelIDs[0])
		if model.ID == "" {
			model.ID = modelIDs[0]
		}
		if !model.RequiresDiscovery && pool.discoveredModelKnown(accountType, modelIDs[0]) {
			model.RequiresDiscovery = true
		}
	}
	now := time.Now()
	supportingAccounts := 0
	availableAccounts := 0
	var gatedSeats map[*astraGate]bool
	if accountType == AccountTypeCodex && isGatedCodexModel(model.ID) {
		gatedSeats = make(map[*astraGate]bool)
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	for _, account := range pool.accounts {
		if account.Type != accountType {
			continue
		}
		account.mu.Lock()
		if account.blocksCodexModel(model.ID) {
			account.mu.Unlock()
			continue
		}
		if model.RequiresDiscovery {
			if _, ok := accountDiscoveredModel(account, model.ID); !ok {
				account.mu.Unlock()
				continue
			}
		}
		available := accountAvailableForRoutingLocked(account, now) && !account.NeedsVerification && !pool.chatGPTReservedLocked(account)
		if gatedSeats != nil {
			available = available && !account.frozen()
			wasAvailable, seen := gatedSeats[account.astra]
			gatedSeats[account.astra] = wasAvailable || available
			if !seen {
				supportingAccounts++
			}
			if available && !wasAvailable {
				availableAccounts++
			}
			account.mu.Unlock()
			continue
		}
		supportingAccounts++
		if available {
			availableAccounts++
		}
		account.mu.Unlock()
	}
	return supportingAccounts, availableAccounts, availableAccounts > 0
}

func poolModelIDExists(id string) bool {
	for _, model := range poolModels {
		if strings.EqualFold(model.ID, id) {
			return true
		}
	}
	for _, model := range grokModelCatalog {
		if strings.EqualFold(model.ID, id) {
			return true
		}
	}
	return false
}

func poolModelsForClients(pools ...*poolState) []poolModelDescriptor {
	// Native Gemini CLI rows use protocol "gemini". Cute Code drives those
	// through /v1internal:streamGenerateContent.
	return poolModelDescriptors(pools...)
}

func servePoolModels(w http.ResponseWriter, pools ...*poolState) {
	respondJSON(w, map[string]any{
		"schema_version": poolModelsSchemaVersion,
		"models":         poolModelsForClients(pools...),
	})
}

func modelCatalogRank(id string) int {
	switch strings.ToLower(id) {
	case astraSlug:
		return 0
	case solSlug:
		return 1
	case "gpt-6.2-astra":
		return 2
	default:
		if strings.HasPrefix(strings.ToLower(id), "gpt-") {
			return 3
		}
		return 4
	}
}

func isGPT5CatalogModel(id string) bool {
	id = strings.ToLower(id[strings.LastIndexByte(id, '/')+1:])
	return id == "gpt-5" || strings.HasPrefix(id, "gpt-5.") || strings.HasPrefix(id, "gpt-5-")
}

const (
	solSlug   = "gpt-6.2-sol"
	astraSlug = "gpt-6.3-astra"
	astraName = "GPT-6.3 Astra"
)

// Cold discovery alone must not remove a model. Hide it only when flags
// exclude every potential provider, including a sole discovered seat.
func (p *poolState) codexBlockedByFlags(model string) bool {
	if p == nil {
		return false
	}
	known := p.discoveredModelKnown(AccountTypeCodex, model)
	blocked := false
	for _, a := range p.allAccounts() {
		if a.Type != AccountTypeCodex || (known && !accountSupportsDiscoveredModel(a, model)) {
			continue
		}
		if a.astraFlag() == nil {
			return false
		}
		blocked = true
	}
	return blocked
}

// Discovery can be empty at startup. Keep Astra selectable without inventing
// account availability or borrowing a different model's native instructions.
func pickerModels(pool *poolState) []poolModelDescriptor {
	models := poolModelDescriptors(pool)
	if pool.codexBlockedByFlags(solSlug) {
		models = slices.DeleteFunc(models, func(m poolModelDescriptor) bool {
			return m.Provider == string(AccountTypeCodex) && codexGateModel(m.ID) == solSlug
		})
	}
	if pool.codexBlockedByFlags(astraSlug) {
		return slices.DeleteFunc(models, func(m poolModelDescriptor) bool { return strings.EqualFold(m.ID, astraSlug) })
	}
	for _, model := range models {
		if strings.EqualFold(model.ID, astraSlug) {
			return models
		}
	}
	return append(models, projectModel(AccountTypeCodex, astraSlug, astraSlug, DiscoveredModel{}))
}

func serveUnifiedOpenAIModels(w http.ResponseWriter, pool *poolState) {
	descriptors := pickerModels(pool)
	sort.SliceStable(descriptors, func(i, j int) bool {
		return modelCatalogRank(descriptors[i].ID) < modelCatalogRank(descriptors[j].ID)
	})
	data := make([]map[string]any, 0, len(descriptors))
	seen := make(map[string]bool)
	for _, model := range descriptors {
		if seen[model.ID] || isGPT5CatalogModel(model.ID) || (model.Protocol == "gemini" && model.Provider != string(AccountTypeAntigravity)) {
			continue
		}
		seen[model.ID] = true
		data = append(data, map[string]any{"id": model.ID, "object": "model", "created": int64(0), "owned_by": model.Provider})
	}
	respondJSON(w, map[string]any{"object": "list", "data": data})
}

func serveUnifiedGeminiModels(w http.ResponseWriter, pool *poolState) {
	models := make([]map[string]any, 0)
	for _, model := range modelsForProvider(AccountTypeGemini) {
		models = append(models, map[string]any{
			"name": "models/" + model.ID, "displayName": model.DisplayName,
			"inputTokenLimit": model.ContextWindow, "outputTokenLimit": model.MaxTokens,
			"supportedGenerationMethods": []string{"generateContent", "streamGenerateContent", "countTokens"},
		})
	}
	for _, model := range antigravityListedCatalog(pool) {
		methods := []string{"generateContent", "streamGenerateContent", "countTokens"}
		models = append(models, map[string]any{
			"name": "models/antigravity/" + model.ID, "displayName": model.DisplayName,
			"inputTokenLimit": model.MaxTokens, "outputTokenLimit": model.MaxOutputTokens,
			"supportedGenerationMethods": methods,
		})
	}
	respondJSON(w, map[string]any{"models": models})
}
