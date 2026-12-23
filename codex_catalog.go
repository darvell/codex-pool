package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

func isCodexCatalogPath(path string) bool {
	switch normalizeNoopPath(path) {
	case "/backend-api/codex/models", "/api/codex/models", "/codex/models":
		return true
	default:
		return false
	}
}

type nativeCodexCatalog struct {
	version string
	rows    json.RawMessage
}

func serveCodexCatalog(w http.ResponseWriter, r *http.Request, pool *poolState) {
	body := []byte(`{"models":[]}`)
	version := "v" + r.URL.Query().Get("client_version")
	if semver.IsValid(version) && pool != nil {
		for _, account := range pool.allAccounts() {
			account.mu.Lock()
			native := account.codexCatalog
			active := !account.Dead && !account.Disabled
			account.mu.Unlock()
			if active && native != nil && semver.IsValid("v"+native.version) && semver.Compare(version, "v"+native.version) >= 0 {
				body, _ = json.Marshal(map[string]json.RawMessage{"models": native.rows})
				break
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	models := pickerModels(pool)
	models = slices.DeleteFunc(models, func(model poolModelDescriptor) bool {
		if model.Provider != string(AccountTypeOpencodeGo) || pool == nil {
			return false
		}
		_, discovered := pool.discoveredCanonicalModel(AccountTypeOpencodeGo, model.ID)
		return !discovered
	})
	_, _ = w.Write(mergeCodexServiceTiers(mergeCodexCatalog(body, models, version), pool))
}

// Codex added Audio to the InputModality enum in 0.145.0. Older clients
// reject the entire catalog if a row contains the unknown variant.
const codexAudioCatalogVersion = "v0.145.0"

func mergeCodexCatalog(body []byte, descriptors []poolModelDescriptor, clientVersion string) []byte {
	if len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b {
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		decoded, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			return body
		}
		body = decoded
	}
	var catalog map[string]json.RawMessage
	var upstream []map[string]any
	if json.Unmarshal(body, &catalog) != nil || json.Unmarshal(catalog["models"], &upstream) != nil {
		return body
	}

	seen := make(map[string]map[string]any, len(upstream)+len(descriptors))
	models := make([]map[string]any, 0, len(upstream)+len(descriptors))
	var template map[string]any
	allowAstra := slices.ContainsFunc(descriptors, func(m poolModelDescriptor) bool { return strings.EqualFold(m.ID, astraSlug) })
	allowSol := slices.ContainsFunc(descriptors, func(m poolModelDescriptor) bool {
		return m.Provider == string(AccountTypeCodex) && codexGateModel(m.ID) == solSlug
	})
	for _, row := range upstream {
		slug, _ := row["slug"].(string)
		key := strings.ToLower(slug)
		if key == "" || seen[key] != nil || (key == astraSlug && !allowAstra) || (!allowSol && codexGateModel(key) == solSlug) {
			continue
		}
		seen[key] = row
		if key == astraSlug {
			row["visibility"] = "list"
			row["supported_in_api"] = true
			row["slug"] = astraSlug
		}
		if !isGPT5CatalogModel(key) {
			models = append(models, row)
		}
		if template == nil && strings.HasPrefix(key, "gpt-") {
			template = row
		}
	}
	if template == nil && len(models) > 0 {
		template = models[0]
	}
	sort.SliceStable(models, func(i, j int) bool {
		a, rankedA := models[i]["priority"].(float64)
		b, rankedB := models[j]["priority"].(float64)
		return rankedA && (!rankedB || a < b)
	})
	for _, model := range descriptors {
		key := strings.ToLower(model.ID)
		if row := seen[key]; key == astraSlug && row != nil {
			window, _ := row["context_window"].(float64)
			limit, _ := row["max_context_window"].(float64)
			if limit <= 0 {
				limit = max(float64(model.MaxContextWindow), window)
				row["max_context_window"] = limit
			}
			if window <= 0 {
				row["context_window"] = min(model.ContextWindow, int(limit))
			}
		}
		if seen[key] != nil || isGPT5CatalogModel(key) || !isCodexPickerModel(model) {
			continue
		}
		entry := codexPickerEntry(model.ID, model.Name, model.ContextWindow)
		if model.Provider == string(AccountTypeCodex) && key != astraSlug {
			source := template
			base, ok := defaultModelAliases[key]
			if ok && seen[strings.ToLower(base)] != nil {
				source = seen[strings.ToLower(base)]
			}
			setCodexReasoning(entry, []string{"low", "medium", "high", "xhigh"}, "high")
			maps.Copy(entry, source)
		}
		entry["slug"] = model.ID
		entry["display_name"] = model.Name
		if model.Description != "" {
			entry["description"] = model.Description
		} else {
			entry["description"] = model.Name
		}
		if model.ContextWindow > 0 {
			entry["context_window"] = model.ContextWindow
		} else {
			delete(entry, "context_window")
		}
		if model.MaxContextWindow > 0 {
			entry["max_context_window"] = model.MaxContextWindow
		} else if model.ContextWindow > 0 {
			entry["max_context_window"] = model.ContextWindow
		} else {
			delete(entry, "max_context_window")
		}
		entry["supported_in_api"] = true
		entry["visibility"] = "list"
		if model.Modalities != nil {
			modalities := []string{"text"}
			if slices.Contains(model.Modalities, "image") {
				modalities = append(modalities, "image")
			}
			if semver.Compare(clientVersion, codexAudioCatalogVersion) >= 0 && slices.Contains(model.Modalities, "audio") {
				modalities = append(modalities, "audio")
			}
			entry["input_modalities"] = modalities
		}
		if len(model.reasoningLevels) > 0 {
			setCodexReasoning(entry, model.reasoningLevels, model.defaultReasoningLevel)
		}
		seen[key] = entry
		if key == astraSlug {
			entry["display_name"] = astraName
			entry["prefer_websockets"] = true
			setCodexReasoning(entry, []string{"low", "medium", "high", "xhigh", "max"}, "medium")
			if semver.Compare(clientVersion, codexAudioCatalogVersion) >= 0 {
				entry["input_modalities"] = []string{"text", "image", "audio"}
			}
		}
		models = append(models, entry)
	}
	sort.SliceStable(models, func(i, j int) bool {
		return modelCatalogRank(models[i]["slug"].(string)) < modelCatalogRank(models[j]["slug"].(string))
	})
	for priority, row := range models {
		// Codex otherwise pins the initial effort and appends updates to input.
		// Astra can reject Persistent (disabled) there on every future replay.
		if row["slug"] == astraSlug {
			row["supports_reasoning_effort_updates"] = false
		}
		row["priority"] = priority
	}
	catalog["models"], _ = json.Marshal(models)
	out, _ := json.Marshal(catalog)
	return out
}

func isCodexPickerModel(model poolModelDescriptor) bool {
	switch AccountType(model.Provider) {
	case AccountTypeCodex, AccountTypeClaude, AccountTypeAntigravity:
		return true
	case AccountTypeGrok:
		return model.SupportingAccounts > 0
	case AccountTypeOpencodeGo:
		return model.SupportingAccounts > 0 && opencodeGoEndpointForModel(opencodeGoUpstreamModel(model.ID)) == opencodeGoEndpointResponses
	default:
		return false
	}
}

var reasoningLevelDescriptions = map[string]string{
	"low":    "Fast responses with lighter reasoning",
	"medium": "Balances speed and reasoning depth",
	"high":   "Greater reasoning depth for complex problems",
	"xhigh":  "Extra high reasoning depth for complex problems",
	"max":    "Maximum reasoning depth for the hardest problems",
}

func setCodexReasoning(entry map[string]any, efforts []string, defaultEffort string) {
	levels := make([]map[string]string, 0, len(efforts))
	for _, effort := range efforts {
		levels = append(levels, map[string]string{"effort": effort, "description": reasoningLevelDescriptions[effort]})
	}
	entry["supported_reasoning_levels"] = levels
	entry["default_reasoning_level"] = defaultEffort
}

func codexPickerEntry(slug, displayName string, contextWindow int) map[string]any {
	return map[string]any{
		"slug":                           slug,
		"display_name":                   displayName,
		"description":                    displayName,
		"prefer_websockets":              false,
		"support_verbosity":              false,
		"default_verbosity":              nil,
		"default_reasoning_level":        "high",
		"default_reasoning_summary":      "none",
		"apply_patch_tool_type":          "freeform",
		"web_search_tool_type":           "text",
		"shell_type":                     "shell_command",
		"input_modalities":               []string{"text", "image"},
		"supports_image_detail_original": false,
		"supports_parallel_tool_calls":   true,
		"supports_reasoning_summaries":   false,
		"supports_search_tool":           false,
		"supported_in_api":               true,
		"supported_reasoning_levels":     []any{},
		"experimental_supported_tools":   []any{},
		"truncation_policy":              map[string]any{"mode": "tokens", "limit": 10000},
		"context_window":                 contextWindow,
		"priority":                       100,
		"visibility":                     "list",
		"availability_nux":               nil,
		"available_in_plans":             []string{"plus", "pro", "team", "enterprise", "business"},
		"minimal_client_version":         "0.1.0",
		"reasoning_summary_format":       "none",
		"model_messages":                 nil,
		"base_instructions":              "",
		"upgrade":                        nil,
	}
}
