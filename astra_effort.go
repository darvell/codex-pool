package main

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Older Codex catalogs pin the initial effort at the top level and send
// changes in input. Astra accepts Persistent (disabled) at the top level but
// can reject the same value inside input, even after a later change.
type astraEffortOverride struct {
	baseline string
	selected string
}

// Only consume native effort-only updates. Other configuration changes (e.g.
// public API deadline renewals) and values in messages/tools stay on the wire.
func codexEffortUpdate(item map[string]any) string {
	if item["type"] != "configuration_update" {
		return ""
	}
	reasoning, _ := item["reasoning"].(map[string]any)
	if len(reasoning) != 1 {
		return ""
	}
	for key := range item {
		if key != "type" && key != "reasoning" && key != "id" {
			return ""
		}
	}
	effort, _ := reasoning["effort"].(string)
	return effort
}

func promoteAstraEffort(obj map[string]any, parents map[string]astraEffortOverride) astraEffortOverride {
	model, _ := obj["model"].(string)
	if !strings.EqualFold(model, astraSlug) {
		return astraEffortOverride{}
	}
	reasoning, _ := obj["reasoning"].(map[string]any)
	baseline, _ := reasoning["effort"].(string)
	var selected string
	// A delta repeats the pinned baseline. An explicit new top-level value
	// takes precedence over inherited state when a client switches protocols.
	previous, _ := obj["previous_response_id"].(string)
	if parent, ok := parents[previous]; ok && (baseline == parent.baseline || baseline == "") {
		baseline, selected = parent.baseline, parent.selected
	}
	input, _ := obj["input"].([]any)
	kept := input[:0]
	for _, raw := range input {
		item, _ := raw.(map[string]any)
		if effort := codexEffortUpdate(item); effort != "" {
			selected = effort
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) != len(input) {
		obj["input"] = kept
	}
	if selected == "" {
		return astraEffortOverride{}
	}
	if reasoning == nil {
		reasoning = map[string]any{}
		obj["reasoning"] = reasoning
	}
	reasoning["effort"] = selected
	return astraEffortOverride{baseline, selected}
}

func (s *codexRelayState) prepareAstraEffort(data []byte) ([]byte, astraEffortOverride, error) {
	if len(s.astraOverrides) == 0 && !bytes.Contains(data, []byte(`"configuration_update"`)) {
		return data, astraEffortOverride{}, nil
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !json.Valid(data) || dec.Decode(&obj) != nil {
		return data, astraEffortOverride{}, nil
	}
	request := obj
	if response, ok := obj["response"].(map[string]any); ok {
		request = response
	}
	override := promoteAstraEffort(request, s.astraOverrides)
	if override.selected == "" {
		return data, override, nil
	}
	encoded, err := json.Marshal(obj)
	return encoded, override, err
}
