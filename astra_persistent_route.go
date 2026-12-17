package main

import (
	"encoding/json"
	"strings"
)

// Some accounts list Persistent in Astra's catalog but reject the native
// effort at inference. Treat this specific validation error as a routing
// mismatch, not a general failure of the account or a reason to lower effort.
func astraPersistentRejected(model string, data []byte) bool {
	if !strings.EqualFold(model, astraSlug) {
		return false
	}
	var e struct {
		Error struct{ Code, Param, Message string }
	}
	if json.Unmarshal(data, &e) != nil {
		return false
	}
	return e.Error.Code == "unsupported_value" && e.Error.Param == "reasoning.effort" && strings.HasPrefix(e.Error.Message, "Unsupported value: 'disabled' is not supported with the '"+astraSlug+"' model.")
}

type seatRetry struct {
	reason string
	turn   *codexRelayTurn
	next   *Account
	frame  []byte
}

func (e *seatRetry) Error() string { return "retry Codex seat: " + e.reason }
