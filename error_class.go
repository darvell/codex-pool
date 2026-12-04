package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// ErrorClass categorises an upstream HTTP response or error so the retry loop
// can decide what to do: retry on another account, back off, give up, etc.
type ErrorClass int

const (
	// ErrorClassNone means no error — the request succeeded.
	ErrorClassNone ErrorClass = iota

	// ErrorClassTransient covers temporary server-side failures (408, 500-504).
	// Action: retry immediately on the next account.
	ErrorClassTransient

	// ErrorClassRateLimit means 429 Too Many Requests.
	// Action: exponential backoff on the account, then try another.
	ErrorClassRateLimit

	// ErrorClassAuth covers 401/403 — token expired or revoked.
	// Action: refresh token, retry same account once; if still failing, rotate.
	ErrorClassAuth

	// ErrorClassPayment means 402 — subscription lapsed, workspace deactivated.
	// Action: mark account dead, rotate.
	ErrorClassPayment

	// ErrorClassNotFound means 404 — model not available on this account.
	// Action: rotate to another account (don't penalise heavily).
	ErrorClassNotFound

	// ErrorClassInvalid means 400 — the request itself is bad.
	// Action: return error to client, do NOT retry.
	ErrorClassInvalid

	// ErrorClassFatal is a catch-all for non-retryable errors we don't have
	// a specific category for. Action: return error to client.
	ErrorClassFatal
)

// classifyStatus maps an HTTP status code to an ErrorClass.
func classifyStatus(statusCode int) ErrorClass {
	switch {
	case statusCode >= 200 && statusCode < 400:
		return ErrorClassNone

	case statusCode == http.StatusBadRequest: // 400
		return ErrorClassInvalid

	case statusCode == http.StatusUnauthorized, // 401
		statusCode == http.StatusForbidden: // 403
		return ErrorClassAuth

	case statusCode == http.StatusPaymentRequired: // 402
		return ErrorClassPayment

	case statusCode == http.StatusNotFound: // 404
		return ErrorClassNotFound

	case statusCode == http.StatusRequestTimeout: // 408
		return ErrorClassTransient

	case statusCode == 524: // Cloudflare timeout — origin didn't respond in time
		return ErrorClassTransient

	case statusCode == http.StatusTooManyRequests: // 429
		return ErrorClassRateLimit

	case statusCode == 529: // Anthropic overloaded — retry elsewhere without cooling down the account
		return ErrorClassTransient

	case statusCode >= 500 && statusCode <= 599:
		return ErrorClassTransient

	default:
		return ErrorClassFatal
	}
}

// isDeactivatedWorkspace checks the body for signs that the account is
// permanently dead (deactivated workspace, cancelled subscription, etc.).
func isDeactivatedWorkspace(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "deactivated_workspace") ||
		strings.Contains(s, "subscription") ||
		strings.Contains(s, "billing") ||
		strings.Contains(s, "payment_required")
}

// isClaudeOrganizationDisabled checks for Anthropic responses that indicate
// the org behind a Claude OAuth token has been disabled permanently.
func isClaudeOrganizationDisabled(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "organization has been disabled") ||
		strings.Contains(s, "organization is disabled") ||
		strings.Contains(s, "organization_has_been_disabled") ||
		strings.Contains(s, "organization_disabled") ||
		strings.Contains(s, "oauth authentication is currently not allowed")
}

// isCloudflareChallenge detects Cloudflare bot-mitigation responses that return
// 403 with an HTML challenge page. These are transient (not auth failures) and
// should not penalize accounts.
func isCloudflareChallenge(body []byte, headers http.Header) bool {
	if headers.Get("Cf-Mitigated") == "challenge" {
		return true
	}
	if headers.Get("Server") == "cloudflare" && strings.Contains(string(body), "<html") {
		return true
	}
	return false
}

func isCyberPolicyError(body []byte) bool {
	// Only match the upstream's actual error envelope. Naive substring
	// matching trips on any assistant output that happens to contain the
	// literal phrase "cyber_policy" — e.g. an assistant explaining this
	// very codebase — which would silently replace its reply with a
	// synthetic refusal. Parse the JSON shape and require code or type
	// to equal the sentinel.
	if !bytes.Contains(body, []byte(`"cyber_policy"`)) {
		return false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var env struct {
		Type  string `json:"type"`
		Code  string `json:"code"`
		Error struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return false
	}
	return env.Code == "cyber_policy" || env.Type == "cyber_policy" ||
		env.Error.Code == "cyber_policy" || env.Error.Type == "cyber_policy"
}

func isCodexModelUnavailableError(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "model_not_found") ||
		strings.Contains(s, "model not found") ||
		strings.Contains(s, "model_not_supported") ||
		strings.Contains(s, "model not supported") ||
		strings.Contains(s, "model is not supported") ||
		strings.Contains(s, "not available for") ||
		strings.Contains(s, "does not have access to model")
}

// isServerOverloadedError recognizes the provider error that means the
// request can succeed unchanged after a short wait. The upstream has used
// both a machine-readable code and a human-readable message for this case.
func isServerOverloadedError(body []byte) bool {
	var envelope struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Detail  string `json:"detail"`
		Error   struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Response struct {
			Error struct {
				Type    string `json:"type"`
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		} `json:"response"`
	}
	if json.Unmarshal(bytes.TrimSpace(body), &envelope) == nil {
		for _, code := range []string{envelope.Code, envelope.Error.Code, envelope.Response.Error.Code} {
			code = strings.ToLower(strings.TrimSpace(code))
			if code == "server_is_overloaded" || code == "slow_down" {
				return true
			}
		}
		for _, typ := range []string{envelope.Type, envelope.Error.Type, envelope.Response.Error.Type} {
			typ = strings.ToLower(strings.TrimSpace(typ))
			if typ == "server_is_overloaded" || typ == "service_unavailable_error" {
				return true
			}
		}
		for _, message := range []string{
			envelope.Message,
			envelope.Detail,
			envelope.Error.Message,
			envelope.Response.Error.Message,
		} {
			if isCapacityShedMessage(message) {
				return true
			}
		}
		return false
	}
	return strings.Contains(strings.ToLower(string(body)), "server_is_overloaded")
}

// isCapacityShedMessage matches the human-readable forms of a capacity shed.
// The generic "error occurred while processing your request" reply arrives
// as a 400 but succeeds unchanged on retry, so it belongs here too. Only
// explicit error fields reach this check: a JSON body may echo request text.
func isCapacityShedMessage(message string) bool {
	message = strings.ToLower(message)
	for _, needle := range []string{
		"server_is_overloaded",
		"server is overloaded",
		"servers are overloaded",
		"servers are currently overloaded",
		"selected model is at capacity",
		"an error occurred while processing your request",
	} {
		if strings.Contains(message, needle) {
			return true
		}
	}
	return false
}

const capacityShedClientCode = "server_error"

func capacityShedForClient(payload []byte) ([]byte, bool) {
	if !bytes.Contains(payload, []byte(`"error"`)) {
		return payload, false
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(payload, &envelope) != nil {
		return payload, false
	}
	changed := rewriteCapacityError(envelope)
	var response map[string]json.RawMessage
	if json.Unmarshal(envelope["response"], &response) == nil && rewriteCapacityError(response) {
		envelope["response"] = mustJSON(response)
		changed = true
	}
	if !changed {
		return payload, false
	}
	stripShedDelay(envelope)
	return mustJSON(envelope), true
}

func capacityShedWSFrame(data []byte) []byte {
	kind := codexEventType(data)
	if kind != "error" && kind != "response.failed" {
		return data
	}
	frame, changed := capacityShedForClient(data)
	if !changed || kind != "error" {
		return frame
	}
	// Older Codex clients need an explicit status to handle a bare WS error.
	var event map[string]json.RawMessage
	if json.Unmarshal(frame, &event) != nil {
		return frame
	}
	delete(event, "status_code")
	event["status"] = mustJSON(http.StatusServiceUnavailable)
	return mustJSON(event)
}

func rewriteCapacityError(parent map[string]json.RawMessage) bool {
	var detail map[string]json.RawMessage
	if json.Unmarshal(parent["error"], &detail) != nil || detail == nil {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(rawStringValue(detail["code"])))
	switch code {
	case "server_is_overloaded", "slow_down":
	case "", capacityShedClientCode:
		message := strings.ToLower(rawStringValue(detail["message"]))
		if !strings.Contains(message, "server is overloaded") &&
			!strings.Contains(message, "servers are overloaded") &&
			!strings.Contains(message, "servers are currently overloaded") &&
			!strings.Contains(message, "selected model is at capacity") {
			return false
		}
	default:
		return false
	}

	detail["code"] = mustJSON(capacityShedClientCode)
	stripShedDelay(detail)
	parent["error"] = mustJSON(detail)
	return true
}

func stripShedDelay(detail map[string]json.RawMessage) {
	var headers map[string]json.RawMessage
	if json.Unmarshal(detail["headers"], &headers) == nil {
		before := len(headers)
		for key := range headers {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "retry-after", "retry-after-ms", "retry_after", "retry_after_ms":
				delete(headers, key)
			}
		}
		if len(headers) != before {
			if len(headers) == 0 {
				delete(detail, "headers")
			} else {
				detail["headers"] = mustJSON(headers)
			}
		}
	}
	for _, field := range []string{"retry_after", "retry_after_ms", "resets_at", "resets_in_seconds"} {
		delete(detail, field)
	}
}

func codexOverloadDetail(body []byte) map[string]string {
	message := "Upstream is temporarily overloaded. Please try again."
	for _, raw := range []json.RawMessage{rawJSONField(body, "error"), body} {
		if candidate := strings.TrimSpace(rawStringValue(rawJSONField(raw, "message"))); candidate != "" && isCapacityShedMessage(candidate) {
			message = candidate
			break
		}
	}
	return map[string]string{"type": "server_error", "code": capacityShedClientCode, "message": message}
}

// Retryable returns true if this class should be retried on another account.
func (c ErrorClass) Retryable() bool {
	switch c {
	case ErrorClassTransient, ErrorClassRateLimit, ErrorClassAuth,
		ErrorClassPayment, ErrorClassNotFound:
		return true
	default:
		return false
	}
}

// String returns a human-readable label.
func (c ErrorClass) String() string {
	switch c {
	case ErrorClassNone:
		return "none"
	case ErrorClassTransient:
		return "transient"
	case ErrorClassRateLimit:
		return "rate_limit"
	case ErrorClassAuth:
		return "auth"
	case ErrorClassPayment:
		return "payment"
	case ErrorClassNotFound:
		return "not_found"
	case ErrorClassInvalid:
		return "invalid"
	case ErrorClassFatal:
		return "fatal"
	default:
		return "unknown"
	}
}
