package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// The Codex CLI retries a failed request by itself. A dropped socket or a
// previous_response_not_found frame makes it reconnect and resend the full
// conversation, and it shows "Reconnecting..." only from the second failure
// in a row. A failed session is therefore not a failure the user saw. The
// tracker follows each request across sessions and transports by the turn_id
// the CLI sends in client_metadata, and counts how it ended for the user.

const (
	// codexRequestAbandonAfter gives up on a request whose last attempt
	// failed. The CLI retries within seconds, so a request silent this long
	// failed for the user.
	codexRequestAbandonAfter = 3 * time.Minute

	codexRequestStatsHours = 24
)

// codexRequestStats counts requests by how they ended. Served means upstream
// output reached the client.
type codexRequestStats struct {
	ServedFirstTry     int64            `json:"served_first_try"`
	ServedAfterRetry   int64            `json:"served_after_retry"`
	ServedReconnecting int64            `json:"served_after_reconnecting"`
	Failed             int64            `json:"failed"`
	Canceled           int64            `json:"canceled"`
	FailedAttempts     map[string]int64 `json:"failed_attempts"`
}

func (s *codexRequestStats) add(other codexRequestStats) {
	s.ServedFirstTry += other.ServedFirstTry
	s.ServedAfterRetry += other.ServedAfterRetry
	s.ServedReconnecting += other.ServedReconnecting
	s.Failed += other.Failed
	s.Canceled += other.Canceled
	for reason, n := range other.FailedAttempts {
		if s.FailedAttempts == nil {
			s.FailedAttempts = map[string]int64{}
		}
		s.FailedAttempts[reason] += n
	}
}

func (s codexRequestStats) Served() int64 {
	return s.ServedFirstTry + s.ServedAfterRetry + s.ServedReconnecting
}

// ServedPercent is the share of finished requests the user got an answer
// for. Canceled requests are the user's choice and are left out.
func (s codexRequestStats) ServedPercent() float64 {
	total := s.Served() + s.Failed
	if total == 0 {
		return 100
	}
	return 100 * float64(s.Served()) / float64(total)
}

type codexRequestHour struct {
	hour  int64
	stats codexRequestStats
}

type openCodexRequest struct {
	failures  int
	lastAt    time.Time
	decisions []overloadDecision
}

type codexRequestTracker struct {
	mu     sync.Mutex
	open   map[string]*openCodexRequest
	hours  [codexRequestStatsHours]codexRequestHour
	total  codexRequestStats
	policy *overloadPolicy

	// untracked counts requests with no turn_id by client, and seenShapes
	// keeps the metadata shapes already logged, so tracking gaps show up
	// without logging every request.
	untracked  map[string]int64
	seenShapes map[string]bool
}

func (h *proxyHandler) requestTracker() *codexRequestTracker {
	if h == nil {
		return nil
	}
	return h.codexRequests
}

func newCodexRequestTracker() *codexRequestTracker {
	return &codexRequestTracker{open: map[string]*openCodexRequest{}, policy: newOverloadPolicy(), untracked: map[string]int64{}, seenShapes: map[string]bool{}}
}

// codexRequestKey returns the CLI's turn_id for a response.create or
// Responses body. Recent CLIs send it flat in client_metadata; every
// version sends it inside the x-codex-turn-metadata JSON string there. A
// warmup (generate=false) is connection setup, not a request the user waits
// on, and returns no key.
func codexRequestKey(body []byte) string {
	if !bytes.Contains(body, []byte("turn_id")) {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	if nested, ok := obj["response"].(map[string]any); ok && obj["client_metadata"] == nil {
		obj = nested
	}
	if generate, ok := obj["generate"].(bool); ok && !generate {
		return ""
	}
	metadata, _ := obj["client_metadata"].(map[string]any)
	if turnID, _ := metadata["turn_id"].(string); turnID != "" {
		return turnID
	}
	turnID, _ := contextTurnMetadata(obj)["turn_id"].(string)
	return turnID
}

// codexTurnMetadataID reads turn_id from an x-codex-turn-metadata value,
// which older CLIs send as a header on HTTP instead of in the body.
func codexTurnMetadataID(raw string) string {
	var turn struct {
		TurnID string `json:"turn_id"`
	}
	_ = json.Unmarshal([]byte(raw), &turn)
	return turn.TurnID
}

// untrackedRequest counts a request the tracker cannot follow because it
// carries no turn_id, and logs each new client and metadata shape once.
// Only key names are logged; values can hold repository paths.
func (t *codexRequestTracker) untrackedRequest(client string, body []byte) {
	if t == nil {
		return
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return
	}
	if nested, ok := obj["response"].(map[string]any); ok && obj["client_metadata"] == nil {
		obj = nested
	}
	if generate, ok := obj["generate"].(bool); ok && !generate {
		return
	}
	metadata, _ := obj["client_metadata"].(map[string]any)
	shape := fmt.Sprintf("client=%s client_metadata=%v turn_metadata=%v", client, sortedKeys(metadata), sortedKeys(contextTurnMetadata(obj)))
	t.mu.Lock()
	defer t.mu.Unlock()
	t.untracked[client]++
	if t.seenShapes[shape] {
		return
	}
	t.seenShapes[shape] = true
	log.Printf("codex request without turn_id: %s", shape)
}

// codexClientName is the product token of the client's User-Agent, such as
// codex_cli_rs, safe to use as a metric label.
func codexClientName(h http.Header) string {
	name, _, _ := strings.Cut(strings.TrimSpace(h.Get("User-Agent")), "/")
	name = strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < ' ' {
			return -1
		}
		return r
	}, name)
	if len(name) > 40 {
		name = name[:40]
	}
	if name == "" {
		return "unknown"
	}
	return name
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// decide picks how a request recovers from a first capacity shed and keeps
// the choice so the request's outcome can score it.
func (t *codexRequestTracker) decide(key, context string) overloadAction {
	if t == nil {
		return overloadMove
	}
	action := t.policy.choose(context)
	if key == "" {
		return action
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	request := t.openLocked(key, now)
	request.decisions = append(request.decisions, overloadDecision{Context: context, Action: action, At: now})
	log.Printf("codex request %s overload decision context=%s action=%s", shortRequestKey(key), context, action)
	return action
}

// served records that upstream output for the request reached the client.
func (t *codexRequestTracker) served(key string) {
	if t == nil || key == "" {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	failures := 0
	if request := t.open[key]; request != nil {
		failures = request.failures
		t.closeLocked(key, request, now, false)
	}
	t.countLocked(now, func(s *codexRequestStats) {
		switch failures {
		case 0:
			s.ServedFirstTry++
		case 1:
			s.ServedAfterRetry++
		default:
			s.ServedReconnecting++
		}
	})
	if failures > 0 {
		log.Printf("codex request %s served after %d failed attempts", shortRequestKey(key), failures)
	}
}

// failed records an attempt that ended without output the client can use.
// The CLI retries it, so the request stays open.
func (t *codexRequestTracker) failed(key, reason string) {
	if t == nil || key == "" {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	request := t.openLocked(key, now)
	request.failures++
	request.lastAt = now
	t.countLocked(now, func(s *codexRequestStats) {
		if s.FailedAttempts == nil {
			s.FailedAttempts = map[string]int64{}
		}
		s.FailedAttempts[reason]++
	})
	log.Printf("codex request %s attempt failed reason=%s failures=%d", shortRequestKey(key), reason, request.failures)
}

// canceled records that the client stopped waiting for the request.
func (t *codexRequestTracker) canceled(key string) {
	if t == nil || key == "" {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	if request := t.open[key]; request != nil {
		t.closeLocked(key, request, now, true)
	}
	t.countLocked(now, func(s *codexRequestStats) { s.Canceled++ })
}

func (t *codexRequestTracker) openLocked(key string, now time.Time) *openCodexRequest {
	request := t.open[key]
	if request == nil {
		request = &openCodexRequest{lastAt: now}
		t.open[key] = request
	}
	return request
}

// closeLocked scores the request's overload decisions by the time from each
// decision to now, or the cap when the user never got an answer.
func (t *codexRequestTracker) closeLocked(key string, request *openCodexRequest, now time.Time, unanswered bool) {
	for _, d := range request.decisions {
		took := now.Sub(d.At)
		if unanswered {
			took = overloadRewardCap
		}
		t.policy.record(d, took)
	}
	delete(t.open, key)
}

// sweepLocked fails requests the client stopped retrying. Only requests
// mid-retry are open, so the walk is short.
func (t *codexRequestTracker) sweepLocked(now time.Time) {
	for key, request := range t.open {
		if now.Sub(request.lastAt) < codexRequestAbandonAfter {
			continue
		}
		if request.failures > 0 {
			t.countLocked(now, func(s *codexRequestStats) { s.Failed++ })
			log.Printf("codex request %s failed after %d attempts", shortRequestKey(key), request.failures)
		}
		t.closeLocked(key, request, now, true)
	}
}

func (t *codexRequestTracker) countLocked(now time.Time, apply func(*codexRequestStats)) {
	hour := now.Unix() / 3600
	slot := &t.hours[hour%codexRequestStatsHours]
	if slot.hour != hour {
		*slot = codexRequestHour{hour: hour}
	}
	apply(&slot.stats)
	apply(&t.total)
}

// lastDay sums the hourly slots that fall inside the last 24 hours.
func (t *codexRequestTracker) lastDay() codexRequestStats {
	var out codexRequestStats
	if t == nil {
		return out
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	oldest := now.Unix()/3600 - codexRequestStatsHours + 1
	for _, slot := range t.hours {
		if slot.hour >= oldest {
			out.add(slot.stats)
		}
	}
	return out
}

func (t *codexRequestTracker) writeMetrics(w io.Writer) {
	if t == nil {
		return
	}
	t.mu.Lock()
	total := codexRequestStats{}
	total.add(t.total)
	t.mu.Unlock()
	for _, row := range []struct {
		result string
		count  int64
	}{
		{"served_first_try", total.ServedFirstTry},
		{"served_after_retry", total.ServedAfterRetry},
		{"served_after_reconnecting", total.ServedReconnecting},
		{"failed", total.Failed},
		{"canceled", total.Canceled},
	} {
		fmt.Fprintf(w, "codexpool_codex_requests_total{result=\"%s\"} %d\n", row.result, row.count)
	}
	reasons := make([]string, 0, len(total.FailedAttempts))
	for reason := range total.FailedAttempts {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Fprintf(w, "codexpool_codex_failed_attempts_total{reason=\"%s\"} %d\n", reason, total.FailedAttempts[reason])
	}
	t.mu.Lock()
	clients := make([]string, 0, len(t.untracked))
	for client := range t.untracked {
		clients = append(clients, client)
	}
	sort.Strings(clients)
	for _, client := range clients {
		fmt.Fprintf(w, "codexpool_codex_requests_untracked_total{client=\"%s\"} %d\n", client, t.untracked[client])
	}
	t.mu.Unlock()
	for _, arm := range t.policy.snapshot() {
		fmt.Fprintf(w, "codexpool_overload_policy_samples{context=\"%s\",action=\"%s\"} %d\n", arm.Context, arm.Action, arm.Samples)
		fmt.Fprintf(w, "codexpool_overload_policy_seconds{context=\"%s\",action=\"%s\"} %.3f\n", arm.Context, arm.Action, arm.MeanSeconds)
	}
}

func shortRequestKey(key string) string {
	if len(key) > 12 {
		return key[:12]
	}
	return key
}
