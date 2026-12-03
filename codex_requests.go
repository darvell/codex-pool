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

// The pool follows each client request as one or more attempts. An attempt
// is one HTTP request or one websocket turn; it carries the overload
// decisions made while serving it, and its outcome scores them.
//
// The Codex CLI also retries a failed attempt by itself: a dropped socket or
// previous_response_not_found makes it reconnect and resend the request, and
// it shows "Reconnecting..." only from the second failure in a row. Its
// requests carry a turn_id, so the tracker links those attempts and counts
// how the request ended for the user. Other clients, such as Claude Code and
// Pi, send no turn_id; their attempts count as served or failed per client.

const (
	// codexRequestAbandonAfter gives up on a request whose last attempt
	// failed. The CLI retries within seconds, so a request silent this long
	// failed for the user.
	codexRequestAbandonAfter = 3 * time.Minute

	codexRequestStatsHours = 24
)

// codexRequestStats counts turn_id requests by how they ended, and attempts
// without a turn_id by client. Served means upstream output reached the
// client.
type codexRequestStats struct {
	ServedFirstTry     int64                         `json:"served_first_try"`
	ServedAfterRetry   int64                         `json:"served_after_retry"`
	ServedReconnecting int64                         `json:"served_after_reconnecting"`
	Failed             int64                         `json:"failed"`
	Canceled           int64                         `json:"canceled"`
	FailedAttempts     map[string]int64              `json:"failed_attempts"`
	Clients            map[string]clientAttemptStats `json:"clients"`
}

type clientAttemptStats struct {
	Served int64 `json:"served"`
	Failed int64 `json:"failed"`
}

func (s *codexRequestStats) add(other codexRequestStats) {
	s.ServedFirstTry += other.ServedFirstTry
	s.ServedAfterRetry += other.ServedAfterRetry
	s.ServedReconnecting += other.ServedReconnecting
	s.Failed += other.Failed
	s.Canceled += other.Canceled
	for reason, n := range other.FailedAttempts {
		s.addFailedAttempt(reason, n)
	}
	for client, n := range other.Clients {
		s.addClient(client, n)
	}
}

func (s *codexRequestStats) addFailedAttempt(reason string, n int64) {
	if s.FailedAttempts == nil {
		s.FailedAttempts = map[string]int64{}
	}
	s.FailedAttempts[reason] += n
}

func (s *codexRequestStats) addClient(client string, n clientAttemptStats) {
	if s.Clients == nil {
		s.Clients = map[string]clientAttemptStats{}
	}
	current := s.Clients[client]
	current.Served += n.Served
	current.Failed += n.Failed
	s.Clients[client] = current
}

func (s codexRequestStats) Served() int64 {
	return s.ServedFirstTry + s.ServedAfterRetry + s.ServedReconnecting
}

// ServedPercent is the share of finished turn_id requests the user got an
// answer for. Canceled requests are the user's choice and are left out.
func (s codexRequestStats) ServedPercent() float64 {
	return servedPercent(s.Served(), s.Failed)
}

func (c clientAttemptStats) ServedPercent() float64 {
	return servedPercent(c.Served, c.Failed)
}

func servedPercent(served, failed int64) float64 {
	if served+failed == 0 {
		return 100
	}
	return 100 * float64(served) / float64(served+failed)
}

type codexRequestHour struct {
	hour  int64
	stats codexRequestStats
}

// codexAttempt is one HTTP request or websocket turn. The transport that
// owns it reports its outcome exactly once.
type codexAttempt struct {
	key       string
	client    string
	decisions []overloadDecision
	done      bool
}

type openCodexRequest struct {
	failures  int
	lastAt    time.Time
	decisions []overloadDecision
}

type codexRequestTracker struct {
	mu         sync.Mutex
	open       map[string]*openCodexRequest
	hours      [codexRequestStatsHours]codexRequestHour
	total      codexRequestStats
	policy     *overloadPolicy
	seenShapes map[string]bool
}

func (h *proxyHandler) requestTracker() *codexRequestTracker {
	if h == nil {
		return nil
	}
	return h.codexRequests
}

func newCodexRequestTracker() *codexRequestTracker {
	return &codexRequestTracker{open: map[string]*openCodexRequest{}, policy: newOverloadPolicy(), seenShapes: map[string]bool{}}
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

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// begin starts tracking an attempt for a Codex response.create frame or
// Responses body. A warmup (generate=false) is connection setup, not a
// request anyone waits on, and is not tracked. A body without a turn_id has
// its client and metadata shape logged once, key names only.
func (t *codexRequestTracker) begin(client string, body []byte, header http.Header) *codexAttempt {
	if t == nil {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return nil
	}
	if nested, ok := obj["response"].(map[string]any); ok && obj["client_metadata"] == nil {
		obj = nested
	}
	if generate, ok := obj["generate"].(bool); ok && !generate {
		return nil
	}
	key := codexRequestKey(body)
	if key == "" && header != nil {
		key = codexTurnMetadataID(header.Get("X-Codex-Turn-Metadata"))
	}
	if key == "" {
		metadata, _ := obj["client_metadata"].(map[string]any)
		shape := fmt.Sprintf("client=%s client_metadata=%v turn_metadata=%v", client, sortedKeys(metadata), sortedKeys(contextTurnMetadata(obj)))
		t.mu.Lock()
		if !t.seenShapes[shape] {
			t.seenShapes[shape] = true
			log.Printf("codex request without turn_id: %s", shape)
		}
		t.mu.Unlock()
	}
	return &codexAttempt{key: key, client: client}
}

// decide picks how an attempt recovers from a first capacity shed and keeps
// the choice on the attempt so its outcome can score it.
func (t *codexRequestTracker) decide(a *codexAttempt, context string) overloadAction {
	if t == nil {
		return overloadMove
	}
	action := t.policy.choose(context)
	if a != nil {
		a.decisions = append(a.decisions, overloadDecision{Context: context, Action: action, At: time.Now()})
	}
	return action
}

// served records that upstream output for the attempt reached the client.
func (t *codexRequestTracker) served(a *codexAttempt) {
	if t == nil || a == nil || a.done {
		return
	}
	a.done = true
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	t.scoreLocked(a.decisions, now, false)
	if a.key == "" {
		t.countLocked(now, func(s *codexRequestStats) { s.addClient(a.client, clientAttemptStats{Served: 1}) })
		return
	}
	failures := 0
	if request := t.open[a.key]; request != nil {
		failures = request.failures
		t.scoreLocked(request.decisions, now, false)
		delete(t.open, a.key)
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
		log.Printf("codex request %s served after %d failed attempts", shortRequestKey(a.key), failures)
	}
}

// failed records an attempt that ended without output the client can use.
// A turn_id request stays open for the client's retry, and its decisions
// wait for that outcome. Any other attempt's decisions score as unanswered.
func (t *codexRequestTracker) failed(a *codexAttempt, reason string) {
	if t == nil || a == nil || a.done {
		return
	}
	a.done = true
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	t.countLocked(now, func(s *codexRequestStats) { s.addFailedAttempt(reason, 1) })
	if a.key == "" {
		t.scoreLocked(a.decisions, now, true)
		t.countLocked(now, func(s *codexRequestStats) { s.addClient(a.client, clientAttemptStats{Failed: 1}) })
		log.Printf("codex attempt failed client=%s reason=%s", a.client, reason)
		return
	}
	request := t.open[a.key]
	if request == nil {
		request = &openCodexRequest{}
		t.open[a.key] = request
	}
	request.failures++
	request.lastAt = now
	request.decisions = append(request.decisions, a.decisions...)
	log.Printf("codex request %s attempt failed reason=%s failures=%d", shortRequestKey(a.key), reason, request.failures)
}

// canceled records that the client stopped waiting. A cancel says nothing
// about how well a recovery choice worked, so its decisions are dropped.
func (t *codexRequestTracker) canceled(a *codexAttempt) {
	if t == nil || a == nil || a.done {
		return
	}
	a.done = true
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	if a.key != "" {
		delete(t.open, a.key)
		t.countLocked(now, func(s *codexRequestStats) { s.Canceled++ })
	}
}

// scoreLocked scores decisions by the time from each decision to now, or
// the cap when the user never got an answer.
func (t *codexRequestTracker) scoreLocked(decisions []overloadDecision, now time.Time, unanswered bool) {
	for _, d := range decisions {
		took := now.Sub(d.At)
		if unanswered {
			took = overloadRewardCap
		}
		t.policy.record(d, took)
	}
}

// sweepLocked fails turn_id requests the client stopped retrying. Only
// requests mid-retry are open, so the walk is short.
func (t *codexRequestTracker) sweepLocked(now time.Time) {
	for key, request := range t.open {
		if now.Sub(request.lastAt) < codexRequestAbandonAfter {
			continue
		}
		t.countLocked(now, func(s *codexRequestStats) { s.Failed++ })
		t.scoreLocked(request.decisions, now, true)
		delete(t.open, key)
		log.Printf("codex request %s failed after %d attempts", shortRequestKey(key), request.failures)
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
	for _, reason := range sortedKeys(total.FailedAttempts) {
		fmt.Fprintf(w, "codexpool_codex_failed_attempts_total{reason=\"%s\"} %d\n", reason, total.FailedAttempts[reason])
	}
	for _, client := range sortedKeys(total.Clients) {
		fmt.Fprintf(w, "codexpool_codex_client_attempts_total{client=\"%s\",result=\"served\"} %d\n", client, total.Clients[client].Served)
		fmt.Fprintf(w, "codexpool_codex_client_attempts_total{client=\"%s\",result=\"failed\"} %d\n", client, total.Clients[client].Failed)
	}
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
