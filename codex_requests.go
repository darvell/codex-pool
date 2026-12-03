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
// Clients retry a failed attempt by themselves. The Codex CLI reconnects and
// resends, showing "Reconnecting..." from the second failure. Claude Code's
// OpenAI client answers a previous_response_not_found frame by sending the
// same request again over HTTP with the full conversation. The tracker links
// a failed attempt to the client's next attempt by the Codex CLI's turn_id,
// or else by the conversation id, so a recovered request counts as served.
// A client that sends neither has each attempt counted on its own.

const (
	// codexRequestAbandonAfter gives up on a request whose last attempt
	// failed. Clients retry within seconds, so a request silent this long
	// failed for the user.
	codexRequestAbandonAfter = 3 * time.Minute

	codexRequestStatsHours = 24
)

// requestOutcomes counts one client's requests by how they ended. Served
// means upstream output reached the client.
type requestOutcomes struct {
	ServedFirstTry     int64 `json:"served_first_try"`
	ServedAfterRetry   int64 `json:"served_after_retry"`
	ServedAfterRetries int64 `json:"served_after_retries"`
	Failed             int64 `json:"failed"`
	Canceled           int64 `json:"canceled"`
}

func (o *requestOutcomes) add(other requestOutcomes) {
	o.ServedFirstTry += other.ServedFirstTry
	o.ServedAfterRetry += other.ServedAfterRetry
	o.ServedAfterRetries += other.ServedAfterRetries
	o.Failed += other.Failed
	o.Canceled += other.Canceled
}

func (o requestOutcomes) Served() int64 {
	return o.ServedFirstTry + o.ServedAfterRetry + o.ServedAfterRetries
}

// ServedPercent is the share of finished requests the user got an answer
// for. Canceled requests are the user's choice and are left out.
func (o requestOutcomes) ServedPercent() float64 {
	if o.Served()+o.Failed == 0 {
		return 100
	}
	return 100 * float64(o.Served()) / float64(o.Served()+o.Failed)
}

// codexRequestStats holds request outcomes by client and failed attempts by
// reason.
type codexRequestStats struct {
	Clients        map[string]requestOutcomes `json:"clients"`
	FailedAttempts map[string]int64           `json:"failed_attempts"`
}

func (s *codexRequestStats) add(other codexRequestStats) {
	for client, outcomes := range other.Clients {
		s.bump(client, func(o *requestOutcomes) { o.add(outcomes) })
	}
	for reason, n := range other.FailedAttempts {
		if s.FailedAttempts == nil {
			s.FailedAttempts = map[string]int64{}
		}
		s.FailedAttempts[reason] += n
	}
}

func (s *codexRequestStats) bump(client string, apply func(*requestOutcomes)) {
	if s.Clients == nil {
		s.Clients = map[string]requestOutcomes{}
	}
	outcomes := s.Clients[client]
	apply(&outcomes)
	s.Clients[client] = outcomes
}

// All sums every client's outcomes.
func (s codexRequestStats) All() requestOutcomes {
	var out requestOutcomes
	for _, outcomes := range s.Clients {
		out.add(outcomes)
	}
	return out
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
	client    string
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
// request anyone waits on, and is not tracked. The attempt links to the
// client's other attempts by turn_id, or else by conversationID. A body
// without a turn_id has its client and metadata shape logged once, key
// names only.
func (t *codexRequestTracker) begin(client string, body []byte, header http.Header, conversationID string) *codexAttempt {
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
	if key != "" {
		return &codexAttempt{key: "turn:" + key, client: client}
	}
	metadata, _ := obj["client_metadata"].(map[string]any)
	shape := fmt.Sprintf("client=%s client_metadata=%v turn_metadata=%v conversation=%v", client, sortedKeys(metadata), sortedKeys(contextTurnMetadata(obj)), conversationID != "")
	t.mu.Lock()
	if !t.seenShapes[shape] {
		t.seenShapes[shape] = true
		log.Printf("codex request without turn_id: %s", shape)
	}
	t.mu.Unlock()
	if conversationID != "" {
		key = "conversation:" + client + ":" + conversationID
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
// It closes the request any earlier failed attempt opened.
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
	failures := 0
	if request := t.open[a.key]; a.key != "" && request != nil {
		failures = request.failures
		t.scoreLocked(request.decisions, now, false)
		delete(t.open, a.key)
	}
	t.countLocked(now, func(s *codexRequestStats) {
		s.bump(a.client, func(o *requestOutcomes) {
			switch failures {
			case 0:
				o.ServedFirstTry++
			case 1:
				o.ServedAfterRetry++
			default:
				o.ServedAfterRetries++
			}
		})
	})
	if failures > 0 {
		log.Printf("codex request client=%s served after %d failed attempts", a.client, failures)
	}
}

// failed records an attempt that ended without output the client can use.
// A linked request stays open for the client's retry, and its decisions wait
// for that outcome. An unlinked attempt is a failed request.
func (t *codexRequestTracker) failed(a *codexAttempt, reason string) {
	if t == nil || a == nil || a.done {
		return
	}
	a.done = true
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	t.countLocked(now, func(s *codexRequestStats) {
		if s.FailedAttempts == nil {
			s.FailedAttempts = map[string]int64{}
		}
		s.FailedAttempts[reason]++
	})
	if a.key == "" {
		t.scoreLocked(a.decisions, now, true)
		t.countLocked(now, func(s *codexRequestStats) { s.bump(a.client, func(o *requestOutcomes) { o.Failed++ }) })
		log.Printf("codex request client=%s failed reason=%s", a.client, reason)
		return
	}
	request := t.open[a.key]
	if request == nil {
		request = &openCodexRequest{client: a.client}
		t.open[a.key] = request
	}
	request.failures++
	request.lastAt = now
	request.decisions = append(request.decisions, a.decisions...)
	log.Printf("codex attempt failed client=%s reason=%s failures=%d", a.client, reason, request.failures)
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
	}
	t.countLocked(now, func(s *codexRequestStats) { s.bump(a.client, func(o *requestOutcomes) { o.Canceled++ }) })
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

// sweepLocked fails requests the client stopped retrying. Only requests
// mid-retry are open, so the walk is short.
func (t *codexRequestTracker) sweepLocked(now time.Time) {
	for key, request := range t.open {
		if now.Sub(request.lastAt) < codexRequestAbandonAfter {
			continue
		}
		t.countLocked(now, func(s *codexRequestStats) { s.bump(request.client, func(o *requestOutcomes) { o.Failed++ }) })
		t.scoreLocked(request.decisions, now, true)
		delete(t.open, key)
		log.Printf("codex request client=%s failed after %d attempts", request.client, request.failures)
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
	for _, client := range sortedKeys(total.Clients) {
		outcomes := total.Clients[client]
		for _, row := range []struct {
			result string
			count  int64
		}{
			{"served_first_try", outcomes.ServedFirstTry},
			{"served_after_retry", outcomes.ServedAfterRetry},
			{"served_after_retries", outcomes.ServedAfterRetries},
			{"failed", outcomes.Failed},
			{"canceled", outcomes.Canceled},
		} {
			fmt.Fprintf(w, "codexpool_codex_requests_total{client=\"%s\",result=\"%s\"} %d\n", client, row.result, row.count)
		}
	}
	for _, reason := range sortedKeys(total.FailedAttempts) {
		fmt.Fprintf(w, "codexpool_codex_failed_attempts_total{reason=\"%s\"} %d\n", reason, total.FailedAttempts[reason])
	}
	for _, arm := range t.policy.snapshot() {
		fmt.Fprintf(w, "codexpool_overload_policy_samples{context=\"%s\",action=\"%s\"} %d\n", arm.Context, arm.Action, arm.Samples)
		fmt.Fprintf(w, "codexpool_overload_policy_seconds{context=\"%s\",action=\"%s\"} %.3f\n", arm.Context, arm.Action, arm.MeanSeconds)
	}
}
