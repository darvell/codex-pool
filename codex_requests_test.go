package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A Codex CLI request that fails once and succeeds on the CLI's retry is one
// request served after a hidden retry, not a failure.
func TestCodexRequestServedAfterRetryAcrossHTTPAttempts(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"))
	}))
	defer upstream.Close()
	account := &Account{Type: AccountTypeCodex, ID: "only", AccessToken: "token", PlanType: "pro", AccountID: "acct"}
	requests := newCodexRequestTracker()
	proxy := newPolicyFailoverHandler(t, upstream, []*Account{account}, requests)

	body := `{"model":"gpt-5.6-sol","stream":true,"input":"hello","client_metadata":{"turn_id":"turn-1"}}`
	if status, out := postPoolResponses(t, proxy, body); status == http.StatusOK {
		t.Fatalf("first attempt status=%d body=%s, want a failure", status, out)
	}
	if status, out := postPoolResponses(t, proxy, body); status != http.StatusOK {
		t.Fatalf("retry status=%d body=%s", status, out)
	}

	day := requests.lastDay()
	if all := day.All(); all.ServedAfterRetry != 1 || all.ServedFirstTry != 0 || all.Failed != 0 {
		t.Fatalf("stats = %+v, want one request served after a retry", day)
	}
	if day.FailedAttempts["http_500"] != 1 {
		t.Fatalf("failed attempts = %v, want one http_500", day.FailedAttempts)
	}
}

// A turn_id request the client stops retrying counts as failed once it goes
// quiet, and its overload decision scores as the slowest outcome.
func TestCodexRequestAbandonedAfterSilence(t *testing.T) {
	requests := newCodexRequestTracker()
	requests.policy.random = func() float64 { return 1 }
	attempt := requests.begin("codex_cli_rs", []byte(`{"client_metadata":{"turn_id":"turn-1"}}`), nil, "")
	action := requests.decide(attempt, overloadContextWebsocket)
	requests.failed(attempt, "no_account")

	requests.mu.Lock()
	requests.open["turn:turn-1"].lastAt = time.Now().Add(-codexRequestAbandonAfter)
	requests.mu.Unlock()

	if day := requests.lastDay(); day.All().Failed != 1 {
		t.Fatalf("stats = %+v, want one failed request", day)
	}
	for _, arm := range requests.policy.snapshot() {
		if arm.Action == action.String() && (arm.Samples != 1 || arm.MeanSeconds != overloadRewardCap.Seconds()) {
			t.Fatalf("arm = %+v, want one sample at the cap", arm)
		}
	}
}

// Codex CLI 0.121 sends turn_id only inside the x-codex-turn-metadata JSON
// string, in client_metadata on websocket and as a header on HTTP.
func TestCodexRequestKeyReadsEveryCLIShape(t *testing.T) {
	cases := map[string]string{
		"flat":    `{"type":"response.create","client_metadata":{"turn_id":"turn-1"}}`,
		"nested":  `{"type":"response.create","client_metadata":{"x-codex-turn-metadata":"{\"session_id\":\"s\",\"turn_id\":\"turn-1\"}"}}`,
		"wrapped": `{"type":"response.create","response":{"client_metadata":{"x-codex-turn-metadata":"{\"turn_id\":\"turn-1\"}"}}}`,
	}
	for name, body := range cases {
		if got := codexRequestKey([]byte(body)); got != "turn-1" {
			t.Errorf("%s: key = %q, want turn-1", name, got)
		}
	}
	if got := codexRequestKey([]byte(`{"generate":false,"client_metadata":{"turn_id":"turn-1"}}`)); got != "" {
		t.Errorf("warmup key = %q, want none", got)
	}
	if got := codexTurnMetadataID(`{"session_id":"s","turn_id":"turn-1"}`); got != "turn-1" {
		t.Errorf("header key = %q, want turn-1", got)
	}
}

// Claude Code's OpenAI client answers the pool's previous_response_not_found
// frame by sending the request again over HTTP in the same conversation. That
// is one request served after a retry, and the overload decision scores by
// the time to the HTTP answer, not as unanswered.
func TestCodexRequestLinksResendToHTTPRetryByConversation(t *testing.T) {
	requests := newCodexRequestTracker()
	frame := []byte(`{"type":"response.create","previous_response_id":"resp-1","prompt_cache_key":"conv-1"}`)
	turn := requests.begin("claude-cli", frame, nil, "conv-1")
	action := requests.decide(turn, overloadContextWebsocketResend)
	requests.failed(turn, "resend")

	retry := requests.begin("claude-cli", []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"conv-1"}`), http.Header{}, "conv-1")
	requests.served(retry)

	claude := requests.lastDay().Clients["claude-cli"]
	if claude.ServedAfterRetry != 1 || claude.Failed != 0 {
		t.Fatalf("claude-cli outcomes = %+v, want one request served after a retry", claude)
	}
	for _, arm := range requests.policy.snapshot() {
		if arm.Action == action.String() && arm.Context == overloadContextWebsocketResend && (arm.Samples != 1 || arm.MeanSeconds >= overloadRewardCap.Seconds()) {
			t.Fatalf("arm = %+v, want one sample scored by the retry's answer", arm)
		}
	}
}

func TestOverloadPolicyPrefersFasterRecovery(t *testing.T) {
	policy := newOverloadPolicy()
	policy.random = func() float64 { return 1 }
	for i := 0; i < 2*overloadMinSamples; i++ {
		action := policy.choose(overloadContextWebsocket)
		took := 8 * time.Second
		if action == overloadRetrySame {
			took = 2 * time.Second
		}
		policy.record(overloadDecision{Context: overloadContextWebsocket, Action: action}, took)
	}
	if got := policy.choose(overloadContextWebsocket); got != overloadRetrySame {
		t.Fatalf("choice = %s, want retry_same after it recovered faster", got)
	}
	policy.random = func() float64 { return 0 }
	if got := policy.choose(overloadContextWebsocket); got != overloadMove {
		t.Fatalf("exploring choice = %s, want move", got)
	}
	if got := policy.choose(overloadContextHTTP); got != overloadMove {
		t.Fatalf("untrained context choice = %s, want move", got)
	}
}
