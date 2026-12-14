package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCodexRealtimeCallIdentity(t *testing.T) {
	if got := codexRealtimeCallIDFromLocation("https://api.openai.com/v1/realtime/calls/rtc_test?foo=bar"); got != "rtc_test" {
		t.Fatalf("location call ID = %q, want rtc_test", got)
	}
	if got := codexRealtimeCallIDFromRequest("/v1/realtime", url.Values{"call_id": []string{"rtc_test"}}); got != "rtc_test" {
		t.Fatalf("query call ID = %q, want rtc_test", got)
	}
	for _, path := range []string{"/live/rtc_test", "/v1/live/rtc_test"} {
		if got := codexRealtimeCallIDFromRequest(path, nil); got != "rtc_test" {
			t.Fatalf("live path %s call ID = %q, want rtc_test", path, got)
		}
	}
	if got := codexRealtimeCallPinKey("rtc_test"); got != "realtime-call:rtc_test" {
		t.Fatalf("pin key = %q", got)
	}
}

func TestRewriteCodexLiveCall(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("sdp", "v=0\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("session", `{"model":"gpt-live-1-boulder-alpha","delegation":{"type":"client"}}`); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := rewriteCodexLiveCall(body.Bytes(), writer.FormDataContentType())
	if err != nil {
		t.Fatalf("rewriteCodexLiveCall: %v", err)
	}
	var parsed struct {
		SDP     string          `json:"sdp"`
		Session json.RawMessage `json:"session"`
	}
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.SDP != "v=0\r\n" {
		t.Fatalf("sdp = %q", parsed.SDP)
	}
	var session map[string]any
	if err := json.Unmarshal(parsed.Session, &session); err != nil {
		t.Fatal(err)
	}
	if got, _ := session["model"].(string); got != "gpt-live-1-boulder-alpha" {
		t.Fatalf("Codex Live session model = %q", got)
	}
	if delegation, ok := session["delegation"].(map[string]any); !ok || delegation["type"] != "client" {
		t.Fatalf("session delegation = %#v", session["delegation"])
	}
}

func TestProxyChatGPTSkydive(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")
	// This malformed offer exercises ChatGPT's JSON validation without
	// requiring a live voice session or making assumptions about its schema.
	const body = `{"offer":42}`
	const rejection = `{"error":{"code":"invalid_json","message":"Invalid Skydive session request"}}`
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realtime/sd" {
			http.Error(w, "wrong upstream path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost || r.URL.RawQuery != "client_version=test" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("changed Skydive request: %s %s %q", r.Method, r.URL, r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Authorization") != "Bearer upstream-token" || r.Header.Get("ChatGPT-Account-ID") != "upstream-account" || r.Header.Get("OpenAI-Beta") != "" {
			t.Error("incorrect upstream authentication or Responses beta header")
		}
		if raw, err := io.ReadAll(r.Body); err != nil || string(raw) != body {
			t.Errorf("request body changed: %q, %v", raw, err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, rejection)
	}))
	defer upstream.Close()

	responses := mustParse(upstream.URL + "/backend-api/codex")
	public := mustParse("https://api.openai.com")
	codex := NewCodexProviderWithRealtime(responses, public, mustParse(upstream.URL+"/backend-api"), nil)
	h := &proxyHandler{
		cfg:       &config{requestTimeout: 5 * time.Second, maxAttempts: 2, maxInMemoryBodyBytes: 1024, disableRefresh: true},
		transport: upstream.Client().Transport,
		pool:      newPoolState([]*Account{{Type: AccountTypeCodex, ID: "test", AccessToken: "upstream-token", AccountID: "upstream-account"}}, false),
		registry:  NewProviderRegistry(codex, NewClaudeProvider(public), NewGeminiProvider(public, public)),
		metrics:   newMetrics(),
		recent:    newRecentErrors(5),
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/realtime/sd?client_version=test", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("test-secret", "voice-user"))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != rejection {
		t.Fatalf("Skydive response = %d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}
