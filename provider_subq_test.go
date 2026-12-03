package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSubQProviderNormalizesOpenAIPaths(t *testing.T) {
	base, _ := url.Parse("https://api.subq.test/v1")
	p := NewSubQProvider(base)
	for path, want := range map[string]string{
		"/v1/chat/completions":         "/chat/completions",
		"/v1/responses":                "/responses",
		"/backend-api/codex/responses": "/responses",
	} {
		if got := p.NormalizePath(path); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestSubQProviderLoadsAPIKey(t *testing.T) {
	p := NewSubQProvider(nil)
	acc, err := p.LoadAccount("subq_key.json", "/pool/subq/subq_key.json", []byte(`{"api_key":"sk-subq","disabled":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if acc == nil || acc.Type != AccountTypeSubQ || acc.AccessToken != "sk-subq" || !acc.Disabled {
		t.Fatalf("loaded account = %+v", acc)
	}
}

func TestSubQCatalogAdmissionAndChatForwarding(t *testing.T) {
	catalogRequests := 0
	chatRequests := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			catalogRequests++
			if r.Header.Get("Authorization") != "Bearer sk-subq" {
				t.Error("catalog did not receive SubQ Bearer auth")
			}
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"subq-savant-1.4","name":"SubQ Savant 1.4","object":"model","created":0,"owned_by":"subquadratic"}]}`)
			return
		}
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		chatRequests++
		if r.Header.Get("Authorization") != "Bearer sk-subq" {
			t.Error("chat did not receive SubQ Bearer auth")
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["model"] != "subq-savant-1.4" {
			t.Errorf("upstream model = %v", body["model"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl_subq","object":"chat.completion","model":"subq-savant-1.4","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`)
	}))
	defer upstream.Close()
	base, _ := url.Parse(upstream.URL + "/v1")
	dir := t.TempDir()
	subqDir := filepath.Join(dir, "subq")
	if err := os.MkdirAll(subqDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(subqDir, "subq_key.json")
	if err := os.WriteFile(path, []byte(`{"api_key":"sk-subq"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := NewSubQProvider(base)
	registry := NewProviderRegistry(NewCodexProvider(base, base, nil), nil, nil, provider)
	accounts, err := loadPool(dir, registry)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 {
		t.Fatalf("loaded accounts = %d", len(accounts))
	}
	accounts[0].Models = map[string]DiscoveredModel{"subq-savant-1.4": {ID: "subq-savant-1.4", DisplayName: "SubQ Savant 1.4", ContextWindow: 4000000, MaxOutputTokens: 128000, Reasoning: true}}
	pool := newPoolState(accounts, false)
	h := &proxyHandler{cfg: &config{disableRefresh: true, maxInMemoryBodyBytes: 1 << 20}, registry: registry, pool: pool, transport: http.DefaultTransport, aliases: newModelAliases(nil), modelRedirects: newModelRedirects(nil), serviceTierOverride: newModelRedirects(nil), effortCap: newEffortCap(nil, nil), metrics: newMetrics(), recent: newRecentErrors(8)}
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"subq-savant-latest","messages":[{"role":"user","content":"hi"}]}`))
	request.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("subq-test", "subq-user"))
	request.Header.Set("Content-Type", "application/json")
	os.Setenv("POOL_JWT_SECRET", "subq-test")
	defer os.Unsetenv("POOL_JWT_SECRET")
	w := httptest.NewRecorder()
	h.proxyRequest(w, request, "subq-forward")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok"`) {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if catalogRequests != 0 || chatRequests != 1 {
		t.Fatalf("catalog=%d chat=%d", catalogRequests, chatRequests)
	}
}

func TestSubQUsage(t *testing.T) {
	p := NewSubQProvider(nil)
	ru := p.ParseUsage(map[string]any{"model": "subq-savant-1.4", "usage": map[string]any{"input_tokens": 10.0, "output_tokens": 4.0, "input_tokens_details": map[string]any{"cached_tokens": 3.0}}})
	if ru == nil || ru.InputTokens != 10 || ru.CachedInputTokens != 3 || ru.OutputTokens != 4 || ru.BillableTokens != 11 {
		t.Fatalf("usage = %+v", ru)
	}
	if got := subQCanonicalModel("subq-savant-latest"); got != "subq-savant-1.4" {
		t.Fatalf("canonical model = %q", got)
	}
}

func TestSubQCatalogExcludesDecisionModels(t *testing.T) {
	models, err := parseSubQModels([]byte(subqCatalogWithSnap))
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 1 {
		t.Fatalf("text catalog models = %d, want 1", len(models))
	}
	if _, ok := models["subq-savant-1.4"]; !ok {
		t.Fatal("Savant model missing from text catalog")
	}
}

const subqCatalogWithSnap = `{"object":"list","data":[{"id":"subq-savant-1.4"},{"id":"subq-snap-1.2"},{"id":"subq-snap-latest"}]}`

func TestSubQUsagePollKeepsKeyLive(t *testing.T) {
	acc := &Account{Type: AccountTypeSubQ, ID: "subq", AccessToken: "fixture", File: filepath.Join(t.TempDir(), "subq.json")}
	if err := os.WriteFile(acc.File, []byte(`{"api_key":"fixture"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	h := &proxyHandler{
		cfg:  &config{disableRefresh: true, whamBase: mustParse("https://codex.example")},
		pool: newPoolState([]*Account{acc}, false),
		transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("unauthorized"))}, nil
		}),
	}
	h.pollUpstreamUsage()
	if calls != 0 || acc.Dead {
		t.Fatalf("usage poll sent %d requests and set dead=%v for a SubQ key", calls, acc.Dead)
	}
}

func TestSubQSavantAliasCatalogLimits(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "subq-catalog-test")
	models, err := parseSubQModels([]byte(`{"data":[{"id":"subq-savant-1.4"},{"id":"subq-savant-latest"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	h := &proxyHandler{cfg: &config{}, pool: newPoolState([]*Account{{Type: AccountTypeSubQ, Models: models}}, false)}
	req := httptest.NewRequest(http.MethodGet, "/api/pool/models", nil)
	req.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("subq-catalog-test", "catalog-user"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var catalog struct{ Models []poolModelDescriptor }
	if err := json.Unmarshal(w.Body.Bytes(), &catalog); w.Code != http.StatusOK || err != nil {
		t.Fatalf("catalog status=%d, decode error=%v", w.Code, err)
	}
	byID := make(map[string]poolModelDescriptor)
	for _, model := range catalog.Models {
		byID[model.ID] = model
	}
	for _, id := range []string{"subq-savant-1.4", "subq-savant-latest"} {
		m := byID[id]
		if m.ContextWindow != 4_000_000 || m.MaxOutputTokens != 128_000 || m.UpstreamID != "subq-savant-1.4" || !m.AvailableNow {
			t.Errorf("catalog entry for %s = %+v", id, m)
		}
	}
}
