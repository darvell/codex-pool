package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestPublicModelCatalogs(t *testing.T) {
	h := preflightHandler(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("public route tried to fetch %s", req.URL.Path)
		return nil, nil
	}))
	codex := h.pool.accounts[0]
	codex.Models = map[string]DiscoveredModel{
		"gpt-6.2-sol":   {ID: "gpt-6.2-sol", DisplayName: "GPT-6.2 Sol", ContextWindow: 500000},
		"gpt-6.2-astra": {ID: "gpt-6.2-astra", DisplayName: "GPT-6.2 Astra", ContextWindow: 272000},
	}
	codex.codexCatalog = &nativeCodexCatalog{version: "0.170.0", rows: json.RawMessage(`[
  {"slug":"codex-auto-review","visibility":"hide","priority":0},
  {"slug":"gpt-5.5","priority":1},
  {"slug":"gpt-6-astra","priority":2,"base_instructions":"native instructions"},
  {"slug":"gpt-6.2-astra","priority":3,"context_window":272000},
  {"slug":"gpt-6.2-sol","priority":4,"context_window":500000},
  {"slug":"gpt-6-astra","priority":99}
 ]`)}
	h.pool.accounts = append(h.pool.accounts,
		&Account{ID: "grok", Type: AccountTypeGrok},
		&Account{ID: "gemini", Type: AccountTypeGemini},
		&Account{ID: "opencode", Type: AccountTypeOpencodeGo, Models: map[string]DiscoveredModel{
			"muse-spark-1.3-contributor": {ID: "muse-spark-1.3-contributor"},
			"minimax-m3":                 {ID: "minimax-m3"},
		}},
	)
	for _, path := range []string{"/backend-api/codex/models?client_version=0.172.0", "/backend-api/codex/models?client_version=0.121.0", "/models", "/v1/models"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
			}
			var catalog struct {
				Models []struct {
					Slug         string
					Priority     int
					Visibility   string
					Instructions string `json:"base_instructions"`
				}
				Data []struct{ ID string }
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &catalog); err != nil {
				t.Fatal(err)
			}
			ids := make([]string, 0, len(catalog.Models)+len(catalog.Data))
			isCodex := strings.HasPrefix(path, "/backend-api/")
			native := strings.HasSuffix(path, "0.172.0")
			for i, row := range catalog.Models {
				ids = append(ids, row.Slug)
				if row.Priority != i {
					t.Errorf("%s priority=%d want %d", row.Slug, row.Priority, i)
				}
				if row.Slug == "gpt-6-astra" && (row.Instructions == "native instructions") != native {
					t.Errorf("unexpected native metadata: %+v", row)
				}
				if row.Slug == "codex-auto-review" && row.Visibility != "hide" {
					t.Errorf("internal model visible: %+v", row)
				}
			}
			for _, row := range catalog.Data {
				ids = append(ids, row.ID)
			}
			if len(ids) < 3 || !reflect.DeepEqual(ids[:3], []string{"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.2-astra"}) {
				t.Fatalf("unexpected order: %v", ids)
			}
			seen := make(map[string]bool)
			previous := 0
			for _, id := range ids {
				if seen[id] || strings.HasPrefix(id, "gpt-5") || strings.Contains(id, "/gpt-5") || modelCatalogRank(id) < previous {
					t.Errorf("unexpected model or order: %s", id)
				}
				previous = modelCatalogRank(id)
				seen[id] = true
			}
			if !seen["opencode-go/muse-spark-1.3-contributor"] || seen["opencode-go/minimax-m3"] == isCodex || seen["gemini-3.7-flash"] || isCodex && seen["opencode-go/grok-4.5"] {
				t.Errorf("unexpected provider rows: %v", ids)
			}
			if seen["codex-auto-review"] != native {
				t.Errorf("internal native row did not match client version")
			}
		})
	}
	for _, path := range []string{"/v1/responses", "/backend-api/codex/responses", "/models", "/backend-api/codex/models", "/api/pool/models"} {
		method := http.MethodPost
		if path == "/api/pool/models" {
			method = http.MethodGet
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, path, nil))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s: %d", method, path, rr.Code)
		}
	}
}

func TestCodexCatalogAlwaysListsAstra(t *testing.T) {
	h := preflightHandler(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("catalog tried to fetch upstream")
		return nil, nil
	}))
	account := h.pool.accounts[0]
	account.Models = nil
	for _, path := range []string{"/v1/models", "/models", "/codex/models", "/api/codex/models", "/backend-api/codex/models"} {
		for _, native := range []bool{false, true} {
			account.codexCatalog = nil
			if native {
				account.codexCatalog = &nativeCodexCatalog{version: "0.177.1", rows: json.RawMessage(`[{"slug":"gpt-6.3-astra","visibility":"hide","supported_in_api":false,"use_responses_lite":true,"supports_reasoning_effort_updates":true,"context_window":400000},{"slug":"gpt-6.3-astra"}]`)}
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path+"?client_version=0.177.1", nil))
			var result struct {
				Models []struct {
					Slug, Visibility string
					Supported        bool  `json:"supported_in_api"`
					Lite             bool  `json:"use_responses_lite"`
					Updates          *bool `json:"supports_reasoning_effort_updates"`
					Context          int   `json:"context_window"`
					MaxContext       int   `json:"max_context_window"`
				}
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			count := 0
			for i, row := range result.Models {
				if row.Slug != "gpt-6.3-astra" {
					continue
				}
				count++
				wantContext := 272000
				if native {
					wantContext = 400000
				}
				if row.Context != wantContext || row.MaxContext != 872000 {
					t.Errorf("%s native=%t: Astra context=%d max=%d", path, native, row.Context, row.MaxContext)
				}
				if row.Updates == nil || *row.Updates {
					t.Errorf("%s native=%t: Astra must explicitly disable effort updates", path, native)
				}
				if i != 0 || row.Visibility != "list" || !row.Supported || row.Lite != native {
					t.Errorf("%s: unexpected row %d: %+v", path, i, row)
				}
			}
			if count != 1 {
				t.Errorf("%s: got %d Astra rows", path, count)
			}
		}
	}
}

func TestCodexCatalogDiscoveredWindows(t *testing.T) {
	models, err := parseProviderModels([]byte(`{"models":[
		{"slug":"gpt-6.3-astra","context_window":272000,"max_context_window":922000},
		{"slug":"gpt-6.2-sol","context_window":500000,"max_context_window":872000}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	pool := newPoolState([]*Account{{Type: AccountTypeCodex, Models: models}}, false)
	rr := httptest.NewRecorder()
	serveCodexCatalog(rr, httptest.NewRequest(http.MethodGet, "/codex/models", nil), pool)
	var catalog struct {
		Models []struct {
			Slug       string
			Context    int `json:"context_window"`
			MaxContext int `json:"max_context_window"`
		}
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]int{"gpt-6.3-astra": {272000, 922000}, "gpt-6.2-sol": {500000, 872000}}
	for _, row := range catalog.Models {
		if limits, ok := want[row.Slug]; ok {
			if got := [2]int{row.Context, row.MaxContext}; got != limits {
				t.Errorf("%s context and maximum = %v, want %v", row.Slug, got, limits)
			}
			delete(want, row.Slug)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing models: %v", want)
	}
}

func TestPoolAstraDefault(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "catalog-test")
	for _, tc := range []struct{ limit, want int }{
		{872000, 320000},
		{0, 320000},
		{500000, 320000},
	} {
		account := &Account{Type: AccountTypeCodex, Models: map[string]DiscoveredModel{
			astraSlug: {ID: astraSlug, ContextWindow: 320000, MaxContextWindow: tc.limit},
		}}
		h := &proxyHandler{cfg: &config{}, pool: newPoolState([]*Account{account}, false)}
		req := httptest.NewRequest(http.MethodGet, "/api/pool/models", nil)
		req.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("catalog-test", "catalog-user"))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		var catalog struct{ Models []poolModelDescriptor }
		if err := json.Unmarshal(rr.Body.Bytes(), &catalog); err != nil || rr.Code != http.StatusOK {
			t.Fatalf("catalog status=%d, decode error=%v", rr.Code, err)
		}
		var got int
		for _, model := range catalog.Models {
			if model.ID == astraSlug {
				got = model.ContextWindow
			}
		}
		if got != tc.want {
			t.Errorf("Astra maximum %d: contextWindow=%d, want %d", tc.limit, got, tc.want)
		}
	}
}

func TestCuteAstraBeforeRefresh(t *testing.T) {
	body, err := generateCuteCodeSettingsJSON("https://pool.example", "test-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	var settings cuteCodeSettings
	if err := json.Unmarshal(body, &settings); err != nil {
		t.Fatal(err)
	}
	for _, model := range settings.CustomModels {
		if model.ID == astraSlug {
			if model.ContextWindow != 272000 || model.Protocol != "openai" {
				t.Errorf("Astra context=%d protocol=%s", model.ContextWindow, model.Protocol)
			}
			return
		}
	}
	t.Fatal("missing Astra in Cute Code settings")
}
func TestCodexCatalogAudioCompatibility(t *testing.T) {
	h := preflightHandler(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("catalog request reached upstream: %s", req.URL.Path)
		return nil, nil
	}))
	const id = "gpt-6.3-astra"
	h.pool.accounts[0].Models = map[string]DiscoveredModel{
		"gpt-6.2-sol":   {ID: "gpt-6.2-sol"},
		"gpt-6.2-astra": {ID: "gpt-6.2-astra"},
		id:              {ID: id, Modalities: []string{"text", "image", "audio"}},
	}
	for _, tc := range []struct {
		version string
		want    []string
	}{
		{"0.144.0", []string{"text", "image"}},
		{"0.145.0", []string{"text", "image", "audio"}},
	} {
		t.Run(tc.version, func(t *testing.T) {
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/backend-api/codex/models?client_version="+tc.version, nil))
			var catalog struct {
				Models []struct {
					Slug       string
					Modalities []string `json:"input_modalities"`
				}
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &catalog); err != nil {
				t.Fatal(err)
			}
			for index, row := range catalog.Models {
				if row.Slug == id {
					if index != 0 {
						t.Errorf("expected %s first, got index %d", id, index)
					}
					if !reflect.DeepEqual(row.Modalities, tc.want) {
						t.Errorf("input_modalities = %v, want %v", row.Modalities, tc.want)
					}
					return
				}
			}
			t.Fatalf("missing %s", id)
		})
	}
}
