package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCodexCatalogListsPoolModels(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "picker-secret")
	h := preflightHandler(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("If-None-Match") != "" {
			t.Error("upstream received a validator for the merged catalog")
		}
		if req.URL.Query().Get("client_version") != "0.172.0" {
			t.Errorf("upstream query = %s", req.URL.RawQuery)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}, "Etag": {`"upstream"`}},
			Body:       io.NopCloser(strings.NewReader(`{"models":[{"slug":"codex-auto-review","visibility":"hide","priority":0},{"slug":"gpt-6-astra","priority":5,"base_instructions":"native instructions"},{"slug":"gpt-6.2-sol","priority":1,"context_window":500000},{"slug":"gpt-6-astra","priority":99}]}`)),
		}, nil
	}))
	h.pool.accounts = append(h.pool.accounts,
		&Account{ID: "grok", Type: AccountTypeGrok},
		&Account{ID: "gemini", Type: AccountTypeGemini},
		&Account{ID: "codex-other", Type: AccountTypeCodex, Models: map[string]DiscoveredModel{
			"gpt-6.2-astra": {ID: "gpt-6.2-astra", DisplayName: "GPT-6.2-Astra", ContextWindow: 272000},
		}},
	)
	req := httptest.NewRequest(http.MethodGet, "/backend-api/codex/models?client_version=0.172.0", nil)
	req.Header.Set("If-None-Match", `"previous"`)
	req.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("picker-secret", "picker-user"))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("catalog status = %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("ETag") != "" {
		t.Error("merged catalog returned the upstream ETag")
	}
	var catalog struct {
		Models []struct {
			Slug         string
			Priority     int
			Visibility   string
			Instructions string `json:"base_instructions"`
			Context      int    `json:"context_window"`
		}
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Models) < 2 || catalog.Models[0].Slug != "gpt-6.2-sol" || catalog.Models[1].Slug != "gpt-6-astra" {
		t.Fatalf("unexpected catalog order: %+v", catalog.Models)
	}
	seen := make(map[string]bool)
	other := false
	for i, row := range catalog.Models {
		if seen[row.Slug] || row.Priority != i {
			t.Fatalf("duplicate or wrong priority at row %d: %+v", i, row)
		}
		seen[row.Slug] = true
		if strings.HasPrefix(row.Slug, "gpt-") {
			if other {
				t.Fatalf("%s appears after non-GPT models", row.Slug)
			}
		} else {
			other = true
		}
		if row.Slug == "gpt-6.2-astra" && row.Context != 272000 {
			t.Fatalf("lost discovered context window: %+v", row)
		}
		if row.Slug == "gpt-6-astra" && row.Instructions != "native instructions" {
			t.Fatalf("lost native metadata: %+v", row)
		}
		if row.Slug == "codex-auto-review" && row.Visibility != "hide" {
			t.Fatalf("internal model is visible: %+v", row)
		}
	}
	for _, slug := range []string{"gpt-6.2-astra", "gpt-6-astra[1m]", "claude-sonnet-5", "grok-4.5"} {
		if !seen[slug] {
			t.Errorf("missing %s", slug)
		}
	}
	if seen["gemini-3.7-flash"] {
		t.Error("native Gemini model cannot run through Codex Responses")
	}
}
