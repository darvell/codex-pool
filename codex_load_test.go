package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCodexLiveStreamLoad(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"type\":\"response.created\"}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, "data: "+persistentOK+"\n\n")
	}))
	defer server.Close()
	a := contextTestAccount("seat", "user")
	h, p := contextProxyFixture(t, server.URL, a)
	defer close(release)
	req, err := http.NewRequest("POST", p.URL+"/v1/responses", strings.NewReader(`{"model":"gpt-6.3-astra","input":"test","stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+generateClaudePoolToken("context-proxy-secret", "test"))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || a.liveInflight() != 1 {
		t.Fatalf("status=%d active=%d", resp.StatusCode, a.liveInflight())
	}
	reloadRoutingPool(t, h.pool)
	if h.pool.accountByID("seat").liveInflight() != 1 {
		t.Fatal("reload dropped live stream")
	}
	release <- struct{}{}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	waitForZeroInflight(t, h, h.pool.allAccounts())
}
