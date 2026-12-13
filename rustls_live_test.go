package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Explicit opt-in: two short real turns. Read only, no refresh, no logging
// of tokens, upstream bodies or account identifiers.
func TestRustlsLiveCodex(t *testing.T) {
	path := os.Getenv("CODEX_RUSTLS_PROBE_ACCOUNT")
	if path == "" {
		t.Skip("set CODEX_RUSTLS_PROBE_ACCOUNT to a live Codex account file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read probe account")
	}
	base := mustParse("https://chatgpt.com/backend-api/codex")
	cfg := &config{responsesBase: base, whamBase: mustParse("https://chatgpt.com/backend-api"), realtimeBase: mustParse("https://api.openai.com")}
	provider := NewCodexProvider(base, cfg.whamBase, nil)
	acc, err := provider.LoadAccount("probe.json", "", data)
	if err != nil || acc == nil || acc.Dead || acc.Disabled || acc.AccessToken == "" {
		t.Fatal("invalid or disabled probe account")
	}
	tr := newUpstreamTransport(providerTransport("", cfg, http.DefaultTransport), 1<<20)
	endpoint := base.JoinPath("responses")
	for _, mode := range []string{"http2", "websocket"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			payload := map[string]any{"model": getenv("CODEX_RUSTLS_PROBE_MODEL", defaultCodexModel), "instructions": "Answer in one word.", "input": []any{map[string]any{"role": "user", "content": "Reply with the word ready."}}, "stream": true, "store": false}
			var next func() ([]byte, error)
			if mode == "http2" {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(mustJSON(payload)))
				provider.SetAuthHeaders(req, acc)
				resp, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
					t.Fatalf("unexpected %s %d", resp.Proto, resp.StatusCode)
				}
				reader := bufio.NewReader(resp.Body)
				next = func() ([]byte, error) {
					for {
						line, err := reader.ReadBytes('\n')
						if err != nil {
							return nil, err
						}
						if b, ok := bytes.CutPrefix(line, []byte("data:")); ok {
							return b, nil
						}
					}
				}
			} else {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
				req.Header.Set("Upgrade", "websocket")
				provider.SetAuthHeaders(req, acc)
				ws, resp, _, err := dialUpstreamWebSocket(ctx, tr, endpoint, req.Header, nil, 4<<20, true)
				if err != nil {
					t.Fatal(err)
				}
				defer ws.CloseNow()
				if resp.StatusCode != 101 || resp.ProtoMajor != 1 {
					t.Fatalf("unexpected %s %d", resp.Proto, resp.StatusCode)
				}
				payload["type"] = "response.create"
				if err = ws.Write(ctx, websocket.MessageText, mustJSON(payload)); err != nil {
					t.Fatal(err)
				}
				next = func() ([]byte, error) { _, data, err := ws.Read(ctx); return data, err }
			}
			output := false
			for {
				data, err := next()
				if err != nil {
					t.Fatal(err)
				}
				var event struct {
					Type, Delta string
					Error       struct{ Code string }
					Response    struct {
						Status string
						Error  struct{ Code string }
					}
				}
				if json.Unmarshal(data, &event) != nil {
					t.Fatal("invalid event")
				}
				switch event.Type {
				case "response.output_text.delta":
					output = output || event.Delta != ""
				case "response.failed", "error", "response.incomplete":
					t.Fatalf("%s code=%s %s", event.Type, event.Error.Code, event.Response.Error.Code)
				case "response.completed":
					if !output || event.Response.Status != "completed" {
						t.Fatal("no completed text output")
					}
					t.Log("received text and response.completed")
					return
				}
			}
		})
	}
}

// The fingerprint service receives only an anonymous GET. For WebSockets
// use the upgrade dialer without actually requesting an upgrade from the API.
func TestRustlsLiveFingerprint(t *testing.T) {
	if os.Getenv("CODEX_RUSTLS_PROBE_KITTENS") != "1" {
		t.Skip("external fingerprint probe disabled")
	}
	endpoint := mustParse("https://kittens.sh/api/all")
	tr := newRustlsHybridTransport(http.DefaultTransport, newRustlsDialer(), endpoint)
	defer tr.h1.CloseIdleConnections()
	defer tr.h2.CloseIdleConnections()
	for _, tc := range []struct {
		name      string
		transport http.RoundTripper
		proto     int
		ja4       string
		size      int
	}{
		{"http2", tr, 2, "t13d1011h2_61a7ad8aa9b6_0d308c48d2a3", 1480},
		{"websocket", tr.h1, 1, "t13d101000_61a7ad8aa9b6_0d308c48d2a3", 1462},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
			resp, err := tc.transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 || resp.ProtoMajor != tc.proto {
				t.Fatalf("unexpected %s %d", resp.Proto, resp.StatusCode)
			}
			var report struct {
				JA4   string
				HTTP2 struct {
					Fingerprint string `json:"akamai_fingerprint"`
				}
				TLS struct{ Raw struct{ Length int } }
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&report); err != nil {
				t.Fatal(err)
			}
			if report.JA4 != tc.ja4 || report.TLS.Raw.Length != tc.size {
				t.Fatalf("got JA4 %s (%d bytes); want %s (%d bytes)", report.JA4, report.TLS.Raw.Length, tc.ja4, tc.size)
			}
			if tc.proto == 2 && report.HTTP2.Fingerprint != codexHTTP2Fingerprint {
				t.Fatalf("got HTTP/2 %q, want %q", report.HTTP2.Fingerprint, codexHTTP2Fingerprint)
			}
			t.Logf("%s %s (%d bytes) HTTP/2=%q", resp.Proto, report.JA4, report.TLS.Raw.Length, report.HTTP2.Fingerprint)
		})
	}
}
