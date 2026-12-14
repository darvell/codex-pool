package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestRustlsProviderSelection(t *testing.T) {
	cfg := &config{responsesBase: mustParse("https://chatgpt.com/backend-api/codex"), whamBase: mustParse("https://chatgpt.com/backend-api"), realtimeBase: mustParse("https://api.openai.com")}
	fallback := &recordingRoundTripper{name: "default"}
	for _, mode := range []string{"", "rustls"} {
		tr := providerTransport(mode, cfg, fallback).(*rustlsHybridTransport)
		if tr.standard.(*bunHybridTransport).standard != fallback {
			t.Fatal("lost Anthropic or standard transport")
		}
		for raw, want := range map[string]bool{
			"https://chatgpt.com/backend-api/codex/responses":         true,
			"https://chatgpt.com/backend-api/codex/responses/compact": true,
			"https://chatgpt.com/backend-api/wham/usage":              true,
			"https://api.openai.com/v1/realtime":                      true,
			"https://chatgpt.com/realtime/sd":                         true,
			"https://chatgpt.com/realtime/sd-other":                   false,
			"https://chatgpt.com/backend-api/conversation":            false,
			"https://chatgpt.com/backend-api/codex-other":             false,
			"https://chatgpt.com.invalid/backend-api/codex/responses": false,
			"https://api.anthropic.com/v1/messages":                   false,
			"http://chatgpt.com/backend-api/codex/responses":          false,
		} {
			if tr.matches(mustParse(raw)) != want {
				t.Errorf("mode %q route %s", mode, raw)
			}
		}
	}
	for _, mode := range []string{"off", "go", "standard"} {
		if providerTransport(mode, cfg, fallback) != fallback || useCodexRustls(mode) {
			t.Fatal(mode)
		}
	}
	if _, ok := providerTransport("bun", cfg, fallback).(*bunHybridTransport); !ok {
		t.Fatal("lost Anthropic-only rollback")
	}
}

func TestRustlsCodexWire(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var httpHellos, wsHellos atomic.Int32
	resume := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			if r.ProtoMajor != 1 || r.TLS.NegotiatedProtocol != "" {
				t.Error("wrong upgrade protocol")
			}
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionNoContextTakeover})
			if err != nil {
				t.Error(err)
				return
			}
			defer ws.CloseNow()
			typ, data, err := ws.Read(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			if err := ws.Write(ctx, typ, data); err != nil {
				t.Error(err)
			}
			return
		}
		if r.ProtoMajor != 2 || r.TLS.NegotiatedProtocol != "h2" {
			t.Error("did not negotiate h2")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-resume:
		case <-r.Context().Done():
			return
		case <-ctx.Done():
			return
		}
		io.WriteString(w, "data: last\n\n")
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		// From Codex CLI 0.173.0 on loopback. Check the serialized hello, not the preset.
		if !slices.Equal(hello.CipherSuites, []uint16{4866, 4865, 4867, 49196, 49195, 52393, 49200, 49199, 52392, 255}) || !slices.Equal(hello.SupportedCurves, []tls.CurveID{4588, 29, 23, 24}) || !slices.Equal(hello.SignatureSchemes, []tls.SignatureScheme{0x503, 0x403, 0x603, 0x807, 0x806, 0x805, 0x804, 0x601, 0x501, 0x401, 0x904, 0x905, 0x906}) {
			t.Errorf("unexpected hello suites=%v curves=%v signatures=%x", hello.CipherSuites, hello.SupportedCurves, hello.SignatureSchemes)
		}
		exts := slices.Clone(hello.Extensions)
		slices.Sort(exts)
		// Loopback IPs omit SNI. rustls shuffles extension order per connection.
		want := []uint16{5, 10, 11, 13, 23, 35, 43, 45, 51}
		if len(hello.SupportedProtos) == 0 {
			wsHellos.Add(1)
		} else {
			httpHellos.Add(1)
			want = slices.Insert(want, 4, 16)
			if !slices.Equal(hello.SupportedProtos, []string{"h2", "http/1.1"}) {
				t.Errorf("ALPN %v", hello.SupportedProtos)
			}
		}
		if !slices.Equal(exts, want) {
			t.Errorf("extensions %v, want %v", exts, want)
		}
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	base := mustParse(srv.URL + "/backend-api/codex")
	tr := newRustlsHybridTransport(http.DefaultTransport, &rustlsDialer{roots: roots}, base)
	defer tr.h2.CloseIdleConnections()
	defer tr.h1.CloseIdleConnections()
	upstream := newUpstreamTransport(tr, 1<<20)
	endpoint := base.JoinPath("responses")
	req, _ := http.NewRequestWithContext(ctx, "POST", endpoint.String(), strings.NewReader("{}"))
	resp, err := upstream.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	if line, err := reader.ReadString('\n'); line != "data: first\n" || err != nil {
		t.Fatalf("first event %q: %v", line, err)
	}
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatal("missing verified peer")
	}
	// Keep the SSE stream open while upgrading and re-dialing the same origin.
	acc := &Account{ID: "test", Type: AccountTypeCodex, AccessToken: "token"}
	provider := NewCodexProvider(base, base, base)
	h := &proxyHandler{cfg: &config{disableRefresh: true}, transport: upstream}
	for i := 0; i < 2; i++ {
		var ws *websocket.Conn
		if i == 0 {
			ws, _, _, err = dialUpstreamWebSocket(ctx, upstream, endpoint, http.Header{}, nil, 1<<20, true)
		} else {
			ws, _, _, err = h.dialSwappedUpstream(ctx, codexCyberSwapOptions{Provider: provider, InitialOutURL: endpoint, InitialUpstreamHeaders: http.Header{}, ReadLimit: 1 << 20, CompressionEnabled: true}, acc, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer ws.CloseNow()
		frame := strings.Repeat("data", 2048)
		if err = ws.Write(ctx, websocket.MessageText, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		if _, b, err := ws.Read(ctx); err != nil || string(b) != frame {
			t.Fatalf("echo: %v", err)
		}
	}
	close(resume)
	if b, err := io.ReadAll(reader); err != nil || !strings.Contains(string(b), "data: last") {
		t.Fatalf("last event %q: %v", b, err)
	}
	req, _ = http.NewRequestWithContext(ctx, "GET", endpoint.String(), nil)
	resp, err = upstream.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if httpHellos.Load() != 1 || wsHellos.Load() != 2 {
		t.Fatalf("HTTP hellos=%d WebSocket hellos=%d", httpHellos.Load(), wsHellos.Load())
	}
}

func TestRustlsHTTP1NegotiationAndTrust(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != "once" {
			t.Errorf("body %q: %v", b, err)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	base := mustParse(srv.URL)
	roots := x509.NewCertPool()
	for _, trusted := range []bool{false, true} {
		if trusted {
			roots.AddCert(srv.Certificate())
		}
		tr := newRustlsHybridTransport(http.DefaultTransport, &rustlsDialer{roots: roots}, base)
		defer tr.h1.CloseIdleConnections()
		req, _ := http.NewRequestWithContext(t.Context(), "POST", srv.URL, io.NopCloser(strings.NewReader("once")))
		resp, err := tr.RoundTrip(req)
		if !trusted {
			var invalid x509.UnknownAuthorityError
			if !errors.As(err, &invalid) || requests.Load() != 0 {
				t.Fatalf("trust failure: %v, requests=%d", err, requests.Load())
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.ProtoMajor != 1 || resp.StatusCode != 204 || requests.Load() != 1 {
			t.Fatalf("fallback %s %d requests=%d", resp.Proto, resp.StatusCode, requests.Load())
		}
	}
}
