package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Codex CLI 0.173.0, rustls, POST /backend-api/codex/responses. Captured
// independently of the implementation. Also used by the opt-in remote probe.
const codexHTTP2Fingerprint = "2:0;4:2097152;5:16384;6:16384|5177345|0|m,s,a,p"

func TestCodexHTTP2Wire(t *testing.T) {
	// Use httptest's certificate but inspect the decrypted HTTP/2 frames before
	// net/http turns them into unordered maps.
	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certServer.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	endpoint := mustParse("https://" + listener.Addr().String() + "/backend-api/codex/responses")
	tr := newRustlsHybridTransport(http.DefaultTransport, &rustlsDialer{roots: roots}, endpoint)
	defer tr.h2.CloseIdleConnections()
	done := make(chan error, 1)
	request, _ := http.NewRequestWithContext(ctx, "POST", endpoint.String(), strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	go func() {
		resp, err := tr.RoundTrip(request)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	got, err := readCodexPreface(conn)
	if err != nil {
		t.Fatal(err)
	}
	if got != codexHTTP2Fingerprint {
		t.Errorf("got HTTP/2 %q, want %q", got, codexHTTP2Fingerprint)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(request.Header) != 1 {
		t.Fatalf("changed caller headers: %v", request.Header)
	}
}

func readCodexPreface(c net.Conn) (string, error) {
	b := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, b); err != nil {
		return "", err
	}
	if string(b) != http2.ClientPreface {
		return "", fmt.Errorf("invalid HTTP/2 preface")
	}
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		return "", err
	}
	var settings, order []string
	var window uint32
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return "", err
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := f.ForeachSetting(func(s http2.Setting) error {
					settings = append(settings, fmt.Sprintf("%d:%d", s.ID, s.Val))
					return nil
				}); err != nil {
					return "", err
				}
				if err := fr.WriteSettingsAck(); err != nil {
					return "", err
				}
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				window = f.Increment
			}
		case *http2.PriorityFrame:
			return "", fmt.Errorf("unexpected PRIORITY")
		case *http2.MetaHeadersFrame:
			if f.HasPriority() {
				return "", fmt.Errorf("unexpected header priority")
			}
			for _, field := range f.PseudoFields() {
				order = append(order, field.Name[1:2])
			}
			for _, field := range f.RegularFields() {
				if strings.Contains(field.Name, "header_order") {
					return "", fmt.Errorf("internal header leaked")
				}
			}
		case *http2.DataFrame:
			if !f.StreamEnded() {
				continue
			}
			var block bytes.Buffer
			if err := hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
				return "", err
			}
			err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true})
			return fmt.Sprintf("%s|%d|0|%s", strings.Join(settings, ";"), window, strings.Join(order, ",")), err
		}
	}
}

func TestCodexHTTP2ConcurrentStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const size = 6 << 20 // exceed both the connection and stream receive windows
	body := strings.Repeat("0123456789abcdef", size/16)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("unexpected %s", r.Proto)
		}
		if r.URL.Path == "/after" {
			w.Header().Set("X-Turn-State", strings.Repeat("a", 12<<10))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/cancel" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			return
		}
		if n, err := io.Copy(io.Discard, r.Body); err != nil || n != size {
			t.Errorf("upload: %d, %v", n, err)
			return
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	})
	var hellos atomic.Int32
	var bases []*url.URL
	roots := x509.NewCertPool()
	for range 2 {
		srv := httptest.NewUnstartedServer(handler)
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { hellos.Add(1); return nil, nil }}
		srv.StartTLS()
		defer srv.Close()
		roots.AddCert(srv.Certificate())
		bases = append(bases, mustParse(srv.URL))
	}
	tr := newRustlsHybridTransport(http.DefaultTransport, &rustlsDialer{roots: roots}, bases...)
	defer tr.h2.CloseIdleConnections()
	var wg sync.WaitGroup
	for _, base := range bases {
		for range 2 {
			wg.Go(func() {
				req, _ := http.NewRequestWithContext(ctx, "POST", base.String(), strings.NewReader(body))
				resp, err := tr.RoundTrip(req)
				if err != nil {
					t.Error(err)
					return
				}
				defer resp.Body.Close()
				if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
					t.Errorf("download: %d, %v", n, err)
				}
			})
		}
	}
	child, stop := context.WithCancel(ctx)
	defer stop()
	req, _ := http.NewRequestWithContext(child, "GET", bases[0].JoinPath("cancel").String(), nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Error(err)
	} else {
		stop()
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err == nil {
			t.Error("cancelled stream returned clean EOF")
		}
	}
	wg.Wait()
	req, _ = http.NewRequestWithContext(ctx, "GET", bases[0].JoinPath("after").String(), nil)
	resp, err = tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || len(resp.Header.Get("X-Turn-State")) != 12<<10 {
		t.Fatal("missing response after cancellation")
	}
	if n := hellos.Load(); n != 2 {
		t.Fatalf("%d handshakes, expected one per origin", n)
	}
}
