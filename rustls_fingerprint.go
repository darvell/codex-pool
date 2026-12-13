package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Codex CLI 0.173.0's rustls WebSocket ClientHello shuffles extensions and
// sends both hybrid and classical key shares, with no ALPN. For HTTP use
// the same profile with reqwest's h2-first ALPN. Presets are mutated by uTLS.
func rustlsSpec(httpALPN bool) *utls.ClientHelloSpec {
	spec := &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12, TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.FAKE_TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
		},
		Extensions: []utls.TLSExtension{
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.StatusRequestExtension{},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SessionTicketExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519MLKEM768}, {Group: utls.X25519}}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP521AndSHA512, utls.Ed25519,
				utls.PSSWithSHA512, utls.PSSWithSHA384, utls.PSSWithSHA256,
				utls.PKCS1WithSHA512, utls.PKCS1WithSHA384, utls.PKCS1WithSHA256,
				0x0904, 0x0905, 0x0906, // ML-DSA-44/65/87 advertised by the CLI
			}},
			&utls.SNIExtension{},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
		},
	}
	if httpALPN {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}})
	}
	spec.Extensions = utls.ShuffleChromeTLSExtensions(spec.Extensions)
	return spec
}

type rustlsConn struct{ *utls.UConn }

func (c *rustlsConn) ConnectionState() tls.ConnectionState {
	cs := c.UConn.ConnectionState()
	return tls.ConnectionState{
		Version: cs.Version, HandshakeComplete: cs.HandshakeComplete,
		DidResume: cs.DidResume, CipherSuite: cs.CipherSuite,
		NegotiatedProtocol: cs.NegotiatedProtocol, ServerName: cs.ServerName,
		PeerCertificates: cs.PeerCertificates, VerifiedChains: cs.VerifiedChains,
	}
}

type rustlsDialer struct {
	dialer net.Dialer
	proxy  func(*http.Request) (*url.URL, error)
	roots  *x509.CertPool
}

func newRustlsDialer() *rustlsDialer {
	d := &rustlsDialer{proxy: http.ProxyFromEnvironment}
	if u := getCodexProxyURL(); u != nil {
		d.proxy = http.ProxyURL(u)
	}
	return d
}

func useCodexRustls(mode string) bool {
	switch mode {
	case "off", "go", "standard", "bun", "bun-all":
		return false
	}
	return true
}

func providerTransport(mode string, cfg *config, standard http.RoundTripper) http.RoundTripper {
	switch mode {
	case "off", "go", "standard":
		log.Print("standard Go TLS transport enabled")
		return standard
	case "bun-all":
		log.Print("Node.js/uTLS transport enabled (all traffic)")
		return createBunTransport()
	}
	anthropic := newBunHybridTransport(standard)
	if !useCodexRustls(mode) {
		log.Print("Node.js/uTLS hybrid transport enabled (Anthropic traffic only)")
		return anthropic
	}
	log.Print("codex rustls/uTLS enabled (HTTP/2, WebSocket, direct OAuth); Anthropic Node.js/uTLS enabled")
	wham := *cfg.whamBase
	wham.Path = singleJoin(wham.Path, "/wham")
	return newRustlsHybridTransport(anthropic, newRustlsDialer(), cfg.responsesBase, cfg.realtimeBase, &wham)
}

var errRustlsHTTP1 = errors.New("rustls: peer did not negotiate h2")

func (d *rustlsDialer) dial(ctx context.Context, network, addr string, h2 bool) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var proxyURL *url.URL
	if d.proxy != nil {
		proxyURL, err = d.proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: addr}})
		if err != nil {
			return nil, err
		}
		if proxyURL != nil && proxyURL.Scheme != "http" && proxyURL.Scheme != "https" {
			return nil, fmt.Errorf("unsupported Codex proxy scheme %q", proxyURL.Scheme)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := dialUpstreamTCP(ctx, &d.dialer, proxyURL, network, addr)
	if err != nil {
		return nil, err
	}
	c := utls.UClient(raw, &utls.Config{ServerName: host, RootCAs: d.roots}, utls.HelloCustom)
	if err = c.ApplyPreset(rustlsSpec(h2)); err != nil {
		raw.Close()
		return nil, fmt.Errorf("rustls preset: %w", err)
	}
	handshake, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if err = c.HandshakeContext(handshake); err != nil {
		raw.Close()
		return nil, fmt.Errorf("rustls handshake: %w", err)
	}
	if h2 && c.ConnectionState().NegotiatedProtocol != "h2" {
		c.Close()
		return nil, errRustlsHTTP1
	}
	return &rustlsConn{c}, nil
}

// net/http only switches protocols for a concrete *tls.Conn, not a uTLS
// connection. Give h2 its own pool and never submit an Upgrade to that pool.
type rustlsHybridTransport struct {
	standard           http.RoundTripper
	bases              []*url.URL
	h2                 *http2.Transport
	h1                 *http.Transport
	httpReady, wsReady sync.Once
}

func newRustlsHybridTransport(standard http.RoundTripper, d *rustlsDialer, bases ...*url.URL) *rustlsHybridTransport {
	return &rustlsHybridTransport{standard: standard, bases: bases,
		h2: &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return d.dial(ctx, network, addr, true)
			},
			IdleConnTimeout: 90 * time.Second, ReadIdleTimeout: upstreamHTTP2ReadIdleTimeout, PingTimeout: upstreamHTTP2PingTimeout,
		},
		h1: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.dial(ctx, network, addr, false)
			},
			IdleConnTimeout: 90 * time.Second, ExpectContinueTimeout: 5 * time.Second, MaxIdleConns: 200, MaxIdleConnsPerHost: 50,
		}}
}

func (h *rustlsHybridTransport) matches(u *url.URL) bool {
	if u.Scheme != "https" {
		return false
	}
	for _, base := range h.bases {
		if base == nil || !strings.EqualFold(u.Host, base.Host) {
			continue
		}
		path := strings.TrimSuffix(base.Path, "/")
		if u.Path == path || strings.HasPrefix(u.Path, path+"/") {
			return true
		}
	}
	return false
}

func (h *rustlsHybridTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !h.matches(req.URL) {
		return h.standard.RoundTrip(req)
	}
	if req.Header.Get("Upgrade") != "" {
		resp, err := h.h1.RoundTrip(req)
		if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
			h.wsReady.Do(func() { log.Printf("codex rustls/uTLS: WebSocket upgrade HTTP/1.1 101 host=%s", req.URL.Hostname()) })
		}
		return resp, err
	}
	resp, err := h.h2.RoundTrip(req)
	// Only a pre-request ALPN mismatch is safe to redial. Never replay a POST
	// on a certificate, stream, or transport failure.
	if errors.Is(err, errRustlsHTTP1) {
		resp, err = h.h1.RoundTrip(req)
	}
	if err == nil {
		h.httpReady.Do(func() {
			log.Printf("codex rustls/uTLS: %s host=%s status=%d", resp.Proto, req.URL.Hostname(), resp.StatusCode)
		})
	}
	return resp, err
}
