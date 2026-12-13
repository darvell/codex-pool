package main

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/imroc/req/v3"
	"github.com/imroc/req/v3/http2"
	"golang.org/x/net/http/httpguts"
)

// req's HTTP/2 encoder supports ordered SETTINGS and pseudo-headers. It sets
// its header limit during connection setup, so keep a separate pool per
// configured authority: dials coalesce by authority, not across origins.
type codexHTTP2Transport struct {
	dialer *rustlsDialer
	pools  map[string]*req.Transport
}

func newCodexHTTP2Transport(d *rustlsDialer, bases []*url.URL) *codexHTTP2Transport {
	h := &codexHTTP2Transport{dialer: d, pools: make(map[string]*req.Transport)}
	for _, base := range bases {
		if base != nil && h.pools[base.Host] == nil {
			h.pools[base.Host] = h.newPool()
		}
	}
	return h
}

func (h *codexHTTP2Transport) newPool() *req.Transport {
	// Codex CLI 0.173.0, rustls Responses POST. The initial connection
	// WINDOW_UPDATE is the increment over the protocol's 65,535 bytes.
	return req.NewTransport().EnableForceHTTP2().DisableAutoDecode().
		SetDialTLS(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return h.dialer.dial(ctx, network, addr, true)
		}).
		SetHTTP2SettingsFrame(
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 2 << 20},
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16 << 10},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 16 << 10},
		).SetHTTP2ConnectionFlow((5 << 20) - 65535).
		SetHTTP2ReadIdleTimeout(upstreamHTTP2ReadIdleTimeout).SetHTTP2PingTimeout(upstreamHTTP2PingTimeout)
}

func (h *codexHTTP2Transport) CloseIdleConnections() {
	for _, p := range h.pools {
		p.CloseIdleConnections()
	}
}

func (h *codexHTTP2Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	pool := h.pools[r.URL.Host]
	// Explicit single-use dials bypass the shared connection setup lock.
	if pool == nil || r.Close || httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "close") {
		pool = h.newPool()
		defer pool.CloseIdleConnections()
	}
	out := r.WithContext(r.Context())
	out.Header = make(http.Header, len(r.Header)+1)
	for k, v := range r.Header {
		if !strings.EqualFold(k, req.PseudoHeaderOderKey) && !strings.EqualFold(k, req.HeaderOderKey) {
			out.Header[k] = v
		}
	}
	out.Header[req.PseudoHeaderOderKey] = []string{":method", ":scheme", ":authority", ":path"}
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header.Set("User-Agent", codexCLIUserAgent(currentCodexFingerprint()))
	}
	return pool.RoundTrip(out)
}
