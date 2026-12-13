package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
)

// getCodexProxyURL returns the proxy URL for Codex requests from env var.
// Format: http://user:pass@host:port
func getCodexProxyURL() *url.URL {
	proxyStr := os.Getenv("CODEX_PROXY_URL")
	if proxyStr == "" {
		return nil
	}
	u, err := url.Parse(proxyStr)
	if err != nil {
		return nil
	}
	return u
}

func dialUpstreamTCP(ctx context.Context, dialer *net.Dialer, proxyURL *url.URL, network, addr string) (net.Conn, error) {
	var rawConn net.Conn

	if proxyURL != nil {
		// Connect through HTTP CONNECT proxy
		proxyAddr := proxyURL.Host
		if proxyURL.Port() == "" {
			port := "80"
			if proxyURL.Scheme == "https" {
				port = "443"
			}
			proxyAddr = net.JoinHostPort(proxyURL.Hostname(), port)
		}
		proxyConn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("dial proxy: %w", err)
		}
		if proxyURL.Scheme == "https" {
			tlsProxyConn := tls.Client(proxyConn, &tls.Config{
				ServerName: proxyURL.Hostname(),
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsProxyConn.HandshakeContext(ctx); err != nil {
				proxyConn.Close()
				return nil, fmt.Errorf("TLS handshake with proxy: %w", err)
			}
			proxyConn = tlsProxyConn
		}

		// CONNECT is not covered by net.Dialer.Timeout. Interrupt a stalled
		// proxy without leaving a deadline on the established stream.
		stop := context.AfterFunc(ctx, func() { proxyConn.Close() })
		defer stop()
		connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
		if proxyURL.User != nil {
			auth := proxyURL.User.Username()
			if pass, ok := proxyURL.User.Password(); ok {
				auth += ":" + pass
			}
			connectReq += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(auth)) + "\r\n"
		}
		connectReq += "\r\n"

		if _, err := proxyConn.Write([]byte(connectReq)); err != nil {
			proxyConn.Close()
			return nil, fmt.Errorf("write CONNECT: %w", err)
		}

		// Read CONNECT response
		br := bufio.NewReader(proxyConn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			proxyConn.Close()
			return nil, fmt.Errorf("read CONNECT response: %w", err)
		}
		if resp.StatusCode != 200 {
			proxyConn.Close()
			return nil, fmt.Errorf("CONNECT failed: %s", resp.Status)
		}

		rawConn = proxyConn
	} else {
		// Direct connection
		var err error
		rawConn, err = dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
	}

	return rawConn, nil
}
