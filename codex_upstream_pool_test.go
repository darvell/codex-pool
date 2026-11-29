package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestCodexUpstreamPoolPrefersConversation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	dial := func() *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}

	pool := newCodexUpstreamPool()
	first := dial()
	second := dial()
	pool.put("acct", "conv-a", []string{"codex"}, first)
	pool.put("acct", "conv-b", nil, second)

	got := pool.take("acct", "conv-b")
	if got == nil || got.conn != second {
		t.Fatal("expected the socket bound to conv-b")
	}
	got.conn.CloseNow()

	fellBack := pool.take("acct", "conv-b")
	if fellBack == nil || fellBack.conn != first || len(fellBack.subprotocols) != 1 {
		t.Fatal("expected the remaining account socket")
	}
	fellBack.conn.CloseNow()
	if extra := pool.take("acct", "conv-b"); extra != nil {
		t.Fatal("pool should be empty")
	}
}

func TestCodexUpstreamPoolDropsIdleSocket(t *testing.T) {
	pool := newCodexUpstreamPool()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conn.CloseNow()
	}))
	defer srv.Close()
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	pool.put("acct", "conv", nil, conn)
	pool.mu.Lock()
	pool.byAccount["acct"][0].idleAt = time.Now().Add(-codexUpstreamIdleLimit - time.Second)
	pool.mu.Unlock()
	if got := pool.take("acct", "conv"); got != nil {
		t.Fatal("idle socket should have been closed")
	}
}

func TestCodexRelayParksOnlyIdleUpstream(t *testing.T) {
	state := &codexRelayState{upstreamConn: &websocket.Conn{}}
	if !state.canParkUpstream() {
		t.Fatal("idle relay should park")
	}
	state.turns = []*codexRelayTurn{{}}
	if state.canParkUpstream() {
		t.Fatal("in-flight turn should not park")
	}
	state.turns = nil
	state.upstreamClosing = true
	if state.canParkUpstream() {
		t.Fatal("failed upstream should not park")
	}
}
