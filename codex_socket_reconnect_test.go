package main

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestCodexSocketAfterClientClose(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "reconnect-test")
	upstream := newFakeCodexUpstream(t)
	const accountID = "reconnect-account"
	upstream.on(accountID, func(ctx context.Context, conn *websocket.Conn) {
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.completed","response":{"id":"resp_reconnect"}}`))
		_, _, _ = conn.Read(ctx)
	})
	base, err := url.Parse(upstream.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	account := &Account{ID: "reconnect", Type: AccountTypeCodex, AccountID: accountID, AccessToken: "upstream-fixture", PlanType: "pro"}
	fx := newCodexProxyFixture(t, base, []*Account{account})
	headers := http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("reconnect-test", "reconnect-user")}}
	for range 2 {
		conn := dialClientWS(t, fx, headers)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create","model":"gpt-5.5","input":"hi"}`))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		mustReadUntil(t, conn, `"response.completed"`, 3*time.Second)
		conn.CloseNow()
		waitForZeroInflight(t, fx.handler, []*Account{account})
	}
	if got := upstream.hitCount(accountID); got != 2 {
		t.Fatalf("upstream handshakes = %d, want 2", got)
	}
}
