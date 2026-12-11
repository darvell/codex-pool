package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestCodexLiteRelayWire(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	const audio = "data:audio/wav;base64,UklGRiYAAABXQVZFZm10IBAAAAABAAEAwF0AAIC7AAACABAAZGF0YQIAAAAAAA=="
	const marker = "ws_request_header_x_openai_internal_codex_responses_lite"
	const lite = "x-openai-internal-codex-responses-lite"
	const completion = `{"type":"response.completed","response":{"id":"resp_lite","status":"completed","output":[]}}`
	const nextCompletion = `{"type":"response.completed","response":{"id":"resp_lite_next","status":"completed","output":[]}}`
	account := contextTestAccount("lite", "upstream")
	check := func(body []byte, socket, followup bool) {
		t.Helper()
		var obj struct {
			Previous  string            `json:"previous_response_id"`
			Reasoning map[string]string `json:"reasoning"`
			Metadata  map[string]string `json:"client_metadata"`
		}
		if err := json.Unmarshal(body, &obj); err != nil {
			t.Error(err)
			return
		}
		if obj.Reasoning["effort"] != "disabled" || obj.Reasoning["context"] != "all_turns" || socket && obj.Metadata[marker] != "true" {
			t.Error("request lost native Lite reasoning or marker")
		}
		if followup {
			if obj.Previous != "resp_lite" {
				t.Errorf("follow-up previous_response_id = %q", obj.Previous)
			}
		} else if !bytes.Contains(body, []byte(audio)) || !bytes.Contains(body, []byte("persistent_mode")) {
			t.Error("request lost inline audio or native Persistent instructions")
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/backend-api/codex/responses" || r.Header.Get("Authorization") != "Bearer "+account.AccessToken {
			t.Error("request did not use native Responses route and pooled auth")
		}
		if !isWebSocketUpgradeRequest(r) {
			if r.Header.Get(lite) != "true" {
				t.Error("HTTP Lite header did not reach upstream")
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			check(body, false, false)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: "+completion+"\n\n")
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		for _, followup := range []bool{false, true} {
			_, frame, err := conn.Read(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			check(frame, true, followup)
			event := completion
			if followup {
				event = nextCompletion
			}
			if err := conn.Write(ctx, websocket.MessageText, []byte(event)); err != nil {
				t.Error(err)
				return
			}
		}
		_, _, _ = conn.Read(ctx)
	}))
	defer upstream.Close()
	h, proxy := contextProxyFixture(t, upstream.URL, account)
	h.cfg.maxSpoolBodyBytes = 1 << 20
	body := `"model":"gpt-5.5","stream":true,"store":false,"reasoning":{"effort":"disabled","context":"all_turns"},"client_metadata":{"session_id":"` + contextProxySession + `","` + marker + `":"true"}`
	initial := `,"input":[{"type":"message","role":"developer","content":[{"type":"input_text","text":"<persistent_mode>Keep working.</persistent_mode>"}]},{"type":"message","role":"user","content":[{"type":"input_audio","audio_url":"` + audio + `"}]}]`
	headers := make(http.Header)
	headers.Set(lite, "true")
	for _, mode := range []string{"buffered", "spooled"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "spooled" {
				h.cfg.maxInMemoryBodyBytes = 256
			}
			status, result := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "lite-user", []byte("{"+body+initial+"}"), headers)
			if status != http.StatusOK || !bytes.Contains(result, []byte(completion)) {
				t.Fatalf("HTTP result: %d %s", status, result)
			}
		})
	}
	h.cfg.websocketReadLimit = 1 << 20
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	headers = http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("context-proxy-secret", "lite-user")}}
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(proxy.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	for _, turn := range []struct{ input, event string }{
		{initial, completion},
		{`,"previous_response_id":"resp_lite","input":[]`, nextCompletion},
	} {
		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create",`+body+turn.input+`}`)); err != nil {
			t.Fatal(err)
		}
		_, reply, err := conn.Read(ctx)
		if err != nil || string(reply) != turn.event {
			t.Fatalf("WS result: %s %v", reply, err)
		}
	}
}
