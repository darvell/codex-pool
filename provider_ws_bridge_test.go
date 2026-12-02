package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestCodexWebSocketBridgesAntigravityTurns(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "test-secret")

	var chatGPTFrames int
	var mu sync.Mutex
	chatGPT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
			mu.Lock()
			chatGPTFrames++
			mu.Unlock()
		}
	}))
	defer chatGPT.Close()

	var antigravityBodies []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		mu.Lock()
		antigravityBodies = append(antigravityBodies, string(body))
		mu.Unlock()
		resp := antigravityHTTPResponse(http.StatusOK, antigravitySuccessSSE)
		resp.Header.Set("Content-Type", "text/event-stream")
		return resp, nil
	})

	codexAccount := &Account{Type: AccountTypeCodex, ID: "codex", AccessToken: "codex-token", AccountID: "acct", PlanType: "pro"}
	agAccount := &Account{Type: AccountTypeAntigravity, ID: "ag", AccessToken: "ag", ProjectID: "project", ModelRateLimits: map[string]time.Time{}, ModelBackoffLevels: map[string]int{}}
	model := "gemini-3.8-flash-medium"
	pool := newPoolState([]*Account{codexAccount, agAccount}, false)
	pool.antigravityModels.ReplaceAccount(agAccount.ID, AntigravityAccountSnapshot{FetchedAt: time.Now(), Models: map[string]AntigravityModelInfo{model: {ID: model}}})

	baseURL, _ := url.Parse(chatGPT.URL)
	daily, _ := url.Parse("https://daily.test")
	production, _ := url.Parse("https://production.test")
	h := &proxyHandler{
		cfg:                  &config{maxAttempts: 1, websocketReadLimit: 1 << 20, disableRefresh: true, maxInMemoryBodyBytes: 1 << 20, maxSpoolBodyBytes: 16 << 20},
		transport:            transport,
		antigravityTransport: transport,
		pool:                 pool,
		registry:             NewProviderRegistry(NewCodexProvider(baseURL, baseURL, baseURL), NewClaudeProvider(baseURL), NewGeminiProvider(baseURL, baseURL), NewAntigravityProvider(daily, production)),
		metrics:              newMetrics(),
		recent:               newRecentErrors(5),
		aliases:              newModelAliases(nil),
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	wsURL, _ := url.Parse(proxy.URL)
	wsURL.Scheme = "ws"
	wsURL.Path = "/responses"
	auth := "Bearer " + generateClaudePoolToken("test-secret", "ws-antigravity-user")
	client, _, err := websocket.Dial(context.Background(), wsURL.String(), &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {auth}}})
	if err != nil {
		t.Fatalf("dial proxy websocket: %v", err)
	}
	defer client.CloseNow()

	turn := func(frame string) map[string]any {
		t.Helper()
		if err := client.Write(context.Background(), websocket.MessageText, []byte(frame)); err != nil {
			t.Fatalf("write: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for {
			_, data, err := client.Read(ctx)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var event map[string]any
			_ = json.Unmarshal(data, &event)
			switch event["type"] {
			case "response.completed":
				return event
			case "error", "response.failed":
				t.Fatalf("turn failed: %s", data)
			}
		}
	}

	first := turn(`{"type":"response.create","model":"antigravity/` + model + `","input":"hello"}`)
	responseID, _ := first["response"].(map[string]any)["id"].(string)
	if responseID == "" {
		t.Fatalf("completed event has no response id: %v", first)
	}
	turn(`{"type":"response.create","model":"antigravity/` + model + `","previous_response_id":"` + responseID + `","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"again"}]}]}`)

	mu.Lock()
	defer mu.Unlock()
	if chatGPTFrames != 0 {
		t.Fatalf("chatgpt.com received %d frames for an Antigravity model", chatGPTFrames)
	}
	if len(antigravityBodies) != 2 {
		t.Fatalf("antigravity requests = %d, want 2", len(antigravityBodies))
	}
	second := antigravityBodies[1]
	for _, want := range []string{"hello", "ok", "again"} {
		if !strings.Contains(second, want) {
			t.Fatalf("second turn is missing %q from the replayed conversation: %s", want, second)
		}
	}
}

func TestCodexWebSocketBridgesClaudeTurns(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "claude-ws-secret")
	var codexFrames []string
	var mu sync.Mutex
	codexUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			mu.Lock()
			codexFrames = append(codexFrames, string(data))
			mu.Unlock()
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"type":"response.completed","response":{"id":"resp_native"}}`))
		}
	}))
	defer codexUpstream.Close()
	var claudeBodies []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/v1/messages" {
			t.Errorf("Claude path = %q", req.URL.Path)
		}
		body, _ := io.ReadAll(req.Body)
		mu.Lock()
		claudeBodies = append(claudeBodies, string(body))
		mu.Unlock()
		if !strings.Contains(string(body), `"tool_result"`) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(`event: message_start
data: {"type":"message_start","message":{"id":"msg_tool","model":"claude-opus-5-5","role":"assistant","content":[],"usage":{"input_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_lookup","name":"mcp_lookup","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"hello\"}"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`))}, nil
		}
		sse := `event: message_start
data: {"type":"message_start","message":{"id":"msg_ws","model":"claude-opus-5-5","role":"assistant","content":[],"usage":{"input_tokens":1,"output_tokens":0}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"socket hello"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sse))}, nil
	})
	codexBase, _ := url.Parse(codexUpstream.URL)
	claudeBase, _ := url.Parse("https://claude.test")
	pool := newPoolState([]*Account{
		{Type: AccountTypeCodex, ID: "codex", AccessToken: "codex-token", AccountID: "acct", PlanType: "pro"},
		{Type: AccountTypeClaude, ID: "claude", AccessToken: "sk-ant-api-test", PlanType: "max"},
	}, false)
	h := &proxyHandler{
		cfg:       &config{maxAttempts: 1, websocketReadLimit: 1 << 20, disableRefresh: true, maxInMemoryBodyBytes: 1 << 20, streamTimeout: time.Minute},
		transport: transport, pool: pool,
		registry: NewProviderRegistry(NewCodexProvider(codexBase, codexBase, codexBase), NewClaudeProvider(claudeBase), nil),
		metrics:  newMetrics(), recent: newRecentErrors(5), aliases: newModelAliases(nil),
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()
	wsURL, _ := url.Parse(proxy.URL)
	wsURL.Scheme = "ws"
	wsURL.Path = "/backend-api/codex/responses"
	client, _, err := websocket.Dial(context.Background(), wsURL.String(), &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("claude-ws-secret", "claude-ws-user")}}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	turn := func(frame string) (string, string, string) {
		t.Helper()
		if err := client.Write(ctx, websocket.MessageText, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		var text strings.Builder
		var tool string
		for {
			_, data, err := client.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			switch codexEventType(data) {
			case "response.output_text.delta":
				text.WriteString(rawStringValue(rawJSONField(data, "delta")))
			case "response.output_item.done":
				if id := rawStringValue(rawJSONField(rawJSONField(data, "item"), "call_id")); id != "" {
					tool = id
				}
			case "response.completed":
				return rawStringValue(rawJSONField(rawJSONField(data, "response"), "id")), text.String(), tool
			case "error", "response.failed":
				t.Fatalf("socket turn failed: %s", data)
			}
		}
	}
	warmup, text, _ := turn(`{"type":"response.create","model":"opus","generate":false,"input":"hello"}`)
	if warmup == "" || text != "" {
		t.Fatalf("warmup id=%q text=%q", warmup, text)
	}
	first, text, tool := turn(`{"type":"response.create","model":"opus","previous_response_id":"` + warmup + `","input":[],"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]}`)
	if first == "" || text != "" || tool != "toolu_lookup" {
		t.Fatalf("Opus id=%q text=%q", first, text)
	}
	_, text, _ = turn(`{"type":"response.create","model":"opus","previous_response_id":"` + first + `","input":[{"type":"function_call_output","call_id":"` + tool + `","output":"lookup result"}]}`)
	if text != "socket hello" {
		t.Fatalf("Claude text = %q", text)
	}
	id, _, _ := turn(`{"type":"response.create","model":"gpt-6.2-sol","input":"native","metadata":{"sentinel":"unchanged"}}`)
	if id != "resp_native" {
		t.Fatalf("GPT response id = %q", id)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(codexFrames) != 1 || !strings.Contains(codexFrames[0], `"model":"gpt-6.2-sol"`) || !strings.Contains(codexFrames[0], `"sentinel":"unchanged"`) {
		t.Fatalf("unexpected native frames: %v", codexFrames)
	}
	if len(claudeBodies) != 2 || !strings.Contains(claudeBodies[0], `"model":"claude-opus-5-5"`) || !strings.Contains(claudeBodies[0], "hello") {
		t.Fatalf("Claude requests=%v", claudeBodies)
	}
	for _, want := range []string{"hello", "mcp_lookup", "toolu_lookup", "lookup result", `"type":"tool_use"`, `"type":"tool_result"`} {
		if !strings.Contains(claudeBodies[1], want) {
			t.Fatalf("Claude continuation lost %q: %s", want, claudeBodies[1])
		}
	}
}

func TestCodexWebSocketBridgesChatWithoutCodex(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "chat-ws-secret")
	h := preflightHandler(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if req.URL.Path != "/zen/go/v1/chat/completions" || extractRequestedModelFromJSON(body) != "longcat-2.0" || !strings.Contains(string(body), `"messages"`) || !strings.Contains(string(body), "hello") {
			t.Errorf("OpenCode HTTP request: %s %s", req.URL.Path, body)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(`data: {"id":"chatcmpl_go","model":"longcat-2.0","choices":[{"delta":{"role":"assistant","content":"hello from Chat"}}]}

data: {"id":"chatcmpl_go","model":"longcat-2.0","choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2}}

data: [DONE]

`))}, nil
	}))
	h.cfg.disableRefresh = true
	h.pool = newPoolState([]*Account{{Type: AccountTypeOpencodeGo, ID: "go", AccessToken: "upstream-test"}}, false)
	base, _ := url.Parse("https://codex.test/backend-api")
	goBase, _ := url.Parse("https://opencode.test/zen/go/v1")
	h.registry = NewProviderRegistry(NewCodexProvider(base, base, nil), nil, nil, NewOpencodeGoProvider(goBase))
	server := httptest.NewServer(h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses"
	client, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("chat-ws-secret", "chat-user")}}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	if err := client.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create","model":"opencode-go/longcat-2.0","input":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for {
		_, data, err := client.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		switch codexEventType(data) {
		case "response.output_text.delta":
			text.WriteString(rawStringValue(rawJSONField(data, "delta")))
		case "response.completed":
			if text.String() != "hello from Chat" {
				t.Fatalf("OpenCode text = %q", text.String())
			}
			return
		case "error", "response.failed":
			t.Fatalf("OpenCode socket: %s", data)
		}
	}
}

func TestProviderWSTranscriptRejectsUnknownPrevious(t *testing.T) {
	transcript := &providerWSTranscript{turns: map[string][]json.RawMessage{}}
	if _, ok := transcript.expand([]byte(`{"model":"m","previous_response_id":"resp_elsewhere","input":[]}`)); ok {
		t.Fatal("expanded a previous_response_id this socket never produced")
	}
}
