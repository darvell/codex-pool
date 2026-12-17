package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const minimalUpdate = `{"type":"configuration_update","reasoning":{"effort":"minimal"}},`
const persistentUpdate = `{"type":"configuration_update","reasoning":{"effort":"disabled"}},`
const xhighUpdate = `{"type":"configuration_update","reasoning":{"effort":"xhigh"}},`
const astraPrompt = `{"type":"message","role":"developer","content":"<persistent_mode>continue</persistent_mode>"}`

func astraBody(items, previous string) string {
	if previous != "" {
		previous = `,"previous_response_id":"` + previous + `"`
	}
	return `{"input":[` + items + astraPrompt + `],"model":"gpt-6.3-astra","stream":true,"store":false,"client_metadata":{"session_id":"` + contextProxySession + `"},"reasoning":{"effort":"medium","context":"all_turns"}` + previous + `}`
}

func checkAstraWire(t *testing.T, data []byte, want string, count int) {
	t.Helper()
	var obj struct {
		Input     []json.RawMessage
		Reasoning map[string]string
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Error(err)
		return
	}
	if obj.Reasoning["effort"] != want || obj.Reasoning["context"] != "all_turns" || len(obj.Input) != count || !bytes.Contains(data, []byte("persistent_mode")) || bytes.Contains(data, []byte("configuration_update")) {
		t.Errorf("want %s and %d original items, got %v with %d items", want, count, obj.Reasoning, len(obj.Input))
	}
}

func TestAstraEffortHTTPReplay(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	const done = `{"type":"response.completed","response":{"id":"resp_ok","status":"completed","output":[]}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		checkAstraWire(t, data, r.Header.Get("X-Test-Effort"), 124)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+done+"\n\n")
	}))
	defer upstream.Close()
	h, proxy := contextProxyFixture(t, upstream.URL, contextTestAccount("persistent", "upstream"))
	h.cfg.maxSpoolBodyBytes = 1 << 20
	for _, limit := range []int64{1 << 20, 256} {
		h.cfg.maxInMemoryBodyBytes = limit
		for _, tc := range []struct{ updates, want string }{{persistentUpdate, "disabled"}, {persistentUpdate + xhighUpdate, "xhigh"}, {minimalUpdate, "low"}, {"", "low"}, {"suffix", "low"}} {
			items := strings.Repeat(`{"role":"user","content":"ping"},`, 123)
			body := astraBody(items+tc.updates, "")
			if tc.updates == "suffix" {
				body = strings.Replace(astraBody(items, ""), astraSlug, astraSlug+"-minimal", 1)
			}
			if tc.updates == "" {
				body = strings.Replace(body, `"medium"`, `"minimal"`, 1)
			}
			status, result := contextProxyCall(t, proxy, http.MethodPost, "/v1/responses", "test", []byte(body), http.Header{"X-Test-Effort": {tc.want}})
			if status != 200 || !bytes.Contains(result, []byte(done)) {
				t.Fatalf("http %d: %s", status, result)
			}
		}
	}
}

func TestAstraEffortBoundaries(t *testing.T) {
	const deadline = `{"type":"configuration_update","reasoning":{"experimental":{"persistent":{"deadline":"24h"}}}}`
	state := &codexRelayState{}
	for _, body := range []string{strings.Replace(astraBody(persistentUpdate, ""), astraSlug, "gpt-5.5", 1), astraBody(deadline+",", ""), astraBody("", "")} {
		got, _, err := state.prepareAstraEffort([]byte(body))
		if err != nil || string(got) != body {
			t.Errorf("unrelated request changed: %s %v", got, err)
		}
	}
	frame := `{"type":"response.create","response":` + astraBody(persistentUpdate+xhighUpdate, "") + `}`
	got, _, err := state.prepareAstraEffort([]byte(frame))
	if err != nil {
		t.Fatal(err)
	}
	capped, prev, changed := capCodexEffortInBody(got, "high")
	if !changed || prev != "xhigh" {
		t.Fatalf("cap did not see effective effort: %s", got)
	}
	checkAstraWire(t, rawJSONField(capped, "response"), "high", 1)
	body := `{"model":"gpt-6.3-astra","input":[` + persistentUpdate + xhighUpdate + astraPrompt + `],"reasoning":{"context":"all_turns"}}`
	req, err := streamResponsesRequest(strings.NewReader(body), 1<<20, responsesStreamOptions{effortLimit: "high"})
	if err != nil {
		t.Fatal(err)
	}
	defer req.Close()
	data, err := io.ReadAll(req.File)
	if err != nil {
		t.Fatal(err)
	}
	checkAstraWire(t, data, "high", 1)
}

func TestAstraEffortStagedInputBeforeModel(t *testing.T) {
	text := strings.Repeat("session text ", 20000)
	for _, tc := range []struct {
		model                string
		passthrough, promote bool
	}{{astraSlug, false, true}, {"gpt-5.5", false, false}, {astraSlug, true, false}} {
		input := `{"input":[{"type":"message","role":"user","content":"` + text + `"},` + persistentUpdate + astraPrompt + `],"model":"` + tc.model + `"}`
		raw, err := os.CreateTemp(t.TempDir(), "raw")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.WriteString(input); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		spool, err := streamResponsesRequest(raw, 1<<20, responsesStreamOptions{passthrough: tc.passthrough})
		if err != nil {
			t.Fatal(err)
		}
		defer spool.Close()
		data, err := io.ReadAll(spool.File)
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(data) || !bytes.Contains(data, []byte(text)) || bytes.Contains(data, []byte("configuration_update")) == tc.promote {
			t.Fatalf("damaged late-model input: %+v", tc)
		}
		if tc.promote && string(rawJSONField(data, "reasoning")) != `{"effort":"disabled"}` {
			t.Fatal("missing promoted effort")
		}
	}
}

func TestAstraEffortLinkedTurns(t *testing.T) {
	t.Setenv("POOL_JWT_SECRET", "context-proxy-secret")
	turns := []struct{ update, parent, want string }{
		{"", "", "medium"}, {persistentUpdate, "r0", "disabled"}, {"", "r1", "disabled"}, {xhighUpdate, "r2", "xhigh"}, {"", "r3", "xhigh"}, {"", "r1", "disabled"}, {"", "", "medium"}, {minimalUpdate, "r6", "low"}, {"", "r7", "low"},
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.CloseNow()
		for i, tc := range turns {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				t.Error(err)
				return
			}
			checkAstraWire(t, data, tc.want, 1)
			event := fmt.Sprintf(`{"type":"response.completed","response":{"id":"r%d","status":"completed","output":[]}}`, i)
			if err := conn.Write(r.Context(), websocket.MessageText, []byte(event)); err != nil {
				t.Error(err)
				return
			}
		}
		_, _, _ = conn.Read(r.Context())
	}))
	defer upstream.Close()
	h, proxy := contextProxyFixture(t, upstream.URL, contextTestAccount("persistent", "upstream"))
	h.cfg.websocketReadLimit = 1 << 20
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	headers := http.Header{"Authorization": {"Bearer " + generateClaudePoolToken("context-proxy-secret", "test")}}
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(proxy.URL, "http")+"/v1/responses", &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	for _, tc := range turns {
		body := `{"type":"response.create",` + astraBody(tc.update, tc.parent)[1:]
		if err := conn.Write(ctx, websocket.MessageText, []byte(body)); err != nil {
			t.Fatal(err)
		}
		_, reply, err := conn.Read(ctx)
		if err != nil || !bytes.Contains(reply, []byte("response.completed")) {
			t.Fatalf("ws %s %v", reply, err)
		}
	}
}

func TestAstraEffortMinimal(t *testing.T) {
	for _, tc := range []struct{ model, effort, limit, want string }{
		{astraSlug, "minimal", "", "low"}, {astraSlug, "minimal", "high", "low"}, {astraSlug, "high", "minimal", "low"}, {astraSlug, "disabled", "", "disabled"}, {"gpt-5.5", "minimal", "", "minimal"},
	} {
		frame := []byte(fmt.Sprintf(`{"type":"response.create","response":{"model":%q,"reasoning":{"effort":%q},"input":"minimal","sequence":9007199254740993}}`, tc.model, tc.effort))
		got, _, _ := capCodexEffortInBody(frame, tc.limit)
		if !bytes.Contains(got, []byte(`"effort":"`+tc.want+`"`)) || !bytes.Contains(got, []byte(`"input":"minimal"`)) || !bytes.Contains(got, []byte(`9007199254740993`)) {
			t.Errorf("want %s: %s", tc.want, got)
		}
	}
	body, err := translateChatCompletionsToResponses([]byte(`{"model":"gpt-6.3-astra","reasoning_effort":"minimal","messages":[{"role":"user","content":"hello"}]}`))
	if err != nil || !bytes.Contains(body, []byte(`"effort":"low"`)) {
		t.Errorf("chat effort: %s %v", body, err)
	}
}
