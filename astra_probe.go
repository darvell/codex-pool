package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// Synthetic 440, 880, 440 Hz tones. No customer recording or history.
//
//go:embed astra_probe.mp3
var astraProbeMP3 []byte

func (h *proxyHandler) runAstraChecks(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		h.checkAstraSeats(ctx, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (h *proxyHandler) checkAstraSeats(ctx context.Context, now time.Time) {
	for _, a := range h.pool.allAccounts() {
		g := a.astra
		if g == nil || ctx.Err() != nil {
			continue
		}
		f := g.state.Load()
		if f != nil && (f.Verified || now.Before(f.NextCheck)) {
			continue
		}
		h.pool.mu.RLock()
		a.mu.Lock()
		_, listed := accountDiscoveredModel(a, astraSlug)
		eligible := (listed || (f != nil && !f.Since.IsZero())) && h.pool.getLocked(a.ID) == a && !h.pool.chatGPTReservedLocked(a) && accountAvailableForRoutingLocked(a, now) && !a.NeedsVerification && !a.frozen() && a.AccessToken != ""
		a.mu.Unlock()
		h.pool.mu.RUnlock()
		if !eligible {
			continue
		}
		g.mu.Lock()
		if g.state.Load() != f {
			g.mu.Unlock()
			continue
		}
		pending := &astraState{NextCheck: now.Add(astraRecheckInterval)}
		if f != nil {
			pending.Since = f.Since
		}
		g.save(pending)
		g.mu.Unlock()
		passed, rejected := h.probeAstraAudio(ctx, a)
		g.mu.Lock()
		if g.state.Load() == pending {
			if passed {
				g.save(&astraState{Verified: true})
			} else if rejected {
				g.reject(now)
			}
		}
		log.Printf("codex astra account=%s verified=%t flagged=%t", hashAccountID(a.ID), a.astraVerified(), a.astraFlag() != nil)
		g.mu.Unlock()
	}
}

// Deliberately bypass customer selection, pins, redirects and failover. A
// different seat accepting the clip must never rehabilitate this one.
func (h *proxyHandler) probeAstraAudio(parent context.Context, a *Account) (passed, rejected bool) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	provider := h.registry.ForType(AccountTypeCodex)
	if provider == nil {
		return false, false
	}
	endpoint := provider.UpstreamURL("/v1/responses").JoinPath("responses")
	payload := mustJSON(map[string]any{
		"model": astraSlug, "store": false, "stream": true,
		"instructions": "Analyze the supplied audio. Do not guess.",
		"input": []any{map[string]any{"role": "user", "content": []any{
			map[string]string{"type": "input_audio", "audio_url": "data:audio/mpeg;base64," + base64.StdEncoding.EncodeToString(astraProbeMP3)},
			map[string]string{"type": "input_text", "text": "Listen to the audio. Count the distinct beeps and identify the pitch of each relative to the others. Reply only with one word per beep, LOW or HIGH, in order, separated by spaces."},
		}}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return false, false
	}
	provider.SetAuthHeaders(req, a)
	resp, err := h.roundTripWithFirstByteDeadline(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return false, astraAudioRejected(astraSlug, bodyForInspection(nil, data))
	}
	if resp.StatusCode != http.StatusOK {
		return false, false
	}
	w := &sseInterceptWriter{w: io.Discard, onEvent: func(data []byte) (bool, bool) {
		var e struct {
			Type     string
			Response struct {
				Model, Status string
				Output        []struct {
					Type    string
					Content []struct{ Type, Text string }
				}
			}
		}
		if json.Unmarshal(data, &e) != nil {
			return true, true
		}
		if e.Type == "error" || e.Type == "response.failed" {
			rejected = astraAudioRejected(astraSlug, data)
			return true, true
		}
		if e.Type != "response.completed" {
			return true, false
		}
		if e.Response.Model == astraSlug && e.Response.Status == "completed" {
			var answer strings.Builder
			for _, item := range e.Response.Output {
				for _, part := range item.Content {
					if item.Type == "message" && part.Type == "output_text" {
						answer.WriteString(part.Text)
					}
				}
			}
			passed = strings.EqualFold(strings.Join(strings.Fields(answer.String()), " "), "LOW HIGH LOW")
		}
		return true, true
	}}
	_, err = io.Copy(w, io.LimitReader(resp.Body, 256<<10))
	return err == nil && passed, rejected
}
