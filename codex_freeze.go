package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"
)

const codexFreezeDuration = 5 * 24 * time.Hour
const freezeBucket = "codex_conversation_overloads_v1"

var errCodexFrozen = errors.New("Codex account frozen after repeated overloads")

// One gate per physical seat, shared by aliases and past account generations.
// Keep it separate from recovery: no last-resort probes or manual cooldown
// clears are allowed while this gate is closed.
type codexFreezeRegistry struct {
	seats map[string]*codexFreeze
	db    *bbolt.DB
}
type codexFreeze struct {
	until    atomic.Int64
	mu       sync.Mutex
	key      string
	registry *codexFreezeRegistry
	window   overloadWindow
}

// A little longer than the qualifying streak so a slowly probed seat
// doesn't lose its first overload just before the confirming observation.
const overloadWindowBucket = "codex_seat_overloads_v2"

type overloadMinute struct {
	Minute           int64
	Turns, Overloads int
}
type overloadWindow struct {
	Minutes               []overloadMinute
	Last, Since, LastShed time.Time
	SpacedSheds           int
	Recent                []string
}

func (w *overloadWindow) add(now time.Time, shed bool) (int, int, bool) {
	minute := now.Unix() / 60
	for len(w.Minutes) > 0 && w.Minutes[0].Minute <= minute-35 {
		w.Minutes = w.Minutes[1:]
	}
	if len(w.Minutes) == 0 || w.Minutes[len(w.Minutes)-1].Minute != minute {
		w.Minutes = append(w.Minutes, overloadMinute{Minute: minute})
	}
	b := &w.Minutes[len(w.Minutes)-1]
	b.Turns++
	if shed {
		b.Overloads++
	}
	var turns, overloads int
	for _, b := range w.Minutes {
		turns += b.Turns
		overloads += b.Overloads
	}
	w.Last = now
	if overloads*10 <= turns || now.Sub(w.LastShed) >= 35*time.Minute {
		w.Since, w.LastShed, w.SpacedSheds = time.Time{}, time.Time{}, 0
	}
	if !shed || overloads*10 <= turns {
		return turns, overloads, false
	}
	if w.Since.IsZero() {
		w.Since = now
	}
	// A parallel burst counts toward the rate but is not repeated evidence.
	if now.Sub(w.LastShed) >= 5*time.Minute {
		w.LastShed = now
		w.SpacedSheds++
	}
	return turns, overloads, w.SpacedSheds >= 3 && now.Sub(w.Since) >= 30*time.Minute
}

func (r *codexFreezeRegistry) seat(key string) *codexFreeze {
	if r.seats == nil {
		r.seats = make(map[string]*codexFreeze)
	}
	if r.seats[key] == nil {
		r.seats[key] = &codexFreeze{key: key, registry: r}
	}
	return r.seats[key]
}

// Called before publication, under the pool lock on reload.
func (p *poolState) bindCodexSeats(accounts []*Account) {
	for _, a := range accounts {
		if a == nil || a.Type != AccountTypeCodex {
			continue
		}
		a.mu.Lock()
		key := chatGPTPhysicalLocked(a)
		if key == "" {
			key = fmt.Sprintf("alias:%x", sha256.Sum256([]byte(a.ID+"\x00"+a.AccountID)))
		}
		a.freeze = p.freezes.seat(key)
		a.astra = p.astraFlags.seat(key)
		a.mu.Unlock()
	}
}
func (r *codexFreezeRegistry) restore(db *bbolt.DB) error {
	r.db = db
	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(freezeBucket))
		if err != nil {
			return err
		}
		if err := b.ForEach(func(k, v []byte) error {
			if v == nil {
				return nil
			}
			var until int64
			if err := json.Unmarshal(v, &until); err != nil {
				return err
			}
			r.seat(string(k)).until.Store(until)
			return nil
		}); err != nil {
			return err
		}
		// v1 deadlines remain authoritative. Untimed conversation totals cannot
		// establish a sustained rate and are deliberately not imported.
		windows, err := tx.CreateBucketIfNotExists([]byte(overloadWindowBucket))
		if err != nil {
			return err
		}
		return windows.ForEach(func(k, v []byte) error { return json.Unmarshal(v, &r.seat(string(k)).window) })
	})
}
func (a *Account) frozenUntil() time.Time {
	if a != nil && a.freeze != nil {
		if n := a.freeze.until.Load(); n > 0 {
			return time.Unix(0, n).UTC()
		}
	}
	return time.Time{}
}
func (a *Account) frozen() bool { return a.frozenUntil().After(time.Now()) }

// One observation per seat per logical request. A retry that succeeds on a
// different seat contributes to that seat, never twice to the original.
type codexTurnOutcomes map[*codexFreeze]bool

func (seen *codexTurnOutcomes) record(a *Account, conversation, turnID string, overloaded bool) {
	if a == nil || a.freeze == nil || (*seen)[a.freeze] {
		return
	}
	if *seen == nil {
		*seen = make(codexTurnOutcomes)
	}
	(*seen)[a.freeze] = true
	a.freeze.observe(a.ID, conversation, turnID, overloaded, time.Now())
}
func (f *codexFreeze) observe(alias, conversation, turnID string, overloaded bool, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.until.Load() > now.UnixNano() {
		return
	}
	w := &f.window
	if now.Sub(w.Last) >= 25*time.Minute {
		*w = overloadWindow{}
	}
	if now.Before(w.Last) {
		now = w.Last
	}
	if turnID != "" {
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(conversation+"\x00"+turnID)))
		for _, prev := range w.Recent {
			if prev == key {
				return
			}
		}
		if len(w.Recent) >= 64 {
			w.Recent = w.Recent[1:]
		}
		w.Recent = append(w.Recent, key)
	}
	turns, overloads, freeze := w.add(now, overloaded)
	if freeze {
		until := now.Add(codexFreezeDuration)
		f.until.Store(until.UnixNano())
		log.Printf("codex freeze account=%s overloaded=%d turns=%d sustained=%s until=%s", alias, overloads, turns, now.Sub(w.Since), until.UTC().Format(time.RFC3339))
		*w = overloadWindow{}
	}
	if f.registry.db == nil {
		return
	}
	err := f.registry.db.Update(func(tx *bbolt.Tx) error {
		windows := tx.Bucket([]byte(overloadWindowBucket))
		key := []byte(f.key)
		if freeze {
			if err := windows.Delete(key); err != nil {
				return err
			}
			v, _ := json.Marshal(f.until.Load())
			return tx.Bucket([]byte(freezeBucket)).Put(key, v)
		}
		v, err := json.Marshal(w)
		if err != nil {
			return err
		}
		return windows.Put(key, v)
	})
	if err != nil {
		log.Printf("codex freeze persistence account=%s: %v", alias, err)
	}
}

// The short retry classifier also accepts generic processing errors. Only
// explicit overload evidence qualifies for the five-day seat freeze.
func explicitCodexOverload(data []byte) bool {
	type detail struct{ Type, Code, Message string }
	var e struct {
		detail
		Detail   string
		Error    detail
		Response struct{ Error detail }
	}
	if json.Unmarshal(data, &e) != nil {
		return false
	}
	for _, d := range []detail{e.detail, e.Error, e.Response.Error, {Message: e.Detail}} {
		if strings.EqualFold(d.Type, "server_is_overloaded") || strings.EqualFold(d.Code, "server_is_overloaded") {
			return true
		}
		msg := strings.ToLower(d.Message)
		if strings.Contains(msg, "overloaded") && isCapacityShedMessage(msg) {
			return true
		}
	}
	return false
}

func freezeTurnID(t *codexAttempt) string {
	if t != nil && strings.HasPrefix(t.key, "turn:") {
		return t.key
	}
	return ""
}
func (s *streamedResponsesRequest) freezeAttempt(h http.Header) *codexAttempt {
	meta, _ := s.contextMetadata["client_metadata"].(map[string]any)
	id, _ := meta["turn_id"].(string)
	if id == "" {
		id, _ = contextTurnMetadata(s.contextMetadata)["turn_id"].(string)
	}
	if id == "" {
		id = codexTurnMetadataID(h.Get("X-Codex-Turn-Metadata"))
	}
	if id == "" {
		return nil
	}
	return &codexAttempt{key: "turn:" + id}
}
func (seen *codexTurnOutcomes) shed(a *Account, conversation string, attempt *codexAttempt, data []byte) {
	if explicitCodexOverload(data) {
		seen.record(a, conversation, freezeTurnID(attempt), true)
	}
}
func (seen *codexTurnOutcomes) event(a *Account, conversation string, attempt *codexAttempt, obj map[string]any, data []byte) {
	switch obj["type"] {
	case "response.completed", "response.done":
		seen.record(a, conversation, freezeTurnID(attempt), false)
	case "error", "response.failed":
		seen.shed(a, conversation, attempt, data)
	}
}

func (h *proxyHandler) roundTripForSeat(a *Account, model string, req *http.Request) (*http.Response, error) {
	if a.blocksCodexModel(model) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errSeatModelBlocked
	}
	if a.frozen() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errCodexFrozen
	}
	return h.roundTripWithFirstByteDeadline(req)
}
