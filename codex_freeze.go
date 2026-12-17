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
	until         atomic.Int64
	mu            sync.Mutex
	key           string
	registry      *codexFreezeRegistry
	conversations map[[32]byte]overloadCount
}
type overloadCount struct {
	Turns, Overloads uint64
	LastTurn         string `json:",omitempty"`
	Updated          int64
}

func (r *codexFreezeRegistry) seat(key string) *codexFreeze {
	if r.seats == nil {
		r.seats = make(map[string]*codexFreeze)
	}
	if r.seats[key] == nil {
		r.seats[key] = &codexFreeze{key: key, registry: r, conversations: make(map[[32]byte]overloadCount)}
	}
	return r.seats[key]
}

// Called before publication, under the pool lock on reload.
func (r *codexFreezeRegistry) bind(accounts []*Account) {
	for _, a := range accounts {
		if a == nil || a.Type != AccountTypeCodex {
			continue
		}
		a.mu.Lock()
		key := chatGPTPhysicalLocked(a)
		if key == "" {
			key = fmt.Sprintf("alias:%x", sha256.Sum256([]byte(a.ID+"\x00"+a.AccountID)))
		}
		a.freeze = r.seat(key)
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
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return nil
			}
			var until int64
			if err := json.Unmarshal(v, &until); err != nil {
				return err
			}
			r.seat(string(k)).until.Store(until)
			return nil
		})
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
	if a == nil || a.freeze == nil || conversation == "" || (*seen)[a.freeze] {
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
	deadline := f.until.Load()
	if deadline > now.UnixNano() {
		return
	}
	key := sha256.Sum256([]byte(conversation))
	var turn string
	if turnID != "" {
		turn = fmt.Sprintf("%x", sha256.Sum256([]byte(turnID)))
	}
	update := func(c overloadCount) overloadCount {
		if c.Updated < deadline {
			c = overloadCount{}
		}
		if turn != "" && turn == c.LastTurn {
			return c
		}
		c.LastTurn = turn
		c.Updated = now.UnixNano()
		c.Turns++
		if overloaded {
			c.Overloads++
		}
		if c.Overloads*10 > c.Turns {
			until := now.Add(codexFreezeDuration)
			f.until.Store(until.UnixNano())
			log.Printf("codex freeze account=%s overloaded=%d turns=%d until=%s", alias, c.Overloads, c.Turns, until.UTC().Format(time.RFC3339))
		}
		return c
	}
	if f.registry.db == nil {
		f.conversations[key] = update(f.conversations[key])
		return
	}
	err := f.registry.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(freezeBucket))
		history, err := b.CreateBucketIfNotExists([]byte("turns:" + f.key))
		if err != nil {
			return err
		}
		var c overloadCount
		if raw := history.Get(key[:]); raw != nil {
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
		}
		c = update(c)
		if n := f.until.Load(); n > deadline {
			v, _ := json.Marshal(n)
			if err := b.Put([]byte(f.key), v); err != nil {
				return err
			}
			return b.DeleteBucket([]byte("turns:" + f.key))
		}
		v, _ := json.Marshal(c)
		return history.Put(key[:], v)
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

func (h *proxyHandler) roundTripForSeat(a *Account, req *http.Request) (*http.Response, error) {
	if a.frozen() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errCodexFrozen
	}
	return h.roundTripWithFirstByteDeadline(req)
}
