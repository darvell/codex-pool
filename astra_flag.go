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

const astraFlagBucket = "codex_astra_audio_flags_v1"
const astraRecheckInterval = time.Hour

var errSeatModelBlocked = errors.New("requested model is unavailable on this account")

// Immutable snapshots let selection run without waiting on a probe or disk.
// No snapshot means unknown, never permission to serve Astra.
type astraState struct {
	Verified  bool      `json:"verified"`
	Since     time.Time `json:"since"`
	NextCheck time.Time `json:"next_check"`
}

type astraRegistry struct {
	seats map[string]*astraGate
	db    *bbolt.DB
}
type astraGate struct {
	registry *astraRegistry
	key      string
	mu       sync.Mutex
	state    atomic.Pointer[astraState]
}

func (r *astraRegistry) seat(key string) *astraGate {
	if r.seats == nil {
		r.seats = make(map[string]*astraGate)
	}
	if r.seats[key] == nil {
		r.seats[key] = &astraGate{registry: r, key: key}
	}
	return r.seats[key]
}

func (r *astraRegistry) restore(db *bbolt.DB) error {
	r.db = db
	return db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(astraFlagBucket))
		if err != nil {
			return err
		}
		return b.ForEach(func(k, v []byte) error {
			var f astraState
			if err := json.Unmarshal(v, &f); err != nil {
				return err
			}
			r.seat(string(k)).state.Store(&f)
			return nil
		})
	})
}

func (a *Account) astraFlag() *astraState {
	if a == nil || a.astra == nil {
		return nil
	}
	f := a.astra.state.Load()
	if f == nil || f.Since.IsZero() {
		return nil
	}
	return f
}

func (a *Account) astraVerified() bool {
	if a == nil || a.astra == nil {
		return false
	}
	f := a.astra.state.Load()
	return f != nil && f.Verified && f.Since.IsZero()
}

func codexGateModel(model string) string {
	model, _, _ = parseThinkingSuffix(strings.TrimSpace(model))
	model = strings.TrimSuffix(strings.ToLower(model), "[1m]")
	base, _, _ := stripCodexModelSuffixes(model)
	base = strings.TrimSuffix(base, "[1m]")
	if target, ok := defaultModelAliases[base]; ok {
		return target
	}
	return base
}

func isAstra63(model string) bool {
	return codexGateModel(model) == astraSlug
}

func isGatedCodexModel(model string) bool {
	switch codexGateModel(model) {
	case astraSlug, solSlug:
		return true
	}
	return false
}

func (a *Account) blocksCodexModel(model string) bool {
	if a == nil || a.Type != AccountTypeCodex {
		return false
	}
	switch codexGateModel(model) {
	case astraSlug:
		return !a.astraVerified()
	case solSlug:
		// Only a confirmed Astra rejection rules out Sol. New seats and
		// inconclusive audio checks do not require verification for Sol.
		return a.astraFlag() != nil
	}
	return false
}

// Handle native HTTP errors and the error / response.failed stream envelopes.
func astraAudioRejected(model string, data []byte) bool {
	if !isAstra63(model) {
		return false
	}
	type detail struct{ Code, Type, Param, Message string }
	var e struct {
		Status   int
		Error    detail
		Response struct {
			Status json.RawMessage
			Error  detail
		}
	}
	if json.Unmarshal(data, &e) != nil || (e.Status != 0 && e.Status != 400) {
		return false
	}
	if status := string(e.Response.Status); status != "" && status != `"failed"` && status != "400" {
		return false
	}
	for _, d := range []detail{e.Error, e.Response.Error} {
		if d.Code == "invalid_value" && d.Param == "input" && (d.Type == "" || d.Type == "invalid_request_error") && d.Message == "Audio input is not supported by this model." {
			return true
		}
	}
	return false
}

func (a *Account) observeAstraRejection(model string, data []byte) bool {
	if a == nil || a.astra == nil || !astraAudioRejected(model, data) {
		return false
	}
	g := a.astra
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reject(time.Now().UTC())
	return true
}

// Replace the snapshot even on a repeat rejection: an older successful
// probe must not clear a newer rejection from an in-flight turn.
func (g *astraGate) reject(now time.Time) {
	f := astraState{Since: now, NextCheck: now.Add(astraRecheckInterval)}
	if old := g.state.Load(); old != nil && !old.Since.IsZero() {
		f = *old
	}
	g.save(&f)
}

// Caller holds g.mu. Close immediately, reopen only after a durable write.
func (g *astraGate) save(f *astraState) {
	if !f.Verified {
		g.state.Store(f)
	}
	if db := g.registry.db; db != nil {
		err := db.Update(func(tx *bbolt.Tx) error {
			data, err := json.Marshal(f)
			if err != nil {
				return err
			}
			return tx.Bucket([]byte(astraFlagBucket)).Put([]byte(g.key), data)
		})
		if err != nil {
			log.Printf("codex astra verification persistence: %v", err)
			return
		}
	}
	if f.Verified {
		g.state.Store(f)
	}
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
		a.astra = p.astraFlags.seat(key)
		a.mu.Unlock()
	}
}

func (h *proxyHandler) roundTripForSeat(a *Account, model string, req *http.Request) (*http.Response, error) {
	if a.blocksCodexModel(model) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errSeatModelBlocked
	}
	return h.roundTripWithFirstByteDeadline(req)
}
