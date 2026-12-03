package main

import (
	"math/rand/v2"
	"sort"
	"sync"
	"time"
)

// When an account sheds a request for capacity, the pool can retry on the
// same account, which keeps the warm prompt cache, or move the request to
// another account. A shed on an account that is already shedding always
// moves. For a first shed the better choice depends on how upstream is
// shedding at the moment, so the policy learns it from live traffic: each
// choice is scored by the time from the decision until the request was
// served (first output on a websocket, the finished response on HTTP), the
// faster choice is used, and a share of decisions keeps trying the other so
// the policy notices when conditions change.

type overloadAction int

const (
	overloadRetrySame overloadAction = iota
	overloadMove
)

func (a overloadAction) String() string {
	if a == overloadMove {
		return "move"
	}
	return "retry_same"
}

const (
	// overloadMinSamples is how many scored decisions each choice needs
	// before the policy prefers one.
	overloadMinSamples  = 20
	overloadExploreRate = 0.1

	// overloadSampleWeight is the weight of a new score once a choice has
	// overloadMinSamples, so the average follows the last few hours of
	// traffic rather than all of it.
	overloadSampleWeight = 0.05

	// overloadRewardCap scores a decision whose request never got output.
	overloadRewardCap = 2 * time.Minute
)

// Decision contexts. A websocket move normally replays the turn on the new
// account. A turn anchored to a response the pool cannot rebuild needs the
// client to resend the conversation, which costs a reconnect.
const (
	overloadContextWebsocket       = "websocket"
	overloadContextWebsocketResend = "websocket_resend"
	overloadContextHTTP            = "http"
)

type overloadDecision struct {
	Context string
	Action  overloadAction
	At      time.Time
}

type overloadArm struct {
	Samples     int64
	MeanSeconds float64
}

type overloadPolicy struct {
	mu     sync.Mutex
	arms   map[string]*[2]overloadArm
	random func() float64
}

func newOverloadPolicy() *overloadPolicy {
	return &overloadPolicy{arms: map[string]*[2]overloadArm{}, random: rand.Float64}
}

func (p *overloadPolicy) choose(context string) overloadAction {
	p.mu.Lock()
	defer p.mu.Unlock()
	arms := p.armsLocked(context)
	retry, move := arms[overloadRetrySame], arms[overloadMove]
	if retry.Samples < overloadMinSamples || move.Samples < overloadMinSamples {
		if retry.Samples < move.Samples {
			return overloadRetrySame
		}
		return overloadMove
	}
	best, other := overloadMove, overloadRetrySame
	if retry.MeanSeconds < move.MeanSeconds {
		best, other = overloadRetrySame, overloadMove
	}
	if p.random() < overloadExploreRate {
		return other
	}
	return best
}

func (p *overloadPolicy) record(d overloadDecision, took time.Duration) {
	if took > overloadRewardCap {
		took = overloadRewardCap
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	arm := &p.armsLocked(d.Context)[d.Action]
	arm.Samples++
	weight := 1 / float64(arm.Samples)
	if arm.Samples > overloadMinSamples {
		weight = overloadSampleWeight
	}
	arm.MeanSeconds += weight * (took.Seconds() - arm.MeanSeconds)
}

func (p *overloadPolicy) armsLocked(context string) *[2]overloadArm {
	arms := p.arms[context]
	if arms == nil {
		arms = &[2]overloadArm{}
		p.arms[context] = arms
	}
	return arms
}

type overloadArmView struct {
	Context     string  `json:"context"`
	Action      string  `json:"action"`
	Samples     int64   `json:"samples"`
	MeanSeconds float64 `json:"mean_seconds"`
}

func (p *overloadPolicy) snapshot() []overloadArmView {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]overloadArmView, 0, 2*len(p.arms))
	for context, arms := range p.arms {
		for action, arm := range arms {
			out = append(out, overloadArmView{Context: context, Action: overloadAction(action).String(), Samples: arm.Samples, MeanSeconds: arm.MeanSeconds})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Context != out[j].Context {
			return out[i].Context < out[j].Context
		}
		return out[i].Action < out[j].Action
	})
	return out
}
