package main

import (
	"testing"
	"time"
)

func TestPreserveUsageSnapshotsAcrossAccountReload(t *testing.T) {
	resetAt := time.Date(2026, 7, 21, 20, 40, 0, 0, time.UTC)
	current := &Account{
		Type: AccountTypeCodex,
		ID:   "codex-one",
		Usage: UsageSnapshot{
			SecondaryUsed:        0.18,
			SecondaryUsedPercent: 18,
			SecondaryResetAt:     resetAt,
			RetrievedAt:          time.Now(),
			Source:               "wham",
			secondarySet:         true,
		},
	}
	loaded := &Account{Type: AccountTypeCodex, ID: "codex-one"}

	preserveUsageSnapshots([]*Account{current}, []*Account{loaded})

	if !loaded.Usage.secondarySet || loaded.Usage.SecondaryUsedPercent != 18 {
		t.Fatalf("weekly usage was not preserved: %#v", loaded.Usage)
	}
	if !loaded.Usage.SecondaryResetAt.Equal(resetAt) {
		t.Fatalf("weekly reset = %s, want %s", loaded.Usage.SecondaryResetAt, resetAt)
	}
}

func TestPreserveUsageSnapshotsDoesNotCrossAccountTypes(t *testing.T) {
	current := &Account{Type: AccountTypeCodex, ID: "shared", Usage: UsageSnapshot{SecondaryUsedPercent: 18, secondarySet: true}}
	loaded := &Account{Type: AccountTypeClaude, ID: "shared"}

	preserveUsageSnapshots([]*Account{current}, []*Account{loaded})

	if loaded.Usage.secondarySet {
		t.Fatal("usage crossed provider boundary")
	}
}

func TestPreserveShedCooldownAcrossReload(t *testing.T) {
	until := time.Now().Add(2 * time.Minute).UTC()
	sampled := time.Now().Add(-time.Second).UTC()
	current := &Account{
		Type:           AccountTypeCodex,
		ID:             "codex-one",
		RateLimitUntil: until,
		Penalty:        0.4,
		health: accountHealth{
			errorRate:  0.8,
			latency:    12,
			hasLatency: true,
			lastSample: sampled,
		},
	}
	loaded := &Account{Type: AccountTypeCodex, ID: "codex-one"}

	preserveUsageSnapshots([]*Account{current}, []*Account{loaded})

	if !loaded.RateLimitUntil.Equal(until) {
		t.Fatalf("cooldown = %s, want %s", loaded.RateLimitUntil, until)
	}
	if loaded.health.errorRate != 0.8 || !loaded.health.hasLatency || loaded.health.latency != 12 {
		t.Fatalf("health was not preserved: %#v", loaded.health)
	}
	if !loaded.health.lastSample.Equal(sampled) {
		t.Fatalf("health sample = %s, want %s", loaded.health.lastSample, sampled)
	}
	if loaded.Penalty != 0.4 {
		t.Fatalf("penalty = %v, want 0.4", loaded.Penalty)
	}
}
