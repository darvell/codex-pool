package main

import (
	"testing"
	"time"
)

func TestCodexCapacityShares(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name        string
		left, right UsageSnapshot
		want        int
	}{
		{"weekly", UsageSnapshot{SecondaryUsedPercent: .2}, UsageSnapshot{SecondaryUsedPercent: .8}, 80},
		{"no cliff", UsageSnapshot{SecondaryUsedPercent: .49}, UsageSnapshot{SecondaryUsedPercent: .51}, 51},
		{"primary binding", UsageSnapshot{PrimaryUsedPercent: .8, SecondaryUsedPercent: .1}, UsageSnapshot{SecondaryUsedPercent: .2}, 20},
		{"reset pace", UsageSnapshot{SecondaryResetAt: now.Add(48 * time.Hour)}, UsageSnapshot{SecondaryResetAt: now.Add(144 * time.Hour)}, 75},
		{"expired timer", UsageSnapshot{SecondaryResetAt: now.Add(-time.Hour)}, UsageSnapshot{}, 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Account{ID: "a", Type: AccountTypeCodex, PlanType: "pro", Usage: tc.left}
			b := &Account{ID: "b", Type: AccountTypeCodex, PlanType: "pro", Usage: tc.right}
			p := newPoolState([]*Account{a, b}, false)
			got := 0
			for range 100 {
				if p.candidate("", nil, AccountTypeCodex, "pro", "") == a {
					got++
				}
			}
			if got != tc.want {
				t.Fatalf("left seat got %d/100, want %d", got, tc.want)
			}
		})
	}
}

func TestProMaxPacingEligibility(t *testing.T) {
	model := "fixture-paced-model"
	max := &Account{ID: "max", Type: AccountTypeCodex, PlanType: "promax", CyberAccess: true,
		Models: map[string]DiscoveredModel{model: {ID: model}},
		Usage: UsageSnapshot{SecondaryUsedPercent: 0.48, SecondaryWindowMinutes: codexWeeklyWindowMinutes,
			SecondaryResetAt: time.Now().Add(8906 * time.Minute)}}
	pro := &Account{ID: "pro", Type: AccountTypeCodex, PlanType: "pro", CyberAccess: true}
	p := newPoolState([]*Account{max, pro}, false)
	p.pin("conversation", max.ID)
	if got := p.candidateForModel("conversation", nil, AccountTypeCodex, "pro", "", model); got != max {
		t.Fatalf("unsupported model fallback selected %p, want Pro Max", got)
	}
	if got := p.candidate("conversation", map[string]bool{max.ID: true}, AccountTypeCodex, "pro", ""); got != pro {
		t.Fatalf("retry exclusion selected %p, want ordinary Pro", got)
	}
	if got := p.candidate("conversation", map[string]bool{pro.ID: true}, AccountTypeCodex, "pro", ""); got != max {
		t.Fatalf("excluded alternative selected %p, want Pro Max fallback", got)
	}
	if got := p.candidateWithCyberAccess(map[string]bool{pro.ID: true}, AccountTypeCodex, "pro", ""); got != max {
		t.Fatalf("excluded cyber alternative selected %p, want Pro Max fallback", got)
	}
	pro.AllowedSourceIPs = []string{"192.0.2.2"}
	if got := p.candidate("conversation", nil, AccountTypeCodex, "pro", "192.0.2.1"); got != max {
		t.Fatalf("IP-restricted alternative selected %p, want Pro Max fallback", got)
	}
}

func TestProMaxPeerPressure(t *testing.T) {
	now := time.Now()
	seat := func(id, plan string, used float64) *Account {
		return &Account{ID: id, Type: AccountTypeCodex, PlanType: plan,
			Usage: UsageSnapshot{SecondaryUsedPercent: used, SecondaryResetAt: now.Add(140 * time.Hour)}}
	}
	max := seat("max", "promax", .34)
	busy := seat("busy", "promax", .01)
	busy.coolOverloadLocked(now, time.Minute)
	pro := seat("pro", "pro", .46)
	fresh := seat("fresh", "pro", .15)
	lite := seat("lite", "prolite", .74)
	p := newPoolState([]*Account{max, busy, pro, fresh, lite}, false)
	verifyTestAstraSeats(max, busy, pro, fresh, lite)
	counts := map[string]int{}
	// Relative remaining capacity: 5*.66 : 2*.54 : 2*.85 : 1*.26.
	for range 634 {
		counts[p.candidateForModel("", nil, AccountTypeCodex, "pro", "", astraSlug).ID]++
	}
	if counts["max"] != 330 || counts["pro"] != 108 || counts["fresh"] != 170 || counts["lite"] != 26 || counts["busy"] != 0 {
		t.Fatalf("unexpected split: %v", counts)
	}
	p.pin("warm", max.ID)
	for _, used := range []float64{.34, .49, .50, .75, .98} {
		max.Usage.SecondaryUsedPercent = used
		if got := p.candidate("warm", nil, AccountTypeCodex, "pro", ""); got != max {
			t.Fatalf("lost pin at %.2f", used)
		}
	}
	max.Usage.SecondaryUsedPercent = secondaryHardExcludeThreshold
	if p.candidate("warm", nil, AccountTypeCodex, "pro", "") == max {
		t.Fatal("kept exhausted seat")
	}
}

func TestCodexCapacityPenaltyAndReset(t *testing.T) {
	now := time.Now()
	a := &Account{ID: "a", Type: AccountTypeCodex, PlanType: "pro", Penalty: 3, LastPenalty: now}
	b := &Account{ID: "b", Type: AccountTypeCodex, PlanType: "pro"}
	p := newPoolState([]*Account{a, b}, false)
	count := func() int {
		n := 0
		for range 100 {
			if p.candidate("", nil, AccountTypeCodex, "pro", "") == a {
				n++
			}
		}
		return n
	}
	if n := count(); n != 20 {
		t.Fatalf("penalized share %d/100", n)
	}
	a.Penalty = 0
	a.Usage = UsageSnapshot{SecondaryUsedPercent: .6, SecondaryResetAt: now.Add(2 * time.Hour)}
	b.Usage = UsageSnapshot{SecondaryUsedPercent: .05, SecondaryResetAt: now.Add(165 * time.Hour)}
	if n := count(); n != 74 {
		t.Fatalf("near reset share %d/100", n)
	}
}
