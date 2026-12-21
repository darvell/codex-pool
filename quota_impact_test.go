package main

import (
	"encoding/json"
	"math"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestImpactClaudeExplicitMeters(t *testing.T) {
	now := time.Now().UTC()
	a := &Account{Type: AccountTypeClaude, ID: "seat", Usage: UsageSnapshot{PrimaryUsed: .9, PrimaryUsedPercent: .9}}
	p := &ClaudeProvider{}
	reset := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	p.ParseUsageHeaders(a, mapToHeader(map[string]string{"anthropic-ratelimit-unified-5h-utilization": "0", "anthropic-ratelimit-unified-5h-reset": reset, "anthropic-ratelimit-unified-7d-utilization": "0.31", "anthropic-ratelimit-unified-7d-reset": reset}))
	rows := quotaWasteObservationRowsWithSeats([]*Account{a}, now, nil)
	if len(rows) != 2 || *rows[0].Used != 0 || *rows[1].Used != .31 {
		t.Fatalf("scheduled readings: %+v", rows)
	}
	p.ParseUsageHeaders(a, mapToHeader(map[string]string{"anthropic-ratelimit-unified-requests-utilization": "0.67", "anthropic-ratelimit-unified-requests-reset": reset}))
	rows = quotaWasteObservationRowsWithSeats([]*Account{a}, now, nil)
	if len(rows) != 1 || rows[0].WindowKey != "opaque" {
		t.Fatal("generic rate limit or inherited reading presented as scheduled quota")
	}
}
func TestImpactRejectsResetsAndHoles(t *testing.T) {
	now := time.Now()
	reset := now.Add(2 * time.Hour)
	s := impactSeat{}
	for i, v := range []float64{0, .01, .01, .02, .5, .8, .1, .2, .4} {
		r := reset
		p := "pro"
		at := now.Add(time.Duration(i) * 5 * time.Minute)
		if i >= 4 {
			r = r.Add(time.Hour)
		}
		if i >= 5 {
			p = "team"
		}
		if i >= 7 {
			at = at.Add(time.Hour)
		}
		s.samples = append(s.samples, impactSample{at, r, v, p})
	}
	s.intervals()
	if s.Steps != 3 || math.Abs(s.Points-22) > .001 || s.Breaks != 4 {
		t.Fatal(s.Steps, s.Points, s.Breaks)
	}
}
func TestImpactOperatorReport(t *testing.T) {
	h, p, owner, session := testOperatorAPI(t)
	s, err := newAnalyticsStore(filepath.Join(t.TempDir(), "impact.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h.analyticsStore = s
	h.ledger, err = startLedger(s.db, p.db, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.ledger.Close()
	now := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	reset := now.Add(time.Hour).Format(time.RFC3339)
	for i, v := range []float64{0, 0, .02, .03, .04} {
		at := now.Add(time.Duration(i) * 5 * time.Minute).Format(time.RFC3339)
		for _, account := range []string{"raw-seat-a", "raw-seat-b"} {
			if err = s.recordQuotaWasteObservations([]quotaWasteObservation{{ObservedAt: at, SourceObservedAt: at, Provider: "codex", Plan: "pro", AccountID: hashAccountID(account), SeatID: "shared", WindowKey: "secondary", WindowKind: "scheduled", Used: &v, ResetAt: &reset, Fresh: true}}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, x := range []struct {
		minute                         int
		person, account, model, origin string
	}{{1, owner.ID, "raw-seat-a", "A", "x"}, {10, "second", "raw-seat-b", "A", "y"}, {14, owner.ID, "raw-seat-b", "B", "x"}, {26, owner.ID, "raw-seat-a", "B", "z"}} {
		if err = h.store.recordWithCost(RequestUsage{Timestamp: now.Add(time.Duration(x.minute) * time.Minute), AccountID: x.account, AccountType: AccountTypeCodex, UserID: x.person, OriginID: x.origin, Model: x.model, RequestID: strconv.Itoa(i), BillableTokens: 10, OutputTokens: 3}, 1.25); err != nil {
			t.Fatal(err)
		}
	}
	if err = h.ledger.drain(50); err != nil {
		t.Fatal(err)
	}
	path := "/api/pool/quota-impact?provider=codex"
	get := func(who authoritySession, url string, want int) string {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, authorityRequest("GET", url, who, ""))
		if rr.Code != want {
			t.Fatal(rr.Code, rr.Body.String())
		}
		return rr.Body.String()
	}
	get(addAuthorityPrincipal(t, p, "member", PrincipalMember), path, 401)
	get(session, path+"&hours=720", 400)
	body := get(session, path, 200)
	if strings.Contains(body, "raw-seat") {
		t.Fatal("raw account ID")
	}
	var report impactReport
	if err = json.Unmarshal([]byte(body), &report); err != nil || len(report.Seats) != 1 {
		t.Fatal(body)
	}
	seat := report.Seats[0]
	if seat.Steps != 3 || math.Abs(seat.Points-4) > .001 || seat.Mixed["login"] != 2 || seat.Mixed["model"] != 0 || seat.Seconds != 1200 {
		t.Fatal(body)
	}
	var login, model bool
	for _, row := range seat.Rows {
		if row.Kind == "login" && row.Person == owner.ID {
			login = row.Events == 3 && row.Value == 3.75 && math.Abs(row.Only-1) < .001 && row.Shared == 2
		}
		if row.Kind == "model" && row.Label == "A" {
			model = row.Only == 2 && row.Shared == 0
		}
	}
	if !login || !model {
		t.Fatal(body)
	}
}
