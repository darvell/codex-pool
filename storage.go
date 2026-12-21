package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.etcd.io/bbolt"
)

const (
	originWeeklyBackfillMarker = "\x00backfill-v1"
	usageTimeKeyPrefix         = "\x00usage|"
)

const (
	bucketUsageRequests     = "usage_requests"
	bucketAccountUsage      = "account_usage"
	bucketPlanCapacity      = "plan_capacity"
	bucketCapacitySamples   = "capacity_samples"
	bucketUserUsage         = "user_usage"
	bucketOriginUsage       = "origin_usage"
	bucketOriginMetadata    = "origin_metadata"
	bucketOriginWeeklyUsage = "origin_weekly_usage"
	bucketUserDailyUsage    = "user_daily_usage"
	bucketUserHourlyUsage   = "user_hourly_usage"
	bucketGlobalHourlyUsage = "global_hourly_usage"
)

// UserUsage tracks aggregate token usage per user.
type UserUsage struct {
	UserID               string    `json:"user_id"`
	TotalInputTokens     int64     `json:"total_input_tokens"`
	TotalCachedTokens    int64     `json:"total_cached_tokens"`
	TotalOutputTokens    int64     `json:"total_output_tokens"`
	TotalReasoningTokens int64     `json:"total_reasoning_tokens"`
	TotalBillableTokens  int64     `json:"total_billable_tokens"`
	RequestCount         int64     `json:"request_count"`
	FirstSeen            time.Time `json:"first_seen"`
	LastSeen             time.Time `json:"last_seen"`
}

// OriginUsage tracks aggregate token usage per hashed incoming origin.
type OriginUsage struct {
	OriginID             string    `json:"origin_id"`
	TotalInputTokens     int64     `json:"total_input_tokens"`
	TotalCachedTokens    int64     `json:"total_cached_tokens"`
	TotalOutputTokens    int64     `json:"total_output_tokens"`
	TotalReasoningTokens int64     `json:"total_reasoning_tokens"`
	TotalBillableTokens  int64     `json:"total_billable_tokens"`
	RequestCount         int64     `json:"request_count"`
	FirstSeen            time.Time `json:"first_seen"`
	LastSeen             time.Time `json:"last_seen"`
}

// OriginWeeklyUsage attributes weekly demand from a hashed request origin to
// the provider account that served it. AccountID is hashed before it leaves
// the server so friend-visible analytics cannot reveal pool filenames.
type OriginWeeklyUsage struct {
	WeekStart       string `json:"week_start"`
	OriginID        string `json:"origin_id"`
	AccountID       string `json:"account_id"`
	AccountType     string `json:"account_type"`
	InputTokens     int64  `json:"input_tokens"`
	CachedTokens    int64  `json:"cached_tokens"`
	OutputTokens    int64  `json:"output_tokens"`
	ReasoningTokens int64  `json:"reasoning_tokens"`
	BillableTokens  int64  `json:"billable_tokens"`
	RequestCount    int64  `json:"request_count"`
}

// OriginMetadata tracks admin-only attribution details for a hashed origin.
type OriginMetadata struct {
	OriginID      string    `json:"origin_id"`
	RawIP         string    `json:"raw_ip"`
	LastUserID    string    `json:"last_user_id,omitempty"`
	LastUserAgent string    `json:"last_user_agent,omitempty"`
	LastPath      string    `json:"last_path,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}

// UserDailyUsage tracks per-day token usage for a user.
type UserDailyUsage struct {
	Date            string `json:"date"` // YYYY-MM-DD
	BillableTokens  int64  `json:"billable_tokens"`
	InputTokens     int64  `json:"input_tokens"`
	OutputTokens    int64  `json:"output_tokens"`
	CachedTokens    int64  `json:"cached_tokens"`
	ReasoningTokens int64  `json:"reasoning_tokens"`
	RequestCount    int64  `json:"request_count"`
	// Per-provider breakdown
	ClaudeTokens  int64 `json:"claude_tokens,omitempty"`
	CodexTokens   int64 `json:"codex_tokens,omitempty"`
	GeminiTokens  int64 `json:"gemini_tokens,omitempty"`
	KimiTokens    int64 `json:"kimi_tokens,omitempty"`
	MinimaxTokens int64 `json:"minimax_tokens,omitempty"`
	SubQTokens    int64 `json:"subq_tokens,omitempty"`
}

// UserHourlyUsage tracks per-hour per-provider token usage.
type UserHourlyUsage struct {
	Hour                string `json:"hour"`         // "2025-02-05T14" (ISO hour)
	AccountType         string `json:"account_type"` // "claude", "codex", "gemini"
	InputTokens         int64  `json:"input_tokens"`
	CachedTokens        int64  `json:"cached_tokens"`
	CacheCreationTokens int64  `json:"cache_creation_tokens,omitempty"`
	OutputTokens        int64  `json:"output_tokens"`
	ReasoningTokens     int64  `json:"reasoning_tokens"`
	BillableTokens      int64  `json:"billable_tokens"`
	RequestCount        int64  `json:"request_count"`
}

type usageStore struct {
	db        *bbolt.DB
	retention time.Duration
	nextPrune time.Time

	// In-memory cache of last known rate limits per account for delta calculation
	lastRateLimits     map[string]rateLimitSnapshot
	lastRateLimitsMu   sync.RWMutex
	originBackfillMu   sync.Mutex
	originMetadataCh   chan OriginMetadata
	originMetadataDone chan struct{}

	analyticsReliabilityMu sync.Mutex
	analyticsReservePath   string
	analyticsGapPath       string
	analyticsGap           *AccountingGap
}

type rateLimitSnapshot struct {
	PrimaryPct   float64
	SecondaryPct float64
	Timestamp    time.Time
}

type storedRequestUsage struct {
	RequestedTier          string      `json:"tr,omitempty"`
	ReportedTier           string      `json:"ts,omitempty"`
	Version                int         `json:"v"`
	Timestamp              int64       `json:"t"`
	AccountID              string      `json:"a,omitempty"`
	PlanType               string      `json:"p,omitempty"`
	UserID                 string      `json:"u,omitempty"`
	OriginID               string      `json:"o,omitempty"`
	PromptCacheKey         string      `json:"k,omitempty"`
	RequestID              string      `json:"r,omitempty"`
	ProxyRequestID         string      `json:"x,omitempty"`
	ClientCredentialID     string      `json:"c,omitempty"`
	UsageSequence          int         `json:"s,omitempty"`
	AttemptNumber          int         `json:"n,omitempty"`
	UsageCompleteness      string      `json:"q,omitempty"`
	InputTokens            int64       `json:"i,omitempty"`
	CachedInputTokens      int64       `json:"h,omitempty"`
	CacheCreationTokens    int64       `json:"w,omitempty"`
	InputTokenMode         string      `json:"d,omitempty"`
	OutputTokens           int64       `json:"e,omitempty"`
	ReasoningTokens        int64       `json:"g,omitempty"`
	BillableTokens         int64       `json:"b,omitempty"`
	PrimaryUsedPct         float64     `json:"f,omitempty"`
	SecondaryUsedPct       float64     `json:"j,omitempty"`
	PrimaryResetAt         int64       `json:"m,omitempty"`
	SecondaryResetAt       int64       `json:"z,omitempty"`
	PrimaryWindowMinutes   int         `json:"l,omitempty"`
	SecondaryWindowMinutes int         `json:"y,omitempty"`
	Model                  string      `json:"mo,omitempty"`
	AccountType            AccountType `json:"at,omitempty"`
}

func storedTime(value time.Time) int64 {
	if value.IsZero() {
		return 0
	}
	return value.UnixNano()
}

func loadStoredTime(value int64) time.Time {
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(0, value).UTC()
}

func encodeRequestUsage(usage RequestUsage) ([]byte, error) {
	return json.Marshal(storedRequestUsage{
		Version: 1, Timestamp: storedTime(usage.Timestamp), AccountID: usage.AccountID, PlanType: usage.PlanType,
		UserID: usage.UserID, OriginID: usage.OriginID, RequestedTier: usage.RequestedTier, ReportedTier: usage.ReportedTier, PromptCacheKey: usage.PromptCacheKey,
		RequestID: usage.RequestID, ProxyRequestID: usage.ProxyRequestID, ClientCredentialID: usage.ClientCredentialID,
		UsageSequence: usage.UsageSequence, AttemptNumber: usage.AttemptNumber, UsageCompleteness: usage.UsageCompleteness,
		InputTokens: usage.InputTokens, CachedInputTokens: usage.CachedInputTokens, CacheCreationTokens: usage.CacheCreationTokens,
		InputTokenMode: usage.InputTokenMode, OutputTokens: usage.OutputTokens, ReasoningTokens: usage.ReasoningTokens,
		BillableTokens: usage.BillableTokens, PrimaryUsedPct: usage.PrimaryUsedPct, SecondaryUsedPct: usage.SecondaryUsedPct,
		PrimaryResetAt: storedTime(usage.PrimaryResetAt), SecondaryResetAt: storedTime(usage.SecondaryResetAt),
		PrimaryWindowMinutes: usage.PrimaryWindowMinutes, SecondaryWindowMinutes: usage.SecondaryWindowMinutes,
		Model: usage.Model, AccountType: usage.AccountType,
	})
}

func decodeRequestUsage(data []byte, usage *RequestUsage) error {
	var version struct {
		Version int `json:"v"`
	}
	if err := json.Unmarshal(data, &version); err != nil {
		return err
	}
	if version.Version == 0 {
		return json.Unmarshal(data, usage)
	}
	if version.Version != 1 {
		return fmt.Errorf("unsupported request usage storage version %d", version.Version)
	}
	var stored storedRequestUsage
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	*usage = RequestUsage{
		Timestamp: loadStoredTime(stored.Timestamp), AccountID: stored.AccountID, PlanType: stored.PlanType,
		UserID: stored.UserID, OriginID: stored.OriginID, RequestedTier: stored.RequestedTier, ReportedTier: stored.ReportedTier, PromptCacheKey: stored.PromptCacheKey,
		RequestID: stored.RequestID, ProxyRequestID: stored.ProxyRequestID, ClientCredentialID: stored.ClientCredentialID,
		UsageSequence: stored.UsageSequence, AttemptNumber: stored.AttemptNumber, UsageCompleteness: stored.UsageCompleteness,
		InputTokens: stored.InputTokens, CachedInputTokens: stored.CachedInputTokens, CacheCreationTokens: stored.CacheCreationTokens,
		InputTokenMode: stored.InputTokenMode, OutputTokens: stored.OutputTokens, ReasoningTokens: stored.ReasoningTokens,
		BillableTokens: stored.BillableTokens, PrimaryUsedPct: stored.PrimaryUsedPct, SecondaryUsedPct: stored.SecondaryUsedPct,
		PrimaryResetAt: loadStoredTime(stored.PrimaryResetAt), SecondaryResetAt: loadStoredTime(stored.SecondaryResetAt),
		PrimaryWindowMinutes: stored.PrimaryWindowMinutes, SecondaryWindowMinutes: stored.SecondaryWindowMinutes,
		Model: stored.Model, AccountType: stored.AccountType,
	}
	return nil
}

// CapacitySample records a single observation of tokens vs rate limit change.
type CapacitySample struct {
	Timestamp       time.Time `json:"ts"`
	AccountID       string    `json:"account"`
	PlanType        string    `json:"plan"`
	BillableTokens  int64     `json:"tokens"`
	InputTokens     int64     `json:"input"`
	OutputTokens    int64     `json:"output"`
	CachedTokens    int64     `json:"cached"`
	ReasoningTokens int64     `json:"reasoning"`
	PrimaryDelta    float64   `json:"primary_delta"`   // Change in primary %
	SecondaryDelta  float64   `json:"secondary_delta"` // Change in secondary %
}

func newUsageStore(path string, retentionDays int) (*usageStore, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	startedAt := time.Now().UTC()
	needsOriginBackfill := false
	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, bucket := range []string{bucketUsageRequests, bucketAccountUsage, bucketPlanCapacity, bucketCapacitySamples, bucketUserUsage, bucketOriginUsage, bucketOriginMetadata, bucketOriginWeeklyUsage, bucketUserDailyUsage, bucketUserHourlyUsage, bucketGlobalHourlyUsage, bucketAnalyticsOutbox, bucketAnalyticsState} {
			if _, e := tx.CreateBucketIfNotExists([]byte(bucket)); e != nil {
				return e
			}
		}

		state := tx.Bucket([]byte(bucketAnalyticsState))
		if state.Get([]byte(analyticsHourlyStartKey)) == nil {
			if err := state.Put([]byte(analyticsHourlyStartKey), []byte(startedAt.Format(time.RFC3339Nano))); err != nil {
				return err
			}
		}

		weekly := tx.Bucket([]byte(bucketOriginWeeklyUsage))
		if weekly.Get([]byte(originWeeklyBackfillMarker)) == nil {
			if tx.Bucket([]byte(bucketUsageRequests)).Stats().KeyN == 0 {
				return weekly.Put([]byte(originWeeklyBackfillMarker), []byte(startedAt.Format(time.RFC3339Nano)))
			}
			if err := tx.DeleteBucket([]byte(bucketOriginWeeklyUsage)); err != nil {
				return err
			}
			if _, err := tx.CreateBucket([]byte(bucketOriginWeeklyUsage)); err != nil {
				return err
			}
			needsOriginBackfill = true
		}
		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}
	store := &usageStore{
		db:                 db,
		retention:          time.Duration(retentionDays) * 24 * time.Hour,
		nextPrune:          time.Now().Add(1 * time.Hour),
		lastRateLimits:     make(map[string]rateLimitSnapshot),
		originMetadataCh:   make(chan OriginMetadata, 4096),
		originMetadataDone: make(chan struct{}),
		analyticsGapPath:   path + ".analytics-gap.json",
	}
	store.loadActiveAccountingGapSidecar()
	go store.runOriginMetadataWriter()
	if needsOriginBackfill {
		go store.backfillOriginWeeklyUsage(startedAt)
	}
	return store, nil
}

func (s *usageStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if s.originMetadataCh != nil {
		close(s.originMetadataCh)
		<-s.originMetadataDone
		s.originMetadataCh = nil
	}
	return s.db.Close()
}

func (s *usageStore) record(u RequestUsage) error {
	return s.recordWithCost(u, 0)
}

func (s *usageStore) recordWithCost(u RequestUsage, costUSD float64) error {
	u = resolveUsageIdentity(u)
	if s == nil || s.db == nil {
		return nil
	}

	// Calculate rate limit deltas
	var primaryDelta, secondaryDelta float64
	if u.PrimaryUsedPct > 0 || u.SecondaryUsedPct > 0 {
		s.lastRateLimitsMu.Lock()
		if last, ok := s.lastRateLimits[u.AccountID]; ok {
			// Only count positive deltas (usage increase) and ignore resets
			if u.PrimaryUsedPct >= last.PrimaryPct {
				primaryDelta = u.PrimaryUsedPct - last.PrimaryPct
			}
			if u.SecondaryUsedPct >= last.SecondaryPct {
				secondaryDelta = u.SecondaryUsedPct - last.SecondaryPct
			}
		}
		s.lastRateLimits[u.AccountID] = rateLimitSnapshot{
			PrimaryPct:   u.PrimaryUsedPct,
			SecondaryPct: u.SecondaryUsedPct,
			Timestamp:    u.Timestamp,
		}
		s.lastRateLimitsMu.Unlock()
	}

	key := fmt.Sprintf("%s%020d|%s", usageTimeKeyPrefix, u.Timestamp.UnixNano(), safeID(u.AccountID))
	if u.RequestID != "" {
		key += "|" + u.RequestID
	}
	val, err := encodeRequestUsage(u)
	if err != nil {
		return err
	}

	err = s.db.Update(func(tx *bbolt.Tx) error {
		// Store raw request and its canonical analytics handoff atomically.
		requests := tx.Bucket([]byte(bucketUsageRequests))
		requests.FillPercent = 0.9
		if err := requests.Put([]byte(key), val); err != nil {
			return err
		}
		if u.UserID != "" {
			if err := putAnalyticsOutbox(tx, analyticsFactFromUsage(u, costUSD)); err != nil {
				return fmt.Errorf("store analytics outbox: %w", err)
			}
		}

		// Update account aggregates
		b := tx.Bucket([]byte(bucketAccountUsage))
		var agg AccountUsage
		if raw := b.Get([]byte(u.AccountID)); raw != nil {
			if err := json.Unmarshal(raw, &agg); err != nil {
				return fmt.Errorf("decode account usage %q: %w", u.AccountID, err)
			}
		}
		agg.addInput(u)
		agg.TotalOutputTokens += u.OutputTokens
		agg.TotalReasoningTokens += u.ReasoningTokens
		agg.TotalBillableTokens += u.BillableTokens
		agg.RequestCount++
		agg.LastPrimaryPct = u.PrimaryUsedPct
		agg.LastSecondaryPct = u.SecondaryUsedPct
		agg.LastUpdated = u.Timestamp
		enc, err := json.Marshal(&agg)
		if err != nil {
			return fmt.Errorf("encode account usage %q: %w", u.AccountID, err)
		}
		if err := b.Put([]byte(u.AccountID), enc); err != nil {
			return fmt.Errorf("store account usage %q: %w", u.AccountID, err)
		}

		// Update user usage aggregates (if UserID is set)
		if u.UserID != "" {
			userBucket := tx.Bucket([]byte(bucketUserUsage))
			var userAgg UserUsage
			if raw := userBucket.Get([]byte(u.UserID)); raw != nil {
				if err := json.Unmarshal(raw, &userAgg); err != nil {
					return fmt.Errorf("decode user usage %q: %w", u.UserID, err)
				}
			}
			if userAgg.FirstSeen.IsZero() {
				userAgg.FirstSeen = u.Timestamp
			}
			userAgg.UserID = u.UserID
			userAgg.TotalInputTokens += u.InputTokens
			userAgg.TotalCachedTokens += u.CachedInputTokens
			userAgg.TotalOutputTokens += u.OutputTokens
			userAgg.TotalReasoningTokens += u.ReasoningTokens
			userAgg.TotalBillableTokens += u.BillableTokens
			userAgg.RequestCount++
			userAgg.LastSeen = u.Timestamp
			enc, err := json.Marshal(&userAgg)
			if err != nil {
				return fmt.Errorf("encode user usage %q: %w", u.UserID, err)
			}
			if err := userBucket.Put([]byte(u.UserID), enc); err != nil {
				return fmt.Errorf("store user usage %q: %w", u.UserID, err)
			}

			// Update daily usage
			dateKey := u.Timestamp.UTC().Format("2006-01-02")
			dailyBucket := tx.Bucket([]byte(bucketUserDailyUsage))
			dailyKey := fmt.Sprintf("%s|%s", u.UserID, dateKey)
			var daily UserDailyUsage
			if raw := dailyBucket.Get([]byte(dailyKey)); raw != nil {
				if err := json.Unmarshal(raw, &daily); err != nil {
					return fmt.Errorf("decode daily usage %q: %w", dailyKey, err)
				}
			}
			daily.Date = dateKey
			daily.BillableTokens += u.BillableTokens
			daily.InputTokens += u.InputTokens
			daily.OutputTokens += u.OutputTokens
			daily.CachedTokens += u.CachedInputTokens
			daily.ReasoningTokens += u.ReasoningTokens
			daily.RequestCount++
			// Per-provider breakdown
			switch u.AccountType {
			case AccountTypeClaude:
				daily.ClaudeTokens += u.BillableTokens
			case AccountTypeCodex:
				daily.CodexTokens += u.BillableTokens
			case AccountTypeGemini, AccountTypeAntigravity:
				daily.GeminiTokens += u.BillableTokens
			case AccountTypeKimi:
				daily.KimiTokens += u.BillableTokens
			case AccountTypeMinimax:
				daily.MinimaxTokens += u.BillableTokens
			case AccountTypeSubQ:
				daily.SubQTokens += u.BillableTokens
			}
			enc, err = json.Marshal(&daily)
			if err != nil {
				return fmt.Errorf("encode daily usage %q: %w", dailyKey, err)
			}
			if err := dailyBucket.Put([]byte(dailyKey), enc); err != nil {
				return fmt.Errorf("store daily usage %q: %w", dailyKey, err)
			}

			// Update hourly usage (per-user)
			hourKey := u.Timestamp.UTC().Format("2006-01-02T15")
			acctType := string(u.AccountType)
			if acctType == "" {
				acctType = "unknown"
			}
			hourlyBucket := tx.Bucket([]byte(bucketUserHourlyUsage))
			hourlyBucketKey := fmt.Sprintf("%s|%s|%s", u.UserID, hourKey, acctType)
			var hourly UserHourlyUsage
			if raw := hourlyBucket.Get([]byte(hourlyBucketKey)); raw != nil {
				if err := json.Unmarshal(raw, &hourly); err != nil {
					return fmt.Errorf("decode hourly usage %q: %w", hourlyBucketKey, err)
				}
			}
			hourly.Hour = hourKey
			hourly.AccountType = acctType
			hourly.InputTokens += u.InputTokens
			hourly.CachedTokens += u.CachedInputTokens
			hourly.CacheCreationTokens += u.CacheCreationTokens
			hourly.OutputTokens += u.OutputTokens
			hourly.ReasoningTokens += u.ReasoningTokens
			hourly.BillableTokens += u.BillableTokens
			hourly.RequestCount++
			enc, err = json.Marshal(&hourly)
			if err != nil {
				return fmt.Errorf("encode hourly usage %q: %w", hourlyBucketKey, err)
			}
			if err := hourlyBucket.Put([]byte(hourlyBucketKey), enc); err != nil {
				return fmt.Errorf("store hourly usage %q: %w", hourlyBucketKey, err)
			}

			// Update global hourly usage (all users combined)
			globalHourlyBucket := tx.Bucket([]byte(bucketGlobalHourlyUsage))
			globalHourlyKey := fmt.Sprintf("%s|%s", hourKey, acctType)
			var globalHourly UserHourlyUsage
			if raw := globalHourlyBucket.Get([]byte(globalHourlyKey)); raw != nil {
				if err := json.Unmarshal(raw, &globalHourly); err != nil {
					return fmt.Errorf("decode global hourly usage %q: %w", globalHourlyKey, err)
				}
			}
			globalHourly.Hour = hourKey
			globalHourly.AccountType = acctType
			globalHourly.InputTokens += u.InputTokens
			globalHourly.CachedTokens += u.CachedInputTokens
			globalHourly.CacheCreationTokens += u.CacheCreationTokens
			globalHourly.OutputTokens += u.OutputTokens
			globalHourly.ReasoningTokens += u.ReasoningTokens
			globalHourly.BillableTokens += u.BillableTokens
			globalHourly.RequestCount++
			enc, err = json.Marshal(&globalHourly)
			if err != nil {
				return fmt.Errorf("encode global hourly usage %q: %w", globalHourlyKey, err)
			}
			if err := globalHourlyBucket.Put([]byte(globalHourlyKey), enc); err != nil {
				return fmt.Errorf("store global hourly usage %q: %w", globalHourlyKey, err)
			}
		}

		// Update origin usage aggregates (if OriginID is set)
		if u.OriginID != "" {
			originBucket := tx.Bucket([]byte(bucketOriginUsage))
			var originAgg OriginUsage
			if raw := originBucket.Get([]byte(u.OriginID)); raw != nil {
				if err := json.Unmarshal(raw, &originAgg); err != nil {
					return fmt.Errorf("decode origin usage %q: %w", u.OriginID, err)
				}
			}
			if originAgg.FirstSeen.IsZero() {
				originAgg.FirstSeen = u.Timestamp
			}
			originAgg.OriginID = u.OriginID
			originAgg.TotalInputTokens += u.InputTokens
			originAgg.TotalCachedTokens += u.CachedInputTokens
			originAgg.TotalOutputTokens += u.OutputTokens
			originAgg.TotalReasoningTokens += u.ReasoningTokens
			originAgg.TotalBillableTokens += u.BillableTokens
			originAgg.RequestCount++
			originAgg.LastSeen = u.Timestamp
			enc, err := json.Marshal(&originAgg)
			if err != nil {
				return fmt.Errorf("encode origin usage %q: %w", u.OriginID, err)
			}
			if err := originBucket.Put([]byte(u.OriginID), enc); err != nil {
				return fmt.Errorf("store origin usage %q: %w", u.OriginID, err)
			}
			if err := addOriginWeeklyUsage(tx.Bucket([]byte(bucketOriginWeeklyUsage)), u); err != nil {
				return err
			}
		}

		// Store capacity sample if we have meaningful deltas
		if u.BillableTokens > 0 && (primaryDelta > 0.001 || secondaryDelta > 0.001) {
			sample := CapacitySample{
				Timestamp:       u.Timestamp,
				AccountID:       u.AccountID,
				PlanType:        u.PlanType,
				BillableTokens:  u.BillableTokens,
				InputTokens:     u.InputTokens,
				OutputTokens:    u.OutputTokens,
				CachedTokens:    u.CachedInputTokens,
				ReasoningTokens: u.ReasoningTokens,
				PrimaryDelta:    primaryDelta,
				SecondaryDelta:  secondaryDelta,
			}
			sampleKey := fmt.Sprintf("%s|%020d", safeID(u.PlanType), u.Timestamp.UnixNano())
			sampleVal, err := json.Marshal(sample)
			if err != nil {
				return fmt.Errorf("encode capacity sample %q: %w", sampleKey, err)
			}
			if err := tx.Bucket([]byte(bucketCapacitySamples)).Put([]byte(sampleKey), sampleVal); err != nil {
				return fmt.Errorf("store capacity sample %q: %w", sampleKey, err)
			}

			// Update plan capacity aggregates with full sample for weighted analysis
			s.updatePlanCapacity(tx, sample)
		}

		return nil
	})
	if err != nil {
		return err
	}
	if time.Now().After(s.nextPrune) {
		s.prune()
	}
	return nil
}

// getAllOriginUsage returns usage for all hashed origins, sorted by total billable tokens descending.
func (s *usageStore) getAllOriginUsage() ([]OriginUsage, error) {
	var origins []OriginUsage
	if s == nil || s.db == nil {
		return origins, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketOriginUsage))
		return b.ForEach(func(k, v []byte) error {
			var origin OriginUsage
			if err := json.Unmarshal(v, &origin); err == nil {
				if origin.OriginID == "" {
					origin.OriginID = string(k)
				}
				origins = append(origins, origin)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(origins, func(i, j int) bool {
		if origins[i].TotalBillableTokens == origins[j].TotalBillableTokens {
			return origins[i].LastSeen.After(origins[j].LastSeen)
		}
		return origins[i].TotalBillableTokens > origins[j].TotalBillableTokens
	})
	return origins, nil
}

func originWeeklyKey(usage RequestUsage) string {
	accountType := string(usage.AccountType)
	if accountType == "" {
		accountType = "unknown"
	}
	return fmt.Sprintf("%s|%s|%s|%s", startOfUTCWeek(usage.Timestamp).Format("2006-01-02"), usage.OriginID, hashAccountID(usage.AccountID), accountType)
}

func addOriginWeeklyUsage(bucket *bbolt.Bucket, usage RequestUsage) error {
	if bucket == nil || usage.OriginID == "" {
		return nil
	}
	key := originWeeklyKey(usage)
	aggregate := OriginWeeklyUsage{
		WeekStart:   startOfUTCWeek(usage.Timestamp).Format("2006-01-02"),
		OriginID:    usage.OriginID,
		AccountID:   hashAccountID(usage.AccountID),
		AccountType: string(usage.AccountType),
	}
	if aggregate.AccountType == "" {
		aggregate.AccountType = "unknown"
	}
	if raw := bucket.Get([]byte(key)); raw != nil {
		if err := json.Unmarshal(raw, &aggregate); err != nil {
			return fmt.Errorf("decode weekly origin usage %q: %w", key, err)
		}
	}
	aggregate.InputTokens += usage.InputTokens
	aggregate.CachedTokens += usage.CachedInputTokens
	aggregate.OutputTokens += usage.OutputTokens
	aggregate.ReasoningTokens += usage.ReasoningTokens
	aggregate.BillableTokens += usage.BillableTokens
	aggregate.RequestCount++
	encoded, err := json.Marshal(&aggregate)
	if err != nil {
		return fmt.Errorf("encode weekly origin usage %q: %w", key, err)
	}
	if err := bucket.Put([]byte(key), encoded); err != nil {
		return fmt.Errorf("store weekly origin usage %q: %w", key, err)
	}
	return nil
}

func mergeOriginWeeklyUsage(bucket *bbolt.Bucket, key string, aggregate OriginWeeklyUsage) error {
	if raw := bucket.Get([]byte(key)); raw != nil {
		var current OriginWeeklyUsage
		if err := json.Unmarshal(raw, &current); err != nil {
			return err
		}
		aggregate.InputTokens += current.InputTokens
		aggregate.CachedTokens += current.CachedTokens
		aggregate.OutputTokens += current.OutputTokens
		aggregate.ReasoningTokens += current.ReasoningTokens
		aggregate.BillableTokens += current.BillableTokens
		aggregate.RequestCount += current.RequestCount
	}
	encoded, err := json.Marshal(&aggregate)
	if err != nil {
		return err
	}
	return bucket.Put([]byte(key), encoded)
}

func (s *usageStore) backfillOriginWeeklyUsage(startedAt time.Time) {
	s.originBackfillMu.Lock()
	defer s.originBackfillMu.Unlock()

	complete := false
	if err := s.db.View(func(tx *bbolt.Tx) error {
		complete = tx.Bucket([]byte(bucketOriginWeeklyUsage)).Get([]byte(originWeeklyBackfillMarker)) != nil
		return nil
	}); err != nil || complete {
		return
	}

	started := time.Now()
	historyCutoff := startedAt.Add(-s.retention)
	aggregates := make(map[string]OriginWeeklyUsage)
	var requestCount int64
	if err := s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketUsageRequests))
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(_, value []byte) error {
			var usage RequestUsage
			if err := decodeRequestUsage(value, &usage); err != nil || usage.OriginID == "" || usage.Timestamp.Before(historyCutoff) || !usage.Timestamp.Before(startedAt) {
				return nil
			}
			key := originWeeklyKey(usage)
			aggregate := aggregates[key]
			if aggregate.OriginID == "" {
				aggregate = OriginWeeklyUsage{
					WeekStart:   startOfUTCWeek(usage.Timestamp).Format("2006-01-02"),
					OriginID:    usage.OriginID,
					AccountID:   hashAccountID(usage.AccountID),
					AccountType: string(usage.AccountType),
				}
				if aggregate.AccountType == "" {
					aggregate.AccountType = "unknown"
				}
			}
			aggregate.InputTokens += usage.InputTokens
			aggregate.CachedTokens += usage.CachedInputTokens
			aggregate.OutputTokens += usage.OutputTokens
			aggregate.ReasoningTokens += usage.ReasoningTokens
			aggregate.BillableTokens += usage.BillableTokens
			aggregate.RequestCount++
			aggregates[key] = aggregate
			requestCount++
			return nil
		})
	}); err != nil {
		log.Printf("origin weekly index: scan failed: %v", err)
		return
	}

	if err := s.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketOriginWeeklyUsage))
		if bucket.Get([]byte(originWeeklyBackfillMarker)) != nil {
			return nil
		}
		for key, aggregate := range aggregates {
			if err := mergeOriginWeeklyUsage(bucket, key, aggregate); err != nil {
				return err
			}
		}
		return bucket.Put([]byte(originWeeklyBackfillMarker), []byte(startedAt.Format(time.RFC3339Nano)))
	}); err != nil {
		log.Printf("origin weekly index: write failed: %v", err)
		return
	}
	log.Printf("origin weekly index: backfilled %d requests into %d rows in %s", requestCount, len(aggregates), time.Since(started).Round(time.Millisecond))
}

// getOriginWeeklyUsage reads the materialized origin-to-account drain matrix.
// Request recording owns this aggregation so dashboard reads stay bounded by
// the number of chart rows instead of the number of historical requests.
func (s *usageStore) getOriginWeeklyUsage(weeks int) ([]OriginWeeklyUsage, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if weeks <= 0 {
		weeks = 6
	}

	cutoff := startOfUTCWeek(time.Now().UTC()).AddDate(0, 0, -(weeks-1)*7).Format("2006-01-02")
	result := make([]OriginWeeklyUsage, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketOriginWeeklyUsage))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		for key, value := cursor.Seek([]byte(cutoff)); key != nil; key, value = cursor.Next() {
			if string(key) == originWeeklyBackfillMarker {
				continue
			}
			var aggregate OriginWeeklyUsage
			if err := json.Unmarshal(value, &aggregate); err == nil {
				result = append(result, aggregate)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].WeekStart != result[j].WeekStart {
			return result[i].WeekStart < result[j].WeekStart
		}
		if result[i].BillableTokens != result[j].BillableTokens {
			return result[i].BillableTokens > result[j].BillableTokens
		}
		if result[i].OriginID != result[j].OriginID {
			return result[i].OriginID < result[j].OriginID
		}
		return result[i].AccountID < result[j].AccountID
	})
	return result, nil
}

func startOfUTCWeek(value time.Time) time.Time {
	value = value.UTC()
	daysSinceMonday := (int(value.Weekday()) + 6) % 7
	return time.Date(value.Year(), value.Month(), value.Day()-daysSinceMonday, 0, 0, 0, 0, time.UTC)
}

func (s *usageStore) enqueueOriginMetadata(originID, rawIP, userID, userAgent, path string, seenAt time.Time) {
	if s == nil || s.originMetadataCh == nil || originID == "" || rawIP == "" {
		return
	}
	meta := OriginMetadata{OriginID: originID, RawIP: rawIP, LastUserID: userID, LastUserAgent: userAgent, LastPath: path, LastSeen: seenAt}
	select {
	case s.originMetadataCh <- meta:
	default:
	}
}

func (s *usageStore) runOriginMetadataWriter() {
	defer close(s.originMetadataDone)
	pending := make(map[string]OriginMetadata)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	flush := func() {
		if len(pending) == 0 {
			return
		}
		batch := pending
		pending = make(map[string]OriginMetadata)
		if err := s.db.Update(func(tx *bbolt.Tx) error {
			b := tx.Bucket([]byte(bucketOriginMetadata))
			for id, next := range batch {
				var meta OriginMetadata
				if raw := b.Get([]byte(id)); raw != nil {
					_ = json.Unmarshal(raw, &meta)
				}
				if meta.FirstSeen.IsZero() {
					meta.FirstSeen = next.LastSeen
				}
				meta.OriginID = id
				meta.RawIP = next.RawIP
				meta.LastUserID = next.LastUserID
				meta.LastUserAgent = next.LastUserAgent
				meta.LastPath = next.LastPath
				meta.LastSeen = next.LastSeen
				enc, err := json.Marshal(&meta)
				if err != nil {
					return err
				}
				if err = b.Put([]byte(id), enc); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			log.Printf("origin metadata batch write failed: %v", err)
		}
	}
	for {
		select {
		case meta, ok := <-s.originMetadataCh:
			if !ok {
				flush()
				return
			}
			if meta.LastSeen.IsZero() {
				meta.LastSeen = time.Now()
			}
			pending[meta.OriginID] = meta
			if len(pending) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *usageStore) recordOriginMetadata(originID, rawIP, userID, userAgent, path string, seenAt time.Time) error {
	if s == nil || s.db == nil || originID == "" || rawIP == "" {
		return nil
	}
	if seenAt.IsZero() {
		seenAt = time.Now()
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketOriginMetadata))
		var meta OriginMetadata
		if raw := b.Get([]byte(originID)); raw != nil {
			_ = json.Unmarshal(raw, &meta)
		}
		if meta.FirstSeen.IsZero() {
			meta.FirstSeen = seenAt
		}
		meta.OriginID = originID
		meta.RawIP = rawIP
		meta.LastUserID = userID
		meta.LastUserAgent = userAgent
		meta.LastPath = path
		meta.LastSeen = seenAt
		enc, err := json.Marshal(&meta)
		if err != nil {
			return err
		}
		return b.Put([]byte(originID), enc)
	})
}

func (s *usageStore) getAllOriginMetadata() ([]OriginMetadata, error) {
	var metas []OriginMetadata
	if s == nil || s.db == nil {
		return metas, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketOriginMetadata))
		return b.ForEach(func(k, v []byte) error {
			var meta OriginMetadata
			if err := json.Unmarshal(v, &meta); err == nil {
				if meta.OriginID == "" {
					meta.OriginID = string(k)
				}
				metas = append(metas, meta)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(metas, func(i, j int) bool {
		return metas[i].LastSeen.After(metas[j].LastSeen)
	})
	return metas, nil
}

func (s *usageStore) updatePlanCapacity(tx *bbolt.Tx, sample CapacitySample) {
	planType := sample.PlanType
	if planType == "" {
		planType = "unknown"
	}
	b := tx.Bucket([]byte(bucketPlanCapacity))
	var cap TokenCapacity
	if raw := b.Get([]byte(planType)); raw != nil {
		_ = json.Unmarshal(raw, &cap)
	}
	cap.PlanType = planType
	cap.SampleCount++
	cap.TotalTokens += sample.BillableTokens
	cap.TotalPrimaryPctDelta += sample.PrimaryDelta
	cap.TotalSecondaryPctDelta += sample.SecondaryDelta

	// Track individual token types for weighted estimation
	cap.TotalInputTokens += sample.InputTokens
	cap.TotalCachedTokens += sample.CachedTokens
	cap.TotalOutputTokens += sample.OutputTokens
	cap.TotalReasoningTokens += sample.ReasoningTokens

	// Calculate raw tokens per percent (avoid division by zero)
	if cap.TotalPrimaryPctDelta > 0.01 {
		cap.TokensPerPrimaryPct = float64(cap.TotalTokens) / cap.TotalPrimaryPctDelta
	}
	if cap.TotalSecondaryPctDelta > 0.01 {
		cap.TokensPerSecondaryPct = float64(cap.TotalTokens) / cap.TotalSecondaryPctDelta
	}

	// Estimate output multiplier from data if we have enough samples
	// Known: cached costs 0.1x of input, output costs more than input
	// We use the relationship: delta% ≈ (input + cached*0.1 + output*M + reasoning*M) / capacity
	// Start with default multiplier of 4.0 (typical LLM output:input cost ratio)
	outputMult := 4.0
	reasoningMult := 4.0

	// If we have enough samples, try to refine the estimate
	// Using the heuristic that if raw estimate is way off from weighted, adjust multiplier
	if cap.SampleCount >= 10 && cap.TotalInputTokens > 0 && cap.TotalOutputTokens > 0 {
		// Rough estimation: if output tokens are generating more delta than expected,
		// the multiplier should be higher
		inputEquivalent := float64(cap.TotalInputTokens) + float64(cap.TotalCachedTokens)*0.1
		outputEquivalent := float64(cap.TotalOutputTokens) + float64(cap.TotalReasoningTokens)

		if inputEquivalent > 0 && outputEquivalent > 0 {
			// Total effective with current multiplier
			totalDelta := cap.TotalPrimaryPctDelta + cap.TotalSecondaryPctDelta
			if totalDelta > 0.1 {
				// Estimate: what multiplier would make the math work?
				// totalDelta ≈ (inputEquiv + outputEquiv * M) / capacity
				// We don't know capacity, but we can compare ratios
				ratio := outputEquivalent / inputEquivalent
				if ratio > 0.1 && ratio < 10 {
					// Output is significant portion - use data to refine
					// Keep multiplier bounded between 2x and 8x
					estimatedMult := 4.0 * (1.0 + (ratio-1.0)*0.2)
					if estimatedMult < 2.0 {
						estimatedMult = 2.0
					}
					if estimatedMult > 8.0 {
						estimatedMult = 8.0
					}
					outputMult = estimatedMult
					reasoningMult = estimatedMult
				}
			}
		}
	}
	cap.OutputMultiplier = outputMult
	cap.ReasoningMultiplier = reasoningMult

	// Calculate weighted effective tokens per percent
	// Formula: effective = input + (cached * 0.1) + (output * outputMult) + (reasoning * reasoningMult)
	totalEffective := float64(cap.TotalInputTokens) +
		float64(cap.TotalCachedTokens)*0.1 +
		float64(cap.TotalOutputTokens)*outputMult +
		float64(cap.TotalReasoningTokens)*reasoningMult

	// Only update if totalEffective is positive (prevents corrupted data from past negative billable tokens)
	if cap.TotalPrimaryPctDelta > 0.01 && totalEffective > 0 {
		cap.EffectivePerPrimaryPct = totalEffective / cap.TotalPrimaryPctDelta
	}
	if cap.TotalSecondaryPctDelta > 0.01 && totalEffective > 0 {
		cap.EffectivePerSecondaryPct = totalEffective / cap.TotalSecondaryPctDelta
	}

	if enc, err := json.Marshal(&cap); err == nil {
		_ = b.Put([]byte(planType), enc)
	}
}

func (s *usageStore) prune() {
	cutoff := time.Now().Add(-s.retention)
	const maxRequestDeletes = 5000
	deleted := 0
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		// Time-ordered rows can skip the retained range in one seek. Legacy
		// account-first rows still need inspection until they age out.
		requests := tx.Bucket([]byte(bucketUsageRequests)).Cursor()
		for key, _ := requests.First(); key != nil; {
			timestamp, ordered, err := usageTimeFromKey(key)
			if err == nil && ordered && !timestamp.Before(cutoff) {
				key, _ = requests.Seek([]byte{1})
				continue
			}
			if err == nil && timestamp.Before(cutoff) {
				if err := requests.Delete(); err == nil {
					deleted++
				}
				if deleted >= maxRequestDeletes {
					break
				}
			}
			key, _ = requests.Next()
		}

		sampleDeletes := 0
		samples := tx.Bucket([]byte(bucketCapacitySamples)).Cursor()
		for key, _ := samples.First(); key != nil; key, _ = samples.Next() {
			parts := strings.SplitN(string(key), "|", 2)
			if len(parts) < 2 {
				continue
			}
			timestamp, err := timeFromKey(parts[1])
			if err == nil && timestamp.Before(cutoff) {
				if err := samples.Delete(); err == nil {
					sampleDeletes++
				}
				if sampleDeletes >= maxRequestDeletes {
					break
				}
			}
		}

		weeklyCutoff := startOfUTCWeek(cutoff).Format("2006-01-02")
		weekly := tx.Bucket([]byte(bucketOriginWeeklyUsage)).Cursor()
		for key, _ := weekly.First(); key != nil; key, _ = weekly.Next() {
			if string(key) == originWeeklyBackfillMarker {
				continue
			}
			if len(key) >= len(weeklyCutoff) && string(key[:len(weeklyCutoff)]) < weeklyCutoff {
				_ = weekly.Delete()
				continue
			}
			break
		}
		if sampleDeletes > deleted {
			deleted = sampleDeletes
		}
		return nil
	})
	if deleted >= maxRequestDeletes {
		s.nextPrune = time.Now().Add(1 * time.Minute)
	} else {
		s.nextPrune = time.Now().Add(1 * time.Hour)
	}
}

func usageTimeFromKey(key []byte) (time.Time, bool, error) {
	raw := string(key)
	if ordered, found := strings.CutPrefix(raw, usageTimeKeyPrefix); found {
		timestamp, _, ok := strings.Cut(ordered, "|")
		if !ok {
			return time.Time{}, true, errors.New("invalid time-ordered usage key")
		}
		parsed, err := timeFromKey(timestamp)
		return parsed, true, err
	}
	parts := strings.SplitN(raw, "|", 3)
	if len(parts) < 2 {
		return time.Time{}, false, errors.New("invalid legacy usage key")
	}
	parsed, err := timeFromKey(parts[1])
	return parsed, false, err
}

func timeFromKey(tsPart string) (time.Time, error) {
	n, err := strconv.ParseInt(tsPart, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, n), nil
}

func safeID(id string) string {
	if id == "" {
		return "unknown"
	}
	return id
}

// loadAccountUsage fetches aggregates for an account.
func (s *usageStore) loadAccountUsage(accountID string) (AccountUsage, error) {
	var out AccountUsage
	if s == nil || s.db == nil {
		return out, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketAccountUsage))
		if raw := b.Get([]byte(accountID)); raw != nil {
			return json.Unmarshal(raw, &out)
		}
		return nil
	})
	return out, err
}

// loadAllAccountUsage returns usage for all accounts.
func (s *usageStore) loadAllAccountUsage() (map[string]AccountUsage, error) {
	out := make(map[string]AccountUsage)
	if s == nil || s.db == nil {
		return out, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketAccountUsage))
		return b.ForEach(func(k, v []byte) error {
			var agg AccountUsage
			if err := json.Unmarshal(v, &agg); err == nil {
				out[string(k)] = agg
			}
			return nil
		})
	})
	return out, err
}

// loadPlanCapacity returns capacity analysis for a plan type.
func (s *usageStore) loadPlanCapacity(planType string) (TokenCapacity, error) {
	var out TokenCapacity
	if s == nil || s.db == nil {
		return out, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketPlanCapacity))
		if raw := b.Get([]byte(planType)); raw != nil {
			return json.Unmarshal(raw, &out)
		}
		return nil
	})
	return out, err
}

// loadAllPlanCapacity returns capacity analysis for all plan types.
func (s *usageStore) loadAllPlanCapacity() (map[string]TokenCapacity, error) {
	out := make(map[string]TokenCapacity)
	if s == nil || s.db == nil {
		return out, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketPlanCapacity))
		return b.ForEach(func(k, v []byte) error {
			var cap TokenCapacity
			if err := json.Unmarshal(v, &cap); err == nil {
				out[string(k)] = cap
			}
			return nil
		})
	})
	return out, err
}

// CapacityEstimate provides an estimate of remaining capacity for a plan.
type CapacityEstimate struct {
	PlanType                string  `json:"plan_type"`
	SampleCount             int64   `json:"sample_count"`
	ConfidenceLevel         string  `json:"confidence"`                // "low", "medium", "high"
	EstimatedTotalPrimary   int64   `json:"estimated_total_primary"`   // Total effective tokens per 5hr window
	EstimatedTotalSecondary int64   `json:"estimated_total_secondary"` // Total effective tokens per 7d window
	OutputMultiplier        float64 `json:"output_multiplier"`
	ReasoningMultiplier     float64 `json:"reasoning_multiplier"`
	CachedMultiplier        float64 `json:"cached_multiplier"` // Always 0.1
	Notes                   string  `json:"notes,omitempty"`
}

// EstimateCapacity returns capacity estimates for all tracked plan types.
func (s *usageStore) EstimateCapacity() (map[string]CapacityEstimate, error) {
	estimates := make(map[string]CapacityEstimate)
	if s == nil || s.db == nil {
		return estimates, nil
	}

	caps, err := s.loadAllPlanCapacity()
	if err != nil {
		return estimates, err
	}

	for planType, cap := range caps {
		est := CapacityEstimate{
			PlanType:            planType,
			SampleCount:         cap.SampleCount,
			OutputMultiplier:    cap.OutputMultiplier,
			ReasoningMultiplier: cap.ReasoningMultiplier,
			CachedMultiplier:    0.1,
		}

		// Determine confidence based on sample count
		switch {
		case cap.SampleCount < 5:
			est.ConfidenceLevel = "low"
			est.Notes = "Need more samples for accurate estimation"
		case cap.SampleCount < 20:
			est.ConfidenceLevel = "medium"
		default:
			est.ConfidenceLevel = "high"
		}

		// Deltas are stored as fractions of a full window (0.01 = one
		// percentage point), so effective/delta already estimates 100%.
		if cap.EffectivePerPrimaryPct > 0 {
			est.EstimatedTotalPrimary = int64(cap.EffectivePerPrimaryPct)
		} else if cap.TokensPerPrimaryPct > 0 {
			// Fallback to raw tokens if no weighted estimate
			est.EstimatedTotalPrimary = int64(cap.TokensPerPrimaryPct)
			est.Notes = "Using raw token estimate (no weighted data yet)"
		}

		if cap.EffectivePerSecondaryPct > 0 {
			est.EstimatedTotalSecondary = int64(cap.EffectivePerSecondaryPct)
		} else if cap.TokensPerSecondaryPct > 0 {
			est.EstimatedTotalSecondary = int64(cap.TokensPerSecondaryPct)
		}

		// Set default multipliers if not yet estimated
		if est.OutputMultiplier == 0 {
			est.OutputMultiplier = 4.0
		}
		if est.ReasoningMultiplier == 0 {
			est.ReasoningMultiplier = 4.0
		}

		estimates[planType] = est
	}

	return estimates, nil
}

// getRecentSamples returns the most recent capacity samples.
func (s *usageStore) getRecentSamples(limit int) ([]CapacitySample, error) {
	var samples []CapacitySample
	if s == nil || s.db == nil {
		return samples, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketCapacitySamples))
		c := b.Cursor()
		// Iterate in reverse to get most recent first
		for k, v := c.Last(); k != nil && len(samples) < limit; k, v = c.Prev() {
			var sample CapacitySample
			if err := json.Unmarshal(v, &sample); err == nil {
				samples = append(samples, sample)
			}
		}
		return nil
	})
	return samples, err
}

// getRecentRequestUsage returns bounded raw observations for quota inference.
// The caller receives no metadata beyond fields already captured on RequestUsage;
// public response builders must aggregate and hash account identifiers.
func (s *usageStore) getRecentRequestUsage(days int) ([]RequestUsage, error) {
	var rows []RequestUsage
	if s == nil || s.db == nil {
		return rows, nil
	}
	if days <= 0 {
		days = 30
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	err := s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketUsageRequests))
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(_, value []byte) error {
			var row RequestUsage
			if err := decodeRequestUsage(value, &row); err == nil && !row.Timestamp.Before(cutoff) {
				rows = append(rows, row)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].AccountID != rows[j].AccountID {
			return rows[i].AccountID < rows[j].AccountID
		}
		return rows[i].Timestamp.Before(rows[j].Timestamp)
	})
	return rows, nil
}

// getUserUsage returns aggregate usage for a specific user.
func (s *usageStore) getUserUsage(userID string) (*UserUsage, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var out UserUsage
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketUserUsage))
		if raw := b.Get([]byte(userID)); raw != nil {
			return json.Unmarshal(raw, &out)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out.UserID == "" {
		return nil, nil
	}
	return &out, nil
}

// getAllUserUsage returns usage for all users, sorted by total billable tokens descending.
func (s *usageStore) getAllUserUsage() ([]UserUsage, error) {
	var users []UserUsage
	if s == nil || s.db == nil {
		return users, nil
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketUserUsage))
		return b.ForEach(func(k, v []byte) error {
			var u UserUsage
			if err := json.Unmarshal(v, &u); err == nil {
				users = append(users, u)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	// Sort by total billable tokens descending
	for i := 0; i < len(users); i++ {
		for j := i + 1; j < len(users); j++ {
			if users[j].TotalBillableTokens > users[i].TotalBillableTokens {
				users[i], users[j] = users[j], users[i]
			}
		}
	}
	return users, nil
}

// purgeNonPoolUsers deletes all usage data for users not in the allowed set.
// Returns the number of entries deleted.
func (s *usageStore) purgeNonPoolUsers(allowedUserIDs map[string]bool) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	deleted := 0
	err := s.db.Update(func(tx *bbolt.Tx) error {
		// Purge from user_usage bucket (key = userID)
		b := tx.Bucket([]byte(bucketUserUsage))
		var toDelete [][]byte
		_ = b.ForEach(func(k, v []byte) error {
			if !allowedUserIDs[string(k)] {
				toDelete = append(toDelete, append([]byte{}, k...))
			}
			return nil
		})
		for _, k := range toDelete {
			_ = b.Delete(k)
			deleted++
		}

		// Purge from user_daily_usage bucket (key = userID|date)
		daily := tx.Bucket([]byte(bucketUserDailyUsage))
		toDelete = toDelete[:0]
		_ = daily.ForEach(func(k, v []byte) error {
			parts := strings.SplitN(string(k), "|", 2)
			if len(parts) >= 1 && !allowedUserIDs[parts[0]] {
				toDelete = append(toDelete, append([]byte{}, k...))
			}
			return nil
		})
		for _, k := range toDelete {
			_ = daily.Delete(k)
			deleted++
		}

		// Purge from user_hourly_usage bucket (key = userID|hour|type)
		hourly := tx.Bucket([]byte(bucketUserHourlyUsage))
		toDelete = toDelete[:0]
		_ = hourly.ForEach(func(k, v []byte) error {
			parts := strings.SplitN(string(k), "|", 2)
			if len(parts) >= 1 && !allowedUserIDs[parts[0]] {
				toDelete = append(toDelete, append([]byte{}, k...))
			}
			return nil
		})
		for _, k := range toDelete {
			_ = hourly.Delete(k)
			deleted++
		}

		return nil
	})
	return deleted, err
}

// getUserDailyUsage returns daily usage for a user over the last N days.
func (s *usageStore) getUserDailyUsage(userID string, days int) ([]UserDailyUsage, error) {
	var daily []UserDailyUsage
	if s == nil || s.db == nil {
		return daily, nil
	}
	if days <= 0 {
		days = 30
	}

	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	oldest := now.AddDate(0, 0, -(days - 1)).Format("2006-01-02")

	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketUserDailyUsage))
		prefix := []byte(userID + "|")
		start := append(append([]byte(nil), prefix...), oldest...)
		c := b.Cursor()
		for k, v := c.Seek(start); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			date := string(k[len(prefix):])
			if date > today {
				break
			}
			var item UserDailyUsage
			if err := json.Unmarshal(v, &item); err == nil {
				daily = append(daily, item)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(daily, func(i, j int) bool {
		return daily[i].Date > daily[j].Date
	})
	return daily, nil
}

// getUserHourlyUsage returns hourly usage for a user over the last N hours.
func (s *usageStore) getUserHourlyUsage(userID string, hours int) ([]UserHourlyUsage, error) {
	var result []UserHourlyUsage
	if s == nil || s.db == nil {
		return result, nil
	}
	if hours <= 0 {
		hours = 24
	}

	now := time.Now().UTC().Truncate(time.Hour)
	currentHour := now.Format("2006-01-02T15")
	oldestHour := now.Add(-time.Duration(hours-1) * time.Hour).Format("2006-01-02T15")

	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketUserHourlyUsage))
		prefix := []byte(userID + "|")
		start := append(append([]byte(nil), prefix...), oldestHour...)
		c := b.Cursor()
		for k, v := c.Seek(start); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			rest := string(k[len(prefix):])
			hour, _, ok := strings.Cut(rest, "|")
			if !ok {
				continue
			}
			if hour > currentHour {
				break
			}
			var item UserHourlyUsage
			if err := json.Unmarshal(v, &item); err == nil {
				result = append(result, item)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Hour > result[j].Hour
	})
	return result, nil
}

// getGlobalHourlyUsage returns global hourly usage (all users combined) over the last N hours.
func (s *usageStore) getGlobalHourlyUsage(hours int) ([]UserHourlyUsage, error) {
	var result []UserHourlyUsage
	if s == nil || s.db == nil {
		return result, nil
	}
	if hours <= 0 {
		hours = 24
	}

	now := time.Now().UTC().Truncate(time.Hour)
	currentHour := now.Format("2006-01-02T15")
	oldestHour := now.Add(-time.Duration(hours-1) * time.Hour).Format("2006-01-02T15")

	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketGlobalHourlyUsage))
		c := b.Cursor()
		for k, v := c.Seek([]byte(oldestHour + "|")); k != nil; k, v = c.Next() {
			hour, _, ok := strings.Cut(string(k), "|")
			if !ok {
				continue
			}
			if hour > currentHour {
				break
			}
			var item UserHourlyUsage
			if err := json.Unmarshal(v, &item); err == nil {
				result = append(result, item)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Hour > result[j].Hour
	})
	return result, nil
}
