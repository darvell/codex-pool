package main

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"time"
)

// StatusData contains all the data for the status page.
type StatusData struct {
	GeneratedAt     time.Time
	Uptime          time.Duration
	TotalCount      int
	CodexCount      int
	GeminiCount     int
	ClaudeCount     int
	KimiCount       int
	MinimaxCount    int
	SubQCount       int
	ZAICount        int
	GrokCount       int
	PoolUsers       int
	Accounts        []AccountStatus
	TokenAnalytics  *TokenAnalytics
	PoolUtilization []PoolUtilization `json:"pool_utilization,omitempty"`
	CodexRequests   codexRequestStats `json:"codex_requests"`
	OverloadPolicy  []overloadArmView `json:"overload_policy"`

	MistralVibeCount int
}

// TokenAnalytics contains capacity estimation data for the status page.
type TokenAnalytics struct {
	PlanCapacities []PlanCapacityView
	TotalSamples   int64
	ModelInfo      string
}

// PlanCapacityView is a display-friendly view of plan capacity.
type PlanCapacityView struct {
	PlanType                   string
	SampleCount                int64
	Confidence                 string
	TotalInputTokens           int64
	TotalOutputTokens          int64
	TotalCachedTokens          int64
	TotalReasoningTokens       int64
	TotalBillableTokens        int64
	OutputMultiplier           float64
	EffectivePerPrimaryPct     int64
	EffectivePerSecondaryPct   int64
	EstimatedPrimaryCapacity   string // e.g., "~2.5M tokens"
	EstimatedSecondaryCapacity string
}

// AccountStatus shows the status of a single account.
type AccountStatus struct {
	ID                 string
	Type               string
	PlanType           string
	Disabled           bool
	Dead               bool
	CoolingDown        bool
	PrimaryUsed        float64
	SecondaryUsed      float64
	EffectivePrimary   float64 // After applying plan weight
	EffectiveSecondary float64
	PrimaryResetIn     string
	SecondaryResetIn   string
	CooldownIn         string
	FrozenUntil        string
	ExpiresIn          string
	LastUsed           string
	Score              float64
	ScoreTooltip       string
	Inflight           int64
	TotalTokens        int64

	PrimaryNotReported   bool
	SecondaryNotReported bool
}

func (h *proxyHandler) serveStatusPage(w http.ResponseWriter, r *http.Request) {
	h.pool.mu.RLock()
	defer h.pool.mu.RUnlock()

	now := time.Now()
	data := StatusData{
		GeneratedAt: now,
		Uptime:      now.Sub(h.startTime),
		TotalCount:  len(h.pool.accounts),
	}

	if h.poolUsers != nil {
		data.PoolUsers = len(h.poolUsers.List())
	}

	for _, a := range h.pool.accounts {
		a.mu.Lock()

		switch a.Type {
		case AccountTypeCodex:
			data.CodexCount++
		case AccountTypeGemini:
			data.GeminiCount++
		case AccountTypeClaude:
			data.ClaudeCount++
		case AccountTypeKimi:
			data.KimiCount++
		case AccountTypeMinimax:
			data.MinimaxCount++
		case AccountTypeSubQ:
			data.SubQCount++
		case AccountTypeZAI:
			data.ZAICount++
		case AccountTypeGrok:
			data.GrokCount++
		case AccountTypeMistralVibe:
			data.MistralVibeCount++
		}

		primaryUsed := a.Usage.PrimaryUsedPercent
		if primaryUsed == 0 {
			primaryUsed = a.Usage.PrimaryUsed
		}
		secondaryUsed := a.Usage.SecondaryUsedPercent
		if secondaryUsed == 0 {
			secondaryUsed = a.Usage.SecondaryUsed
		}

		// Effective usage is now just the raw usage (no capacity weighting)
		effectivePrimary := primaryUsed
		effectiveSecondary := secondaryUsed
		scoreBreakdown := scoreAccountBreakdownLocked(a, now)

		status := AccountStatus{
			ID:                 a.ID,
			Type:               string(a.Type),
			PlanType:           a.PlanType,
			Disabled:           a.Disabled,
			Dead:               a.Dead,
			CoolingDown:        accountCoolingDownLocked(a, now),
			PrimaryUsed:        primaryUsed * 100,
			SecondaryUsed:      secondaryUsed * 100,
			EffectivePrimary:   effectivePrimary * 100,
			EffectiveSecondary: effectiveSecondary * 100,
			Score:              scoreBreakdown.Score,
			ScoreTooltip:       scoreTooltipFromBreakdownLocked(a, now, scoreBreakdown),
			Inflight:           a.liveInflightLocked(),
			TotalTokens:        a.Totals.TotalBillableTokens,
		}

		if a.Type == AccountTypeMistral || a.Type == AccountTypeMistralVibe {
			status.PrimaryNotReported = !usagePrimaryWindowAvailable(a.Usage)
			status.SecondaryNotReported = !usageSecondaryWindowAvailable(a.Usage)
		}

		// Format time strings
		if !a.Usage.PrimaryResetAt.IsZero() && a.Usage.PrimaryResetAt.After(now) {
			status.PrimaryResetIn = formatDuration(a.Usage.PrimaryResetAt.Sub(now))
		} else if a.Usage.PrimaryWindowMinutes > 0 {
			status.PrimaryResetIn = fmt.Sprintf("~%dm", a.Usage.PrimaryWindowMinutes)
		}

		if !a.Usage.SecondaryResetAt.IsZero() && a.Usage.SecondaryResetAt.After(now) {
			status.SecondaryResetIn = formatDuration(a.Usage.SecondaryResetAt.Sub(now))
		} else if a.Usage.SecondaryWindowMinutes > 0 {
			status.SecondaryResetIn = fmt.Sprintf("~%dd", a.Usage.SecondaryWindowMinutes/60/24)
		}

		if status.CoolingDown {
			until := a.RateLimitUntil
			if retry := a.recoveryLocked().retryAt; retry.After(until) {
				until = retry
			}
			status.CooldownIn = formatDuration(until.Sub(now))
			if frozen := a.frozenUntil(); frozen.After(now) {
				status.FrozenUntil = frozen.Format(time.RFC3339)
			}
		}

		if !a.ExpiresAt.IsZero() {
			if a.ExpiresAt.Before(now) {
				status.ExpiresIn = "EXPIRED"
			} else {
				status.ExpiresIn = formatDuration(a.ExpiresAt.Sub(now))
			}
		}

		if !a.LastUsed.IsZero() {
			status.LastUsed = formatDuration(now.Sub(a.LastUsed)) + " ago"
		} else {
			status.LastUsed = "never"
		}

		a.mu.Unlock()
		data.Accounts = append(data.Accounts, status)
	}

	// Sort by score descending (best accounts first)
	sort.Slice(data.Accounts, func(i, j int) bool {
		return data.Accounts[i].Score > data.Accounts[j].Score
	})

	// Load token analytics
	if h.store != nil {
		data.TokenAnalytics = h.loadTokenAnalytics()
	}

	// Compute per-provider time-weighted utilization
	data.PoolUtilization = h.pool.getPoolUtilization()
	data.CodexRequests = h.codexRequests.lastDay()
	if h.codexRequests != nil {
		data.OverloadPolicy = h.codexRequests.policy.snapshot()
	}

	// Check Accept header for JSON
	if r.Header.Get("Accept") == "application/json" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(data)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl := template.Must(template.New("status").Funcs(template.FuncMap{
		"pct": func(v float64) string {
			return fmt.Sprintf("%.0f%%", v)
		},
		"score": func(v float64) string {
			return fmt.Sprintf("%.2f", v)
		},
		"bar": func(v float64) template.HTML {
			width := v
			if width > 100 {
				width = 100
			}
			color := "#4a4"
			if v > 80 {
				color = "#a44"
			} else if v > 50 {
				color = "#aa4"
			}
			return template.HTML(fmt.Sprintf(
				`<div class="bar"><div class="fill" style="width:%.0f%%;background:%s"></div></div>`,
				width, color,
			))
		},
	}).Parse(statusHTML))
	tmpl.Execute(w, data)
}

func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%.1fh", d.Hours())
	}
	return fmt.Sprintf("%.1fd", d.Hours()/24)
}

func (h *proxyHandler) loadTokenAnalytics() *TokenAnalytics {
	caps, err := h.store.loadAllPlanCapacity()
	if err != nil || len(caps) == 0 {
		return nil
	}

	analytics := &TokenAnalytics{
		ModelInfo: "effective = input + (cached × 0.1) + (output × mult) + (reasoning × mult)",
	}

	for planType, cap := range caps {
		analytics.TotalSamples += cap.SampleCount

		confidence := "low"
		if cap.SampleCount >= 20 {
			confidence = "high"
		} else if cap.SampleCount >= 5 {
			confidence = "medium"
		}

		mult := cap.OutputMultiplier
		if mult == 0 {
			mult = 4.0
		}

		view := PlanCapacityView{
			PlanType:                 planType,
			SampleCount:              cap.SampleCount,
			Confidence:               confidence,
			TotalInputTokens:         cap.TotalInputTokens,
			TotalOutputTokens:        cap.TotalOutputTokens,
			TotalCachedTokens:        cap.TotalCachedTokens,
			TotalReasoningTokens:     cap.TotalReasoningTokens,
			TotalBillableTokens:      cap.TotalTokens,
			OutputMultiplier:         mult,
			EffectivePerPrimaryPct:   int64(cap.EffectivePerPrimaryPct),
			EffectivePerSecondaryPct: int64(cap.EffectivePerSecondaryPct),
		}

		// Format capacity estimates
		if cap.EffectivePerPrimaryPct > 0 {
			total := int64(cap.EffectivePerPrimaryPct * 100)
			view.EstimatedPrimaryCapacity = formatTokenCount(total)
		}
		if cap.EffectivePerSecondaryPct > 0 {
			total := int64(cap.EffectivePerSecondaryPct * 100)
			view.EstimatedSecondaryCapacity = formatTokenCount(total)
		}

		analytics.PlanCapacities = append(analytics.PlanCapacities, view)
	}

	// Sort by plan type
	sort.Slice(analytics.PlanCapacities, func(i, j int) bool {
		order := map[string]int{"team": 0, "pro": 1, "prolite": 2, "plus": 3, "gemini": 4}
		return order[analytics.PlanCapacities[i].PlanType] < order[analytics.PlanCapacities[j].PlanType]
	})

	return analytics
}

func formatTokenCount(n int64) string {
	if n >= 1_000_000_000 {
		return fmt.Sprintf("~%.1fB", float64(n)/1_000_000_000)
	}
	if n >= 1_000_000 {
		return fmt.Sprintf("~%.1fM", float64(n)/1_000_000)
	}
	if n >= 1_000 {
		return fmt.Sprintf("~%.0fK", float64(n)/1_000)
	}
	return fmt.Sprintf("%d", n)
}

const statusHTML = `<!DOCTYPE html>
<html>
<head>
    <title>Pool Status</title>
    <meta http-equiv="refresh" content="30">
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
            margin: 0;
            padding: 20px;
            background: #0d1117;
            color: #c9d1d9;
        }
        h1 { color: #58a6ff; margin-bottom: 5px; }
        .meta { color: #8b949e; margin-bottom: 20px; font-size: 14px; }
        .stats {
            display: flex;
            gap: 20px;
            margin-bottom: 20px;
        }
        .stat {
            background: #161b22;
            padding: 15px 20px;
            border-radius: 6px;
            border: 1px solid #30363d;
        }
        .stat-value { font-size: 28px; font-weight: bold; color: #58a6ff; }
        .stat-label { font-size: 12px; color: #8b949e; text-transform: uppercase; }
        table {
            width: 100%;
            border-collapse: collapse;
            background: #161b22;
            border-radius: 6px;
            overflow: hidden;
        }
        th, td {
            padding: 10px 12px;
            text-align: left;
            border-bottom: 1px solid #21262d;
        }
        th {
            background: #21262d;
            color: #8b949e;
            font-weight: 500;
            font-size: 12px;
            text-transform: uppercase;
        }
        tr:hover { background: #1c2128; }
        .bar {
            width: 80px;
            height: 8px;
            background: #21262d;
            border-radius: 4px;
            overflow: hidden;
            display: inline-block;
            vertical-align: middle;
            margin-right: 8px;
        }
        .fill { height: 100%; }
        .status-ok { color: #3fb950; }
        .status-warn { color: #d29922; }
        .status-dead { color: #f85149; }
        .tag {
            display: inline-block;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 11px;
            font-weight: 500;
        }
        .tag-pro { background: #238636; color: #fff; }
        .tag-prolite { background: #2f7d46; color: #fff; }
        .tag-plus { background: #1f6feb; color: #fff; }
        .tag-team { background: #8957e5; color: #fff; }
        .tag-gemini { background: #ea4335; color: #fff; }
        .tag-claude { background: #cc785c; color: #fff; }
        .tag-codex { background: #10a37f; color: #fff; }
        .tag-disabled { background: #6e7681; color: #fff; }
        .tag-dead { background: #f85149; color: #fff; }
        .usage-cell { white-space: nowrap; }
        .effective { color: #8b949e; font-size: 11px; }
        .score-cell { cursor: help; text-decoration: underline dotted; text-underline-offset: 2px; }
        a { color: #58a6ff; text-decoration: none; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <h1>🏊 Pool Status</h1>
    <div class="meta">
        Generated: {{.GeneratedAt.Format "2006-01-02 15:04:05"}} · Uptime: {{.Uptime.Round 1000000000}}
    </div>

    <div class="stats">
        <div class="stat">
            <div class="stat-value">{{.TotalCount}}</div>
            <div class="stat-label">Total Accounts</div>
        </div>
        <div class="stat">
            <div class="stat-value">{{.CodexCount}}</div>
            <div class="stat-label">Codex</div>
        </div>
        <div class="stat">
            <div class="stat-value">{{.GeminiCount}}</div>
            <div class="stat-label">Gemini</div>
        </div>
        {{if .ClaudeCount}}
        <div class="stat">
            <div class="stat-value">{{.ClaudeCount}}</div>
            <div class="stat-label">Claude</div>
        </div>
        {{end}}
        {{if .GrokCount}}
        <div class="stat">
            <div class="stat-value">{{.GrokCount}}</div>
            <div class="stat-label">Grok</div>
        </div>
        {{end}}
        {{if .MistralVibeCount}}
        <div class="stat">
            <div class="stat-value">{{.MistralVibeCount}}</div>
            <div class="stat-label">Mistral Vibe</div>
        </div>
        {{end}}
        {{if .PoolUsers}}
        <div class="stat">
            <div class="stat-value">{{.PoolUsers}}</div>
            <div class="stat-label">Pool Users</div>
        </div>
        {{end}}
    </div>

    {{if .PoolUtilization}}
    <h2 style="color: #58a6ff; margin-top: 20px; margin-bottom: 10px;">⏱ Time-Weighted Utilization</h2>
    <p style="color: #8b949e; font-size: 12px; margin-bottom: 15px;">
        Accounts near reset are discounted — their high usage is about to be wiped.
        <code style="background: #21262d; padding: 2px 6px; border-radius: 3px;">effective = used% × time_to_reset / window</code>
    </p>
    <div class="stats" style="flex-wrap: wrap;">
        {{range .PoolUtilization}}
        <div class="stat" style="min-width: 200px;">
            <div style="margin-bottom: 8px;">
                {{if eq .Provider "codex"}}<span class="tag tag-codex">codex</span>{{end}}
                {{if eq .Provider "claude"}}<span class="tag tag-claude">claude</span>{{end}}
                {{if eq .Provider "gemini"}}<span class="tag tag-gemini">gemini</span>{{end}}
            </div>
            <div style="display: flex; gap: 20px; margin-bottom: 4px;">
                <div>
                    <div class="stat-value" style="font-size: 22px;">{{printf "%.0f%%" .TimeWeightedSecondaryPct}}</div>
                    <div class="stat-label">Secondary</div>
                </div>
                <div>
                    <div class="stat-value" style="font-size: 22px;">{{printf "%.0f%%" .TimeWeightedPrimaryPct}}</div>
                    <div class="stat-label">Primary</div>
                </div>
            </div>
            <div style="color: #8b949e; font-size: 12px; margin-top: 6px;">
                {{.AvailableAccounts}}/{{.TotalAccounts}} available
                {{if .NextSecondaryResetIn}} · next reset: {{.NextSecondaryResetIn}}{{end}}
                {{if .ResetsIn24h}} · {{.ResetsIn24h}} reset in 24h{{end}}
            </div>
        </div>
        {{end}}
    </div>
    {{end}}

    <h2 style="color: #58a6ff; margin-top: 20px; margin-bottom: 10px;">Codex requests, last 24h</h2>
    <p style="color: #8b949e; font-size: 13px; margin-bottom: 10px;">
        {{range $client, $o := .CodexRequests.Clients}}{{$client}}: <strong style="color: #c9d1d9;">{{printf "%.2f%%" $o.ServedPercent}}</strong> served ·
        {{$o.ServedFirstTry}} first try · {{$o.ServedAfterRetry}} after a retry · {{$o.ServedAfterRetries}} after 2+ retries ·
        {{if $o.Failed}}<span class="status-dead">{{$o.Failed}} failed</span>{{else}}0 failed{{end}} · {{$o.Canceled}} canceled<br>
        {{else}}No Codex requests yet.<br>{{end}}
        {{range $reason, $count := .CodexRequests.FailedAttempts}}<small>{{$count}} failed attempts: {{$reason}}</small><br>{{end}}
    </p>
    {{if .OverloadPolicy}}
    <p style="color: #8b949e; font-size: 12px; margin-bottom: 15px;">
        Overload recovery, average seconds to output:
        {{range .OverloadPolicy}}<br>{{.Context}} {{.Action}}: {{printf "%.1fs" .MeanSeconds}} over {{.Samples}}{{end}}
    </p>
    {{end}}

    <table>
        <tr>
            <th>Account</th>
            <th>Type</th>
            <th>Plan</th>
            <th>Primary (5h)</th>
            <th>Secondary (7d)</th>
            <th>Score</th>
            <th>Expires</th>
            <th>Last Used</th>
            <th>Tokens</th>
        </tr>
        {{range .Accounts}}
        <tr>
            <td>
                {{.ID}}
                {{if .Disabled}}<span class="tag tag-disabled">disabled</span>{{end}}
                {{if .Dead}}<span class="tag tag-dead">dead</span>{{end}}
                {{if .FrozenUntil}}<span class="tag tag-disabled">frozen</span>{{else if .CoolingDown}}<span class="tag tag-disabled">cooldown</span>{{end}}
            </td>
            <td>
                {{if eq .Type "codex"}}<span class="tag tag-codex">codex</span>
                {{else if eq .Type "gemini"}}<span class="tag tag-gemini">gemini</span>
                {{else if eq .Type "claude"}}<span class="tag tag-claude">claude</span>
                {{else if eq .Type "mistral_vibe"}}<span class="tag">Mistral Vibe</span>
                {{else if eq .Type "mistral"}}<span class="tag">Mistral API</span>
                {{else}}<span class="tag">{{if .Type}}{{.Type}}{{else}}Unknown{{end}}</span>{{end}}
            </td>
            <td>
                {{if eq .PlanType "pro"}}<span class="tag tag-pro">pro</span>
                {{else if eq .PlanType "prolite"}}<span class="tag tag-prolite">prolite</span>
                {{else if eq .PlanType "plus"}}<span class="tag tag-plus">plus</span>
                {{else if eq .PlanType "team"}}<span class="tag tag-team">team</span>
                {{else if eq .PlanType "max"}}<span class="tag tag-claude">max</span>
                {{else if eq .PlanType "gemini"}}<span class="tag tag-gemini">gemini</span>
                {{else if eq .PlanType "claude"}}<span class="tag tag-claude">claude</span>
                {{else}}<span class="tag">{{if .PlanType}}{{.PlanType}}{{else}}Unknown{{end}}</span>{{end}}
            </td>
            <td class="usage-cell">
                {{if .PrimaryNotReported}}Not reported{{else}}
                {{bar .EffectivePrimary}}{{pct .PrimaryUsed}}
                {{if ne .PlanType "pro"}}{{if ne .PlanType "gemini"}}{{if ne .PlanType "claude"}}{{if ne .PlanType "max"}}<span class="effective">(→{{pct .EffectivePrimary}})</span>{{end}}{{end}}{{end}}{{end}}
                {{end}}
                {{if .FrozenUntil}}<br><small>overload freeze until {{.FrozenUntil}}</small>{{else if .CoolingDown}}<br><small>cooldown {{.CooldownIn}}</small>{{else if .PrimaryResetIn}}<br><small>resets in {{.PrimaryResetIn}}</small>{{end}}
            </td>
            <td class="usage-cell">
                {{if .SecondaryNotReported}}Not reported{{else}}
                {{bar .EffectiveSecondary}}{{pct .SecondaryUsed}}
                {{if ne .PlanType "pro"}}{{if ne .PlanType "gemini"}}{{if ne .PlanType "claude"}}{{if ne .PlanType "max"}}<span class="effective">(→{{pct .EffectiveSecondary}})</span>{{end}}{{end}}{{end}}{{end}}
                {{end}}
                {{if .SecondaryResetIn}}<br><small>resets in {{.SecondaryResetIn}}</small>{{end}}
            </td>
            <td class="score-cell" title="{{.ScoreTooltip}}">
                {{if .Dead}}<span class="status-dead">—</span>
                {{else if .Disabled}}<span class="status-warn">—</span>
                {{else}}{{score .Score}}{{end}}
            </td>
            <td>{{.ExpiresIn}}</td>
            <td>{{.LastUsed}}</td>
            <td>{{.TotalTokens}}</td>
        </tr>
        {{end}}
    </table>

    {{if .TokenAnalytics}}
    <h2 style="color: #58a6ff; margin-top: 30px;">📊 Capacity Analysis</h2>
    <p style="color: #8b949e; font-size: 13px; margin-bottom: 15px;">
        Estimating capacity from <strong>{{.TokenAnalytics.TotalSamples}}</strong> samples.
        Formula: <code style="background: #21262d; padding: 2px 6px; border-radius: 3px;">{{.TokenAnalytics.ModelInfo}}</code>
    </p>

    {{if .TokenAnalytics.PlanCapacities}}
    <table style="margin-bottom: 20px;">
        <tr>
            <th>Plan</th>
            <th>Samples</th>
            <th>Confidence</th>
            <th>Input Tokens</th>
            <th>Output Tokens</th>
            <th>Cached</th>
            <th>Reasoning</th>
            <th>Output Mult</th>
            <th>5h Capacity</th>
            <th>7d Capacity</th>
        </tr>
        {{range .TokenAnalytics.PlanCapacities}}
        <tr>
            <td>
                {{if eq .PlanType "pro"}}<span class="tag tag-pro">pro</span>{{end}}
                {{if eq .PlanType "prolite"}}<span class="tag tag-prolite">prolite</span>{{end}}
                {{if eq .PlanType "plus"}}<span class="tag tag-plus">plus</span>{{end}}
                {{if eq .PlanType "team"}}<span class="tag tag-team">team</span>{{end}}
                {{if eq .PlanType "gemini"}}<span class="tag tag-gemini">gemini</span>{{end}}
            </td>
            <td>{{.SampleCount}}</td>
            <td>
                {{if eq .Confidence "high"}}<span style="color: #3fb950;">●</span> high{{end}}
                {{if eq .Confidence "medium"}}<span style="color: #d29922;">●</span> medium{{end}}
                {{if eq .Confidence "low"}}<span style="color: #8b949e;">●</span> low{{end}}
            </td>
            <td>{{.TotalInputTokens}}</td>
            <td>{{.TotalOutputTokens}}</td>
            <td>{{.TotalCachedTokens}}</td>
            <td>{{.TotalReasoningTokens}}</td>
            <td>{{printf "%.1fx" .OutputMultiplier}}</td>
            <td>{{if .EstimatedPrimaryCapacity}}{{.EstimatedPrimaryCapacity}}{{else}}—{{end}}</td>
            <td>{{if .EstimatedSecondaryCapacity}}{{.EstimatedSecondaryCapacity}}{{else}}—{{end}}</td>
        </tr>
        {{end}}
    </table>
    {{else}}
    <p style="color: #8b949e;">No capacity data collected yet. Use the pool to gather samples.</p>
    {{end}}
    {{end}}

    <p style="margin-top: 20px; color: #8b949e; font-size: 12px;">
        <strong>Note:</strong> Plus accounts have ~10x less capacity than Pro.
        "Effective" usage shows the weighted value used for load balancing.
        <br>
        <a href="/admin/accounts">Raw account data</a> ·
        <a href="/admin/tokens">Token analytics API</a> ·
        <a href="/healthz">Health check</a> ·
        <a href="/metrics">Prometheus metrics</a>
    </p>
</body>
</html>`
