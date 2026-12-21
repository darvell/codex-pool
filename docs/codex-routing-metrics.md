# Codex routing measurements

The analytics SQLite view `codex_route_velocity` joins five-minute picker counts to the upstream weekly quota samples. `account_id` uses the same hash as the quota observations. Match it to the account, not the subscription seat ID.

- `new_picks`: weighted selections without a usable prior assignment or a known retry, including requests without a conversation key.
- `affinity_hits`: selections that returned the pinned account.
- `fallbacks`: replacement of a blocked pin, retry selection, or last-resort selection from overloaded peers. Filtering for model entitlement alone is not a retry.

These are decisions by the standard pool picker, not upstream attempts or successful turns. A WebSocket can carry many turns after one pick. Explicit account overrides bypass the picker. Counts are flushed with quota observations, including zeroes for idle accounts. Failed writes roll forward to the next flush; a restart loses the open interval.

`weekly_points_per_hour` is the change in weekly percentage points per elapsed hour between fresh upstream source timestamps, not an API price estimate. Missing or repeated timestamps, decreases and reset changes beyond five seconds produce NULL. Use longer windows to interpret integer-rounded quota readings. Compare like plans and model mixes before changing weights. The picker does not feed this estimate directly back into routing.

## Fast-mode attribution

For new Codex usage, `request_costs` in analytics.db records the hashed `origin_id`, the outbound `requested_tier` after pool rewrites and the upstream `reported_tier` separately. An empty value means unobserved, not default. A priority request alone does not establish that priority was served or how much subscription quota it consumed. Rows from before tier capture cannot establish historical fast-mode use. The Bolt request record retains both observations for pricing rebuilds.

```sql
SELECT origin_id, model, requested_tier, reported_tier, count(*) AS calls,
       sum(input_tokens-cached_tokens) AS cold, sum(cached_tokens) AS cached,
       sum(output_tokens) AS output
FROM request_costs WHERE account_type='codex' AND timestamp >= :since_utc
GROUP BY 1,2,3,4 ORDER BY calls DESC;
```

Fast mode is disabled at the proxy. Codex accelerated tier requests (including `-fast`, priority, and ultrafast) are downgraded to `default` before selection and replay. `flex` remains available. Origin overrides cannot enable acceleration. Claude Messages lose the fast-mode beta and speed control. GPT-6 Sol and GPT-6.1 Sol aliases route to GPT-6.2 Sol, including 1M aliases.
