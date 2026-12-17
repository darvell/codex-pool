# Codex routing measurements

The analytics SQLite view `codex_route_velocity` joins five-minute picker counts to the upstream weekly quota samples. `account_id` uses the same hash as the quota observations. Match it to the account, not the subscription seat ID.

- `new_picks`: weighted selections without a usable prior assignment or a known retry, including requests without a conversation key.
- `affinity_hits`: selections that returned the pinned account.
- `fallbacks`: replacement of a blocked pin, retry selection, or last-resort selection from overloaded peers. Filtering for model entitlement alone is not a retry.

These are decisions by the standard pool picker, not upstream attempts or successful turns. A WebSocket can carry many turns after one pick. Explicit account overrides bypass the picker. Counts are flushed with quota observations, including zeroes for idle accounts. Failed writes roll forward to the next flush; a restart loses the open interval.

`weekly_points_per_hour` is the change in weekly percentage points per elapsed hour between fresh upstream source timestamps, not an API price estimate. Missing or repeated timestamps, decreases and reset changes beyond five seconds produce NULL. Use longer windows to interpret integer-rounded quota readings. Compare like plans and model mixes before changing weights. The picker does not feed this estimate directly back into routing.
