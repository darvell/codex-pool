# Analytics migration and recovery

## Before a production switch

Use a separately approved release. Verify the running executable and production-specific patches, outbox depth zero, no active accounting gap and a clean reconciliation. Preserve a consistent snapshot of Bolt, SQLite and DuckDB including sidecars and the matching executable. A live copy of individual files is not a snapshot. Check space for the snapshot, full indexed SQLite history, WAL growth, Parquet, temporary uncompressed data for the largest day and the emergency reserve. Rehearse with an isolated copy on the host first. Do not stop the pool to run offline maintenance.

Use a guarded binary swap and restart. Do not arm a timer that restores the DuckDB writer after SQLite starts accepting events. Keep `DUCKDB_PATH` unchanged and the old file intact. A nonempty DuckDB WAL requires offline recovery and checkpointing on a copy. Never delete the WAL to force startup.

## Acceptance

Routing can start while ledger queries are unavailable. Keep Bolt recording. The importer checks the frozen file size and modification time, resumes at committed 4,096-row ranges, then checks usage and failure counts and billable tokens. Historical costs already projected into SQLite are not posted again. Old queue envelopes cannot repair missing historic cost rows; use event facts for historical accounting.

Check both verified counts in logs. On authenticated `/metrics` require `codexpool_analytics_migrating`, `codexpool_analytics_faulted`, `codexpool_analytics_archive_faulted` and `codexpool_accounting_gap_open` to return to zero. Track `codexpool_analytics_outbox_depth` and `codexpool_analytics_outbox_oldest_age_seconds` through catch-up. Check a real request, its tiers and cost, operator ranking, and reconciliation for a closed hour. Health alone does not prove ingestion.

Closed UTC days export under `<ANALYTICS_DB_PATH>.parquet/{usage_events,pool_failure_attempts}/date=YYYY-MM-DD/part.parquet`. Late events schedule replacement. Export failures are retried independently. Ledger facts remain in SQLite; budget for both copies. Only the separate request-cost detail has a 30-day pruning policy.

## Recovery

If import fails, preserve the current pair and outbox. Correct the source or resource issue and restart the same compatible build. Do not reset migration markers. After SQLite acknowledges a batch the legacy writer cannot see those events. Recover forward with the current pair; never restore a pre-switch snapshot over newer traffic. A different pair requires explicit reconciliation of all intervening usage and authorization changes.

On a closed isolated pair, `-backup-dir DIR` writes a format 2 manifest with SHA-256 checksums, Bolt and a compact SQLite snapshot. Keep secrets separately. Use `-restore-manifest FILE` into empty paths. Legacy format 1 restores Bolt and DuckDB for import, not historical SQLite cost projections. Boot the restored copy in isolation, verify SQLite integrity, totals, sequence pairing and archive regeneration before any promotion.
