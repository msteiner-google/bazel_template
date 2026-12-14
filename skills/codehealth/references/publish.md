# CodeHealth Publishing & Backfill Guide

Publishing is strictly **human-gated**. Always inspect the exact outbound payload before sending it to any sink.

## 1. Run Audit & Stamp Summary
```bash
codehealth analyze --repo .
codehealth set-summary --repo . \
  --short "ECHS 8.1/10; zero secrets; 1 hotspot in src/router.py." \
  --findings "- Reduce complexity in src/router.py:handle_request\n- Add trace export to clear unexecuted_model taint"
```
Summaries are stamped with the current `git HEAD` SHA so stale summaries are never accidentally published on a newer commit.

## 2. Preview Exact Wire Payload (`--dry-run`)
```bash
codehealth publish --repo . --dry-run
```
Verify:
- Only the 51 canonical `CodeHealthMetrics` fields appear (47 core + 4 optional Phase B agent verification counts; unknown fields are rejected by `codehealth_schema`).
- `contributors` contains only bare org-scoped `user_id` slugs (never raw emails) and ISO Monday `active_weeks` (or `[]` when `identity.mode = disabled`).
- No secrets, commit hashes, or raw source code blocks appear in `short_summary` or `findings_summary`.

## 3. Publish After Explicit Human Confirmation (`--yes`)
```bash
# Using configured sink in .codehealth/config.yaml:
codehealth publish --repo . --yes

# Or explicit sink overrides:
codehealth publish --repo . --sink-type file --file-path /data/snapshots.jsonl --yes
codehealth publish --repo . --sink-type http --http-url https://ingestor.example.com/v1/ingest --bearer-token-env INGEST_API_TOKEN --yes
codehealth publish --repo . --sink-type pubsub --pubsub-topic projects/my-proj/topics/codehealth-telemetry --yes
codehealth publish --repo . --sink-type bigquery --bq-project my-proj --bq-dataset codehealth_raw --bq-table repo_snapshots --yes
```

## 4. Weekly Backfill (Latest-Only Safe Mode)
```bash
codehealth backfill --repo . --weeks 8 --dry-run
codehealth backfill --repo . --weeks 8 --yes
```
