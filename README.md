# نجات بده v209 — Public catalog boundary hardening

v209 is based directly on v208. No earlier versions are being rebuilt.

## Real issue fixed
The v208 integration suite exposed a public API boundary problem: a database/mock row could contain the internal `seller_user_id` field and the public product endpoint returned the raw row.

v209 fixes this by using an explicit allow-list serializer (`publicProductView`) for every public product response. Only public catalog fields are emitted; internal seller/account fields cannot leak even if a future query returns extra columns.

## Verification
- v208 unit/security suite retained.
- v208 integration suite rerun after the fix.
- Worker syntax checked.

## Still required before production
- Real D1 database ID.
- Production secrets (`ALLOWED_ORIGINS`, `CURSOR_SECRET`).
- Remote migrations.
- Real staging smoke test against Cloudflare.

## Error monitoring and self-healing

Every layer — worker, D1, GitHub, Cloudflare — reports into one durable D1 table,
`error_events`, and a 15-minute cron job scans it, runs a bounded set of safe
auto-fixes, and alerts on new critical errors.

### What is recorded

`migrations/0002_error_events.sql` creates `error_events`, `error_notification_log`
and `error_heal_state`. Each error row carries:

| Column | Meaning |
| --- | --- |
| `id` | UUID |
| `created_at` | timestamp (defaulted by D1) |
| `environment` | `ENVIRONMENT` var, or `unknown` |
| `source` | `worker` \| `d1` \| `github` \| `cloudflare` \| `client` |
| `severity` | `info` \| `warn` \| `error` \| `critical` |
| `event` | short machine name, e.g. `unhandled_exception`, `schema_drift` |
| `request_id`, `user_id`, `route` | correlation fields (nullable) |
| `message`, `stack` | redacted and length-capped |
| `metadata` | free-form JSON |
| `action_taken`, `action_result` | filled in by auto-fix runs |

Indexes exist on `created_at`, `severity`, `source` and `event`. Credentials
(`ghp_…`, `cfut_…`, `Bearer …`, 64-hex tokens) are replaced with `[redacted]`
before anything is written.

The request handler is wrapped in an error boundary: an unexpected throw is
recorded as a `critical` `unhandled_exception` and the client receives
`500 {"error":"internal_error"}` instead of a stack trace.

### Endpoints

| Route | Method | Access | Purpose |
| --- | --- | --- | --- |
| `/api/admin/errors` | GET | admin session | list/filter errors |
| `/api/admin/errors/self-heal` | POST | admin session | run the auto-fix set |
| `/api/health` | GET | public | includes `errors.critical_count` and `errors.last_critical_at` |

Filters for the list endpoint: `severity`, `source`, `event`, `requestId`,
`since`, `until`, `limit` (1–100), `offset`.

```bash
# recent critical D1 errors
curl -s -b cookies.txt "https://<worker>/api/admin/errors?severity=critical&source=d1&limit=20" | jq

# what would the auto-fixes do right now (never mutates)
curl -s -X POST -b cookies.txt "https://<worker>/api/admin/errors/self-heal" | jq
```

### Cron

`[triggers] crons = ["*/15 * * * *", "0 3 * * *"]` in both `worker/wrangler.toml`
and `worker/wrangler.production.toml`.

- `*/15` — scan: run the auto-fixes, then alert on criticals from the last window.
- `0 3` — the pre-existing security-audit retention job.

Production previously had **no** cron trigger at all, so the daily cleanup never
ran there; that is fixed by the same change.

### Auto-fix actions

| Action | Behaviour |
| --- | --- |
| `ensure_schema` | Recreates missing **monitoring** tables/indexes with `IF NOT EXISTS`; reports missing application tables as a critical `schema_drift` event but never creates them |
| `d1_retry_probe` | Exercises `retryTransient` (exponential backoff on `D1_ERROR`, `SQLITE_BUSY`, lock and network errors) |
| `purge_auth_rate_limits` | Deletes rows whose `expires_at` (epoch ms) has passed |
| `purge_error_events` | Deletes events and notification rows older than the retention window |
| `github_report` | Creates or comments on a labelled issue for a critical code error |

Every action is written to `error_events` with `action_taken` and
`action_result`, so a run is auditable even when it changed nothing.

Application tables are deliberately **not** auto-created: their real definition
lives in `migrations/`, and rebuilding them from partial DDL would be a
destructive guess. Schema drift is reported so a human can run the migration.

### Configuration

Secrets (never in config files):

```bash
npx wrangler secret put ALERT_WEBHOOK_URL       # generic JSON webhook
npx wrangler secret put ALERT_TELEGRAM_BOT_TOKEN
npx wrangler secret put ALERT_TELEGRAM_CHAT_ID
npx wrangler secret put ALERT_EMAIL_WEBHOOK_URL # provider bridge: {to,subject,text}
npx wrangler secret put GITHUB_TOKEN            # issues:write on GITHUB_REPO
```

Plain vars:

| Var | Default | Meaning |
| --- | --- | --- |
| `ENVIRONMENT` | `unknown` | stamped on every event |
| `ERROR_MONITORING_ENABLED` | `true` | set `false` to stop all logging |
| `ERROR_EVENT_RETENTION_DAYS` | `90` | clamped to 30–365 |
| `AUTO_HEAL_ENABLED` | `true` | set `false` to skip every auto-fix |
| `AUTO_HEAL_DRY_RUN` | `true` | set `false` to allow execution |
| `AUTO_HEAL_CONFIRM` | unset | must be `I_UNDERSTAND` to execute |
| `ALERT_RATE_WINDOW_SECONDS` | `900` | dedupe/cap window |
| `ALERT_MAX_PER_WINDOW` | `5` | max alerts per channel per window |
| `GITHUB_REPO` | unset | `owner/repo` for issue reporting |
| `GITHUB_ERROR_LABEL` | `auto-error` | label applied to issues |

### Disabling or enabling auto-heal

Auto-heal is safe by default: dry-run **and** unconfirmed, so it only reports.

```bash
# disable entirely (logging and alerting keep working)
npx wrangler secret put AUTO_HEAL_ENABLED   # value: false

# allow execution — BOTH settings are required
AUTO_HEAL_DRY_RUN=false  AUTO_HEAL_CONFIRM=I_UNDERSTAND
```

Setting only one of the two is not enough; `runSelfHeal` treats
`dryRun || !confirmed` as dry-run. The HTTP endpoint can never widen these
gates, because they are read from the environment, not from the request.

### Safety guarantees

- No auto-deploy, no auto-merge, no PR creation — the GitHub integration only
  opens or comments on issues.
- No destructive DDL or `DELETE` beyond the two bounded purges above.
- No production data mutation unless `AUTO_HEAL_DRY_RUN=false` **and**
  `AUTO_HEAL_CONFIRM=I_UNDERSTAND`.
- All credentials come from Cloudflare secrets; nothing is hardcoded.
- Notifications are rate-limited per channel and deduplicated per event+route.

### Tests

```bash
npm run test:monitoring   # 99 assertions: logging, rate limiting, every auto-fix
```

`test.monitoring.mjs` runs against a real in-memory SQLite database built from
`migrations/`, stubs only the network, and covers each guardrail (dry-run
default, confirm phrase, disabled mode).

