# نجات بده v340 — بازارگاه، شبکه اجتماعی و فروشگاه آنلاین

نسخهٔ تولید: **v338** / سرویس‌ورکر **v338.0** · نسخهٔ آماده انتشار: **v340** · تاریخ: **۲۰۲۶-۱۲-۳۱**

دامنه: `https://nejatbede.ir` · مخزن: `nejatbede1-dot/https-nejatbede1-dot.github.io-nejatbede-`

این فایل خلاصهٔ وضعیت فعلی و تاریخچهٔ نسخه‌هاست. گزارش کامل و دسته‌بندی‌شدهٔ کارهای بازارگاه، شبکه اجتماعی و فروشگاه آنلاین در **[README_Ali.md](README_Ali.md)** و جزئیات چرخهٔ انتشار در **[UPDATES.md](UPDATES.md)** آمده است.

## وضعیت فعلی

| بخش | وضعیت |
| --- | --- |
| بازارگاه | محصول کالا/خدمت، پنج نوع خدمت، ظرفیت تاریخ‌دار، پنل فروشنده، آگهی و تعرفه تبلیغات |
| شبکه اجتماعی | فید رتبه‌بندی‌شده، پست چندرسانه‌ای، ویدیو، دیدگاه، فالو، جستجوی FTS5، اعلان، گزارش و مدیریت محتوا |
| فروشگاه آنلاین | سبد سرور، کوپن، کمپین تخفیف، سفارش، پرداخت زرین‌پال/سداد و پنل سفارش |
| زیرساخت | Cloudflare Workers + D1 + KV/R2، ۲۵ migration، مانیتورینگ خطا و PWA |
| انتشار | `/api/version`، بنر به‌روزرسانی، سرویس‌ورکر نسخه‌دار و `release:check` |

> ✅ سورس `live-v211/` با باندل تولید `v338` همگام شد و اسکیمای گمشده در migration `0026` بازسازی شد. نسخهٔ تازهٔ `v340` تسویه فروشنده، استرداد پرداخت و پنل مدیریت آن‌ها را اضافه می‌کند. جزئیات در `AGENTS.md`، `README_Ali.md` و `UPDATES.md`.

## تاریخچه — v213: هاب تنظیمات، حالت مهمان و حالت تاریک

v213 is based directly on v212. No earlier versions are being rebuilt.

## Real issues fixed

- The guest login control did nothing: clicking it left the visitor signed out and
  gave no feedback, so the only path into the app was a real account.
- The social profile was written through a singular resource
  (`PATCH /api/social/profile`) while every read used the plural collection
  (`GET /api/social/profiles/:id`); nothing tied the write to a specific id, so a
  stale tab could not tell whether it was writing its own profile.
- Settings were scattered across the account card, the notification panel and the
  security panel, with no single place a member could see them.
- There was no dark mode. Panels that were styled with an inline
  `background:#fff` would have stayed white and unreadable if one were added.

## What changed

- A settings hub at `#settings`, built as an Instagram-style grouped list
  (حساب / حریم خصوصی و امنیت / تجربهٔ برنامه / درباره) whose rows open seven
  sub-pages at `#settings/<page>`: account, login, privacy, security,
  notifications, appearance, about. The back control and the sub-page region are
  labelled for screen readers.
- The hub's pure logic lives in a DOM-free `settingsCore` block inside the
  document, so `test.settings.mjs` executes the shipped code directly: theme
  resolution, guest session parsing, the page registry, hash routing, phone and
  email masking.
- Guest mode is real. «ورود به‌عنوان مهمان» writes a local session to
  `nejatGuestSessionV1`, `getCurrentAccount()` reports role `guest`, and
  `canOpenTab()` refuses orders, the seller panel, subscription, admin and the
  assistant with an explanation instead of a silent no-op. A successful real
  login clears the guest session.
- Profile writes moved to `PATCH /api/social/profiles/:id`. Only the caller's own
  id is accepted (`403 forbidden_profile_target` otherwise), a malformed id is
  `400 invalid_profile_target`, and the route advertises
  `Allow: GET, PATCH, OPTIONS`. The singular route remains a deprecated alias for
  tabs still open on v212.
- Dark mode with tokens: the theme is resolved on `html[data-theme]` before the
  first paint, persisted in `nejatThemeV1`, follows `prefers-color-scheme` in
  "system" mode and repaints the `theme-color` meta tag. Readability fixes cover
  muted text, prices, pills, notices, inputs, tables, the update banner and the
  inline-white panels; `:focus-visible` keeps keyboard focus visible.
- The social feed opens with official content again. `scripts/seed-official-posts.mjs`
  creates the password-less `official-nejat` account and seven public posts
  (welcome, how-to-sell, safety-tips, payment-guide, delivery-guide,
  community-rules, support-hours) and is idempotent on the new `posts.seed_key`
  (migrations `0006`/`0007`), so re-running it heals a deleted or edited post
  instead of duplicating it. `test.seed.mjs` proves that against real SQLite.
- The whole app is a page deck: a bar under the header shows `۳ از ۸ · name` with
  one dot per permitted page, and a swipe, the arrow keys, a dot or the two
  buttons turn the page. Turning goes through `showTab`, so permissions, lazy
  loading and the URL hash behave exactly as before.
- Listings are horizontal scroll-snap rails below 900px (one post per screen in the
  feed, with a `۱/۷` pager) and a three-column grid above it. Swipe, mouse drag,
  arrow keys and Home/End all step one card; no carousel library is used.
- A post carries up to 20 media items (photos, videos, or a mix), matching Instagram's
  carousel limit; the endpoint answers `too_many_media` with `limit: 20` above that and
  the composer counts the selection. The 50 MB total upload cap is unchanged.
- The social feed lives in the app at `#social`; the old `/social/` links now get a
  308 redirect to `/#social` instead of a `not_found` JSON body, and the tab itself
  renders the feed, composer, profile and follow requests.
- The release is `v213` / `v213.0`, `live-v211/manifest.json` now carries its
  release, and `bump-version.mjs` / `verify-version.mjs` keep that field in step
  with the other 14 layers.

## Verification

```bash
npm run test:settings   # settings hub, guest session, dark mode, plural profile route
npm run release:check
```

## Deploying

`deploy:production` refuses to run without both variables: the confirmation is
the guard against an accidental deploy, and the base URL is required so the
post-deploy health checks cannot be skipped.

```bash
PRODUCTION_BASE_URL=https://nejatbede.ir \
PRODUCTION_DEPLOY_CONFIRM=I_UNDERSTAND \
npm run deploy:production
```

It runs `wrangler whoami`, checks the remote migration list and the
`CURSOR_SECRET` secret, applies migrations, deploys the worker, then requires
`/api/health`, `/api/health/db` and `/api/health/config` to answer 200. Confirm
the release with `curl -s https://nejatbede.ir/api/version`.

## تاریخچه — v212: سیستم به‌روزرسانی

v212 is based directly on v211. No earlier versions are being rebuilt.

## Real issue fixed

A deploy could land while every visitor kept running the previous build: the
edge could answer with a cached document, the service worker pinned the shell in
a cache named after an old version, and an open tab had no way to learn that the
release under it had changed. Nothing in the repository could prove which build
was live either, because the release version was written by hand in nine places
and `scripts/verify-release.mjs` looked for `worker/index.js`, a file that does
not exist in the repo — so `npm run release:check` could not pass at all.

## What changed

- `/api/version` (public, `no-store`) publishes `version`, `sw_version`,
  `released_at` and `environment`, and keeps answering while configuration is
  incomplete so a broken deploy stays measurable.
- `RELEASE_VERSION`, `SW_RELEASE` and `RELEASE_DATE` are single constants in the
  Worker; `/api/health` reads the same constant instead of a literal.
- The document declares `window.NEJAT_RELEASE` and polls `/api/version` on load,
  every five minutes and on `visibilitychange`; when the server disagrees it
  shows an update banner with «به‌روزرسانی» / «بعداً» instead of reloading under
  the user's hands.
- Accepting the update clears every cache, calls `registration.update()` and
  reloads, with a two-second fallback reload.
- The service worker announces `NEJAT_UPDATE_READY` to every controlled window
  after `clients.claim()`, and accepts `NEJAT_SKIP_WAITING` /
  `NEJAT_GET_VERSION` messages.
- `scripts/bump-version.mjs` bumps every layer at once;
  `scripts/verify-version.mjs` fails the release if any layer drifts (14 layers).
- `scripts/verify-release.mjs` resolves the entry point from `worker/wrangler.toml`
  instead of the missing `worker/index.js`, and derives the package version from
  the release instead of a hardcoded literal.
- `test.update.mjs` covers the endpoint contract, the banner and the worker
  messages; `UPDATES.md` documents the whole cycle.

## Verification

```
npm run release:check
Version verification: PASS (v212; service worker v212.0; 14 layers agree)
Update system tests: PASS (37 assertions; release v212, service worker v212.0)
```

## Still required before production

- Deploy v212 through the usual path (`worker/wrangler.production.toml`).
- Confirm `https://nejatbede.ir/api/version` reports `v212` after the deploy.

---

## تاریخچه — v209: Public catalog boundary hardening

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
| `/api/admin/errors/self-heal` | POST | admin session | run the full auto-fix set in one call |
| `/api/health` | GET | public | includes `errors.critical_count` and `errors.last_critical_at` |

Filters for the list endpoint: `severity`, `source`, `event`, `requestId`,
`since`, `until`, `limit` (1–100), `offset`.

```bash
# recent critical D1 errors
curl -s -b cookies.txt "https://<worker>/api/admin/errors?severity=critical&source=d1&limit=20" | jq

# what would the auto-fixes do right now (never mutates)
curl -s -X POST -b cookies.txt "https://<worker>/api/admin/errors/self-heal" | jq
```

### Plan, and the CPU budget it imposes

The Worker runs on the Workers **Free** plan: 10ms CPU per invocation and
100k requests/day. The account plan cannot be read back from the API tokens in
this repo (both get 403 on `/accounts/{id}/subscriptions`, and the legacy
`usage_model` field now returns null), so the design assumes Free and stays
correct if the account is later upgraded — a paid plan would simply leave
headroom unused.

On Free, a cron tick is an invocation with the same 10ms budget as a request,
so the Guardian does **one job per tick** and nothing else.

### Cron

One trigger, in both `worker/wrangler.toml` and `worker/wrangler.production.toml`:

```toml
[triggers]
crons = ["*/5 * * * *"]
```

Production previously had **no** cron trigger at all, so the pre-existing daily
security-audit cleanup never ran there. It now runs from the same trigger.

The job for a tick is derived from `event.scheduledTime`, so deciding what to do
costs no query and stores no state:

| Tick | Job | Statements per invocation |
| --- | --- | --- |
| 0 | `alert_sweep` | 1 (`SEARCH ... USING INDEX idx_error_events_severity`) |
| 1 | `ensure_schema` | 1 (`sqlite_master` lookup) |
| 2 | `alert_sweep` | 1 |
| 3 | `purge_auth_rate_limits` | 1 (count, or delete when armed) |
| 4 | `alert_sweep` | 1 |
| 5 | `purge_error_events` | 1–2 (count, or delete + delete when armed) |

Over 30 minutes that is three sweeps and one run of each maintenance job. Inside
the 03:00 UTC window the daily `security_audit_cleanup` replaces the phase job,
so it is still one job that tick.

Alert scans and self-heal never share a tick: the sweep is the only job that can
fan out into network calls, and the purges are the only jobs that write.

`test.monitoring.mjs` asserts the bound directly — it wraps `DB.prepare` with a
counter and fails if any tick issues more than three statements.

### Alerts are inline, rate-limited

A critical error alerts from the request that produced it, not five minutes
later. `recordBoundaryError` writes the row, then dispatches to the configured
channels through the same per-event dedupe and per-channel window cap.

The cron sweep is therefore a *safety net*, not the primary path: it picks up
criticals that were never handled — because the transport failed, or because no
channel was configured at the time. A row is marked handled only when every
configured channel delivered or was deliberately throttled, so a dead webhook
does not silently swallow an alert; the next sweep retries it.

### Auto-fix actions

| Job | Behaviour |
| --- | --- |
| `alert_sweep` | Alerts on unhandled criticals (at most 5 per tick) and marks them handled |
| `ensure_schema` | Recreates missing **monitoring** tables/indexes with `IF NOT EXISTS`; reports missing application tables as a critical `schema_drift` event but never creates them |
| `purge_auth_rate_limits` | Deletes rows whose `expires_at` (epoch ms) has passed |
| `purge_error_events` | Deletes events and notification rows older than the retention window |
| `security_audit_cleanup` | The pre-existing daily retention job, inside the 03:00 UTC window |

D1 writes go through `retryTransient`, which retries only transient failures
(`D1_ERROR`, `SQLITE_BUSY`, lock and network errors) with exponential backoff and
rethrows a constraint violation immediately.

A cycle that actually did something writes **one** compact row (`auto_heal_cycle`)
with `action_taken` and `action_result`, keeping per-action detail in `metadata`.
A quiet dry-run writes nothing, so the log grows with real events rather than
with the cron schedule. The admin endpoint still runs the full set in one call
because it is interactive and rare.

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
npm run test:monitoring   # 128 assertions: logging, rate limiting, every auto-fix, cron budget
```

`test.monitoring.mjs` runs against a real in-memory SQLite database built from
`migrations/`, stubs only the network, and covers each guardrail (dry-run
default, confirm phrase, disabled mode).

