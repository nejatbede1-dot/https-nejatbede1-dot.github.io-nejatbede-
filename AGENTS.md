# نجات بده — راهنمای کار برای عامل

Persian marketplace + social feed on Cloudflare Workers + D1 (+KV/R2). Worker
entry `live-v211/index.js`, UI `live-v211/index.html`, gateway adapter
`live-v211/core/gateway.js`, migrations in `migrations/`.

## Release loop

- Every version bump needs all of these, in order, and the gate must pass before
  a deploy: `npm run bump:version 0.0.<n> -- --date YYYY-MM-DD`,
  `node scripts/create-release-manifest.mjs`, `npm run release:check`.
- Chain with `&&`, never `;`: a failing gate is silent if you pipe it through
  `grep -c PASS`.
- New files (tests, worker modules) must be listed in
  `scripts/create-release-manifest.mjs`, `scripts/verify-reproducibility.mjs` and
  `scripts/verify-artifact.mjs`, otherwise the reproducibility step goes red.
- Production D1 history has two parallel numbering tracks and already contains
  the effects of 0022–0026 under other filenames. `scripts/repair-production-migrations.mjs`
  records a recovered migration in `d1_migrations` only after checking its
  columns/tables/indexes/triggers exist; the deploy script runs it before
  `d1 migrations apply` and fails on a partial schema.
- Deploy: `PRODUCTION_BASE_URL=https://nejatbede.ir PRODUCTION_DEPLOY_CONFIRM=I_UNDERSTAND npm run deploy:production`.
  It regenerates `worker/wrangler.production.toml` and applies D1 migrations, so
  configuration goes into Wrangler secrets, never into that file.

## Data and tests

- Tests run the real worker against `node:sqlite` with every migration applied
  in order; there are no mocks of the database.
- `live-v211/index.js` is the recovered esbuild bundle that production ran as
  v338, not the original module tree. It is the source of truth now, so edit it
  in place and keep the version scripts tolerant of `var`/`const` and both quote
  styles. `live-v211/core/*.js` is dead code kept for history.
- Schema changes lost with the old source were captured in
  `0026_shop_chat_and_profiles.sql` (shop chat, DMs, groups, product questions,
  shop reviews, `users.shop_enabled`). Treat production D1 as the schema oracle:
  compare `sqlite_master` before adding a migration.
- `release:check` runs `test.mjs`, `test.integration.mjs`, `test.monitoring.mjs`,
  `test.update.mjs`, `test.settings.mjs`, `test.pwa.mjs`, `test.cart.mjs`,
  `test.coupons.mjs`, `test.classifieds.mjs`, `test.social.mjs`, `test.video.mjs`,
  `test.payments.mjs`, `test.payouts.mjs` plus environment, secret, migration, release, version,
  manifest, reproducibility and artifact verification.
- Social map: feed/search/profile (paged), posts with media, like, one-level
  comment replies, follow + private follow requests, report + admin queue,
  block (mutual invisibility), mute (silent), save, notifications, post and comment
  search (FTS5), report a post, a person or a single comment (`comment_reports`),
  and per-kind notification switches (`notification_mutes`, checked inside
  `notifySocial` so a muted kind writes no row at all).
- Money: `order_items.platform_fee` is the commission. A delivered item on an
  approved, paid order becomes eligible for a payout; `seller_payouts` groups
  eligible items and `seller_payout_items.order_item_id` is the primary key, so
  an item can never be settled twice. Refunds live in `payment_refunds`; a mock
  payment completes immediately, a real gateway waits for an admin `complete`.
  Refunding removes that order's items from pending payouts and recomputes the
  totals (an emptied payout becomes `canceled`).
- One pinned post per profile (`posts.is_pinned`); the profile response carries it
  as `pinned` and keeps it out of the paged timeline, so it never repeats. Tables: `posts`,
  `post_likes`, `post_comments` (`parent_comment_id`), `post_media`,
  `post_reports`, `user_blocks`, `post_saves`, `notifications`, `comment_likes`
  (per-comment likes; the counter sits on `post_comments`).
  Person-level: `user_reports` (admin queue) and `user_mutes` (private, one-way).
- A mention is `@` plus the account id (display names repeat and carry spaces).
- Comment search is FTS5 too (`comment_search`) at `GET /api/social/comments/search`
  with the thread's visibility, block and mute rules.
- Post search is FTS5 (`post_search`, external content over `posts.content`, synced
  by triggers); `#tag` search stays a literal LIKE. Prefix terms, not substrings.
- Long lists page by cursor (`created_at|id`), never by OFFSET; the feed returns
  `next_cursor` and the page walks it.
- Mute hides an author from the muter's feed, search, threads and bell; block is
  mutual and hides everything both ways. Mute is never announced to the other side.
  Write paths are rate limited; a flood answers `429 rate_limited`.
- Moderation notices: hide and restore both write a `moderation` notification to
  the author with `note` = report reason or `restored`. That kind is deliberately
  missing from `notification_mutes`, and the bell query exempts it from the block
  and mute filters so a judgement cannot be silenced.
- Moderation is reversible: `POST /api/admin/social-posts/:id/restore` republishes
  a hidden post and returns the author's `post_count` exactly once; it is a no-op
  (`changed:false`) for a published post and `409 post_deleted` for a deleted one.
- Feed order: `GET /api/social/feed?sort=top|following|recent`. `top` (default for a
  signed-in reader) ranks by `90 relationship + 4*likes + 8*comments + (72 - age hours,
  floor 0)` and pages by offset; `following` and `recent` keep the `before` cursor.
  A guest defaults to `recent`. The three chips in the UI must match.
- Social rules: rows are soft-deleted (`is_deleted`), counters move only when a
  row actually changed, and notifications are best-effort so they can never fail
  the action that caused them. Blocking is mutual invisibility on every route —
  feed, profile, like, comments (read and write), save, report, media and the
  saved shelf — not just the feed. A reply notifies the answered comment's author
  (`kind='reply'`, migration `0013`) and the post owner; comment pages are counted
  in root comments so replies always travel with their parent. A profile photo
  lives at one fixed key per user (`social/avatars/<userId>`) and is served by
  `/api/social/avatars/:id`, which also honours the block edge.

## Environment quirks

- `sadad.shaparak.ir`, `payment.zarinpal.com` and `sandbox.zarinpal.com` are not
  reachable from the sandbox (DNS resolves, TCP does not), so payment adapters
  are proven with stubbed responses plus 3DES vectors from `node:crypto`.
- Browser smoke: `PRODUCTION_BASE_URL=https://nejatbede.ir npm run smoke:browser`
  (needs the `playwright-core` dev dependency plus `/usr/bin/chromium`; override
  with `CHROMIUM_PATH` / `PLAYWRIGHT_CORE`). It is deliberately not part of
  `release:check`, so the gate stays browser-free.
- Iranian users: reply in Persian, copy-paste-ready commands.

## وضعیت دیپلوی (۲۹ دسامبر ۲۰۲۶)

- نسخهٔ تولید `v338` روی `nejatbede.ir` و `nejat-bede.nejatbede1.workers.dev` فعال است
  (Worker version `c14613f3-9aef-472b-b901-d9f627fb3093`).
- پنج نوع خدمت اضافه شد: `appointment`, `session`, `stay`, `package`, `project`؛
  ستون‌های `products.service_type/service_details_json` و
  `order_items.booking_end_date/booking_guests/booking_rooms/service_type/service_details_json`
  در migration `0024_service_types.sql` آمده‌اند.
- API محصولات و سفارش‌ها این فیلدها را برمی‌گردانند؛ اعتبارسنجی سمت سرور بر اساس نوع خدمت است.

### ظرفیت تاریخ‌دار خدمات (v338)

- جدول `service_date_capacity(product_id, service_date, capacity, booked)` در
  `migrations/0025_service_date_capacity.sql`؛ هر ردیف یعنی آن تاریخ مدیریت‌شده است و
  تاریخ بدون ردیف برای خدمات تاریخ‌دار قابل رزرو نیست. محصول بدون هیچ ردیفی همان
  رفتار موجودی سراسری قبلی را دارد.
- تریگرها رزرو را قبل از درج بررسی می‌کنند (`date_capacity_full`)، اقامت را برای هر
  شب جدا می‌شمارند، و با لغو/رد سفارش ظرفیت را آزاد می‌کنند.
- API عمومی: `GET /api/products/:id/availability?from=YYYY-MM-DD&to=YYYY-MM-DD`.
  API فروشنده: `GET/PUT/DELETE /api/seller/products/:id/availability` و
  `POST /api/seller/products/:id/availability` برای بازه‌های تکرارشونده.
- `priceItems` برای هر شب اقامت و هر تاریخ خدمت تک‌جلسه‌ای ظرفیت را بررسی می‌کند و
  خطای `409 date_unavailable` با `unavailable_dates` برمی‌گرداند.
- کارت فروشنده برای محصول دارای ظرفیت تاریخ‌دار دکمه‌های موجودی سراسری را پنهان
  می‌کند و فقط «ظرفیت تاریخ‌ها» را نشان می‌دهد؛ endpoint موجودی هم در این حالت
  `409 date_capacity_managed` می‌دهد.
- سورس `live-v211/` حالا همان باندل `v338` تولید است و روی `v339` جلو رفته؛
  اسکیمای تازه در `0026_shop_chat_and_profiles.sql` ثبت شده است.
- UI مدیر: کارت «تسویه فروشنده» (ساخت/پرداخت/لغو) و «استرداد پرداخت» (ثبت/تأیید/لغو) در تب مدیر.
- تسویه: `GET /api/seller/payouts` برای فروشنده؛ `GET/POST /api/admin/payouts` و
  `POST /api/admin/payouts/:id/pay|cancel` برای مدیر. استرداد:
  `POST /api/admin/orders/:id/refund` و `complete|cancel` روی
  `/api/admin/refunds/:id`. آزمون: `test.payouts.mjs`.
