# DEVELOPMENT LOG — Nejat Bede

## پرونده P-005

- شناسه پرونده: P-005
- عنوان: بررسی ساختاری Migration و اسکریپت‌های استقرار
- نوع فعالیت: بررسی ساختاری و مستندسازی
- محدوده: فقط بررسی ساختاری
- اجرای Migration واقعی: انجام نشده
- استقرار عملیاتی: انجام نشده
- وضعیت: بسته و تأییدشده ـ صرفاً بررسی ساختاری

### محدوده بررسی

- 24 فایل SQL از 0001 تا 0024
- migrate-staging.yml
- اسکریپت‌های Staging و Production
- preflight-production.mjs

### محدودیت‌ها

هیچ Migration واقعی یا استقرار عملیاتی در این پرونده اجرا یا تأیید نمی‌شود.

### نتیجه

نتیجه نهایی پس از تطبیق شواهد و بررسی مستندات ثبت خواهد شد.

---

## پرونده P-006

- شناسه پرونده: P-006
- عنوان: غیرفعال‌سازی اجرای خودکار Deploy
- تاریخ: ۸ نوامبر ۲۰۲۶
- فایل تغییرکرده: .github/workflows/deploy.yml
- تغییر: جایگزینی on.push با on.workflow_dispatch
- Commit: 23174a6
- نتیجه git diff --check: بدون خطا
- وضعیت Git پس از Commit: پاک
- Push به GitHub: موفق
- Triggerهای بررسی‌شده:
  - deploy.yml: workflow_dispatch
  - diagnose-cloudflare-secret.yml: workflow_dispatch
  - migrate-staging.yml: workflow_dispatch
- Deploy واقعی: اجرا نشده
- Migration واقعی: اجرا نشده
- اصلاح workingDirectory: تکمیل‌شده در P-008 (Commit: b9b58ba)
- ارتقای Node.js به نسخه 22: تکمیل‌شده در P-008 (Commit: b9b58ba)
- مدت کار: در شواهد موجود ثبت نشده
- وضعیت: تغییر فنی ثبت و Push شده؛ مستندسازی در حال تکمیل

---

## پرونده P-008: ارتقا Node.js به 22 و افزودن workingDirectory

- شناسه پرونده: P-008
- عنوان: ارتقا Node.js به 22 و افزودن workingDirectory به deploy.yml
- تاریخ: ۸ نوامبر ۲۰۲۶
- فایل تغییرکرده: .github/workflows/deploy.yml
- تغییرات:
  - node-version: از "20" به "22"
  - workingDirectory: worker (در بخش with: wrangler-action)
- Commit: b9b58ba
- نتیجه git diff --check: بدون خطا
- وضعیت Git پس از Commit: پاک
- Push به GitHub: موفق
- Deploy واقعی: اجرا نشده
- Migration واقعی: اجرا نشده
- وضعیت: بسته و تأییدشده

---

## پرونده P-009: بهینه‌سازی Workflow تشخیصی Secretها

- شناسه پرونده: P-009
- عنوان: بهینه‌سازی diagnose-cloudflare-secret.yml با تابع مشترک
- تاریخ: ۸ نوامبر ۲۰۲۶
- فایل تغییرکرده: .github/workflows/diagnose-cloudflare-secret.yml
- تغییرات:
  - حذف کد تکراری Python
  - تبدیل به تابع مشترک `diagnose_secret`
  - بررسی هر دو Secret (API_TOKEN و ACCOUNT_ID) با یک کد یکسان
  - عدم ساخت فایل اضافی
- Commit: 8f63557
- بررسی git diff --check: موفق
- Push به GitHub: موفق
- Deploy واقعی: اجرا نشده
- Migration واقعی: اجرا نشده
- وضعیت: بسته و تأییدشده

---

## پرونده P-010: ایجاد Secretها و اجرای موفق Workflow تشخیصی

- شناسه پرونده: P-010
- عنوان: ایجاد Secretهای Cloudflare و اجرای موفق Workflow تشخیصی
- تاریخ: ۹ نوامبر ۲۰۲۶
- اقدامات انجام‌شده:
  - کشف خالی بودن Secretها در گیت‌هاب (Byte Length: 0)
  - ایجاد CLOUDFLARE_ACCOUNT_ID در Repository secrets
  - ایجاد CLOUDFLARE_API_TOKEN در Repository secrets
  - اصلاح YAML با استفاده از heredoc (<<'PY')
- Commit: 2546d31
- اجرای Workflow: #8 (Success, 7s)
- Deploy واقعی: اجرا نشده
- Migration واقعی: اجرا نشده
- وضعیت: بسته و تأییدشده

---

## پرونده P-011: سیستم به‌روزرسانی و انتشار v212

- شناسه پرونده: P-011
- عنوان: سیستم به‌روزرسانی پلتفرم و انتشار نسخه v212
- تاریخ: ۲۵ دسامبر ۲۰۲۶
- نسخه قبلی: v211 (`0.0.211`) — نسخه جدید: v212 (`0.0.212`)، سرویس‌ورکر `v212.0`

### یافته‌ها

- شماره نسخه در ۹ نقطه دستی تکرار می‌شد و هیچ بررسی هم‌خوانی وجود نداشت.
- `scripts/verify-release.mjs` سراغ `worker/index.js` می‌رفت که در مخزن نیست؛ ورودی واقعی طبق
  `worker/wrangler.toml` فایل `live-v211/index.js` است. نتیجه: `npm run release:check` از
  همان مرحله شکسته بود.
- هیچ مسیر `/api/version` و هیچ نشانه‌ای در کلاینت برای «نسخه جدید آماده است» وجود نداشت؛
  سرویس‌ورکر با `skipWaiting` نسخه تازه را فعال می‌کرد اما تب باز تا رفرش دستی همان کد قبلی را
  اجرا می‌کرد.

### تغییرات

- `live-v211/index.js`: ثابت‌های `RELEASE_VERSION` / `SW_RELEASE` / `RELEASE_DATE`، مسیر
  عمومی `GET /api/version` با `no-store` (در حالت پیکربندی ناقص هم پاسخ می‌دهد)، و
  استفاده `/api/health` از همان ثابت.
- `live-v211/sw.js`: `VERSION = 'v212.0'`، اعلام `NEJAT_UPDATE_READY` بعد از `clients.claim()`،
  کانال `NEJAT_SKIP_WAITING` و `NEJAT_GET_VERSION`.
- `live-v211/index.html`: `window.NEJAT_RELEASE`، بنر `#updateBar` با دکمه‌های
  «به‌روزرسانی»/«بعداً»، بررسی `/api/version` در سه زمان (بارگذاری، هر ۵ دقیقه،
  `visibilitychange`)، پاک‌سازی کش + `registration.update()` + reload با fallback دوثانیه‌ای،
  چیپ نسخه در فوتر (`#buildVersion`).
- `scripts/bump-version.mjs` (جدید): به‌روزرسانی هم‌زمان همه لایه‌ها.
- `scripts/verify-version.mjs` (جدید): دروازه هم‌خوانی ۱۴ لایه با مبنای `package.json`.
- `scripts/verify-release.mjs`: ورودی استقرار از wrangler و نسخه مشتق‌شده از انتشار.
- `test.update.mjs` (جدید): ۳۷ اَسِرشن برای قرارداد `/api/version`، HTML و سرویس‌ورکر.
- `test.pwa.mjs`: یافتن بلوک ثبت سرویس‌ورکر بر اساس محتوا (بلوک بررسی نسخه بعد از آن اضافه شده).
- `package.json`: نسخه `0.0.212`، اسکریپت‌های `test:update`، `verify:version`، `bump:version` و
  افزودن آن‌ها به `release:check`.
- `UPDATES.md` (جدید)، `README.md` (بخش v212)، `README_Ali.md` (پرونده P-011).
- `RELEASE-MANIFEST.json` بازسازی شد.

### آزمون‌ها

- `node test.mjs` — PASS
- `node test.pwa.mjs` — PASS (۷۰ اَسِرشن)
- `node test.update.mjs` — PASS (۳۷ اَسِرشن)
- `node scripts/verify-version.mjs` — PASS (v212؛ ۱۴ لایه)
- `node scripts/verify-release.mjs` — PASS (قبلاً شکسته بود)
- `npm run release:check` — PASS

### وضعیت

- Commit محلی: `88dafad`.
- Push به GitHub: تلاش شد، با 403 رد شد (توکن محیط فقط خواندنی است؛ هم روی
  `git push` و هم روی Git Data API). پچ آماده تحویل داده شد.
- Deploy واقعی: اجرا نشده (نیازمند Secretهای Cloudflare).
- Migration واقعی: اجرا نشده (این نسخه Migration ندارد).

## پرونده P-012 — نسخهٔ v213: هاب تنظیمات، حالت مهمان، حالت تاریک

- عنوان: بازسازی و انتشار v213 روی پایهٔ v212
- وضعیت: پیاده‌سازی و آزمون کامل؛ انتشار در همین گفتگو انجام می‌شود
- Migration جدید: ندارد

### تغییرات کد

- `live-v211/index.html`
  - بلوک `settingsCore` (منطق خالص، بدون DOM): رجیستری گروه/زیرصفحه، مسیرهای
    `#settings/<page>`، حل تم روشن/تاریک/سیستم، نشست مهمان، ماسک شماره و ایمیل،
    ترجیح‌های اعلان.
  - بخش `#settings` با فهرست گروه‌بندی‌شده و زیرصفحه‌های حساب، ورود/مهمان، حریم
    خصوصی، امنیت و نشست‌ها، اعلان‌ها، ظاهر، درباره.
  - حالت مهمان: `startGuestSessionV1` / `endGuestSessionV1`، بازنویسی
    `getCurrentAccount()` و گارد مهمان در `canOpenTab()`.
  - مسیر جمع پروفایل در `saveSocialProfile()`.
  - استایل تم با توکن و بازتنظیم کنتراست حالت تاریک.
- `live-v211/index.js` — `PATCH /api/social/profiles/:id` با محدودسازی به شناسهٔ
  خودِ کاربر؛ شکل مفرد به‌عنوان alias منسوخ؛ اعلام `Allow: GET, PATCH, OPTIONS`.
- `live-v211/manifest.json` — فیلد `version`.
- `test.settings.mjs` (جدید) — آزمون هستهٔ تنظیمات، ساختار سند، مسیر ورکر.
- `scripts/bump-version.mjs` و `scripts/verify-version.mjs` — مانیفست هم به لایه‌های
  نسخه اضافه شد.
- `package.json` — `test:settings` و افزودن آن به `release:check`.

### آزمون‌ها

- `node test.settings.mjs` — PASS
- `npm run release:check` — PASS

### وضعیت انتشار

- Push روی `main` و دیپلوی پروداکشن در همین گفتگو با تأیید صریح کاربر انجام شد.

## پرونده P-013 — بذرپاشی پست‌های رسمی فید اجتماعی

- عنوان: پر کردن فید خالی با پست‌های رسمی، به‌صورت تکرارپذیر
- وضعیت: انجام و روی D1 پروداکشن اجرا شد
- Migration جدید: `0006_official_posts.sql`، `0007_official_posts_seed_key_index.sql`

### تغییرات

- `migrations/0006_official_posts.sql` — ستون `posts.seed_key`.
- `migrations/0007_official_posts_seed_key_index.sql` — ایندکس یکتای غیرشرطی روی
  `seed_key` (SQLite برای upsert روی ایندکس شرطی، شرط را در `ON CONFLICT` هم می‌خواهد؛
  ایندکس غیرشرطی این نیاز را حذف می‌کند و `NULL` همچنان تکراری‌پذیر است).
- `scripts/seed-official-posts.mjs` — حساب رسمی بدون رمز عبور، پروفایل عمومی، هفت پست
  با شناسهٔ ثابت، upsert روی `seed_key`، بازمحاسبهٔ `post_count`، حالت‌های
  `--dry-run` / `--local` / `--verify-only` و بررسی پیش از اجرا که وجود ستون را
  کنترل می‌کند.
- `test.seed.mjs` — ۴۲ اَسِرشن روی همان SQL و روی خروجی `/api/social/feed`.
- `package.json` — `seed:official-posts` و `test:seed` و افزودن تست به `release:check`.

### اجرا و نتیجه

- `wrangler d1 migrations apply nejat-bede --remote` — 0006 و 0007 اعمال شد.
- `node scripts/seed-official-posts.mjs` — دو بار اجرا شد؛ هر دو بار ۷ پست و بدون تکرار.
- `curl -s https://nejatbede.ir/api/social/feed` — هفت پست رسمی با `display_name`
  «نجات بده · حساب رسمی» برگشت.

## پرونده P-014 — مسیر شبکهٔ اجتماعی (`/social/` → تب داخلی)

- ایراد: دکمه و تب شبکهٔ اجتماعی به `/social/` اشاره می‌کردند؛ ورکر چنین مسیری نداشت و
  پاسخ `{"ok":false,"error":"not_found"}` برمی‌گشت. بخش `#social` هم فقط یک کارت با
  همان پیوند مرده بود و هیچ‌کدام از شناسه‌هایی که رندررهای فید می‌نویسند
  (`socialFeed`، `socialPostContent`، …) در آن نبود، پس حتی با تب درست هم فیدی دیده
  نمی‌شد.
- اصلاح: بخش `#social` با فید، سازندهٔ پست، فرم پروفایل، دنبال‌کردن و درخواست‌ها
  بازسازی شد؛ تب با `showTab('social')` داخل برنامه می‌ماند؛ برای مهمان فقط فید
  نمایش داده می‌شود (`window.syncSocialGuestState`).
- ورکر: `GET|HEAD /social` و `/social/` → `308 Location: /#social`؛ متدهای دیگر ۴۰۵ با
  `Allow: GET, HEAD`.
- تست: ۱۷ اَسِرشن تازه در `test.settings.mjs` (تغییر مسیر، نبود پیوند مرده، وجود
  شناسه‌های بخش، بارگذاری فید از `/api/social/feed`).

## پرونده P-015 — سقف رسانهٔ پست از ۴ به ۲۰

- پیش از این هر پست حداکثر ۴ فایل و در صورت وجود ویدئو فقط همان یک ویدئو را می‌پذیرفت.
- `SOCIAL_MAX_MEDIA_ITEMS = 20` در بالای `live-v211/index.js`؛ تجاوز از آن با
  `400 {"error":"too_many_media","limit":20}` پاسخ می‌گیرد (قبلاً در `invalid_post`
  گم می‌شد).
- قاعدهٔ «فقط یک ویدئو» حذف شد تا کاروسل ترکیبی ممکن باشد؛ `post_type` برای ترکیب
  عکس و ویدئو `mixed` می‌شود. سقف حجم کل همان ۵۰ مگابایت است.
- رابط کاربری: برچسب «حداکثر ۲۰ مورد»، شمارندهٔ «x از ۲۰» با رنگ هشدار در صورت تجاوز،
  و همان سقف در `createSocialPost`.
- تست: ۱۸ اَسِرشن تازه در `test.settings.mjs` (۲۰ پذیرفته، ۲۱ رد، ترکیبی ۱۹+۱،
  `sort_order` یکتا، پاک نشدن شیء ذخیره‌شده در رد، هم‌خوانی عدد ورکر و صفحه).

## پرونده P-016 — کاروسل افقی فهرست‌ها

- الگو: هر فهرست یک «ریل» اسکرول‌اسنپ است (`.hrail`)، حرکت با خود مرورگر انجام
  می‌شود و اسکریپت فقط کلیدهای جهت‌دار، درگ موس و شمارنده را اضافه می‌کند. هیچ
  کتابخانه‌ای اضافه نشد.
- بخش‌ها: `#socialFeed` (یک پست در هر صفحه، `.hrail--full`)، `#customerList`،
  `#publicDiscountsList`، `#onlineShopsList`، `#classifiedFeed`، `#sellerList`،
  `#shopProfilePackages`. جدول‌های مدیریت، فهرست سفارش‌ها، سبد خرید و فرم‌ها
  عمداً کاروسل نشدند.
- بالای ۹۰۰ پیکسل ریل‌ها به گرید سه‌ستونه برمی‌گردند تا مقایسهٔ قیمت سخت نشود؛
  فقط فید در همهٔ عرض‌ها یک کارت در هر صفحه می‌ماند.
- سه ایراد که فقط با اجرای واقعی مرورگر پیدا شد: (۱) صفحه RTL است و `scrollLeft`
  منفی می‌شود، پس محاسبهٔ ایندکس با `scrollLeft/step` همیشه صفر می‌داد؛ حالا از
  لبهٔ کارت‌ها اندازه‌گیری می‌شود. (۲) قاعدهٔ `flex-basis:88%` گوشی، کارت‌های
  فید را هم ۸۸٪ می‌کرد؛ با `:not(.hrail--full)` محدود شد. (۳) شمارنده بعد از
  رندر دوبارهٔ یک ریل کهنه می‌ماند؛ حالا `upgradeHRails` برای ریل‌های سیم‌کشی‌شده
  وضعیت را تازه می‌کند.
- شمارندهٔ فید بالای کارت می‌آید تا زیر کارت تمام‌صفحه گم نشود.
- تست: ۲۰ اَسِرشن ایستا در `test.settings.mjs` و ۳۴ بررسی واقعی با Chromium
  (پیکسل ۳۹۰ و ۱۲۸۰) شامل سوایپ لمسی، درگ موس، کلیدها، اسنپ و شمارنده.
- یافتهٔ جدا (پیش از این تغییر هم روی سایت زنده وجود دارد): خطاهای
  `getCurrentAccount is not defined`، `refreshManagerAlertsV1 is not defined` و
  `escapeHtmlV101 is not defined` در کنسول صفحه.

## پرونده P-017 — دفترچهٔ صفحه (ورق زدن کل پلتفرم)

- تصمیم کلیدی: صفحه‌ها با `showTab` عوض می‌شوند، نه با اسکرول‌اسنپ بومی. اگر
  همهٔ بخش‌ها هم‌زمان در یک ریل افقی رندر می‌شدند، بخش‌های دسترسی‌دار (مدیر،
  فروشنده، سفارش‌ها) برای همه دیده می‌شدند و بارگذاری تنبل هر صفحه از کار
  می‌افتاد. پس «ورق زدن» روی همان مدل یک‌صفحه‌ای سوار شد.
- ترتیب صفحه‌ها از خود منو خوانده می‌شود (`showTab('…')` در `onclick`)، و
  `canOpenTab(id, true)` بدون توست بررسی می‌شود؛ پس دفترچه فقط صفحات مجاز را
  نشان می‌دهد (مهمان: ۸ صفحه، بدون مدیر/فروشنده/سفارش‌ها).
- سوایپ با آستانهٔ ۶۰ پیکسل و شرط غلبهٔ افقی؛ اگر حرکت از داخل ریل کارت‌ها،
  فیلد متنی یا ویدئو شروع شود، مال همان عنصر است و صفحه ورق نمی‌خورد.
- کلیدهای ← → وقتی فوکوس داخل ریل است کارت را جابه‌جا می‌کنند (`defaultPrevented`)
  و در غیر این صورت صفحه را.
- شمارنده با ارقام فارسی و نام صفحه؛ انیمیشن ورود صفحه از سمت حرکت، و خاموش
  با `prefers-reduced-motion`.
- ایراد ریز که در مرورگر دیده شد: قاعدهٔ سراسری `min-height:42px` برای همهٔ
  دکمه‌ها، نقطه‌ها را به قرص تبدیل می‌کرد؛ نقطه حالا ۲۲px ناحیهٔ لمس با یک
  دایرهٔ ۹px داخلش است.
- تست: ۱۵ اَسِرشن ایستا (جمعاً ۲۷۶) و ۴۷ بررسی واقعی مرورگر (۳۹ موبایل + ۸
  دسکتاپ) به‌علاوهٔ ۳۴ بررسی کاروسل که بدون تغییر سبز ماند.
