# 1. OBJECTIVE

یک گزینهٔ «نصب برنامه» که **همیشه و برای همهٔ کاربران** روی سایت دیده شود اضافه کنیم، به‌طوری‌که کاربر با یک لمس برنامهٔ «نجات بده» را نصب کند؛ اگر مرورگرش پنجرهٔ نصب بومی نداشت (آیفون، فایرفاکس، مرورگرهای داخل تلگرام/اینستاگرام)، همان دکمه راهنمای گام‌به‌گام نصب را نشان دهد. حالت نصب هرگز به‌صورت دائمی پنهان نمی‌شود تا هر بار که کاربر خواست (و بعد از حذف و بازگشت) بتواند دوباره نصب کند.

# 2. CONTEXT SUMMARY

پروژه: بازارگاه «نجات بده» روی Cloudflare Workers + D1. سند تک‌صفحه‌ای و PWA در `live-v211/` نگه‌داری می‌شود (نام پوشه تاریخی است؛ نسخهٔ فعلی v213).

اجزای مربوط:

| فایل | نقش امروز |
| --- | --- |
| `live-v211/index.html` (۵۶۴۳ خط) | کل رابط. هدر در خط ۶۳۶، نوار دفترچه ۶۳۸، بلوک ثبت سرویس‌ورکر ۵۰۴۶–۵۰۵۹، بلوک سیستم به‌روزرسانی ۵۰۶۱–۵۱۵۳، بلوک `settingsCore` و `settingsUi` (خطوط ۵۱۵۵–۵۶۴۰؛ نقشهٔ `PAGES` در ۵۴۷۶) |
| `live-v211/sw.js` | سرویس‌ورکر؛ `VERSION = 'v213.0'` نام کش را می‌سازد |
| `live-v211/manifest.json` | نام «نجات بده»، `display: standalone`، آیکون ۱۹۲ و ۵۱۲ maskable، `id: "/"` |
| `live-v211/index.js` | Worker؛ `RELEASE_VERSION/SW_RELEASE/RELEASE_DATE`، `/api/version`، `/api/health/config` |
| `test.pwa.mjs` | ۷۰ اَسِرشن روی مانیفست، تایپ سرو، تگ‌های `<head>` و رفتار سرویس‌ورکر |
| `test.settings.mjs` | هاب تنظیمات را از همان کد ارسال‌شده اجرا می‌کند؛ `CORE.PAGES.length === 7`، `CORE.GROUPS.length === 4`، `pagesForGroup('app').length === 2` |
| `test.update.mjs` | قرارداد `/api/version`، بنر به‌روزرسانی، پیام‌های سرویس‌ورکر |
| `scripts/bump-version.mjs` / `verify-version.mjs` | جلو بردن و تطبیق نسخه در ۱۴ لایه |
| `scripts/create-release-manifest.mjs` / `verify-manifest.mjs` / `verify-reproducibility.mjs` | هش SHA-256 فایل‌های انتشار؛ هر تغییر در `index.html` یا تست‌ها بدون بازسازی مانیفست، `release:check` را می‌شکند |
| `README.md` / `UPDATES.md` / `README_Ali.md` / `DEVELOPMENT_LOG.md` | مستندات؛ عادت پروژه: هر نسخه بخش تازه + پرونده در دفترچه |

محدودیت‌های مهم که طراحی را تعیین می‌کنند:

1. **دروازهٔ ثبت سرویس‌ورکر**: بلوک خط ۵۰۵۵ فقط وقتی `register('/sw.js')` را صدا می‌زند که `/api/health/config` مقدار `environment === 'production'` بدهد. یعنی روی لینک پیش‌نمایش (`work-1-…` / `work-2-…`) هیچ سرویس‌ورکری ثبت نمی‌شود و مرورگر هیچ‌وقت `beforeinstallprompt` نمی‌فرستد. این دروازه باید دست‌نخورده بماند (دلیلش جلوگیری از سرو پوستهٔ کهنه روی staging است)، پس دکمه باید برای این حالت هم مسیر جایگزین داشته باشد.
2. **هیچ رابط نصب در برنامه وجود ندارد**: نه `beforeinstallprompt`، نه دکمه، نه متن راهنما. تنها راه فعلی، منوی خود مرورگر است.
3. **iOS هرگز `beforeinstallprompt` نمی‌دهد** و نصب فقط از Safari ممکن است؛ کاربران معمولاً لینک را داخل تلگرام/اینستاگرام باز می‌کنند که هیچ‌کدام نصب نمی‌دهند.
4. **تست‌های شمارشی**: هر تغییری در فهرست صفحه‌های هاب تنظیمات، `test.settings.mjs` را می‌شکند، مگر اَسِرشن‌ها هم به‌روز شوند.
5. **زنجیرهٔ انتشار**: تغییر در `index.html` بدون بازسازی `RELEASE-MANIFEST.json` و بدون هم‌گام‌سازی نسخه، `release:check` را رد می‌کند.

# 3. APPROACH OVERVIEW

سه لایه، بدون کتابخانهٔ جدید و بدون تغییر دروازهٔ سرویس‌ورکر:

1. **دکمهٔ همیشه‌حاضر در هدر** (`#installAppBtn`) که در هدر چسبان (sticky) با اسکرول هم دیده می‌شود و هیچ‌وقت با `localStorage` پنهان نمی‌شود.
2. **گرفتن پنجرهٔ بومی** با `beforeinstallprompt` + `preventDefault()` و نگه‌داشتن رویداد؛ لمس دکمه `prompt()` را صدا می‌زند. `appinstalled` و `display-mode: standalone` وضعیت دکمه را هم‌گام می‌کنند.
3. **برگهٔ راهنمای جایگزین** (`#installHelp`) برای وقتی پنجرهٔ بومی وجود ندارد (iOS، فایرفاکس، مرورگر داخل تلگرام/اینستاگرام، محیط پیش‌نمایش): سه دستور کوتاه برای اندروید/کروم، آیفون/Safari، دسکتاپ + دو یادداشت (باز کردن در مرورگر واقعی؛ نصب فقط روی دامنهٔ اصلی).

چرا این طرح: هیچ‌کدام از سه لایه به پشتیبانی مرورگر یا محیط استقرار وابسته نیست، پس «همیشه» بودن گزینه تضمین می‌شود؛ و چون حالت «نصب‌شده» از وضعیت واقعی محاسبه می‌شود (نه از یک پرچم ذخیره‌شده)، کاربر بعد از حذف برنامه باز هم دکمه را می‌بیند و می‌تواند دوباره نصب کند. یک ردیف در هاب تنظیمات («تجربهٔ برنامه ← نصب اپلیکیشن») هم به‌عنوان مسیر دوم اضافه می‌شود؛ اگر دامنهٔ تغییر را باریک‌تر می‌خواهید فقط همان ردیف قابل حذف است و بقیهٔ پلن مستقل است.

# 4. IMPLEMENTATION STEPS

### گام ۱ — دکمهٔ همیشه‌حاضر در هدر
- **هدف:** گزینهٔ نصب در هر صفحه و در هر وضعیت اسکرول دیده شود.
- **روش:** در خط ۶۳۶ محتوای هدر را در یک بستهٔ تازه بپیچید تا چیدمان فعلی نشکند:
  `<header><div class="header-start"><div class="brand-mark">…بدون تغییر…</div><button type="button" id="installAppBtn" class="install-pill" aria-label="نصب برنامهٔ نجات بده" onclick="nejatInstallApp()"><svg class="ic" aria-hidden="true" focusable="false"><use href="#i-download"/></svg><span class="install-pill-text">نصب برنامه</span></button></div><div class="nav">…بدون تغییر…</div></header>`
  (آیکون `#i-download` از قبل در اسپرایت هست، خط ۵۷۶.)
- **CSS:** در یکی از بلوک‌های `<style>` موجود: `.header-start{display:flex;align-items:center;gap:10px;min-width:0}`، `.install-pill{display:inline-flex;align-items:center;gap:6px;background:#fff;color:#176b3a;border:0;border-radius:999px;padding:8px 12px;font:inherit;font-size:13px;cursor:pointer;white-space:nowrap;min-height:38px}`، حالت `[data-state="installed"]` با رنگ کم‌رنگ، و `@media(max-width:430px){.install-pill-text{display:none}.install-pill{padding:8px 10px}}` تا روی گوشی کوچک فقط آیکون بماند. رنگ‌ها از توکن برند (#176b3a / #18321f) و خوانا در `html[data-theme="dark"]`.
- **مرجع:** `live-v211/index.html` خط ۶۳۶ + بلوک‌های استایل.

### گام ۲ — برگهٔ راهنمای نصب (مارک‌آپ)
- **هدف:** مسیر جایگزین برای مرورگرهایی که پنجرهٔ نصب نمی‌دهند.
- **روش:** بلوک تازه بلافاصله پس از نوار دفترچه (خط ۶۳۸):
  `<div id="installHelp" class="install-sheet hidden" role="dialog" aria-modal="true" aria-labelledby="installHelpTitle">` با عنوان «نصب «نجات بده» روی گوشی»، دکمهٔ بستن `#installHelpClose` (`aria-label="بستن"`، آیکون `#i-x`) و سه بخش شماره‌دار:
  1. اندروید (کروم / Samsung Internet): منوی ⋮ ← «نصب برنامه» یا «افزودن به صفحهٔ اصلی».
  2. آیفون / آیپد: باید Safari باشد ← دکمهٔ اشتراک ← «Add to Home Screen».
  3. کامپیوتر (کروم / اِج): آیکون نصب در نوار آدرس یا منو ← «Install».
  به‌همراه دو یادداشت: «اگر این صفحه داخل تلگرام یا اینستاگرام باز شده، اول از منوی ⋯ گزینهٔ Open in browser را بزنید.» و «اگر از لینک پیش‌نمایش استفاده می‌کنید، نصب فقط روی دامنهٔ اصلی nejatbede.ir فعال است.»
- **CSS:** `.install-sheet{position:fixed;inset:0;z-index:70;display:grid;place-items:center;background:#0007;padding:16px}`، کارت گرد با `max-width:460px`، لیست شماره‌دار و `line-height:1.6`، `.install-sheet.hidden{display:none}`؛ در حالت تاریک پس‌زمینه/متن از توکن‌های تم.
- **مرجع:** `live-v211/index.html` بعد از خط ۶۳۸.

### گام ۳ — منطق نصب (بلوک اسکریپت تازه)
- **هدف:** اتصال دکمه به پنجرهٔ بومی و برگهٔ راهنما وقتی پنجره نیست؛ بدون هیچ پرچم «پنهان شد».
- **روش:** یک `<script id="pwaInstall">` تازه بین بلوک ۵۰۴۶–۵۰۵۹ و بلوک به‌روزرسانی (حوالی خط ۵۰۶۰):
  - `var deferred = null;` و `window.addEventListener('beforeinstallprompt', function(e){ e.preventDefault(); deferred = e; sync(); });`
  - `window.addEventListener('appinstalled', function(){ deferred = null; sync(); toast('برنامه نصب شد.'); });`
  - `isStandalone()`: `matchMedia('(display-mode: standalone)').matches || navigator.standalone === true`؛ به‌علاوه `matchMedia(...).addEventListener('change', sync)`.
  - `window.nejatInstallApp = async function ()`: اگر `isStandalone()` → پیام «برنامه از قبل نصب شده است» و بازگشت؛ اگر `deferred` → `deferred.prompt()` سپس `await deferred.userChoice`، بعد `deferred = null; sync();`؛ در غیر این صورت `openInstallSheet()`.
  - `openInstallSheet()/closeInstallSheet()`: برداشتن/گذاشتن `.hidden`، فوکوس روی دکمهٔ بستن هنگام باز شدن و برگرداندن فوکوس به `#installAppBtn` هنگام بستن؛ بستن با Esc، کلیک روی پس‌زمینه و دکمهٔ بستن.
  - `sync()`: متن دکمه را بین «نصب برنامه» و «نصب شده ✓» عوض می‌کند و `data-state` را ست می‌کند؛ دکمه هرگز `hidden` نمی‌شود.
  - برای تست‌پذیری، منطق خالص را در `window.NEJAT_INSTALL_CORE = { platform(userAgent), isStandaloneEnv({ matchMedia, navigator }), nextState(...) }` منتشر کنید (همان الگوی `settingsCore`) تا `test.pwa.mjs` بدون مرورگر اجرایش کند. `platform` باید `'ios' | 'android' | 'desktop'` و تشخیص مرورگر درون‌برنامه‌ای (`/Telegram|Instagram|FBAN|Line\//i`) را برگرداند.
- **مرجع:** `live-v211/index.html` حوالی خط ۵۰۵۹.

### گام ۴ — ردیف «نصب اپلیکیشن» در هاب تنظیمات (مسیر دوم، اختیاری)
- **هدف:** کاربری که سراغ تنظیمات می‌رود هم گزینهٔ نصب را ببیند.
- **روش:**
  1. در بلوک `settingsCore` یک صفحهٔ تازه به `PAGES` اضافه کنید: `{ key: 'install', group: 'app', title: 'نصب اپلیکیشن', icon: '…', summary: 'افزودن نجات بده به صفحهٔ اصلی گوشی' }` بعد از `appearance`.
  2. در `settingsUi` (نقشهٔ `PAGES` خط ۵۴۷۶) تابع `installPage()` را اضافه کنید که با `pageHtml(...)` یک دکمهٔ `onclick="nejatInstallApp()"`، یک خط وضعیت (نصب‌شده / نصب‌نشده از `NEJAT_INSTALL_CORE`) و همان سه دستور کوتاه را نشان دهد.
- **مرجع:** `live-v211/index.html` (`settingsCore` و خط ۵۴۷۶).
- **توجه:** این گام `test.settings.mjs` را می‌شکند تا گام ۶ اَسِرشن‌ها را به‌روز نکند؛ اگر مسیر دوم لازم نیست، این گام را حذف کنید.

### گام ۵ — هم‌گام‌سازی نسخه و مانیفست انتشار
- **هدف:** نسخهٔ تازه در همهٔ لایه‌ها یکی بماند و کش کهنهٔ کاربران نصب‌شده پاک شود.
- **روش:**
  ```bash
  node scripts/bump-version.mjs 0.0.214 --date 2026-12-26
  node scripts/verify-version.mjs      # باید ۱۴ لایه را تأیید کند
  node scripts/create-release-manifest.mjs
  ```
  `bump-version.mjs` خودش `package.json`، سه ثابت ورکر، `VERSION` سرویس‌ورکر (`v214.0`)، عنوان و `NEJAT_RELEASE` و چیپ نسخهٔ HTML، `manifest.json`، قرارداد `test.mjs` و پیش‌فرض پنج اسکریپت تأیید را عوض می‌کند — هیچ‌کدام را دستی تغییر ندهید.
- **مرجع:** `scripts/bump-version.mjs`، `scripts/verify-version.mjs`، `scripts/create-release-manifest.mjs`.

### گام ۶ — تست‌ها
- **هدف:** رفتار نصب و مسیر جایگزین قفل شود و تست‌های موجود سبز بمانند.
- **روش:**
  1. `test.pwa.mjs`: اَسِرشن‌های تازه — وجود `id="installAppBtn"` در هدر و **قبل از** `class="nav"` (یعنی بیرون از فهرست اسکرول‌شونده)، وجود `id="installHelp"` با `role="dialog"`، وجود `nejatInstallApp`، و وجود `beforeinstallprompt` + `preventDefault` + `appinstalled` + `display-mode: standalone`. سپس `NEJAT_INSTALL_CORE` را مثل `settingsCore` در `vm` اجرا کنید و بسنجید: تشخیص `ios`/`android`/`desktop`، تشخیص مرورگر درون‌برنامه‌ای، و `nextState` (نصب‌شده / آمادهٔ پنجره / راهنما).
  2. `test.settings.mjs` (فقط اگر گام ۴ انجام شد): `CORE.PAGES.length` از ۷ به ۸، `pagesForGroup('app').length` از ۲ به ۳، و `'install'` به فهرست `requiredPages` اضافه شود.
  3. اَسِرشن‌های موجود دست‌نخورده بمانند (تگ‌های `<head>`، و اینکه دروازهٔ `config.environment === 'production'` پیش از `register('/sw.js')` است).
- **مرجع:** `test.pwa.mjs` (بخش‌های `--- index.html ---` و اجرای سرویس‌ورکر)، `test.settings.mjs` خطوط ۳۷–۴۵ و ۱۱۷–۱۱۸.

### گام ۷ — مستندات
- **هدف:** رعایت عادت پروژه (هر نسخه بخش تازه + پرونده در دفترچه).
- **روش:** بخش `v214` در ابتدای `README.md` (مشکل: نبود گزینهٔ نصب؛ چه چیزی اضافه شد؛ دستورهای تأیید)، بخش «نصب اپلیکیشن» در `UPDATES.md` (+ اگر گام ۴ انجام شد، ردیف تازه در جدول زیرصفحه‌ها)، پروندهٔ `P-012` در `DEVELOPMENT_LOG.md` و گزارش پایان جلسه در `README_Ali.md` طبق قالب اجباری همان فایل.
- **مرجع:** همان چهار سند.

# 5. TESTING AND VALIDATION

خودکار:

```bash
npm run test:pwa       # باید PASS با اَسِرشن‌های بیشتر از ۷۰
npm run test:settings  # اگر گام ۴ انجام شد
npm run test:update
npm run release:check  # نسخه، مانیفست، بازتولیدپذیری و آرتیفکت باید PASS بدهند
```

انتظار: `Version verification: PASS (v214; service worker v214.0; 14 layers agree)` و `Release manifest verification: PASS (v214; …)`.

دستی، روی دامنهٔ اصلی پس از استقرار
(`PRODUCTION_BASE_URL=https://nejatbede.ir PRODUCTION_DEPLOY_CONFIRM=I_UNDERSTAND npm run deploy:production`):

1. `curl -s https://nejatbede.ir/api/version` → `version: "v214"`, `sw_version: "v214.0"`.
2. **اندروید / کروم:** دکمهٔ «نصب برنامه» در هدر دیده شود؛ لمس آن پنجرهٔ بومی نصب را باز کند؛ پس از نصب، آیکون «نجات بده» روی صفحهٔ اصلی باشد و باز شدنش در حالت standalone (بدون نوار آدرس) انجام شود.
3. **حذف و نصب دوباره:** برنامه را حذف کنید و سایت را دوباره در کروم باز کنید؛ دکمه باید همچنان دیده شود و نصب دوباره انجام شود — این همان «به دفعات» است.
4. **آیفون / Safari:** دکمه برگهٔ راهنما را باز کند، «Add to Home Screen» کار کند و برنامه در حالت standalone بالا بیاید. در کروم آیفون برگه باید توضیح دهد که باید Safari استفاده شود.
5. **مرورگر درون‌برنامه‌ای (تلگرام/اینستاگرام):** لینک را داخل تلگرام باز کنید؛ دکمه باید برگهٔ راهنما با یادداشت «Open in browser» را نشان دهد.
6. **پیش‌نمایش (`work-1-…`, `work-2-…`):** به‌دلیل دروازهٔ production پنجرهٔ بومی نمی‌آید و باید برگهٔ راهنما با یادداشت «نصب فقط روی دامنهٔ اصلی» باز شود — رفتار مورد انتظار است، نه خطا.
7. **دسترس‌پذیری:** با Tab به دکمه برسید، Enter/فاصله باز کند، Esc ببندد، فوکوس به دکمه برگردد، و در حالت تاریک متن برگه خوانا باشد.

موفقیت یعنی: دکمه در همهٔ صفحه‌ها و پس از هر بار بازدید دیده می‌شود، در همهٔ محیط‌های بالا کاربر به یک نتیجهٔ روشن می‌رسد (پنجرهٔ نصب یا دستور دقیق)، و هیچ‌کدام از تست‌های موجود `release:check` نمی‌شکند.
