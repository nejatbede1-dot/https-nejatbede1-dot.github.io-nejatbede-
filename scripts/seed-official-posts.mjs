// Seeds the official posts that the social feed opens with.
//
// The feed only shows posts from an active user with a public, non-private
// profile, so the seed owns a dedicated account (`official-nejat`) plus one post
// per topic. Every post carries a stable `seed_key` (migration
// 0006_official_posts.sql) and a deterministic id, and the insert is an upsert on
// that key, so running this script again heals a deleted or edited post instead
// of adding a duplicate.
//
// Usage:
//   node scripts/seed-official-posts.mjs              # production D1
//   node scripts/seed-official-posts.mjs --local      # local wrangler D1
//   node scripts/seed-official-posts.mjs --dry-run    # print the SQL only
//   node scripts/seed-official-posts.mjs --verify-only
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const OFFICIAL_USER = {
  id: 'official-nejat',
  phone: '09000000000',
  role: 'customer',
  displayName: 'نجات بده · حساب رسمی',
  bio: 'راهنمای رسمی خرید، فروش و ایمنی در بازار نجات بده',
  avatar: '/icons/icon-192.png'
};

export const OFFICIAL_POSTS = [
  {
    seedKey: 'welcome',
    content: '👋 به شبکهٔ اجتماعی نجات بده خوش آمدید.\n\nاینجا می‌توانید تجربهٔ خرید، فروشگاه‌های محله و پیشنهادهای تخفیف را با همسایه‌ها به اشتراک بگذارید. برای شروع کافی است از بخش «تنظیمات ← ظاهر برنامه» حالت نمایش دلخواه خود را انتخاب کنید و بعد اولین پست یا آگهی خود را منتشر کنید.',
    createdAt: '2026-12-25 09:00:00'
  },
  {
    seedKey: 'how-to-sell',
    content: '🏪 چطور در نجات بده فروشنده شویم؟\n\n۱) از تب «ثبت فروشگاه» فرم را کامل کنید.\n۲) پس از تأیید، از پنل فروشنده کالا و موجودی اضافه کنید.\n۳) تصویر واقعی کالا، قیمت شفاف و بازهٔ تحویل را دقیق بنویسید.\n۴) سفارش‌ها را از «سفارش‌های من» پیگیری کنید.\n\nفروشگاه‌هایی که پاسخ‌گویی سریع دارند در فهرست پیشنهادی بیشتر دیده می‌شوند.',
    createdAt: '2026-12-25 08:30:00'
  },
  {
    seedKey: 'safety-tips',
    content: '🛡️ نکات ایمنی خرید\n\n• پرداخت را فقط از مسیر سفارش همین سایت انجام دهید؛ واریز مستقیم به کارت شخصی قابل پیگیری نیست.\n• پیش از تحویل، سالم بودن بسته و تاریخ مصرف را بررسی کنید.\n• اگر فروشنده‌ای درخواست پرداخت خارج از سایت داشت، به پشتیبانی گزارش دهید.\n• شمارهٔ تماس و آدرس فروشگاه را قبل از سفارش ببینید؛ فروشگاه بدون آدرس را جدی نگیرید.',
    createdAt: '2026-12-25 08:00:00'
  },
  {
    seedKey: 'payment-guide',
    content: '💳 پرداخت و تسویه\n\nپرداخت آنلاین پس از اتصال درگاه رسمی فعال می‌شود و تا آن زمان سفارش‌ها به‌صورت «پرداخت در محل» ثبت می‌شوند. مبلغ سفارش روی فاکتور همان صفحه‌ای است که تأیید می‌کنید؛ اگر مبلغی خارج از آن درخواست شد، پرداخت نکنید و گزارش بدهید.',
    createdAt: '2026-12-25 07:30:00'
  },
  {
    seedKey: 'delivery-guide',
    content: '🚚 ارسال و تحویل\n\nبازهٔ تحویل هر فروشگاه در صفحهٔ آن نوشته شده است. سفارش‌های محله معمولاً همان روز و سفارش‌های بین‌شهری تا چند روز کاری ارسال می‌شوند. وضعیت سفارش را از «سفارش‌های من» ببینید؛ اگر بیش از بازهٔ اعلام‌شده طول کشید، از همان صفحه پیگیری ثبت کنید.',
    createdAt: '2026-12-25 07:00:00'
  },
  {
    seedKey: 'community-rules',
    content: '🤝 قواعد جامعهٔ نجات بده\n\n• احترام، شرط اول است؛ توهین و تهدید به حذف حساب می‌انجامد.\n• تبلیغ کالای غیرمجاز و دارو بدون مجوز ممنوع است.\n• تصویر کالا باید واقعی و متعلق به خود شما باشد.\n• هر گزارشِ تخلف با ثبت زمان و شناسهٔ پست بررسی می‌شود.\n• اسپم و تکرار پست یکسان، دسترسی انتشار را محدود می‌کند.',
    createdAt: '2026-12-25 06:30:00'
  },
  {
    seedKey: 'support-hours',
    content: '⏰ پشتیبانی\n\nپشتیبانی نجات بده هر روز از ساعت ۹ تا ۲۱ پاسخ می‌دهد. برای پیگیری سریع‌تر، شمارهٔ سفارش یا شناسهٔ پست را همراه پیام بفرستید. گزارش‌های امنیتی و پرداخت جعلی در اولویت بررسی قرار می‌گیرند.',
    createdAt: '2026-12-25 06:00:00'
  }
];

const sqlText = (value) => `'${String(value).replaceAll("'", "''")}'`;
const postId = (seedKey) => `official-${seedKey}`;

export function buildSeedSql(posts = OFFICIAL_POSTS) {
  const statements = [
    `INSERT INTO users (id, phone, role, password_hash, status) VALUES (${sqlText(OFFICIAL_USER.id)}, ${sqlText(OFFICIAL_USER.phone)}, ${sqlText(OFFICIAL_USER.role)}, NULL, 'active') ON CONFLICT DO NOTHING`,
    `INSERT INTO profiles (id, user_id, display_name, bio, avatar_url, is_private) VALUES (${sqlText(OFFICIAL_USER.id + '-profile')}, ${sqlText(OFFICIAL_USER.id)}, ${sqlText(OFFICIAL_USER.displayName)}, ${sqlText(OFFICIAL_USER.bio)}, ${sqlText(OFFICIAL_USER.avatar)}, 0) ON CONFLICT(user_id) DO UPDATE SET display_name = excluded.display_name, bio = excluded.bio, avatar_url = excluded.avatar_url, is_private = 0, updated_at = CURRENT_TIMESTAMP`
  ];
  for (const post of posts) {
    statements.push(
      `INSERT INTO posts (id, user_id, content, post_type, visibility, is_published, is_deleted, seed_key, created_at, updated_at) VALUES (${sqlText(postId(post.seedKey))}, ${sqlText(OFFICIAL_USER.id)}, ${sqlText(post.content)}, 'text', 'public', 1, 0, ${sqlText(post.seedKey)}, ${sqlText(post.createdAt)}, CURRENT_TIMESTAMP) ON CONFLICT(seed_key) DO UPDATE SET content = excluded.content, post_type = excluded.post_type, visibility = 'public', is_published = 1, is_deleted = 0, updated_at = CURRENT_TIMESTAMP`
    );
  }
  statements.push(
    `UPDATE profiles SET post_count = (SELECT COUNT(*) FROM posts WHERE user_id = ${sqlText(OFFICIAL_USER.id)} AND is_published = 1 AND is_deleted = 0), updated_at = CURRENT_TIMESTAMP WHERE user_id = ${sqlText(OFFICIAL_USER.id)}`
  );
  return statements.join(';\n') + ';\n';
}

const VERIFY_SQL = [
  `SELECT COUNT(*) AS seeded FROM posts WHERE seed_key IS NOT NULL AND is_deleted = 0`,
  `SELECT COUNT(*) AS feed FROM posts p JOIN users u ON u.id = p.user_id AND u.status = 'active' LEFT JOIN profiles pr ON pr.user_id = p.user_id WHERE p.is_published = 1 AND p.is_deleted = 0 AND p.visibility = 'public' AND COALESCE(pr.is_private, 0) = 0`,
  `SELECT p.seed_key, p.id, pr.display_name FROM posts p JOIN users u ON u.id = p.user_id AND u.status = 'active' LEFT JOIN profiles pr ON pr.user_id = p.user_id WHERE p.seed_key IS NOT NULL AND p.is_deleted = 0 ORDER BY p.created_at DESC`
].join(';\n');

function fail(message, code = 2) {
  console.error(`ERROR: ${message}`);
  process.exit(code);
}

function runWrangler(args, { capture = false, echo = true } = {}) {
  const result = spawnSync('npx', ['wrangler', ...args], {
    cwd: root,
    encoding: 'utf8',
    env: process.env,
    stdio: capture ? 'pipe' : 'inherit'
  });
  if (result.error) fail(`Could not start wrangler: ${result.error.message}`);
  if (capture && echo) {
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
  }
  if (result.status !== 0) fail(`wrangler ${args.slice(0, 2).join(' ')} exited with ${result.status}.`);
  return result;
}

function parseJsonRows(stdout) {
  const start = stdout.indexOf('[');
  const end = stdout.lastIndexOf(']');
  if (start === -1 || end <= start) fail('wrangler did not return JSON output.');
  let parsed;
  try { parsed = JSON.parse(stdout.slice(start, end + 1)); } catch { fail('wrangler JSON output could not be parsed.'); }
  const rows = [];
  for (const chunk of parsed) for (const row of chunk.results || []) rows.push(row);
  return rows;
}

const args = process.argv.slice(2);
const local = args.includes('--local');
const dryRun = args.includes('--dry-run');
const verifyOnly = args.includes('--verify-only');
const configArg = args.find((arg) => arg.startsWith('--config='));
const configPath = configArg ? configArg.slice('--config='.length) : path.join('worker', local ? 'wrangler.toml' : 'wrangler.production.toml');

function main() {
  if (!process.env.CLOUDFLARE_API_TOKEN && !local && !dryRun) {
    fail('CLOUDFLARE_API_TOKEN is required for a remote seed (the script never stores it).', 3);
  }
  const toml = readFileSync(path.join(root, configPath), 'utf8');
  const dbName = (toml.match(/^database_name\s*=\s*"([^"]+)"/m) || [])[1];
  if (!dbName) fail(`${configPath} does not declare a database_name.`);
  const target = local ? ['--local'] : ['--remote'];
  const base = ['d1', 'execute', dbName, ...target, '--config', configPath, '--yes'];
  console.log(`Seed target: ${dbName} (${local ? 'local' : 'remote production'}) via ${configPath}`);

  const schema = parseJsonRows(runWrangler([...base, '--json', '--command', "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'posts'"], { capture: true, echo: false }).stdout);
  if (!/seed_key/.test(String(schema[0]?.sql || ''))) {
    fail('The posts table has no seed_key column. Apply migrations first: npx wrangler d1 migrations apply ' + dbName + ' ' + (local ? '--local' : '--remote') + ' --config ' + configPath, 4);
  }

  const sql = buildSeedSql();
  if (dryRun) {
    console.log(`-- ${OFFICIAL_POSTS.length} official posts, idempotent on posts.seed_key`);
    process.stdout.write(sql);
    console.log('Dry run: nothing was written.');
    return;
  }

  if (!verifyOnly) {
    const file = path.join(tmpdir(), `nejat-official-posts-${process.pid}.sql`);
    writeFileSync(file, sql, 'utf8');
    try {
      runWrangler([...base, '--file', file]);
    } finally {
      try { unlinkSync(file); } catch {}
    }
    console.log(`Seed executed: ${OFFICIAL_POSTS.length} official posts upserted on seed_key.`);
  }

  const rows = parseJsonRows(runWrangler([...base, '--json', '--command', VERIFY_SQL], { capture: true }).stdout);
  const seeded = Number(rows[0]?.seeded || 0);
  const feed = Number(rows[1]?.feed || 0);
  console.log(`Verification: ${seeded} seeded posts, ${feed} posts visible in the public feed.`);
  for (const row of rows.slice(2)) console.log(`  - ${row.seed_key} → ${row.id} (${row.display_name})`);
  if (seeded < OFFICIAL_POSTS.length) fail(`Expected at least ${OFFICIAL_POSTS.length} seeded posts, found ${seeded}.`);
  if (feed < OFFICIAL_POSTS.length) fail(`The public feed only exposes ${feed} posts; the official account or its visibility is wrong.`);
  console.log('Official posts seed: PASS');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
