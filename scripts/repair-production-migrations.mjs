// Production already contains the schema that 0022–0026 describe: the repo
// lost those migration files and the schema was rebuilt from live D1.
// Wrangler only skips a migration whose exact filename is in d1_migrations, so
// without recording them the next deploy would replay them and die on a
// duplicate column or table. This script records a recovered migration only
// after it proves the effect is already in production, and refuses to guess.
//
// Usage: node scripts/repair-production-migrations.mjs --config worker/wrangler.production.toml --database nejat-bede [--dry-run]

import { existsSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const arg = (name) => {
  const index = args.indexOf(name);
  return index === -1 ? '' : String(args[index + 1] || '').trim();
};
const config = arg('--config') || path.join(root, 'worker', 'wrangler.production.toml');
const dryRun = args.includes('--dry-run');
const fail = (message) => { console.error(`ERROR: ${message}`); process.exit(2); };

if (!existsSync(config)) fail(`Missing Wrangler config: ${config}`);
const toml = readFileSync(config, 'utf8');
const dbName = arg('--database') || (toml.match(/^database_name\s*=\s*"([^"]+)"/m) || [])[1];
if (!dbName) fail('Could not resolve the D1 database name.');

const wrangler = process.platform === 'win32' ? 'npx.cmd' : 'npx';
const query = (sql) => {
  const result = spawnSync(
    wrangler,
    ['wrangler', 'd1', 'execute', dbName, '--remote', '--config', config, '--json', '--command', sql],
    { encoding: 'utf8', env: process.env }
  );
  if (result.error) fail(`Could not start Wrangler: ${result.error.message}`);
  if (result.status !== 0) fail(`D1 query failed (${result.status}): ${sql}\n${result.stderr || result.stdout}`);
  const text = result.stdout || '';
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    const start = text.indexOf('[');
    const end = text.lastIndexOf(']');
    if (start === -1 || end <= start) fail(`Unparseable Wrangler JSON: ${text.slice(0, 300)}`);
    try {
      parsed = JSON.parse(text.slice(start, end + 1));
    } catch {
      fail(`Unparseable Wrangler JSON: ${text.slice(0, 300)}`);
    }
  }
  const list = Array.isArray(parsed) ? parsed : [parsed];
  const entry = list.find((item) => item && Array.isArray(item.results));
  if (!entry) fail(`Wrangler returned no rows: ${text.slice(0, 300)}`);
  return entry.results;
};
const count = (sql) => Number(query(sql)[0]?.n || 0);
const recorded = (name) => count(`SELECT COUNT(*) AS n FROM d1_migrations WHERE name='${name}'`);
const record = (name) => {
  console.log(`${dryRun ? 'Would record' : 'Recording'} ${name} as already applied`);
  if (dryRun) return;
  query(`INSERT OR IGNORE INTO d1_migrations (name) VALUES ('${name}')`);
  if (recorded(name) !== 1) fail(`Could not record ${name} in d1_migrations.`);
};

const columns = (table, names) =>
  `SELECT COUNT(*) AS n FROM pragma_table_info('${table}') WHERE name IN (${names.map((name) => `'${name}'`).join(',')})`;
const objects = (type, names) =>
  `SELECT COUNT(*) AS n FROM sqlite_master WHERE type='${type}' AND name IN (${names.map((name) => `'${name}'`).join(',')})`;

const recovered = [
  {
    name: '0022_service_products.sql',
    checks: [
      { sql: columns('products', ['kind', 'service_mode', 'duration_minutes', 'commission_rate']), expect: 4 },
      { sql: columns('order_items', ['platform_fee']), expect: 1 }
    ]
  },
  {
    name: '0023_service_booking.sql',
    checks: [
      { sql: columns('order_items', ['booking_date', 'booking_time']), expect: 2 },
      { sql: objects('index', ['idx_order_items_booking']), expect: 1 }
    ]
  },
  {
    name: '0024_service_types.sql',
    checks: [
      { sql: columns('products', ['service_type', 'service_details_json']), expect: 2 },
      { sql: columns('order_items', ['booking_end_date', 'booking_guests', 'booking_rooms', 'service_type', 'service_details_json']), expect: 5 }
    ]
  },
  {
    name: '0025_service_date_capacity.sql',
    checks: [
      { sql: objects('table', ['service_date_capacity']), expect: 1 },
      { sql: objects('index', ['idx_service_date_capacity_product_date']), expect: 1 },
      { sql: objects('trigger', ['order_item_check_service_capacity_stay', 'trg_orders_cancel_release_service_capacity']), expect: 2 }
    ]
  },
  {
    name: '0026_shop_chat_and_profiles.sql',
    checks: [
      { sql: columns('users', ['shop_enabled']), expect: 1 },
      {
        sql: objects('table', ['direct_message_clears', 'direct_message_hides', 'direct_message_pins', 'direct_message_requests', 'direct_messages', 'group_messages', 'group_read_marks', 'message_group_members', 'message_groups', 'message_reports', 'product_questions', 'seller_quick_replies', 'seller_shop_chat_pins', 'shop_chat_clears', 'shop_chat_reports', 'shop_follows', 'shop_messages', 'shop_reports', 'shop_review_reports', 'shop_reviews']),
        expect: 20
      }
    ]
  },
  {
    name: '0027_seller_payouts_and_refunds.sql',
    checks: [{ sql: objects('table', ['seller_payouts', 'seller_payout_items', 'payment_refunds']), expect: 3 }]
  }
];

for (const migration of recovered) {
  if (recorded(migration.name)) {
    console.log(`${migration.name} is already recorded`);
    continue;
  }
  const actual = migration.checks.reduce((sum, check) => sum + count(check.sql), 0);
  const expected = migration.checks.reduce((sum, check) => sum + check.expect, 0);
  if (actual === expected) record(migration.name);
  else if (actual === 0) console.log(`${migration.name} is genuinely pending; Wrangler will apply it.`);
  else fail(`${migration.name} is partially present in production (${actual}/${expected} checks); inspect it before deploying.`);
}

console.log(`Production migration history is ready for ${dbName}${dryRun ? ' (dry run)' : ''}.`);
