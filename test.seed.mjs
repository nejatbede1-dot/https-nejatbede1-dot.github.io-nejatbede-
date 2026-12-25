// Contract tests for the official posts seed.
//
// The seed is what makes the social feed open with content, so the properties
// that matter are: it is idempotent on posts.seed_key, it heals a post that was
// deleted or edited, and everything it writes is visible to an anonymous reader
// through the same predicate the feed endpoint uses.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './live-v211/index.js';
import { buildSeedSql, OFFICIAL_POSTS, OFFICIAL_USER } from './scripts/seed-official-posts.mjs';

const root = new URL('./', import.meta.url);
const read = (path) => fs.readFileSync(new URL(path, root), 'utf8');
const byteLength = (value) => Buffer.byteLength(String(value), 'utf8');

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

// --- the seed data -------------------------------------------------------
check(OFFICIAL_POSTS.length >= 5 && OFFICIAL_POSTS.length <= 10, 'the seed must ship between five and ten official posts');
check(new Set(OFFICIAL_POSTS.map((post) => post.seedKey)).size === OFFICIAL_POSTS.length, 'every seed key must be unique');
check(OFFICIAL_POSTS.every((post) => /^[a-z0-9-]+$/.test(post.seedKey)), 'seed keys must be lowercase slugs so they survive a URL');
for (const topic of ['welcome', 'how-to-sell', 'safety-tips']) {
  check(OFFICIAL_POSTS.some((post) => post.seedKey === topic), `the seed must include the ${topic} post`);
}
check(OFFICIAL_POSTS.every((post) => post.content.trim().length > 80), 'every official post must carry real content');
check(OFFICIAL_POSTS.every((post) => byteLength(post.content) <= 2000), 'no official post may exceed the 2000 byte post limit the API enforces');
check(OFFICIAL_POSTS.every((post) => /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(post.createdAt)), 'every official post needs a deterministic timestamp');
check(new Set(OFFICIAL_POSTS.map((post) => post.createdAt)).size === OFFICIAL_POSTS.length, 'the timestamps must give the feed a stable order');
check(OFFICIAL_USER.id === 'official-nejat', 'the official account id must be stable');
check(OFFICIAL_USER.role === 'customer', 'the official account must not carry an admin role');

const sql = buildSeedSql();
check(sql.includes('ON CONFLICT(seed_key) DO UPDATE'), 'the post insert must upsert on seed_key');
check(sql.includes("'public', 1, 0,"), 'seeded posts must be published and public');
check(sql.includes('ON CONFLICT(user_id) DO UPDATE'), 'the profile insert must upsert on user_id so a rename heals');
check((sql.match(/INSERT INTO posts/g) || []).length === OFFICIAL_POSTS.length, 'one insert per official post');

// --- the seed against a real schema --------------------------------------
function freshDatabase() {
  const db = new DatabaseSync(':memory:');
  for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
    .filter((name) => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(name))
    .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
    db.exec(fs.readFileSync(new URL(`migrations/${file}`, import.meta.url), 'utf8'));
  }
  return db;
}
const count = (db, table) => Number(db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n);
const FEED_QUERY = "SELECT p.id FROM posts p JOIN users u ON u.id = p.user_id AND u.status = 'active' LEFT JOIN profiles pr ON pr.user_id = p.user_id WHERE p.is_published = 1 AND p.is_deleted = 0 AND p.visibility = 'public' AND COALESCE(pr.is_private, 0) = 0 ORDER BY p.created_at DESC, p.id DESC";

const db = freshDatabase();
check(read('migrations/0006_official_posts.sql').includes('ADD COLUMN seed_key'), 'a migration must add posts.seed_key');
check(read('migrations/0007_official_posts_seed_key_index.sql').includes('CREATE UNIQUE INDEX'), 'a migration must make the seed key unique');

db.exec(sql);
check(count(db, 'posts') === OFFICIAL_POSTS.length, 'the first seed must insert one post per topic');
check(count(db, 'users') === 1, 'the seed must create exactly one official account');
check(count(db, 'profiles') === 1, 'the seed must create exactly one official profile');
const official = db.prepare('SELECT id, phone, role, password_hash, status FROM users WHERE id = ?').get(OFFICIAL_USER.id);
check(official.status === 'active', 'the official account must be active or the feed join hides its posts');
check(official.password_hash === null, 'the official account must have no password so nobody can sign into it');
check(db.prepare('SELECT is_private FROM profiles WHERE user_id = ?').get(OFFICIAL_USER.id).is_private === 0, 'the official profile must be public');
check(db.prepare('SELECT post_count FROM profiles WHERE user_id = ?').get(OFFICIAL_USER.id).post_count === OFFICIAL_POSTS.length, 'the profile post count must match the seeded posts');

db.exec(sql);
check(count(db, 'posts') === OFFICIAL_POSTS.length, 'a second seed must not duplicate posts');
check(count(db, 'profiles') === 1, 'a second seed must not duplicate the profile');
check(count(db, 'users') === 1, 'a second seed must not duplicate the official account');

db.exec("UPDATE posts SET content = 'tampered', is_deleted = 1, visibility = 'private', is_published = 0 WHERE seed_key = 'welcome'");
db.exec("UPDATE profiles SET display_name = 'x', is_private = 1, post_count = 0 WHERE user_id = 'official-nejat'");
db.exec(sql);
const healed = db.prepare("SELECT content, is_deleted, visibility, is_published FROM posts WHERE seed_key = 'welcome'").get();
check(healed.content !== 'tampered', 're-seeding must restore an edited post');
check(Number(healed.is_deleted) === 0 && Number(healed.is_published) === 1 && healed.visibility === 'public', 're-seeding must republish a hidden post');
check(db.prepare('SELECT is_private FROM profiles WHERE user_id = ?').get(OFFICIAL_USER.id).is_private === 0, 're-seeding must restore a public profile');
check(db.prepare('SELECT post_count FROM profiles WHERE user_id = ?').get(OFFICIAL_USER.id).post_count === OFFICIAL_POSTS.length, 're-seeding must recompute the post count');

const feedIds = db.prepare(FEED_QUERY).all().map((row) => row.id);
check(feedIds.length === OFFICIAL_POSTS.length, 'an anonymous reader must see every official post');
check(feedIds[0] === 'official-welcome', 'the welcome post must lead the feed');
check(feedIds.every((id) => id.startsWith('official-')), 'every visible post must be an official seed post');

let duplicateRejected = false;
try {
  db.exec(`INSERT INTO posts (id, user_id, content, seed_key) VALUES ('duplicate-row', 'official-nejat', 'duplicate', 'welcome')`);
} catch { duplicateRejected = true; }
check(duplicateRejected, 'the unique index must reject a second row with the same seed key');

// --- the live endpoint reads the same rows --------------------------------
const request = new Request('https://example.com/api/social/feed', { headers: { Accept: 'application/json' } });
const response = await worker.fetch(request, {
  CURSOR_SECRET: 'seed-test-secret-0123456789abcdef',
  DB: {
    prepare(statement) {
      return {
        sql: statement,
        params: [],
        bind(...args) { this.params = args; return this; },
        async all() { return { results: db.prepare(this.sql).all(...this.params).map((row) => ({ ...row, media_json: row.media_json ?? '[]' })) }; },
        async first() { const row = db.prepare(this.sql).get(...this.params); return row ? { ...row } : null; }
      };
    }
  }
});
const body = await response.json();
check(response.status === 200 && body.ok === true, 'the feed endpoint must answer 200');
check(Array.isArray(body.posts) && body.posts.length === OFFICIAL_POSTS.length, 'the feed endpoint must return the official posts');
check(body.posts[0].id === 'official-welcome', 'the endpoint must return the welcome post first');
check(body.posts.every((post) => post.display_name === OFFICIAL_USER.displayName), 'every official post must carry the official display name');
check(body.posts.every((post) => Array.isArray(post.media) && post.media.length === 0), 'text-only official posts must report an empty media list');

db.exec("INSERT INTO posts (id, user_id, content, is_published) VALUES ('user-post-1', 'official-nejat', 'a', 1), ('user-post-2', 'official-nejat', 'b', 1)");
check(count(db, 'posts') === OFFICIAL_POSTS.length + 2, 'ordinary posts without a seed key must still be insertable');

console.log(`Official posts seed tests: PASS (${assertions} assertions)`);
