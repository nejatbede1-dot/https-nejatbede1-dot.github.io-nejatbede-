import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './live-v211/index.js';
import { hashToken } from './live-v211/core/crypto.js';

const html = fs.readFileSync(new URL('./live-v211/index.html', import.meta.url), 'utf8');

const db = new DatabaseSync(':memory:');
for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
  .filter((name) => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(name))
  .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
  db.exec(fs.readFileSync(new URL(`./migrations/${file}`, import.meta.url), 'utf8'));
}

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

function prepare(sql) {
  const statement = {
    sql,
    params: [],
    bind(...args) { statement.params = args; return statement; },
    async first() { const row = db.prepare(sql).get(...statement.params); return row ? { ...row } : null; },
    async all() { const rows = db.prepare(sql).all(...statement.params); return { results: rows.map((row) => ({ ...row })) }; },
    async run() {
      const result = db.prepare(sql).run(...statement.params);
      return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
    }
  };
  return statement;
}

const deletedKeys = [];
const env = {
  CURSOR_SECRET: 'social-test-secret-0123456789abcdef',
  DB: {
    prepare,
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map((statement) => {
          const result = db.prepare(statement.sql).run(...statement.params);
          return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
        });
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    }
  },
  SOCIAL_MEDIA: {
    async put() {},
    async get() { return null; },
    async delete(key) { deletedKeys.push(key); }
  }
};

const request = async (method, path, { body, token } = {}) => {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await worker.fetch(new Request('https://example.com' + path, {
    method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {})
  }), env);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json, text, allow: response.headers.get('Allow') || response.headers.get('allow') || '' };
};

const seedUser = async (id, phone, role = 'customer') => {
  db.prepare('INSERT INTO users (id, phone, role, status) VALUES (?,?,?,?)').run(id, phone, role, 'active');
  db.prepare("INSERT INTO profiles (id, user_id, display_name) VALUES (?,?,?)").run(`profile-${id}`, id, `نمایهٔ ${id}`);
  const token = id.padEnd(64, '0').slice(0, 64).replace(/[^0-9a-f]/g, '0');
  db.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?,?,?,datetime('now','+1 day'))")
    .run(`session-${id}`, id, await hashToken(token));
  return token;
};

const authorToken = await seedUser('author', '09120000001');
const otherToken = await seedUser('other', '09120000002');
const guestToken = await seedUser('guestuser', '09120000003');

// --- authorization --------------------------------------------------------
let r = await request('DELETE', '/api/social/posts/does-not-exist');
check(r.status === 401 && r.json?.error === 'unauthorized', 'deleting a post without a session must be 401');

r = await request('GET', '/api/social/posts/anything');
check(r.status === 405 && /DELETE/.test(r.allow), 'reading a single post must answer 405 and advertise DELETE');

// --- author deletes a post with media ------------------------------------
const created = await request('POST', '/api/social/posts', { body: { content: 'پست آزمایشی برای حذف', visibility: 'public' }, token: authorToken });
check(created.status === 201 && created.json?.post?.id, 'a signed-in user must be able to publish a post');
const postId = created.json.post.id;
db.prepare("INSERT INTO post_media (id, post_id, media_type, storage_key, mime_type) VALUES (?,?,?,?,?)")
  .run('media-1', postId, 'image', `social/author/${postId}.jpg`, 'image/jpeg');

let feed = await request('GET', '/api/social/feed?limit=50');
check(feed.json.posts.some((post) => post.id === postId), 'the fresh post must show up in the public feed');

r = await request('DELETE', `/api/social/posts/${postId}`, { token: otherToken });
check(r.status === 403 && r.json?.error === 'forbidden_post_target', 'another user must not be able to delete the post');
feed = await request('GET', '/api/social/feed?limit=50');
check(feed.json.posts.some((post) => post.id === postId), 'a refused deletion must leave the post in the feed');

r = await request('DELETE', `/api/social/posts/${postId}`, { token: authorToken });
check(r.status === 200 && r.json?.deleted === true, 'the author must be able to delete the post');
check(r.json?.removed_media === 1, 'the deleted post must report its removed media');

const row = db.prepare('SELECT is_deleted, is_published FROM posts WHERE id = ?').get(postId);
check(Number(row.is_deleted) === 1 && Number(row.is_published) === 0, 'a deleted post must be soft-deleted and unpublished');
check(deletedKeys.includes(`social/author/${postId}.jpg`), 'deleting a post must drop its media objects');

const profile = db.prepare("SELECT post_count FROM profiles WHERE user_id = 'author'").get();
check(Number(profile.post_count) === 0, `deleting a post must decrement the author post count (saw ${profile.post_count})`);

feed = await request('GET', '/api/social/feed?limit=50');
check(!feed.json.posts.some((post) => post.id === postId), 'a deleted post must disappear from the feed');
const ownView = await request('GET', '/api/social/profiles/author', { token: authorToken });
check(!(ownView.json?.posts || []).some((post) => post.id === postId), 'a deleted post must disappear from the author profile');

r = await request('DELETE', `/api/social/posts/${postId}`, { token: authorToken });
check(r.status === 404 && r.json?.error === 'post_not_found', 'deleting the same post twice must answer 404');

// --- feed pagination ------------------------------------------------------
for (const index of [1, 2, 3]) {
  const posted = await request('POST', '/api/social/posts', { body: { content: `پست شمارهٔ ${index}`, visibility: 'public' }, token: guestToken });
  check(posted.status === 201, `seeding post ${index} must succeed`);
}
const pageOne = await request('GET', '/api/social/feed?limit=1&offset=0');
const pageTwo = await request('GET', '/api/social/feed?limit=1&offset=1');
check(pageOne.json.posts.length === 1 && pageTwo.json.posts.length === 1, 'limit and offset must size the page');
check(pageOne.json.posts[0].id !== pageTwo.json.posts[0].id, 'the second page must not repeat the first');
check(pageOne.json.pagination.limit === 1 && pageTwo.json.pagination.offset === 1, 'the feed must echo its pagination');

r = await request('GET', '/api/social/feed?limit=0');
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a zero limit must be refused');
r = await request('GET', '/api/social/feed?limit=51');
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a limit above the cap must be refused');
r = await request('GET', '/api/social/feed?limit=5&offset=-1');
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a negative offset must be refused');

// --- the page must actually reach those routes ---------------------------
check(html.includes('async function deleteSocialPost('), 'the feed must define a delete action');
check(html.includes("apiJson('/api/social/posts/'+encodeURIComponent(id),{method:'DELETE'})"), 'the delete action must call DELETE on the post');
check(html.includes("const mine=myId&&String(p.user_id)===myId"), 'only the author own posts may offer the delete button');
check(html.includes('>حذف پست</button>'), 'the feed card must label the delete button');
check(html.includes('id="socialMoreBtn"') && html.includes('loadSocialFeed(true)'), 'the feed must offer a load-more action');
check(html.includes("'/api/social/feed?limit='+SOCIAL_FEED_PAGE+'&offset='+offset"), 'the feed must ask the server for the next page');
check(html.includes("box.insertAdjacentHTML('beforeend',html)"), 'loading more must append instead of replacing the feed');

console.log(`Social feed tests: PASS (${assertions} assertions)`);
