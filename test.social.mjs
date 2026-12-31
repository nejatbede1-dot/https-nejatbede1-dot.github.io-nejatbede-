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
const adminToken = await seedUser('adminuser', '09120000004', 'admin');

// --- authorization --------------------------------------------------------
let r = await request('DELETE', '/api/social/posts/does-not-exist');
check(r.status === 401 && r.json?.error === 'unauthorized', 'deleting a post without a session must be 401');

r = await request('GET', '/api/social/posts/anything');
check(r.status === 404 && r.json?.error === 'post_not_found', 'reading a missing post must be 404, not a leak');
r = await request('PUT', '/api/social/posts/anything');
check(r.status === 405 && /GET/.test(r.allow) && /DELETE/.test(r.allow), 'other methods must advertise GET and DELETE');

// --- avatar: one deterministic slot per user ----------------------------
const avatarFiles = new Map();
const avatarEnv = { ...env, SOCIAL_MEDIA: {
  async put(key, bytes, options) { avatarFiles.set(key, { bytes, type: options?.httpMetadata?.contentType || '' }); },
  async get(key) { const item = avatarFiles.get(key); return item ? { body: item.bytes, size: item.bytes.byteLength, httpMetadata: { contentType: item.type } } : null; },
  async delete(key) { avatarFiles.delete(key); }
} };
const avatarFetch = (method, path, { token, form, headers } = {}) => worker.fetch(new Request('https://example.com' + path, {
  method, headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(headers || {}) }, ...(form ? { body: form } : {})
}), avatarEnv);
const jpegFile = (name = 'avatar.jpg') => new File([new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0x10])], name, { type: 'image/jpeg' });

let avatarForm = new FormData();
avatarForm.append('avatar', jpegFile());
let avatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { form: avatarForm });
check(avatarUp.status === 401, 'uploading an avatar must require a session');
avatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { token: authorToken, headers: { 'Content-Type': 'application/json' }, form: '{}' });
check(avatarUp.status === 415 && (await avatarUp.json())?.error === 'content_type_required', 'an avatar upload must be multipart');
avatarForm = new FormData();
avatarForm.append('avatar', new File([new Uint8Array([1, 2, 3])], 'a.txt', { type: 'text/plain' }));
avatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { token: authorToken, form: avatarForm });
check(avatarUp.status === 400 && (await avatarUp.json())?.error === 'unsupported_avatar', 'a non-image avatar must be refused');
avatarForm = new FormData();
avatarForm.append('avatar', new File([new Uint8Array(2 * 1024 * 1024 + 1)], 'big.jpg', { type: 'image/jpeg' }));
avatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { token: authorToken, form: avatarForm });
check(avatarUp.status === 400 && (await avatarUp.json())?.error === 'avatar_too_large', 'an oversized avatar must be refused');
avatarForm = new FormData();
avatarForm.append('avatar', new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 0])], 'fake.jpg', { type: 'image/jpeg' }));
avatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { token: authorToken, form: avatarForm });
check(avatarUp.status === 400 && (await avatarUp.json())?.error === 'invalid_media_content', 'a spoofed image type must be refused');
avatarForm = new FormData();
avatarForm.append('avatar', jpegFile());
avatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { token: authorToken, form: avatarForm });
const avatarPayload = await avatarUp.json();
check(avatarUp.status === 201 && /^\/api\/social\/avatars\/author\?v=\d+$/.test(avatarPayload?.avatar_url || ''), 'the author must be able to set an avatar');
check(avatarFiles.has('social/avatars/author'), 'the avatar must land at one deterministic key');
let avatarRead = await avatarFetch('GET', '/api/social/avatars/author');
check(avatarRead.status === 200 && (avatarRead.headers.get('Content-Type') || '').startsWith('image/jpeg'), 'anyone may read a public avatar');
avatarRead = await avatarFetch('HEAD', '/api/social/avatars/author');
check(avatarRead.status === 200, 'an avatar must answer HEAD');
const profileWithAvatar = await request('GET', '/api/social/profiles/author', { token: guestToken });
check((profileWithAvatar.json?.profile?.avatar_url || '').startsWith('/api/social/avatars/author'), 'the profile must carry the avatar url');
avatarUp = await avatarFetch('DELETE', '/api/social/profile/avatar', { token: authorToken });
check(avatarUp.status === 200 && (await avatarUp.json())?.avatar_url === null, 'the author must be able to remove the avatar');
check(!avatarFiles.has('social/avatars/author'), 'removing an avatar must delete the object');
avatarRead = await avatarFetch('GET', '/api/social/avatars/author');
check(avatarRead.status === 404, 'a removed avatar must be 404');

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

const walk = [];
let feedCursor = '';
for (let hop = 0; hop < 20; hop += 1) {
  const page = await request('GET', '/api/social/feed?limit=2' + (feedCursor ? '&before=' + encodeURIComponent(feedCursor) : ''));
  check(page.status === 200, 'the cursor walk must not fail');
  for (const post of page.json.posts) walk.push(post.id);
  feedCursor = page.json.pagination.next_cursor;
  if (!feedCursor) break;
}
check(new Set(walk).size === walk.length, 'a cursor walk must never repeat a post');
const byOffset = await request('GET', '/api/social/feed?limit=50&offset=0');
check(walk.join(',') === byOffset.json.posts.map((post) => post.id).join(','), 'the cursor walk must equal the offset walk');
check(byOffset.json.pagination.has_more === false || byOffset.json.posts.length === 50, 'has_more must agree with the page size');
r = await request('GET', '/api/social/feed?before=not-a-cursor');
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a malformed cursor must be refused');

// --- the page must actually reach those routes ---------------------------
check(html.includes('async function deleteSocialPost('), 'the feed must define a delete action');
check(html.includes("apiJson('/api/social/posts/'+encodeURIComponent(id),{method:'DELETE'})"), 'the delete action must call DELETE on the post');
check(html.includes("const mine=myId&&String(p.user_id)===myId"), 'only the author own posts may offer the delete button');
check(html.includes('>حذف پست</button>'), 'the feed card must label the delete button');
check(html.includes('id="socialMoreBtn"') && html.includes('loadSocialFeed(true)'), 'the feed must offer a load-more action');
check(html.includes("'&before='+encodeURIComponent(cursor)") && html.includes("'&sort='+encodeURIComponent(socialFeedSort||'recent')"), 'the timeline must keep the cursor and every request must name its order');
check(html.includes("'&offset='+(more?socialFeedOffset:0)"), 'the ranked river must page by offset');
check(html.includes('socialFeedCursor=(d.pagination&&d.pagination.next_cursor)'), 'the feed must remember where it stopped');
check(html.includes("box.insertAdjacentHTML('beforeend',html)"), 'loading more must append instead of replacing the feed');

// --- people discovery -----------------------------------------------------
let people = await request('GET', '/api/social/people?limit=12', { token: guestToken });
check(people.status === 200 && Array.isArray(people.json?.people), 'discovery must return a people list');
check(!people.json.people.some((person) => person.user_id === 'guestuser'), 'discovery must leave the viewer out of the list');
check(people.json.people.every((person) => Number(person.is_following) === 0), 'nobody is followed before the first follow');

let searched = await request('GET', '/api/social/people?q=' + encodeURIComponent('author'), { token: guestToken });
check(searched.json.people.length === 1 && searched.json.people[0].user_id === 'author', 'searching a name must narrow the list to that user');
searched = await request('GET', '/api/social/people?q=' + encodeURIComponent('هیچ‌کس'), { token: guestToken });
check(searched.json.people.length === 0, 'a name nobody has must return an empty list');

r = await request('GET', '/api/social/people?limit=99');
check(r.status === 400 && r.json?.error === 'invalid_limit', 'a limit above the cap must be refused');
r = await request('POST', '/api/social/people');
check(r.status === 405 && /GET/.test(r.allow), 'discovery is read-only');

db.prepare("UPDATE profiles SET is_private = 1 WHERE user_id = 'other'").run();
people = await request('GET', '/api/social/people?limit=12', { token: guestToken });
check(!people.json.people.some((person) => person.user_id === 'other'), 'a private profile must stay out of discovery');
db.prepare("UPDATE profiles SET is_private = 0 WHERE user_id = 'other'").run();

// --- following list and unfollow ------------------------------------------
r = await request('GET', '/api/social/following');
check(r.status === 401 && r.json?.error === 'unauthorized', 'the followed list needs a session');

r = await request('POST', '/api/social/follow/author', { body: {}, token: guestToken });
check(r.status === 200 && r.json?.following === true, 'following a public profile must take effect immediately');
let following = await request('GET', '/api/social/following', { token: guestToken });
check(following.json.following.some((person) => person.user_id === 'author'), 'the followed list must include the new follow');
people = await request('GET', '/api/social/people?limit=24', { token: guestToken });
check(Number(people.json.people.find((person) => person.user_id === 'author').is_following) === 1, 'discovery must mark profiles the viewer already follows');

const authorProfile = await request('GET', '/api/social/profiles/author', { token: guestToken });
check(Number(authorProfile.json?.profile?.is_following) === 1, 'the public profile must report the follow state');
check(Array.isArray(authorProfile.json?.posts), 'the public profile must carry the posts of that user');

r = await request('DELETE', '/api/social/follow/author', { token: guestToken });
check(r.status === 200 && r.json?.following === false, 'unfollowing must take effect immediately');
following = await request('GET', '/api/social/following', { token: guestToken });
check(!following.json.following.some((person) => person.user_id === 'author'), 'the followed list must drop the removed follow');

// --- the three sections must reach the page -------------------------------
check(html.includes('id="socialPeopleQuery"') && html.includes('async function loadSocialPeople('), 'the page must offer people search');
check(html.includes('id="socialPublicCard"') && html.includes('async function openSocialProfile(userId)'), 'the page must open a user profile');
check(html.includes('onclick="openSocialProfile(') && html.includes('👤 '), 'the feed author must open that profile');
check(html.includes('id="socialMyStats"') && html.includes('id="socialMyPosts"') && html.includes('id="socialMyFollowing"'), 'my profile must show stats, my posts and my follows');
check(html.includes("loadSocialFollowList('following')") && html.includes("loadSocialFollowList('followers')"), 'my profile must read both follow lists');
check(html.includes('data-follow-id=') && html.includes('async function toggleFollowUser(button)'), 'follow buttons must be wired to the follow endpoint');
check(html.includes('async function deleteMySocialPost('), 'my posts must be deletable from the profile');

// --- edition: fixing a post without losing it ----------------------------
const editable = await request('POST', '/api/social/posts', { body: { content: 'متن اولیه', visibility: 'public' }, token: authorToken });
const editableId = editable.json.post.id;
r = await request('PATCH', `/api/social/posts/${editableId}`, { body: { content: 'متن اصلاح‌شده' }, token: otherToken });
check(r.status === 403 && r.json?.error === 'forbidden_post_target', 'another user must not edit my post');
r = await request('PATCH', `/api/social/posts/${editableId}`, { body: { content: '   ' }, token: authorToken });
check(r.status === 400 && r.json?.error === 'invalid_post', 'an empty edit must be refused');
r = await request('PATCH', `/api/social/posts/${editableId}`, { body: { content: 'x'.repeat(2001) }, token: authorToken });
check(r.status === 400 && r.json?.error === 'invalid_post', 'an over-long edit must be refused');
r = await request('PATCH', '/api/social/posts/does-not-exist', { body: { content: 'سلام' }, token: authorToken });
check(r.status === 404 && r.json?.error === 'post_not_found', 'editing a missing post must be 404');
const noJson = await worker.fetch(new Request(`https://example.com/api/social/posts/${editableId}`, { method: 'PATCH', headers: { Authorization: `Bearer ${authorToken}` }, body: 'content=x' }), env);
check(noJson.status === 415, 'editing without a JSON body must be 415');
r = await request('PATCH', `/api/social/posts/${editableId}`, { body: { content: 'متن اولیه' }, token: authorToken });
check(r.status === 200 && r.json?.edited === false, 'an unchanged edit must report that nothing moved');
db.prepare("UPDATE posts SET edited_at = NULL WHERE id = ?").run(editableId);
r = await request('PATCH', `/api/social/posts/${editableId}`, { body: { content: 'متن تازه', visibility: 'followers' }, token: authorToken });
check(r.status === 200 && r.json?.edited === true && r.json?.post?.content === 'متن تازه', 'the author must be able to edit the text');
check(r.json?.post?.visibility === 'followers', 'the author must be able to narrow the audience');
const editedRow = db.prepare('SELECT content, visibility, edited_at, post_type, like_count FROM posts WHERE id = ?').get(editableId);
check(editedRow.content === 'متن تازه' && editedRow.visibility === 'followers' && editedRow.edited_at, 'the edit must be stored with its timestamp');
check(editedRow.post_type === 'text', 'an edit must not change the post type');
feed = await request('GET', '/api/social/feed?limit=50');
check(!feed.json.posts.some((post) => post.id === editableId), 'a narrowed post must leave the public feed');

// --- comments: the author and the post owner can remove one --------------
const talked = await request('POST', '/api/social/posts', { body: { content: 'پست برای دیدگاه‌ها', visibility: 'public' }, token: authorToken });
const talkedId = talked.json.post.id;
const guestComment = await request('POST', `/api/social/posts/${talkedId}/comments`, { body: { content: 'دیدگاه مهمان' }, token: guestToken });
const guestCommentId = guestComment.json.comment.id;
const otherComment = await request('POST', `/api/social/posts/${talkedId}/comments`, { body: { content: 'دیدگاه دیگری' }, token: otherToken });
const otherCommentId = otherComment.json.comment.id;
let comments = await request('GET', `/api/social/posts/${talkedId}/comments`);
check(comments.json.comments.length === 2, 'both comments must be listed');
check(Number(db.prepare('SELECT comment_count FROM posts WHERE id = ?').get(talkedId).comment_count) === 2, 'the post counter must follow the comments');

r = await request('DELETE', `/api/social/posts/${talkedId}/comments/${guestCommentId}`);
check(r.status === 401 && r.json?.error === 'unauthorized', 'deleting a comment without a session must be 401');
r = await request('DELETE', `/api/social/posts/${talkedId}/comments/${guestCommentId}`, { token: authorToken });
check(r.status === 200 && r.json?.deleted === true, 'the post owner must be able to remove a comment');
check(Number(db.prepare('SELECT is_deleted FROM post_comments WHERE id = ?').get(guestCommentId).is_deleted) === 1, 'a removed comment must be soft-deleted');
comments = await request('GET', `/api/social/posts/${talkedId}/comments`);
check(comments.json.comments.length === 1 && comments.json.comments[0].id === otherCommentId, 'a removed comment must vanish from the thread');
check(Number(db.prepare('SELECT comment_count FROM posts WHERE id = ?').get(talkedId).comment_count) === 1, 'removing a comment must decrement the counter');
r = await request('DELETE', `/api/social/posts/${talkedId}/comments/${guestCommentId}`, { token: authorToken });
check(r.status === 200 && r.json?.already_deleted === true, 'a second removal must be idempotent');
check(Number(db.prepare('SELECT comment_count FROM posts WHERE id = ?').get(talkedId).comment_count) === 1, 'a repeated removal must not decrement twice');
r = await request('DELETE', `/api/social/posts/${talkedId}/comments/${otherCommentId}`, { token: guestToken });
check(r.status === 403 && r.json?.error === 'forbidden_comment_target', 'an unrelated user must not remove someone else\'s comment');
r = await request('DELETE', `/api/social/posts/${talkedId}/comments/${otherCommentId}`, { token: otherToken });
check(r.status === 200 && r.json?.deleted === true, 'the comment author must be able to remove their own comment');
r = await request('DELETE', `/api/social/posts/${talkedId}/comments/does-not-exist`, { token: authorToken });
check(r.status === 404 && r.json?.error === 'comment_not_found', 'removing a missing comment must be 404');

// --- followers: my own audience, nobody else's ---------------------------
db.prepare("DELETE FROM follows").run();
db.prepare("INSERT INTO follows (follower_user_id, followed_user_id) VALUES ('other','author')").run();
db.prepare("INSERT INTO follows (follower_user_id, followed_user_id) VALUES ('guestuser','author')").run();
db.prepare("INSERT INTO follows (follower_user_id, followed_user_id) VALUES ('author','other')").run();
r = await request('GET', '/api/social/followers');
check(r.status === 401 && r.json?.error === 'unauthorized', 'the follower list must require a session');
r = await request('GET', '/api/social/followers', { token: authorToken });
const followerIds = (r.json?.followers || []).map((person) => person.user_id).sort();
check(r.status === 200 && followerIds.length === 2 && followerIds.includes('other') && followerIds.includes('guestuser'), 'my followers must list exactly who follows me');
check(Number(r.json.followers.find((person) => person.user_id === 'other').is_following) === 1, 'a follower I follow back must be marked as followed');
check(Number(r.json.followers.find((person) => person.user_id === 'guestuser').is_following) === 0, 'a follower I do not follow must be marked as such');
r = await request('GET', '/api/social/followers', { token: guestToken });
check(!(r.json?.followers || []).some((person) => person.user_id === 'other'), 'the follower list must never leak another account\'s audience');

// --- the three sections must reach the page ------------------------------
check(html.includes('id="socialMyFollowers"') && html.includes("loadSocialFollowList('followers')"), 'my profile must show who follows me');
check(html.includes('async function deleteSocialComment(') && html.includes('/comments/'), 'the page must delete a comment through the API');
check(html.includes('async function editSocialPost(') && html.includes('async function editSocialPostCard('), 'the page must edit a post');
check(html.includes('data-post-content=') && html.includes('editSocialPostCard(this)'), 'the edit button must find its post text on the card');
check(!html.includes('💬'), 'the feed counter must read in words instead of an emoji that renders as a box on desktop');
check(html.includes('ویرایش‌شده') && html.includes('post.edited_at'), 'an edited post must look edited');

// --- notifications: the bell that brings people back --------------------
db.prepare('DELETE FROM notifications').run();
const bellPost = await request('POST', '/api/social/posts', { body: { content: 'پست برای اعلان‌ها', visibility: 'public' }, token: authorToken });
const bellPostId = bellPost.json.post.id;

r = await request('GET', '/api/social/notifications');
check(r.status === 401 && r.json?.error === 'unauthorized', 'the bell must require a session');
r = await request('GET', '/api/social/notifications?limit=99', { token: authorToken });
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'the bell must refuse an absurd page size');
r = await worker.fetch(new Request('https://example.com/api/social/notifications', { method: 'PUT', headers: { Authorization: `Bearer ${authorToken}` } }), env);
check(r.status === 405 && /GET/.test(r.headers.get('Allow') || ''), 'the bell must advertise GET only');

await request('POST', `/api/social/posts/${bellPostId}/like`, { token: otherToken });
let bell = await request('GET', '/api/social/notifications', { token: authorToken });
check(bell.json.notifications.length === 1 && bell.json.notifications[0].kind === 'like', 'a like must ring the author bell');
check(bell.json.notifications[0].actor_user_id === 'other' && bell.json.notifications[0].actor_name, 'the bell must name the actor');
check(bell.json.notifications[0].post_snippet.includes('پست برای اعلان‌ها'), 'a like must carry the post it happened on');
check(bell.json.unread === 1, 'the unread counter must follow the new event');

await request('DELETE', `/api/social/posts/${bellPostId}/like`, { token: otherToken });
await request('POST', `/api/social/posts/${bellPostId}/like`, { token: otherToken });
bell = await request('GET', '/api/social/notifications', { token: authorToken });
check(bell.json.notifications.length === 1, 'like-unlike-like must not stack duplicate bells');

await request('POST', `/api/social/posts/${bellPostId}/like`, { token: authorToken });
bell = await request('GET', '/api/social/notifications', { token: authorToken });
check(bell.json.notifications.filter((n) => n.actor_user_id === 'author').length === 0, 'liking my own post must not notify me');

await request('POST', `/api/social/posts/${bellPostId}/comments`, { body: { content: 'دیدگاه برای اعلان' }, token: guestToken });
bell = await request('GET', '/api/social/notifications', { token: authorToken });
const commentBell = bell.json.notifications.find((n) => n.kind === 'comment');
check(Boolean(commentBell) && commentBell.actor_user_id === 'guestuser', 'a comment must ring the author bell');
check(commentBell.comment_id, 'a comment bell must point at the comment');
const bellCommentId = commentBell.comment_id;

// --- the bell pages, so an old like is not lost forever ------------------
const bellPageOne = await request('GET', '/api/social/notifications?limit=1&offset=0', { token: authorToken });
const bellPageTwo = await request('GET', '/api/social/notifications?limit=1&offset=1', { token: authorToken });
check(bellPageOne.json.notifications.length === 1 && bellPageOne.json.pagination?.limit === 1 && bellPageOne.json.pagination?.offset === 0, 'the bell must accept a page window');
check(bellPageOne.json.pagination.has_more === true, 'a longer bell must advertise another page');
check(bellPageTwo.json.notifications.length === 1 && bellPageOne.json.notifications[0].id !== bellPageTwo.json.notifications[0].id, 'the second bell page must not repeat the first');
r = await request('GET', '/api/social/notifications?offset=-1', { token: authorToken });
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a negative bell offset must be refused');

// A reply answers a person, so that person must hear it — the post owner is not
// the only one with a stake in the thread.
await request('POST', `/api/social/posts/${bellPostId}/comments`, { body: { content: 'پاسخ برای اعلان', parent_id: bellCommentId }, token: otherToken });
const replyBell = await request('GET', '/api/social/notifications', { token: guestToken });
const replyNotice = replyBell.json.notifications.find((n) => n.kind === 'reply');
check(Boolean(replyNotice) && replyNotice.actor_user_id === 'other' && replyNotice.comment_id, 'a reply must ring the author of the answered comment');
bell = await request('GET', '/api/social/notifications', { token: authorToken });
check(bell.json.notifications.some((n) => n.kind === 'comment' && n.actor_user_id === 'other'), 'the post owner must also hear about a reply');
await request('POST', `/api/social/posts/${bellPostId}/comments`, { body: { content: 'پاسخ به خودم', parent_id: bellCommentId }, token: guestToken });
const selfReplyBell = await request('GET', '/api/social/notifications', { token: guestToken });
check(!selfReplyBell.json.notifications.some((n) => n.kind === 'reply' && n.actor_user_id === 'guestuser'), 'answering my own comment must not notify me');

db.prepare("DELETE FROM follows WHERE follower_user_id = 'other' AND followed_user_id = 'author'").run();
db.prepare("UPDATE profiles SET is_private = 1 WHERE user_id = 'author'").run();
const asked = await request('POST', '/api/social/follow/author', { token: otherToken });
check(asked.json?.request_pending === true, 'a private profile must receive a follow request');
const pendingProfile = await request('GET', '/api/social/profiles/author', { token: otherToken });
check(Number(pendingProfile.json?.profile?.request_pending) === 1, 'a pending request must show on the private profile');
check(Number(pendingProfile.json?.profile?.is_following) === 0, 'a pending request is not a follow yet');
bell = await request('GET', '/api/social/notifications', { token: authorToken });
check(bell.json.notifications.some((n) => n.kind === 'follow_request' && n.actor_user_id === 'other'), 'a follow request must ring the bell');
await request('POST', '/api/social/follow-requests/other/accept', { token: authorToken });
const acceptedProfile = await request('GET', '/api/social/profiles/author', { token: otherToken });
check(Number(acceptedProfile.json?.profile?.request_pending) === 0 && Number(acceptedProfile.json?.profile?.is_following) === 1, 'accepting must clear the pending flag');
const acceptedBell = await request('GET', '/api/social/notifications', { token: otherToken });
check(acceptedBell.json.notifications.some((n) => n.kind === 'follow' && n.actor_user_id === 'author'), 'an accepted request must tell the follower');
db.prepare("UPDATE profiles SET is_private = 0 WHERE user_id = 'author'").run();

const before = (await request('GET', '/api/social/notifications', { token: authorToken })).json.unread;
r = await request('POST', '/api/social/notifications/read', { token: authorToken });
check(r.status === 200 && r.json?.marked === before, 'marking read must cover every unread bell');
bell = await request('GET', '/api/social/notifications', { token: authorToken });
check(bell.json.unread === 0, 'after marking read the counter must be zero');
check(bell.json.notifications.every((n) => Number(n.is_read) === 1), 'read bells must stay in the list, marked read');
r = await request('POST', '/api/social/notifications/read', { token: authorToken });
check(r.status === 200 && r.json?.marked === 0, 'marking read twice must be a no-op');
r = await request('POST', '/api/social/notifications/read');
check(r.status === 401, 'marking read must require a session');

check(html.includes('id="socialNotifications"') && html.includes('async function loadSocialNotifications('), 'the page must show the bell');
check(html.includes('async function markSocialNotificationsRead(') && html.includes("apiJson('/api/social/notifications/read'"), 'the page must mark bells read');
check(html.includes('loadSocialNotifications()') && html.includes('socialUnreadBadge'), 'the bell must load with the social tab and show a counter');

// --- search: public words only, tags included ---------------------------
const searchPost = await request('POST', '/api/social/posts', { body: { content: 'پست عمومی با #نجات برای جستجو', visibility: 'public' }, token: authorToken });
const searchPostId = searchPost.json.post.id;
await request('POST', '/api/social/posts', { body: { content: 'راز خصوصی #نجات', visibility: 'private' }, token: otherToken });
r = await request('GET', '/api/social/search?q=');
check(r.status === 400 && r.json?.error === 'invalid_query', 'an empty search must be refused');
let found = await request('GET', '/api/social/search?q=' + encodeURIComponent('جستجو'), { token: guestToken });
check(found.status === 200 && found.json.posts.some((post) => post.id === searchPostId), 'a text search must find the public post');
check(!found.json.posts.some((post) => post.content.includes('راز خصوصی')), 'a private post must never be searchable');
found = await request('GET', '/api/social/search?q=' + encodeURIComponent('#نجات'), { token: guestToken });
check(found.json.kind === 'tag' && found.json.posts.some((post) => post.id === searchPostId), 'a hashtag search must find the tagged post');
found = await request('GET', '/api/social/search?q=' + encodeURIComponent('%'), { token: guestToken });
check(found.status === 200 && found.json.posts.length === 0, 'a wildcard must be treated as a literal character');

const wordPost = await request('POST', '/api/social/posts', { body: { content: 'کتابخانهٔ عمومی محله باز شد' }, token: authorToken });
check(wordPost.status === 201, 'the word-search post must be created');
let byWord = await request('GET', '/api/social/search?q=' + encodeURIComponent('کتابخا'), { token: guestToken });
check(byWord.json.posts.some((post) => post.id === wordPost.json.post.id), 'a word prefix must find the post, not only the whole word');
byWord = await request('GET', '/api/social/search?q=' + encodeURIComponent('کتابخانهٔ محله'), { token: guestToken });
check(byWord.json.posts.some((post) => post.id === wordPost.json.post.id), 'every word must be required, in any order');
byWord = await request('GET', '/api/social/search?q=' + encodeURIComponent('کتابخانهٔ ناپیدا'), { token: guestToken });
check(!byWord.json.posts.some((post) => post.id === wordPost.json.post.id), 'a missing word must exclude the post');
await request('PATCH', `/api/social/posts/${wordPost.json.post.id}`, { body: { content: 'ویرایش‌شده با واژهٔ تازه' }, token: authorToken });
byWord = await request('GET', '/api/social/search?q=' + encodeURIComponent('واژهٔ تازه'), { token: guestToken });
check(byWord.json.posts.some((post) => post.id === wordPost.json.post.id), 'an edit must reach the search index');
byWord = await request('GET', '/api/social/search?q=' + encodeURIComponent('کتابخانهٔ عمومی'), { token: guestToken });
check(!byWord.json.posts.some((post) => post.id === wordPost.json.post.id), 'the old words must leave the index after the edit');
const pagedOne = await request('POST', '/api/social/posts', { body: { content: 'صفحه‌بندی یک' }, token: authorToken });
const pagedTwo = await request('POST', '/api/social/posts', { body: { content: 'صفحه‌بندی دو' }, token: authorToken });
check(pagedOne.status === 201 && pagedTwo.status === 201, 'two posts must be created for the paging check');
const searchPaged = await request('GET', '/api/social/search?limit=1&q=' + encodeURIComponent('صفحه‌بندی'));
check(searchPaged.json.posts.length === 1 && searchPaged.json.pagination.has_more === true, 'search must report a next page');
const searchPagedNext = await request('GET', '/api/social/search?limit=1&offset=1&q=' + encodeURIComponent('صفحه‌بندی'));
check(searchPagedNext.json.posts.length === 1 && searchPagedNext.json.posts[0].id !== searchPaged.json.posts[0].id, 'search offset must move to the second hit');
const peoplePaged = await request('GET', '/api/social/people?limit=1');
const peoplePagedNext = await request('GET', '/api/social/people?limit=1&offset=1');
check(peoplePaged.json.pagination.has_more === true && peoplePagedNext.json.people[0].user_id !== peoplePaged.json.people[0].user_id, 'people discovery must page past the first card');

// --- discussions are searchable, with the thread's own rules -------------
const talkId = searchPostId;
const talkComment = await request('POST', `/api/social/posts/${talkId}/comments`, { body: { content: 'بحث دربارهٔ دوچرخهٔ برقی' }, token: guestToken });
const talkCommentId = talkComment.json.comment.id;
const otherTalk = await request('POST', `/api/social/posts/${talkId}/comments`, { body: { content: 'دوچرخهٔ دوم هم هست' }, token: otherToken });
const otherTalkId = otherTalk.json.comment.id;
r = await request('GET', '/api/social/comments/search?q=');
check(r.status === 400 && r.json?.error === 'invalid_query', 'comment search must need a word');
let commentHits = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ'), { token: guestToken });
check(commentHits.status === 200 && commentHits.json.comments.some((c) => c.id === talkCommentId), 'a word prefix must find the comment');
check(commentHits.json.comments.find((c) => c.id === talkCommentId).post_id === talkId, 'a comment hit must name its post');
check(Boolean(commentHits.json.comments.find((c) => c.id === talkCommentId).display_name), 'a comment hit must carry its author name');

const secretPostId = db.prepare("SELECT id FROM posts WHERE visibility='private' LIMIT 1").get().id;
await request('POST', `/api/social/posts/${secretPostId}/comments`, { body: { content: 'دوچرخهٔ راز' }, token: otherToken });
let secretHits = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ'), { token: guestToken });
check(!secretHits.json.comments.some((c) => String(c.content).includes('راز')), 'a comment on a private post must never leak');
const ownHits = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ'), { token: otherToken });
check(ownHits.json.comments.some((c) => String(c.content).includes('راز')), 'the owner must still find their own private discussion');

commentHits = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ') + '&limit=1', { token: guestToken });
check(commentHits.json.comments.length === 1 && commentHits.json.pagination.has_more === true, 'comment search must report a next page');
const commentCursor = commentHits.json.pagination.next_cursor;
const commentNext = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ') + '&limit=1&before=' + encodeURIComponent(commentCursor), { token: guestToken });
check(commentNext.json.comments.length === 1 && commentNext.json.comments[0].id !== commentHits.json.comments[0].id, 'the comment cursor must move on');

r = await request('POST', '/api/social/users/other/mute', { token: guestToken });
commentHits = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ'), { token: guestToken });
check(!commentHits.json.comments.some((c) => c.id === otherTalkId), 'a muted voice must leave comment search');
await request('DELETE', '/api/social/users/other/mute', { token: guestToken });

await request('DELETE', `/api/social/posts/${talkId}/comments/${talkCommentId}`, { token: guestToken });
commentHits = await request('GET', '/api/social/comments/search?q=' + encodeURIComponent('دوچرخ'), { token: guestToken });
check(!commentHits.json.comments.some((c) => c.id === talkCommentId), 'a removed comment must leave the index');
r = await request('PUT', '/api/social/comments/search?q=x', { token: guestToken });
check(r.status === 405 && /GET/.test(r.allow) && !/POST/.test(r.allow), 'comment search must advertise GET only');

// --- saving: my private shelf ------------------------------------------
r = await request('POST', `/api/social/posts/${searchPostId}/save`);
check(r.status === 401, 'saving must require a session');
r = await request('POST', `/api/social/posts/${searchPostId}/save`, { token: guestToken });
check(r.status === 200 && r.json?.saved === true, 'a reader must be able to save a post');
r = await request('POST', `/api/social/posts/${searchPostId}/save`, { token: guestToken });
check(r.status === 200 && r.json?.already_saved === true, 'saving twice must be idempotent');
let shelf = await request('GET', '/api/social/saved', { token: guestToken });
check(shelf.json.posts.some((post) => post.id === searchPostId), 'the saved shelf must list the post');
check(Number(shelf.json.posts.find((post) => post.id === searchPostId).saved_by_me) === 1, 'the shelf must mark its own saves');
const shelfFeed = await request('GET', '/api/social/feed?limit=10', { token: guestToken });
const shelfSecond = shelfFeed.json.posts.find((post) => post.id !== searchPostId);
await request('POST', `/api/social/posts/${shelfSecond.id}/save`, { token: guestToken });
const shelfPage = await request('GET', '/api/social/saved?limit=1', { token: guestToken });
check(shelfPage.json.posts.length === 1 && shelfPage.json.pagination.has_more === true, 'a full shelf must report the next page');
const shelfNext = await request('GET', '/api/social/saved?limit=1&offset=1', { token: guestToken });
check(shelfNext.json.posts.length === 1 && shelfNext.json.posts[0].id !== shelfPage.json.posts[0].id, 'the shelf offset must move to the next save');
await request('DELETE', `/api/social/posts/${shelfSecond.id}/save`, { token: guestToken });
feed = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(Number(feed.json.posts.find((post) => post.id === searchPostId).saved_by_me) === 1, 'the feed must show the saved state');
r = await request('DELETE', `/api/social/posts/${searchPostId}/save`, { token: guestToken });
check(r.status === 200 && r.json?.saved === false && r.json?.removed === true, 'unsaving must remove the row');
shelf = await request('GET', '/api/social/saved', { token: guestToken });
check(!shelf.json.posts.some((post) => post.id === searchPostId), 'an unsaved post must leave the shelf');
r = await request('POST', '/api/social/posts/does-not-exist/save', { token: guestToken });
check(r.status === 404 && r.json?.error === 'post_not_found', 'saving a missing post must be 404');
const privatePost = (await request('POST', '/api/social/posts', { body: { content: 'خصوصی برای ذخیره', visibility: 'private' }, token: otherToken })).json.post;
r = await request('POST', `/api/social/posts/${privatePost.id}/save`, { token: guestToken });
check(r.status === 404, 'a private post must not be savable by a stranger');

// --- replies: one level, deleted with their parent ---------------------
const thread = await request('POST', `/api/social/posts/${searchPostId}/comments`, { body: { content: 'دیدگاه مادر' }, token: guestToken });
const threadParent = thread.json.comment.id;
const reply = await request('POST', `/api/social/posts/${searchPostId}/comments`, { body: { content: 'پاسخ به مادر', parent_id: threadParent }, token: otherToken });
check(reply.status === 201 && reply.json?.comment?.parent_id === threadParent, 'a reply must remember its parent');
const replyId = reply.json.comment.id;
const deepReply = await request('POST', `/api/social/posts/${searchPostId}/comments`, { body: { content: 'پاسخ به پاسخ', parent_id: replyId }, token: guestToken });
check(deepReply.status === 400 && deepReply.json?.error === 'invalid_parent_comment', 'a reply to a reply must be refused');
const foreignParent = await request('POST', `/api/social/posts/${privatePost.id}/comments`, { body: { content: 'مادر در پست دیگر' }, token: otherToken });
r = await request('POST', `/api/social/posts/${searchPostId}/comments`, { body: { content: 'پاسخ به مادر غریبه', parent_id: foreignParent.json.comment.id }, token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_parent_comment', 'a parent from another post must be refused');
comments = await request('GET', `/api/social/posts/${searchPostId}/comments`);
check(comments.json.comments.some((c) => c.id === replyId && c.parent_comment_id === threadParent), 'the thread must expose the parent link');
const countBefore = Number(db.prepare('SELECT comment_count FROM posts WHERE id = ?').get(searchPostId).comment_count);
r = await request('DELETE', `/api/social/posts/${searchPostId}/comments/${threadParent}`, { token: guestToken });
check(r.status === 200 && r.json?.removed === 2, 'deleting a parent must take its reply with it');
const countAfter = Number(db.prepare('SELECT comment_count FROM posts WHERE id = ?').get(searchPostId).comment_count);
check(countAfter === countBefore - 2, 'the counter must drop by the whole removed thread');

// --- liking one comment, and being named in the bell --------------------
const likedTalk = await request('POST', '/api/social/posts', { body: { content: 'پست پسند دیدگاه' }, token: authorToken });
const likedTalkId = likedTalk.json.post.id;
const likeTarget = await request('POST', `/api/social/posts/${likedTalkId}/comments`, { body: { content: 'این را پسند کن' }, token: guestToken });
const likeTargetId = likeTarget.json.comment.id;
r = await request('POST', `/api/social/posts/${likedTalkId}/comments/${likeTargetId}/like`);
check(r.status === 401, 'liking a comment must need a session');
r = await request('POST', `/api/social/posts/${likedTalkId}/comments/${likeTargetId}/like`, { token: otherToken });
check(r.status === 200 && r.json.liked === true && r.json.changed === true && r.json.like_count === 1, 'a first comment like must count once');
r = await request('POST', `/api/social/posts/${likedTalkId}/comments/${likeTargetId}/like`, { token: otherToken });
check(r.status === 200 && r.json.changed === false && r.json.like_count === 1, 'a repeated comment like must not count twice');
const likedThread = await request('GET', `/api/social/posts/${likedTalkId}/comments`, { token: otherToken });
check(Number(likedThread.json.comments[0].like_count) === 1 && Number(likedThread.json.comments[0].liked_by_me) === 1, 'a thread must say which comment I liked');
let likeBell = await request('GET', '/api/social/notifications', { token: guestToken });
check(likeBell.json.notifications.some((n) => n.kind === 'comment_like' && n.comment_id === likeTargetId), 'the comment author must hear about the like');
r = await request('DELETE', `/api/social/posts/${likedTalkId}/comments/${likeTargetId}/like`, { token: otherToken });
check(r.status === 200 && r.json.liked === false && r.json.like_count === 0, 'unliking a comment must take the like back');
check(Number(db.prepare('SELECT like_count FROM post_comments WHERE id = ?').get(likeTargetId).like_count) === 0, 'the comment counter must follow the like');
r = await request('POST', `/api/social/posts/${likedTalkId}/comments/does-not-exist/like`, { token: otherToken });
check(r.status === 404 && r.json?.error === 'comment_not_found', 'liking a missing comment must be 404');

const mentioned = await request('POST', '/api/social/posts', { body: { content: 'سلام @other این را ببین' }, token: authorToken });
check(mentioned.status === 201, 'a post with a mention must be created');
let mentionBell = await request('GET', '/api/social/notifications', { token: otherToken });
check(mentionBell.json.notifications.some((n) => n.kind === 'mention' && n.post_id === mentioned.json.post.id), 'a mention must reach the named person');
const mentionComment = await request('POST', `/api/social/posts/${likedTalkId}/comments`, { body: { content: 'صدا زدن @guestuser' }, token: authorToken });
check(mentionComment.status === 201, 'a comment with a mention must be created');
let commentMentionBell = await request('GET', '/api/social/notifications', { token: guestToken });
check(commentMentionBell.json.notifications.some((n) => n.kind === 'mention' && n.comment_id === mentionComment.json.comment.id), 'a mention inside a comment must reach the named person');

// --- a long thread pages by root, with its replies riding along ---------
const longThread = await request('POST', '/api/social/posts', { body: { content: 'پست رشتهٔ بلند', visibility: 'public' }, token: authorToken });
const longThreadId = longThread.json.post.id;
const rootIds = [];
const rootContents = ['ریشهٔ یک', 'ریشهٔ دو', 'ریشهٔ سه'];
for (let index = 0; index < rootContents.length; index += 1) {
  const root = await request('POST', `/api/social/posts/${longThreadId}/comments`, { body: { content: rootContents[index] }, token: guestToken });
  rootIds.push(root.json.comment.id);
  db.prepare('UPDATE post_comments SET created_at = ? WHERE id = ?').run(`2026-12-26 10:00:0${index + 1}`, root.json.comment.id);
}
const firstReply = await request('POST', `/api/social/posts/${longThreadId}/comments`, { body: { content: 'پاسخ ریشهٔ یک', parent_id: rootIds[0] }, token: otherToken });
db.prepare('UPDATE post_comments SET created_at = ? WHERE id = ?').run('2026-12-26 10:00:04', firstReply.json.comment.id);
const lastReply = await request('POST', `/api/social/posts/${longThreadId}/comments`, { body: { content: 'پاسخ ریشهٔ سه', parent_id: rootIds[2] }, token: otherToken });
db.prepare('UPDATE post_comments SET created_at = ? WHERE id = ?').run('2026-12-26 10:00:05', lastReply.json.comment.id);

let threadPage = await request('GET', `/api/social/posts/${longThreadId}/comments?limit=2&offset=0`);
check(threadPage.status === 200 && threadPage.json.pagination?.limit === 2 && threadPage.json.pagination?.offset === 0, 'the thread must echo its page window');
check(threadPage.json.comments.filter((comment) => !comment.parent_comment_id).length === 2, 'a comment page must hold only two roots');
check(threadPage.json.pagination.has_more === true, 'a longer thread must advertise another page');
check(threadPage.json.comments.some((comment) => comment.content === 'پاسخ ریشهٔ یک'), 'a reply must ride with its root');
check(!threadPage.json.comments.some((comment) => comment.content === 'ریشهٔ سه'), 'a later root must stay out of the first page');
check(!threadPage.json.comments.some((comment) => comment.content === 'پاسخ ریشهٔ سه'), 'a reply of an unseen root must stay out too');
threadPage = await request('GET', `/api/social/posts/${longThreadId}/comments?limit=2&offset=2`);
check(threadPage.json.comments.some((comment) => comment.content === 'ریشهٔ سه'), 'the second page must hold the rest');
check(threadPage.json.comments.some((comment) => comment.content === 'پاسخ ریشهٔ سه'), 'the last page must carry its own reply');
check(threadPage.json.pagination.has_more === false, 'the last page must say there is nothing more');
r = await request('GET', `/api/social/posts/${longThreadId}/comments?offset=-1`);
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a negative comment offset must be refused');

// --- profile pagination -------------------------------------------------
const paged = await request('GET', `/api/social/profiles/author?limit=1&offset=1`, { token: guestToken });
check(paged.status === 200 && paged.json.posts.length <= 1 && paged.json.pagination?.limit === 1, 'the profile must accept a page window');
r = await request('GET', `/api/social/profiles/author?limit=99`, { token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'the profile must refuse an absurd page size');

// --- reporting and the moderation queue --------------------------------
r = await request('POST', `/api/social/posts/${searchPostId}/report`, { body: { reason: 'spam' } });
check(r.status === 401, 'reporting must require a session');
r = await request('POST', `/api/social/posts/${searchPostId}/report`, { body: { reason: 'nonsense' }, token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_report_reason', 'an unknown reason must be refused');
r = await request('POST', `/api/social/posts/${searchPostId}/report`, { body: { reason: 'spam', note: 'x'.repeat(501) }, token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_report_note', 'an over-long note must be refused');
r = await request('POST', `/api/social/posts/${searchPostId}/report`, { body: { reason: 'spam' }, token: authorToken });
check(r.status === 400 && r.json?.error === 'cannot_report_own_post', 'nobody may report their own post');
r = await request('POST', '/api/social/posts/does-not-exist/report', { body: { reason: 'spam' }, token: guestToken });
check(r.status === 404 && r.json?.error === 'post_not_found', 'reporting a missing post must be 404');
const report = await request('POST', `/api/social/posts/${searchPostId}/report`, { body: { reason: 'spam', note: 'تبلیغ مکرر' }, token: guestToken });
check(report.status === 201 && report.json?.report?.status === 'open', 'a stranger must be able to report a post');
r = await request('POST', `/api/social/posts/${searchPostId}/report`, { body: { reason: 'abuse' }, token: guestToken });
check(r.status === 409 && r.json?.error === 'already_reported', 'a second report of the same post must be refused');

r = await request('GET', '/api/admin/social-reports', { token: guestToken });
check(r.status === 403, 'the moderation queue must be admin only');
r = await request('GET', '/api/admin/social-reports?status=weird', { token: adminToken });
check(r.status === 400 && r.json?.error === 'invalid_status_filter', 'an unknown queue filter must be refused');
let queue = await request('GET', '/api/admin/social-reports', { token: adminToken });
check(queue.status === 200 && queue.json.open >= 1 && queue.json.reports.some((row) => row.id === report.json.report.id), 'the admin must see the open report');
check(queue.json.reports[0].author_name !== undefined, 'the queue must name the author');
r = await request('POST', `/api/admin/social-reports/${report.json.report.id}/resolve`, { body: { action: 'nonsense' }, token: adminToken });
check(r.status === 400 && r.json?.error === 'invalid_moderation_action', 'an unknown moderation action must be refused');
r = await request('POST', `/api/admin/social-reports/${report.json.report.id}/resolve`, { body: { action: 'dismiss' }, token: guestToken });
check(r.status === 403, 'only an admin may resolve a report');
r = await request('POST', `/api/admin/social-reports/${report.json.report.id}/resolve`, { body: { action: 'dismiss' }, token: adminToken });
check(r.status === 200 && r.json?.hidden === false, 'an admin must be able to dismiss a report');
r = await request('POST', `/api/admin/social-reports/${report.json.report.id}/resolve`, { body: { action: 'dismiss' }, token: adminToken });
check(r.status === 409 && r.json?.error === 'already_reviewed', 'a reviewed report must not be judged twice');

const hideTarget = (await request('POST', '/api/social/posts', { body: { content: 'پست برای پنهان‌سازی', visibility: 'public' }, token: otherToken })).json.post;
const spotBefore = Number(db.prepare("SELECT post_count FROM profiles WHERE user_id = 'other'").get().post_count);
const hideReport = await request('POST', `/api/social/posts/${hideTarget.id}/report`, { body: { reason: 'abuse' }, token: guestToken });
await request('POST', `/api/social/posts/${hideTarget.id}/report`, { body: { reason: 'fraud' }, token: authorToken });
r = await request('POST', `/api/admin/social-reports/${hideReport.json.report.id}/resolve`, { body: { action: 'hide' }, token: adminToken });
check(r.status === 200 && r.json?.hidden === true, 'an admin must be able to hide a reported post');
check(Number(db.prepare('SELECT is_published FROM posts WHERE id = ?').get(hideTarget.id).is_published) === 0, 'a hidden post must be unpublished');
feed = await request('GET', '/api/social/feed?limit=50');
check(!feed.json.posts.some((post) => post.id === hideTarget.id), 'a hidden post must leave the feed');
check(Number(db.prepare("SELECT post_count FROM profiles WHERE user_id = 'other'").get().post_count) === spotBefore - 1, 'hiding a post must decrement its author count once');
check(Number(db.prepare("SELECT COUNT(*) AS n FROM post_reports WHERE post_id = ? AND status = 'hidden'").get(hideTarget.id).n) === 2, 'hiding must close every open report on that post');
r = await request('POST', `/api/admin/social-reports/does-not-exist/resolve`, { body: { action: 'hide' }, token: adminToken });
check(r.status === 404 && r.json?.error === 'report_not_found', 'resolving a missing report must be 404');

// --- blocking: mutual invisibility -------------------------------------
r = await request('POST', `/api/social/blocks/${guestToken.slice(0, 0) || 'other'}`);
check(r.status === 401, 'blocking must require a session');
r = await request('POST', '/api/social/blocks/guestuser', { token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_block_target', 'blocking yourself must be refused');
r = await request('POST', '/api/social/blocks/does-not-exist', { token: guestToken });
check(r.status === 404 && r.json?.error === 'profile_not_found', 'blocking a stranger must be 404');
db.prepare("INSERT OR IGNORE INTO follows (follower_user_id, followed_user_id) VALUES ('guestuser','other')").run();
db.prepare("INSERT OR IGNORE INTO follows (follower_user_id, followed_user_id) VALUES ('other','guestuser')").run();
const otherVisible = (await request('POST', '/api/social/posts', { body: { content: 'پست دیدنی دیگر', visibility: 'public' }, token: otherToken })).json.post;
r = await request('POST', '/api/social/blocks/other', { token: guestToken });
check(r.status === 200 && r.json?.blocked === true, 'a user must be able to block another');
feed = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(!feed.json.posts.some((post) => post.user_id === 'other'), 'a blocked author must leave my feed');
feed = await request('GET', '/api/social/feed?limit=50', { token: otherToken });
check(!feed.json.posts.some((post) => post.user_id === 'guestuser'), 'blocking must cut the other direction too');
r = await request('GET', '/api/social/profiles/other', { token: guestToken });
check(r.status === 404 && r.json?.error === 'profile_not_found', 'a blocked profile must look gone');
check(Number(db.prepare("SELECT COUNT(*) AS n FROM follows WHERE (follower_user_id='guestuser' AND followed_user_id='other') OR (follower_user_id='other' AND followed_user_id='guestuser')").get().n) === 0, 'blocking must cut the follow edges');
let blocks = await request('GET', '/api/social/blocks', { token: guestToken });
check(blocks.json.blocks.some((row) => row.blocked_user_id === 'other'), 'the block list must show who I blocked');
check(Number(db.prepare("SELECT follower_count FROM profiles WHERE user_id='other'").get().follower_count) === Number(db.prepare("SELECT COUNT(*) AS n FROM follows WHERE followed_user_id='other'").get().n), 'blocking must leave the follower counters honest');
// A block must hold on every door, not just the feed: knowing the post id is
// not a way around it.
db.prepare("INSERT INTO post_media (id, post_id, media_type, storage_key, mime_type) VALUES (?,?,?,?,?)")
  .run('media-blocked', otherVisible.id, 'image', 'social/other/blocked.jpg', 'image/jpeg');
db.prepare("INSERT INTO post_saves (post_id, user_id) VALUES (?,?)").run(otherVisible.id, 'guestuser');
r = await request('POST', `/api/social/posts/${otherVisible.id}/like`, { token: guestToken });
check(r.status === 404 && r.json?.error === 'post_not_found', 'a blocked post must not be likeable');
r = await request('GET', `/api/social/posts/${otherVisible.id}/comments`, { token: guestToken });
check(r.status === 404, 'a blocked thread must not be readable');
r = await request('POST', `/api/social/posts/${otherVisible.id}/comments`, { body: { content: 'سلام' }, token: guestToken });
check(r.status === 404, 'a blocked post must not take comments');
r = await request('POST', `/api/social/posts/${otherVisible.id}/save`, { token: guestToken });
check(r.status === 404, 'a blocked post must not be savable');
r = await request('POST', `/api/social/posts/${otherVisible.id}/report`, { body: { reason: 'spam' }, token: guestToken });
check(r.status === 404, 'a blocked post must not be reportable');
let shelfWhileBlocked = await request('GET', '/api/social/saved', { token: guestToken });
check(!shelfWhileBlocked.json.posts.some((post) => post.id === otherVisible.id), 'a blocked author must leave my saved shelf');
const mediaEnv = { ...env, SOCIAL_MEDIA: { async put() {}, async get() { return { body: new Uint8Array([1, 2, 3]), size: 3, httpMetadata: { contentType: 'image/jpeg' } }; }, async delete() {} } };
let mediaRead = await worker.fetch(new Request('https://example.com/api/social/media/media-blocked', { headers: { Authorization: `Bearer ${guestToken}` } }), mediaEnv);
check(mediaRead.status === 404, 'a blocked reader must not fetch the media');
mediaRead = await worker.fetch(new Request('https://example.com/api/social/media/media-blocked', { headers: { Authorization: `Bearer ${otherToken}` } }), mediaEnv);
check(mediaRead.status === 200, 'the owner must still read their own media');
const otherAvatarForm = new FormData();
otherAvatarForm.append('avatar', jpegFile());
const otherAvatarUp = await avatarFetch('POST', '/api/social/profile/avatar', { token: otherToken, form: otherAvatarForm });
check(otherAvatarUp.status === 201, 'the blocked author must be able to set an avatar');
const blockedAvatar = await worker.fetch(new Request('https://example.com/api/social/avatars/other', { headers: { Authorization: `Bearer ${guestToken}` } }), avatarEnv);
check(blockedAvatar.status === 404, 'a blocked avatar must look gone');
const ownAvatar = await worker.fetch(new Request('https://example.com/api/social/avatars/other', { headers: { Authorization: `Bearer ${otherToken}` } }), avatarEnv);
check(ownAvatar.status === 200, 'the owner must still read their avatar');
await worker.fetch(new Request('https://example.com/api/social/profile/avatar', { method: 'DELETE', headers: { Authorization: `Bearer ${otherToken}` } }), avatarEnv);
const blockBell = await request('GET', '/api/social/notifications', { token: otherToken });
check(!blockBell.json.notifications.some((n) => n.actor_user_id === 'guestuser'), 'a blocked person must not ring the bell');

// A bell that counts what it hides is worse than no bell.
db.prepare("DELETE FROM notifications WHERE user_id='guestuser'").run();
db.prepare("INSERT INTO notifications (id, user_id, actor_user_id, kind, post_id) VALUES ('blocked-bell','guestuser','other','like',?)").run(otherVisible.id);
const blockedUnread = await request('GET', '/api/social/notifications', { token: guestToken });
check(!blockedUnread.json.notifications.some((n) => n.id === 'blocked-bell'), 'a blocked actor must stay out of the list');
check(blockedUnread.json.unread === 0, 'a blocked actor must stay out of the unread counter');

r = await request('DELETE', '/api/social/blocks/other', { token: guestToken });
check(r.status === 200 && r.json?.blocked === false && r.json?.removed === true, 'unblocking must lift the block');
r = await request('DELETE', '/api/social/blocks/other', { token: guestToken });
check(r.json?.removed === false, 'unblocking twice must be idempotent');
feed = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(feed.json.posts.some((post) => post.user_id === 'other'), 'the feed must show the author again after unblocking');

// --- reporting a person, and muting one without their knowledge ---------
const otherPost = await request('POST', '/api/social/posts', { body: { content: 'پست کاربر دیگر برای بی‌صدا' }, token: otherToken });
check(otherPost.status === 201, 'the other account must have a post to hide');
const guestPost = await request('POST', '/api/social/posts', { body: { content: 'پست مهمان برای اعلان' }, token: guestToken });
const guestPostId = guestPost.json.post.id;
r = await request('POST', `/api/social/posts/${guestPostId}/comments`, { body: { content: 'دیدگاه دیگر روی پست مهمان' }, token: otherToken });
check(r.status === 201, 'the other account must be able to comment');
let feedBefore = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(feedBefore.json.posts.some((p) => p.id === otherPost.json.post.id), 'before muting, the post is in my feed');
let guestBellBefore = await request('GET', '/api/social/notifications', { token: guestToken });
check(guestBellBefore.json.notifications.some((n) => n.actor_user_id === 'other'), 'before muting, the other account reaches my bell');

r = await request('POST', '/api/social/users/other/mute', { token: guestToken });
check(r.status === 200 && r.json.muted === true && r.json.changed === true, 'muting must be recorded');
r = await request('POST', '/api/social/users/other/mute', { token: guestToken });
check(r.status === 200 && r.json.changed === false, 'a repeated mute must be idempotent');
let feedAfter = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(!feedAfter.json.posts.some((p) => p.id === otherPost.json.post.id), 'a muted author must leave my feed');
let searchAfter = await request('GET', '/api/social/search?q=' + encodeURIComponent('بی‌صدا'), { token: guestToken });
check(searchAfter.json.posts.length === 0, 'a muted author must leave my search');
let threadAfter = await request('GET', `/api/social/posts/${guestPostId}/comments`, { token: guestToken });
check(threadAfter.json.comments.length === 0, 'a muted author must leave my threads');
let bellAfter = await request('GET', '/api/social/notifications', { token: guestToken });
check(!bellAfter.json.notifications.some((n) => n.actor_user_id === 'other'), 'a muted actor must leave my bell');
const beforeUnread = bellAfter.json.unread;
check(Number.isInteger(beforeUnread), 'the unread counter must still answer');

const muteProfile = await request('GET', '/api/social/profiles/other', { token: guestToken });
check(Number(muteProfile.json.profile.is_muted) === 1, 'the profile must say I muted this person');
let mutes = await request('GET', '/api/social/mutes', { token: guestToken });
check(mutes.status === 200 && mutes.json.total === 1 && mutes.json.mutes[0].muted_user_id === 'other', 'my mute list must name the person');
r = await request('DELETE', '/api/social/users/other/mute', { token: guestToken });
check(r.status === 200 && r.json.muted === false && r.json.changed === true, 'unmuting must be recorded');
mutes = await request('GET', '/api/social/mutes', { token: guestToken });
check(mutes.json.total === 0, 'the mute list must shrink after unmuting');
feedAfter = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(feedAfter.json.posts.some((p) => p.id === otherPost.json.post.id), 'unmuting must bring the author back');
r = await request('POST', '/api/social/users/guestuser/mute', { token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_target', 'muting myself must be refused');
r = await request('POST', '/api/social/users/does-not-exist/mute', { token: guestToken });
check(r.status === 404 && r.json?.error === 'user_not_found', 'muting an unknown account must be 404');
r = await request('POST', '/api/social/users/other/mute');
check(r.status === 401, 'muting must need a session');

r = await request('POST', '/api/social/users/other/report', { token: guestToken, body: { reason: 'spam', note: 'تبلیغ پی‌درپی' } });
check(r.status === 201 && r.json.reported === true && r.json.already_reported === false, 'reporting a person must open a case');
r = await request('POST', '/api/social/users/other/report', { token: guestToken, body: { reason: 'abuse' } });
check(r.status === 200 && r.json.already_reported === true, 'a second open report from the same person must not duplicate');
r = await request('POST', '/api/social/users/guestuser/report', { token: guestToken, body: { reason: 'spam' } });
check(r.status === 400 && r.json?.error === 'invalid_target', 'reporting myself must be refused');
r = await request('POST', '/api/social/users/other/report', { token: guestToken, body: { reason: 'ناراضی' } });
check(r.status === 400 && r.json?.error === 'invalid_reason', 'an unknown reason must be refused');
r = await request('GET', '/api/admin/user-reports');
check(r.status === 401, 'the person queue must need a session');
r = await request('GET', '/api/admin/user-reports', { token: guestToken });
check(r.status === 403, 'the person queue must be admin-only');
const userQueue = await request('GET', '/api/admin/user-reports?status=open', { token: adminToken });
check(userQueue.status === 200 && userQueue.json.open >= 1, 'the admin queue must show the open case');
const userReportId = userQueue.json.reports.find((row) => row.reported_user_id === 'other').id;
check(Boolean(userReportId), 'the case must name the reported account');
r = await request('POST', `/api/admin/user-reports/${userReportId}/resolve`, { token: guestToken, body: { status: 'resolved' } });
check(r.status === 403, 'resolving a person report must be admin-only');
r = await request('POST', `/api/admin/user-reports/${userReportId}/resolve`, { token: adminToken, body: { status: 'resolved' } });
check(r.status === 200 && r.json.report.status === 'resolved', 'an admin must be able to close the case');
r = await request('POST', `/api/admin/user-reports/${userReportId}/resolve`, { token: adminToken, body: { status: 'resolved' } });
check(r.status === 404 && r.json?.error === 'report_not_found', 'a closed case must not close twice');

// --- reporting one comment, and moderating just that comment -------------
const commentReportUrl = `/api/social/posts/${talkId}/comments/${otherTalkId}/report`;
r = await request('POST', commentReportUrl, { body: { reason: 'spam' }, token: otherToken });
check(r.status === 400 && r.json?.error === 'cannot_report_own_comment', 'a comment must not be reportable to its own author');
r = await request('POST', commentReportUrl, { body: { reason: 'harassment' }, token: guestToken });
check(r.status === 400 && r.json?.error === 'invalid_report_reason', 'a comment report must name a known reason');
r = await request('POST', `/api/social/posts/${talkId}/comments/missing/report`, { body: { reason: 'spam' }, token: guestToken });
check(r.status === 404 && r.json?.error === 'comment_not_found', 'a report must need a comment that exists');
const commentReport = await request('POST', commentReportUrl, { body: { reason: 'abuse', note: 'توهین در پاسخ' }, token: guestToken });
check(commentReport.status === 201 && commentReport.json.report.status === 'open', 'a comment report must open a case');
check(commentReport.json.report.comment_id === otherTalkId && commentReport.json.report.post_id === talkId, 'the case must point at the comment and its post');
r = await request('POST', commentReportUrl, { body: { reason: 'spam' }, token: guestToken });
check(r.status === 409 && r.json?.error === 'already_reported', 'the same person must not report one comment twice');
r = await request('GET', '/api/admin/comment-reports');
check(r.status === 401, 'the comment queue must require a session');
r = await request('GET', '/api/admin/comment-reports', { token: guestToken });
check(r.status === 403, 'the comment queue must be admin-only');
let commentQueue = await request('GET', '/api/admin/comment-reports?status=open', { token: adminToken });
const queuedComment = commentQueue.json.reports.find((row) => row.id === commentReport.json.report.id);
check(Boolean(queuedComment) && queuedComment.comment_content.includes('دوچرخهٔ دوم'), 'the queue must show the reported words');
check(queuedComment.post_id === talkId && Boolean(queuedComment.author_name), 'the queue must show where and by whom');
r = await request('POST', `/api/admin/comment-reports/${commentReport.json.report.id}/resolve`, { token: guestToken, body: { action: 'dismiss' } });
check(r.status === 403, 'resolving a comment report must be admin-only');
r = await request('POST', `/api/admin/comment-reports/${commentReport.json.report.id}/resolve`, { token: adminToken, body: { action: 'nonsense' } });
check(r.status === 400 && r.json?.error === 'invalid_moderation_action', 'only hide or dismiss must be accepted');
r = await request('POST', `/api/admin/comment-reports/${commentReport.json.report.id}/resolve`, { token: adminToken, body: { action: 'dismiss' } });
check(r.status === 200 && r.json.action === 'dismiss' && r.json.hidden === false, 'dismissing must leave the comment in place');
r = await request('POST', `/api/admin/comment-reports/${commentReport.json.report.id}/resolve`, { token: adminToken, body: { action: 'hide' } });
check(r.status === 409 && r.json?.error === 'already_reviewed', 'a closed comment case must not close twice');
let reportThread = await request('GET', `/api/social/posts/${talkId}/comments`, { token: guestToken });
check(reportThread.json.comments.some((c) => c.id === otherTalkId), 'a dismissed report must keep the comment readable');

const secondReport = await request('POST', commentReportUrl, { body: { reason: 'other' }, token: authorToken });
check(secondReport.status === 201, 'a second reader must be able to report the same comment');
const countBeforeHide = db.prepare('SELECT comment_count FROM posts WHERE id=?').get(talkId).comment_count;
r = await request('POST', `/api/admin/comment-reports/${secondReport.json.report.id}/resolve`, { token: adminToken, body: { action: 'hide' } });
check(r.status === 200 && r.json.hidden === true, 'hiding must take the comment down');
reportThread = await request('GET', `/api/social/posts/${talkId}/comments`, { token: guestToken });
check(!reportThread.json.comments.some((c) => c.id === otherTalkId), 'a hidden comment must leave the thread');
const countAfterHide = db.prepare('SELECT comment_count FROM posts WHERE id=?').get(talkId).comment_count;
check(countAfterHide === countBeforeHide - 1, 'hiding a comment must lower the counter by one');
const hiddenQueue = await request('GET', '/api/admin/comment-reports?status=hidden', { token: adminToken });
check(hiddenQueue.json.reports.some((row) => row.id === secondReport.json.report.id), 'the hidden case must stay on the record');
r = await request('PUT', commentReportUrl, { token: guestToken });
check(r.status === 405 && /POST/.test(r.allow), 'reporting a comment must advertise POST');

// --- one pinned post above the timeline ----------------------------------
const pinTarget = mentioned.json.post.id, secondPinTarget = longThread.json.post.id;
const pinUrl = (id) => `/api/social/posts/${id}/pin`;
r = await request('POST', pinUrl(pinTarget));
check(r.status === 401, 'pinning must need a session');
r = await request('POST', pinUrl(pinTarget), { token: guestToken });
check(r.status === 403 && r.json?.error === 'not_your_post', 'only the author may pin a post');
r = await request('POST', pinUrl('no-such-post'), { token: authorToken });
check(r.status === 404 && r.json?.error === 'post_not_found', 'pinning must need a live post');
r = await request('POST', pinUrl(pinTarget), { token: authorToken });
check(r.status === 200 && r.json.pinned === true, 'the author must be able to pin their post');
let profileView = await request('GET', '/api/social/profiles/author');
check(profileView.json.pinned && profileView.json.pinned.id === pinTarget, 'the profile must carry the pinned post');
check(!profileView.json.posts.some((post) => post.id === pinTarget), 'a pinned post must not repeat in the timeline');
r = await request('POST', pinUrl(secondPinTarget), { token: authorToken });
check(r.status === 200, 'a second pin must be accepted');
profileView = await request('GET', '/api/social/profiles/author');
check(profileView.json.pinned.id === secondPinTarget, 'pinning a second post must release the first');
check(profileView.json.posts.some((post) => post.id === pinTarget), 'the released post must return to the timeline');
const pinnedRow = db.prepare("SELECT COUNT(*) AS n FROM posts WHERE user_id='author' AND is_pinned=1").get().n;
check(pinnedRow === 1, 'one person must never hold two pins');
r = await request('DELETE', pinUrl(secondPinTarget), { token: authorToken });
check(r.status === 200 && r.json.pinned === false && r.json.changed === true, 'the author must be able to take the pin down');
profileView = await request('GET', '/api/social/profiles/author');
check(profileView.json.pinned === null, 'no pin must mean no pinned block');
r = await request('DELETE', pinUrl(secondPinTarget), { token: authorToken });
check(r.status === 200 && r.json.changed === false, 'taking down an absent pin must be a quiet no-op');
r = await request('POST', pinUrl(secretPostId), { token: otherToken });
check(r.status === 200, 'the owner of a private post must be able to pin it');
const strangerView = await request('GET', '/api/social/profiles/other', { token: guestToken });
check(strangerView.json.pinned === null, 'a pinned private post must stay hidden from a stranger');
r = await request('DELETE', pinUrl(secretPostId), { token: otherToken });
check(r.status === 200 && r.json.pinned === false, 'the private pin must be removable');
r = await request('PUT', pinUrl(pinTarget), { token: authorToken });
check(r.status === 405 && /POST/.test(r.allow) && /DELETE/.test(r.allow), 'the pin endpoint must advertise POST and DELETE');

// --- choosing which notifications arrive ---------------------------------
r = await request('GET', '/api/social/notification-preferences');
check(r.status === 401, 'notification settings must need a session');
r = await request('GET', '/api/social/notification-preferences', { token: authorToken });
check(r.status === 200 && Array.isArray(r.json.kinds) && r.json.kinds.length === 14, 'every notification kind must be offered');
check(Array.isArray(r.json.muted) && r.json.muted.length === 0, 'nothing must be silenced by default');
r = await request('PUT', '/api/social/notification-preferences', { token: authorToken, body: { muted: ['like', 'nonsense'] } });
check(r.status === 400 && r.json?.error === 'invalid_notification_kind', 'an unknown kind must be refused');
r = await request('PUT', '/api/social/notification-preferences', { token: authorToken, body: { muted: 'like' } });
check(r.status === 400 && r.json?.error === 'invalid_muted_list', 'the muted list must be a list');
r = await request('PUT', '/api/social/notification-preferences', { token: authorToken, body: { muted: ['like', 'like'] } });
check(r.status === 200 && r.json.muted.length === 1 && r.json.muted[0] === 'like', 'duplicates must collapse');
r = await request('GET', '/api/social/notification-preferences', { token: authorToken });
check(r.json.muted.length === 1 && r.json.muted[0] === 'like', 'the choice must survive a reload');

const likeCount = () => db.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id='author' AND kind='like'").get().n;
const commentCount = () => db.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id='author' AND kind='comment'").get().n;
db.prepare("DELETE FROM post_likes WHERE post_id=? AND user_id='other'").run(talkId);
db.prepare("DELETE FROM notifications WHERE user_id='author' AND kind IN ('like','comment')").run();
await request('POST', `/api/social/posts/${talkId}/like`, { token: otherToken });
check(likeCount() === 0, 'a silenced kind must not write a notification');
const commentsBefore = commentCount();
const mutedComment = await request('POST', `/api/social/posts/${talkId}/comments`, { body: { content: 'دیدگاه در زمان بی‌صدایی' }, token: guestToken });
check(mutedComment.status === 201 && commentCount() === commentsBefore + 1, 'the other kinds must keep working while one is silenced');

r = await request('PUT', '/api/social/notification-preferences', { token: authorToken, body: { muted: [] } });
check(r.status === 200 && r.json.muted.length === 0, 'the switches must all turn back on');
db.prepare("DELETE FROM post_likes WHERE post_id=? AND user_id='other'").run(talkId);
db.prepare("DELETE FROM notifications WHERE user_id='author' AND kind='like'").run();
await request('POST', `/api/social/posts/${talkId}/like`, { token: otherToken });
check(likeCount() === 1, 'turning the switch back on must let the next notification through');
r = await request('POST', '/api/social/notification-preferences', { token: authorToken });
check(r.status === 405 && /GET/.test(r.allow) && /PUT/.test(r.allow), 'the settings endpoint must advertise GET and PUT');

// --- no list of people has a silent ceiling ------------------------------
db.prepare('DELETE FROM follows').run();
db.prepare("INSERT INTO follows (follower_user_id, followed_user_id) VALUES ('other','author'),('guestuser','author'),('author','guestuser'),('author','other')").run();
db.prepare('UPDATE profiles SET follower_count=(SELECT COUNT(*) FROM follows WHERE followed_user_id=profiles.user_id), following_count=(SELECT COUNT(*) FROM follows WHERE follower_user_id=profiles.user_id)').run();
const followersFirst = await request('GET', '/api/social/followers?limit=1', { token: authorToken });
check(followersFirst.status === 200 && followersFirst.json.followers.length === 1 && followersFirst.json.total === 2, 'a follower page must be one row plus the true total');
check(followersFirst.json.pagination.has_more === true && Boolean(followersFirst.json.pagination.next_cursor), 'a follower page must hand back a cursor for the rest');
const followersNext = await request('GET', '/api/social/followers?limit=1&cursor=' + encodeURIComponent(followersFirst.json.pagination.next_cursor), { token: authorToken });
check(followersNext.json.followers.length === 1 && followersNext.json.followers[0].user_id !== followersFirst.json.followers[0].user_id, 'the cursor must move to a new follower, not repeat the first');
check(followersNext.json.pagination.has_more === false && followersNext.json.pagination.next_cursor === null, 'the final follower page must announce the end');
const followingFirst = await request('GET', '/api/social/following?limit=1', { token: authorToken });
check(followingFirst.json.following.length === 1 && followingFirst.json.total === 2 && followingFirst.json.pagination.has_more === true, 'the followed list must page the same way');
const followingNext = await request('GET', '/api/social/following?limit=1&cursor=' + encodeURIComponent(followingFirst.json.pagination.next_cursor), { token: authorToken });
check(followingNext.json.following[0].user_id !== followingFirst.json.following[0].user_id && followingNext.json.pagination.has_more === false, 'the followed cursor must reach the second person');
const followersAll = await request('GET', '/api/social/followers?limit=100', { token: authorToken });
check(followersAll.json.followers.length === 2 && followersAll.json.pagination.has_more === false, 'a page large enough must return everyone who exists');
const followersSearch = await request('GET', '/api/social/followers?q=oth', { token: authorToken });
check(followersSearch.json.followers.length === 1 && followersSearch.json.followers[0].user_id === 'other' && followersSearch.json.total === 1, 'a follower search must filter and count only matches');
const followingSearch = await request('GET', '/api/social/following?q=guest', { token: authorToken });
check(followingSearch.json.following.length === 1 && followingSearch.json.following[0].user_id === 'guestuser', 'a followed search must filter the list');
const searchFirst = await request('GET', '/api/social/followers?q=e&limit=1', { token: authorToken });
check(searchFirst.json.followers.length === 1 && searchFirst.json.total === 2 && searchFirst.json.pagination.has_more === true, 'a search must page with the same cursor');
const searchNext = await request('GET', '/api/social/followers?q=e&limit=1&cursor=' + encodeURIComponent(searchFirst.json.pagination.next_cursor), { token: authorToken });
check(searchNext.json.followers[0].user_id !== searchFirst.json.followers[0].user_id, 'the search cursor must move to the next match');
r = await request('GET', '/api/social/followers?q=%25', { token: authorToken });
check(r.json.followers.length === 0 && r.json.total === 0, 'a percent sign must be searched literally, not as a wildcard');
r = await request('GET', '/api/social/followers?q=nobody-here', { token: authorToken });
check(r.json.followers.length === 0 && r.json.pagination.has_more === false, 'an empty search must be an empty page');
r = await request('GET', '/api/social/followers?cursor=broken', { token: authorToken });
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a broken cursor must be refused');
r = await request('GET', '/api/social/following?limit=101', { token: authorToken });
check(r.status === 400 && r.json?.error === 'invalid_pagination', 'a page bigger than the cap must be refused');

db.prepare('DELETE FROM follow_requests').run();
db.prepare("INSERT INTO follow_requests (follower_user_id, followed_user_id) VALUES ('guestuser','author'),('other','author')").run();
const requestsFirst = await request('GET', '/api/social/follow-requests?limit=1', { token: authorToken });
check(requestsFirst.json.requests.length === 1 && requestsFirst.json.total === 2 && requestsFirst.json.pagination.has_more === true, 'pending requests must page too');
const requestsNext = await request('GET', '/api/social/follow-requests?limit=1&cursor=' + encodeURIComponent(requestsFirst.json.pagination.next_cursor), { token: authorToken });
check(requestsNext.json.requests[0].follower_user_id !== requestsFirst.json.requests[0].follower_user_id && requestsNext.json.pagination.has_more === false, 'the request cursor must reach the second requester');
db.prepare('DELETE FROM follow_requests').run();

db.prepare('DELETE FROM user_blocks').run();
db.prepare("INSERT INTO user_blocks (blocker_user_id, blocked_user_id) VALUES ('guestuser','author'),('guestuser','other')").run();
const blocksFirst = await request('GET', '/api/social/blocks?limit=1', { token: guestToken });
check(blocksFirst.json.blocks.length === 1 && blocksFirst.json.total === 2 && blocksFirst.json.pagination.has_more === true, 'the blocked list must page');
const blocksNext = await request('GET', '/api/social/blocks?limit=1&cursor=' + encodeURIComponent(blocksFirst.json.pagination.next_cursor), { token: guestToken });
check(blocksNext.json.blocks[0].blocked_user_id !== blocksFirst.json.blocks[0].blocked_user_id && blocksNext.json.pagination.has_more === false, 'the block cursor must reach the second person');
db.prepare('DELETE FROM user_blocks').run();

// --- one post by id: the bell no longer depends on the feed page ---------
let single = await request('GET', `/api/social/posts/${searchPostId}`);
check(single.status === 200 && single.json.post.id === searchPostId, 'a single post must be readable by id');
check(Number(single.json.post.saved_by_me) === 0 || Number(single.json.post.saved_by_me) === 1, 'a single post must report my save state');
check(Number(single.json.post.liked_by_me) === 0 || Number(single.json.post.liked_by_me) === 1, 'a single post must report my like state');
single = await request('GET', `/api/social/posts/${privatePost.id}`, { token: guestToken });
check(single.status === 404, 'a private post must stay 404 by id');
single = await request('GET', '/api/social/posts/does-not-exist');
check(single.status === 404, 'a missing post must be 404 by id');
db.prepare("INSERT INTO user_blocks (blocker_user_id, blocked_user_id) VALUES ('author','guestuser')").run();
single = await request('GET', `/api/social/posts/${searchPostId}`, { token: guestToken });
check(single.status === 404, 'a block must hide a post even when addressed by id');
db.prepare('DELETE FROM user_blocks').run();

// --- a write flood must be refused before it reaches the database -------
let saveLimit = 0;
for (let i = 0; i < 90; i += 1) {
  const rr = await request('POST', `/api/social/posts/${searchPostId}/save`, { token: guestToken });
  if (rr.status === 429) { saveLimit = rr.json?.error === 'rate_limited' ? 429 : -1; break; }
}
check(saveLimit === 429, 'a save flood must be refused with 429 rate_limited');
let commentLimit = 0;
for (let i = 0; i < 45; i += 1) {
  const rr = await request('POST', `/api/social/posts/${searchPostId}/comments`, { body: { content: `سیل ${i}` }, token: guestToken });
  if (rr.status === 429) { commentLimit = rr.json?.error === 'rate_limited' ? 429 : -1; break; }
}
check(commentLimit === 429, 'a comment flood must be refused with 429 rate_limited');

// --- the new sections must reach the page -------------------------------
check(html.includes('id="socialSearchQuery"') && html.includes('async function runSocialSearch(') && html.includes("'/api/social/search?limit=20&offset='"), 'the page must search posts');
check(html.includes('data-social-more="search"') && html.includes('data-social-more="people"'), 'search and discovery must scroll for more');
check(html.includes('socialBellTimer') && html.includes("visibilityState!=='visible'"), 'the bell must refresh itself while the tab is visible');
check(html.includes('async function toggleSocialSave(') && html.includes("'/save'"), 'the page must save and unsave posts');
check(html.includes('id="socialMySaved"') && html.includes('async function loadSocialSaved('), 'my profile must show the saved shelf');
check(html.includes('async function reportSocialPost(') && html.includes("/report'"), 'the page must report a post');
check(html.includes('async function blockSocialUser(') && html.includes('id="socialMyBlocks"') && html.includes('async function unblockSocialUser('), 'blocking must be available and reversible');
check(html.includes('function replyToSocialComment(') && html.includes('data-parent-id'), 'a comment must be answerable');
check(html.includes('async function loadMoreSocialProfile(') && html.includes('id="socialProfileMoreBtn"'), 'a long profile must page its posts');
check(html.includes('id="adminSocialReports"') && html.includes('async function loadAdminSocialReports(') && html.includes('async function resolveSocialReport('), 'an admin must see and judge reports');
check(html.includes("n.kind==='reply'") && html.includes('به دیدگاه تو پاسخ داد'), 'the bell must read a reply as a reply, not a wall comment');
check(html.includes('socialCommentStore') && html.includes('store.hasMore') && html.includes('دیدگاه‌های بیشتر'), 'a long thread must offer a next page');
check(html.includes("'/comments?limit=20&offset='"), 'the thread page must ask the server for its offset');
check(html.includes('p.request_pending') && html.includes('درخواست در انتظار'), 'a pending follow request must be visible on the profile');
check(html.includes('id="socialAvatarFile"') && html.includes('async function uploadSocialAvatar(') && html.includes('function socialAvatarImg('), 'a member must be able to set a profile photo');
check(html.includes('async function deleteSocialAvatar(') && html.includes("'/api/social/profile/avatar'"), 'a profile photo must be removable');
check(html.includes('socialAvatarImg(p.avatar_url,32)') && html.includes('socialAvatarImg(n.actor_avatar,30)'), 'avatars must render in the feed and the bell');
check(html.includes('socialNotificationStore') && html.includes('اعلان‌های قدیمی‌تر'), 'the bell must page to older events');
check(html.includes('socialFollowListStore') && html.includes('next_cursor') && html.includes('نمایش '), 'a long follower list must show how far it has come and page on');
check(html.includes('id="socialFollowingQuery"') && html.includes('id="socialFollowersQuery"') && html.includes('function queueSocialFollowSearch('), 'both lists must be searchable');
check(html.includes('IntersectionObserver') && html.includes('data-social-more'), 'a long list must load the next page as it scrolls');
check(html.includes("'&q='+encodeURIComponent(qText)"), 'a list search must travel in the query string');
check(html.includes('socialRequestStore') && html.includes('درخواست‌های بیشتر'), 'pending requests must page in the page too');
check(html.includes('socialBlocksStore') && html.includes('loadSocialBlocks(true)'), 'the blocked list must page in the page too');
check(html.includes("'/api/social/notifications?limit=20&offset='"), 'the bell page must ask the server for its offset');
check(html.includes('async function openSocialPost(') && html.includes('>دیدن پست</button>'), 'a bell must jump to the post it is about');
check(html.includes('function queueSocialSearch(') && html.includes('oninput="queueSocialSearch()"'), 'typing must search after a pause');
check(html.includes('data-social-more="notifications"'), 'the bell must load older events as it scrolls');
check(html.includes('data-social-more="saved"') && html.includes('loadSocialSaved(true)'), 'the saved shelf must load its next page as it scrolls');
check(html.includes('function socialRichText(') && html.includes('searchSocialTag('), 'a hashtag must be a link to its search');
check(html.includes("openSocialProfile(\\'$2\\')"), 'a mention must open the profile it names');
check(html.includes('async function reportSocialUser(') && html.includes('async function toggleSocialMute('), 'a person must be reportable and mutable from the profile');
check(html.includes('id="socialMyMutes"') && html.includes('async function unmuteSocialUser('), 'my muted list must be readable and reversible');
check(html.includes('async function loadAdminUserReports(') && html.includes("'/api/admin/user-reports/'"), 'the admin panel must carry the person queue');
check(html.includes('async function reportSocialComment(') && html.includes("'/comments/'+encodeURIComponent(commentId)+'/report'"), 'a comment must be reportable from its row');
check(html.includes('id="adminCommentReports"') && html.includes('async function resolveCommentReport('), 'the admin panel must carry the comment queue');
check(html.includes('id="socialNotificationPrefs"') && html.includes('async function saveSocialNotificationPrefs('), 'the bell must carry its own switches');
check(html.includes('async function toggleSocialPin(') && html.includes("const pinned=d.pinned?"), 'a profile must show and manage its pinned post');
check(html.includes('async function runSocialCommentSearch(') && html.includes("'/api/social/comments/search?limit=10&q='"), 'the search box must also reach the discussions');
check(html.includes('id="socialSearchComments"') && html.includes('دیدگاه‌های مرتبط'), 'related comments must have their own place');

check(html.includes('async function toggleSocialCommentLike(') && html.includes("'/comments/'+encodeURIComponent(commentId)+'/like'"), 'a comment must be likeable from the page');
check(html.includes("new URLSearchParams(location.search).get('post')"), 'a shared link must open its post');
check(html.includes("n.kind==='comment_like'") && html.includes("n.kind==='mention'"), 'the bell must describe these two events');
check(html.includes('function socialFeedCardHTML(') && html.includes("'/api/social/posts/'+encodeURIComponent(postId)"), 'a bell must fetch the post itself when the first feed page lacks it');

// --- ordering: the Instagram river, not the table's ---------------------
db.prepare('DELETE FROM follows').run();
db.prepare("INSERT INTO follows (follower_user_id, followed_user_id) VALUES ('guestuser','author')").run();
db.prepare('DELETE FROM user_blocks').run();
db.prepare('DELETE FROM user_mutes').run();
// Rows go in directly: the create route is rate limited and the suites above
// already spent this window's posts.
db.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published,like_count,comment_count,created_at) VALUES ('rank-friend','author','پست دوست، دیروز','text','public',1,0,0,datetime('now','-30 hours'))").run();
db.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published,like_count,comment_count,created_at) VALUES ('rank-stranger','other','پست غریبه، همین حالا','text','public',1,2,2,datetime('now'))").run();
const olderByFriend = { id: 'rank-friend' };
const newerByStranger = { id: 'rank-stranger' };
const orderOf = (posts) => ({ friend: posts.findIndex((post) => post.id === olderByFriend.id), stranger: posts.findIndex((post) => post.id === newerByStranger.id) });

let ordered = await request('GET', '/api/social/feed?limit=50&sort=top', { token: guestToken });
check(ordered.json.sort === 'top', 'the feed must report the order it ran');
let slot = orderOf(ordered.json.posts);
check(slot.friend > -1 && slot.stranger > -1 && slot.friend < slot.stranger, 'the relationship must outrank a stranger with light engagement');
check(typeof ordered.json.posts[slot.friend].rank_score === 'number' && ordered.json.posts[slot.friend].rank_score > 0, 'a ranked post must carry its score');

ordered = await request('GET', '/api/social/feed?limit=50&sort=recent', { token: guestToken });
slot = orderOf(ordered.json.posts);
check(slot.friend > -1 && slot.stranger > -1 && slot.stranger < slot.friend, 'the latest order must stay chronological');
check(ordered.json.pagination.next_cursor !== null || ordered.json.pagination.has_more === false, 'the timeline must keep its cursor paging');

ordered = await request('GET', '/api/social/feed?limit=50&sort=following', { token: guestToken });
slot = orderOf(ordered.json.posts);
check(slot.friend > -1, 'the following river must keep the people I follow');
check(slot.stranger === -1, 'the following river must drop people I do not follow');

ordered = await request('GET', '/api/social/feed?limit=50', { token: guestToken });
check(ordered.json.sort === 'top', 'a signed-in reader must default to the ranked order');
const anonymous = await request('GET', '/api/social/feed?limit=50');
check(anonymous.json.sort === 'recent', 'a guest must default to the latest order');
const bogus = await request('GET', '/api/social/feed?limit=50&sort=weird', { token: guestToken });
check(bogus.json.sort === 'top', 'an unknown order must fall back instead of failing');

db.prepare("UPDATE posts SET like_count = 40, comment_count = 12 WHERE id = ?").run(newerByStranger.id);
ordered = await request('GET', '/api/social/feed?limit=50&sort=top', { token: guestToken });
slot = orderOf(ordered.json.posts);
check(slot.stranger > -1 && slot.friend > -1 && slot.stranger < slot.friend, 'heavy engagement must be able to overtake a stale friend post');

db.prepare("UPDATE posts SET created_at = datetime('now','-10 days'), like_count = 0, comment_count = 0 WHERE id = ?").run(newerByStranger.id);
db.prepare("UPDATE posts SET created_at = datetime('now') WHERE id = ?").run(olderByFriend.id);
ordered = await request('GET', '/api/social/feed?limit=50&sort=top', { token: guestToken });
slot = orderOf(ordered.json.posts);
check(slot.friend < slot.stranger, 'an old cold post must not ride its friendship forever');

const rankedPage = await request('GET', '/api/social/feed?limit=2&offset=1&sort=top', { token: guestToken });
check(rankedPage.json.pagination.offset === 1 && rankedPage.json.pagination.next_cursor === null, 'the ranked river must page by offset and say so');

check(html.includes('data-sort="top"') && html.includes('data-sort="following"') && html.includes('data-sort="recent"'), 'the page must offer the three orders');
check(html.includes('function setSocialFeedSort(') && html.includes('function syncSocialSortButtons('), 'the order buttons must be wired');
const sectionOrder = ['id="socialFeed"', 'id="socialSearchCard"', 'id="socialNotificationsCard"', 'id="socialProfileCard"'].map((needle) => html.indexOf(needle));
check(sectionOrder.every((at, i) => at > 0 && (i === 0 || at > sectionOrder[i - 1])), 'the page must follow the Instagram order: feed, search, activity, profile');

// --- moderation can be taken back --------------------------------------
r = await request('POST', '/api/admin/social-posts/whatever/restore');
check(r.status === 401 && r.json?.error === 'unauthorized', 'restoring a post must require a session');
r = await request('POST', '/api/admin/social-posts/whatever/restore', { token: guestToken, body: {} });
check(r.status === 403 && r.json?.error === 'forbidden', 'only an admin may restore a post');
r = await request('POST', '/api/admin/social-posts/does-not-exist/restore', { token: adminToken, body: {} });
check(r.status === 404 && r.json?.error === 'post_not_found', 'restoring a missing post must be 404');

db.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published,like_count,comment_count,created_at) VALUES ('restore-target','author','پست برای بازگردانی','text','public',1,0,0,datetime('now'))").run();
db.prepare("INSERT INTO post_reports (id,post_id,reporter_user_id,reason,note) VALUES ('restore-report','restore-target','guestuser','spam',NULL)").run();
const countBeforeRestore = Number(db.prepare("SELECT post_count FROM profiles WHERE user_id='author'").get().post_count);
r = await request('POST', '/api/admin/social-reports/restore-report/resolve', { token: adminToken, body: { action: 'hide' } });
check(r.status === 200 && r.json?.hidden === true, 'hiding must still work before the restore test');
check(Number(db.prepare("SELECT post_count FROM profiles WHERE user_id='author'").get().post_count) === countBeforeRestore - 1, 'hiding must still decrement the author count');
r = await request('POST', '/api/admin/social-posts/restore-target/restore', { token: adminToken, body: {} });
check(r.status === 200 && r.json?.changed === true && r.json?.published === true, 'an admin must be able to publish a hidden post again');
check(Number(db.prepare("SELECT is_published FROM posts WHERE id='restore-target'").get().is_published) === 1, 'a restored post must be published');
check(Number(db.prepare("SELECT post_count FROM profiles WHERE user_id='author'").get().post_count) === countBeforeRestore, 'restoring must give the author their count back exactly once');
r = await request('POST', '/api/admin/social-posts/restore-target/restore', { token: adminToken, body: {} });
check(r.status === 200 && r.json?.changed === false, 'restoring a published post must be a quiet no-op');
check(Number(db.prepare("SELECT post_count FROM profiles WHERE user_id='author'").get().post_count) === countBeforeRestore, 'a repeated restore must not inflate the count');

db.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published,is_deleted,created_at) VALUES ('restore-deleted','author','پست حذف‌شده','text','public',0,1,datetime('now'))").run();
r = await request('POST', '/api/admin/social-posts/restore-deleted/restore', { token: adminToken, body: {} });
check(r.status === 409 && r.json?.error === 'post_deleted', 'a deleted post must not be resurrected by restore');
feed = await request('GET', '/api/social/feed?limit=50&sort=recent');
check(feed.json.posts.some((post) => post.id === 'restore-target'), 'a restored post must come back to the feed');

check(html.includes('id="adminSocialReportsStatus"') && html.includes('value="hidden"'), 'the admin queue must be able to list hidden reports');
check(html.includes('async function restoreSocialPost(') && html.includes("'/restore'"), 'the admin queue must offer the restore action');

// --- the author hears the decision -------------------------------------
db.prepare("DELETE FROM notifications WHERE user_id='author'").run();
db.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published,like_count,comment_count,created_at) VALUES ('notice-target','author','پستی که گزارش می‌شود','text','public',1,0,0,datetime('now'))").run();
db.prepare("INSERT INTO post_reports (id,post_id,reporter_user_id,reason,note) VALUES ('notice-report','notice-target','guestuser','abuse',NULL)").run();
r = await request('POST', '/api/admin/social-reports/notice-report/resolve', { token: adminToken, body: { action: 'hide' } });
check(r.status === 200 && r.json?.hidden === true, 'the hide must succeed before its notice is checked');

let moderationBell = await request('GET', '/api/social/notifications', { token: authorToken });
const hideNotice = (moderationBell.json.notifications || []).find((n) => n.kind === 'moderation' && n.post_id === 'notice-target');
check(Boolean(hideNotice), 'hiding a post must tell its author');
check(hideNotice?.note === 'abuse', 'the notice must carry the reason it was hidden for');
check(!hideNotice?.is_read, 'the notice must arrive unread');

// Muting the admin or blocking them must not swallow the judgement.
db.prepare("INSERT INTO notification_mutes (user_id, kind) VALUES ('author','mention')").run();
db.prepare("INSERT INTO user_mutes (muter_user_id, muted_user_id) VALUES ('author','adminuser')").run();
moderationBell = await request('GET', '/api/social/notifications', { token: authorToken });
check((moderationBell.json.notifications || []).some((n) => n.kind === 'moderation' && n.post_id === 'notice-target'), 'a mute of the admin must not hide the moderation notice');
check(moderationBell.json.unread >= 1, 'the unread counter must count the moderation notice');
db.prepare("DELETE FROM user_mutes WHERE muter_user_id='author' AND muted_user_id='adminuser'").run();

let muteRefused = false;
try { db.prepare("INSERT INTO notification_mutes (user_id, kind) VALUES ('author','moderation')").run(); }
catch { muteRefused = true; }
check(muteRefused, 'moderation must not be a kind a reader can silence');

r = await request('POST', '/api/admin/social-posts/notice-target/restore', { token: adminToken, body: {} });
check(r.status === 200 && r.json?.changed === true, 'the restore must succeed before its notice is checked');
moderationBell = await request('GET', '/api/social/notifications', { token: authorToken });
const bothNotices = (moderationBell.json.notifications || []).filter((n) => n.kind === 'moderation' && n.post_id === 'notice-target').map((n) => n.note);
check(bothNotices.includes('abuse') && bothNotices.includes('restored'), 'the restore must arrive as its own notice, not replace the hide one');

check(html.includes("n.kind==='moderation'") && html.includes("note==='restored'"), 'the bell must speak moderation');
check(html.includes('هرزنگاری') && html.includes('کلاهبرداری'), 'the bell must translate the reason instead of showing a code');

console.log(`Social feed tests: PASS (${assertions} assertions)`);

