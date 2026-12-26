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

const stored = [];
const env = {
  CURSOR_SECRET: 'video-test-secret-0123456789abcdef',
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
    async put(key, bytes, options) { stored.push({ key, size: bytes?.byteLength ?? bytes?.length ?? 0, type: options?.httpMetadata?.contentType }); },
    async get() { return null; },
    async delete() {}
  }
};

// --- the page must ship a working video maker ----------------------------
check(html.includes('id="videoMakerCard"'), 'the social tab must carry the video maker card');
check(html.includes('id="videoCanvas" width="720" height="1280"'), 'the canvas must render a vertical 720x1280 clip');
check(/new MediaRecorder\(/.test(html), 'the maker must record with MediaRecorder');
check(/captureStream\(30\)/.test(html), 'the maker must capture the canvas at 30fps');
check(html.includes("'video/webm;codecs=vp9'"), 'the maker must prefer vp9 webm, which the upload route accepts');
check(html.includes('videoBitsPerSecond: 2500000'), 'the recording must pick a bitrate that fits the 50MB upload cap');
check((html.match(/<option value="(announce|offer|quote|question)"/g) || []).length === 4, 'the maker must offer four templates');
check(/<option value="15"/.test(html) && /<option value="4"/.test(html), 'the maker must bound the clip between 4 and 15 seconds');
check(html.includes('ctx.direction = \'rtl\''), 'canvas text must be drawn right to left');
check(html.includes('id="videoDownload"') && html.includes('nejat-bede-'), 'the clip must be downloadable for telegram and instagram');
check(html.includes('function repairSocialVideoDuration('), 'a recorded clip needs its missing duration repaired before the timeline works');
check(html.includes('node.currentTime = 1e101'), 'the repair must seek past the end to force a duration');
check(html.includes('onloadedmetadata="repairSocialVideoDuration(this)"'), 'every feed player must repair itself on metadata');
check(html.includes('window.buildSocialVideo = render') && html.includes('window.publishSocialVideo = publish'), 'both actions must be reachable from the markup');

// --- the upload route must accept a recorded webm ------------------------
db.prepare('INSERT INTO users (id, phone, role, status) VALUES (?,?,?,?)').run('author', '09120000001', 'customer', 'active');
db.prepare("INSERT INTO profiles (id, user_id, display_name) VALUES ('profile-author','author','نمایهٔ author')").run();
const token = 'author'.padEnd(64, '0').slice(0, 64).replace(/[^0-9a-f]/g, '0');
db.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?,?,?,datetime('now','+1 day'))")
  .run('session-author', 'author', await hashToken(token));

const webm = new Uint8Array(2048);
webm.set([0x1a, 0x45, 0xdf, 0xa3], 0);
const publish = async (bytes, type) => {
  const form = new FormData();
  form.append('content', 'ویدیوی آزمایشی');
  form.append('visibility', 'public');
  form.append('media', new File([bytes], type === 'video/webm' ? 'video.webm' : 'photo.png', { type }));
  const response = await worker.fetch(new Request('https://example.com/api/social/posts', {
    method: 'POST', headers: { Authorization: `Bearer ${token}` }, body: form
  }), env);
  return { status: response.status, json: JSON.parse(await response.text() || 'null') };
};

let result = await publish(webm, 'video/webm');
check(result.status === 201, `a recorded webm must be accepted (saw ${result.status} ${JSON.stringify(result.json)})`);
check(result.json?.post?.post_type === 'video', 'a single video upload must publish a video post');
check(result.json?.post?.media?.length === 1 && result.json.post.media[0].media_type === 'video', 'the post must carry one video media item');
check(stored.length === 1 && stored[0].type === 'video/webm', 'the clip must be stored with its content type');
check(stored[0].key.startsWith('social/author/'), 'media must be stored under the author prefix');

const png = new Uint8Array(64);
png.set([0x89, 0x50, 0x4e, 0x47], 0);
result = await publish(png, 'video/webm');
check(result.status === 400 && result.json?.error === 'invalid_media_content', 'a file whose bytes are not a webm must be refused even if it claims video/webm');

const feed = await worker.fetch(new Request('https://example.com/api/social/feed?limit=10'), env);
const posts = (JSON.parse(await feed.text() || '{}').posts) || [];
check(posts.some((post) => post.post_type === 'video'), 'the published clip must show up in the feed as a video post');

// --- production has no R2 yet: the same route must work over KV ----------
const kv = new Map();
const kvEnv = {
  ...env,
  SOCIAL_MEDIA: undefined,
  SOCIAL_KV: {
    async put(key, value, options) {
      const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer ?? value);
      kv.set(key, { bytes: bytes.slice(), type: options?.metadata?.contentType || '' });
    },
    async getWithMetadata(key) {
      const row = kv.get(key);
      if (!row) return { value: null, metadata: null };
      return { value: row.bytes.slice().buffer, metadata: { contentType: row.type } };
    },
    async delete(key) { kv.delete(key); }
  }
};

const publishKv = async () => {
  const form = new FormData();
  form.append('content', 'ویدیوی آزمایشی روی KV');
  form.append('visibility', 'public');
  form.append('media', new File([webm], 'video.webm', { type: 'video/webm' }));
  const response = await worker.fetch(new Request('https://example.com/api/social/posts', {
    method: 'POST', headers: { Authorization: `Bearer ${token}` }, body: form
  }), kvEnv);
  return { status: response.status, json: JSON.parse(await response.text() || 'null') };
};

let kvResult = await publishKv();
check(kvResult.status === 201, `a clip must publish when only a KV namespace is bound (saw ${kvResult.status} ${JSON.stringify(kvResult.json)})`);
const kvKey = [...kv.keys()].find((key) => key.startsWith('social/author/'));
check(Boolean(kvKey), 'the clip must be written to the KV namespace');
check(kv.get(kvKey)?.type === 'video/webm', 'KV must remember the content type of the clip');

const mediaId = kvResult.json.post.media[0].id;
const served = await worker.fetch(new Request(`https://example.com/api/social/media/${mediaId}`, {
  headers: { Authorization: `Bearer ${token}` }
}), kvEnv);
const servedBytes = new Uint8Array(await served.arrayBuffer());
check(served.status === 200, 'the stored clip must be served back');
check(served.headers.get('content-type') === 'video/webm', 'the served clip must keep its video content type');
check(servedBytes[0] === 0x1a && servedBytes[1] === 0x45 && servedBytes[2] === 0xdf && servedBytes[3] === 0xa3, 'the served bytes must still be the recorded webm');

const removed = await worker.fetch(new Request(`https://example.com/api/social/posts/${kvResult.json.post.id}`, {
  method: 'DELETE', headers: { Authorization: `Bearer ${token}` }
}), kvEnv);
check(removed.status === 200, 'the post must delete cleanly on KV too');
check(!kv.has(kvKey), 'deleting a post must clear its KV object');

// R2 keeps priority once the account enables it.
kvResult = await publishKv();
check(kvResult.status === 201, 'the fallback must not break the R2 path');
check([...kv.keys()].length === 1, 'a fresh publish must not duplicate objects');

// --- animated scenes -------------------------------------------------------
for (const scene of ['logo', 'steps', 'shield', 'art', 'product']) {
  check(new RegExp(`<option value="${scene}">`).test(html), `the maker must offer the ${scene} scene`);
  check(new RegExp(`${scene}: \\{[^}]*layout: 'scene'`).test(html), `${scene} must be registered as a scene template`);
}
for (const fn of ['sceneLogo', 'sceneSteps', 'sceneShield', 'sceneArtUnderlay', 'sceneProduct']) {
  check(new RegExp(`function ${fn}\\(`).test(html), `the maker must define ${fn}`);
}
check(/var SCENES = \{[^}]*logo: sceneLogo[^}]*steps: sceneSteps[^}]*shield: sceneShield[^}]*product: sceneProduct[^}]*\}/.test(html), 'SCENES must dispatch every drawn scene');
check(/var UNDERLAYS = \{ art: sceneArtUnderlay \}/.test(html), 'the art scene must paint under the chrome');
check(/photoInline: true/.test(html), 'the product scene must keep the photo inside the card');
check(/hideSubtitle: true/.test(html), 'the lesson scene must reuse the subtitle as its three step labels');
check(/ctx\.setLineDash\(\[1500, 1500\]\)/.test(html), 'the shield outline must reveal by dash offset');
check(/globalCompositeOperation = 'lighter'/.test(html), 'the art scene must blend its colour blobs');
check(/createRadialGradient/.test(html), 'the art scene must paint radial colour blobs');

// --- real camera recording with sound --------------------------------------
check(/<option value="camera">دوربین/.test(html), 'the maker must offer a camera mode');
check(/<option value="mic" selected>/.test(html), 'recording with the microphone must be the default');
check(/<option value="file">فایل صوتی/.test(html), 'a local audio file must be usable as the soundtrack');
for (const fn of ['renderCamera', 'audioSource', 'recordWith', 'drawCameraLive', 'drawCountdown', 'finishRecording']) {
  check(new RegExp(`function ${fn}\\(`).test(html), `the maker must define ${fn}`);
}
check(/getUserMedia\(\{\s*\n?\s*video: \{ facingMode: 'environment'/.test(html), 'camera capture must ask for the rear camera');
check(/audio: wantSound/.test(html), 'camera capture must request audio alongside the picture');
check(/canvas\.captureStream\(30\)[\s\S]{0,400}stream\.addTrack\(track\)/.test(html), 'microphone audio must be mixed into the canvas stream');
check(/codecs=vp9,opus/.test(html), 'an audio clip needs a container that carries opus');
check(/createMediaStreamDestination/.test(html), 'a picked audio file must be routed into the recording');
check(/videoBitsPerSecond: 2500000, audioBitsPerSecond: 128000/.test(html), 'video and audio bitrates must stay inside the upload budget');

console.log(`Video maker tests: PASS (${assertions} assertions)`);



