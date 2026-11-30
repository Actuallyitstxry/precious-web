/**
 * PreciousT Collection CMS — Cloudflare Worker
 * Bindings (wrangler.jsonc):  DB (D1), IMAGES (R2)
 * Vars:     ALLOWED_ORIGINS, MAX_UPLOAD_MB
 * Secrets:  SETUP_TOKEN  (only used once, to create the first administrator)
 *
 * Public:
 *   GET  /api/content            published catalogue + site content
 *   GET  /img/<key>              image served from R2
 * Auth:
 *   POST /api/setup              create FIRST admin (needs SETUP_TOKEN; disabled afterwards)
 *   POST /api/auth/login
 *   POST /api/auth/logout
 *   GET  /api/auth/me
 * Admin (Bearer token required):
 *   GET  /api/admin/content      everything incl. unpublished
 *   PUT  /api/admin/content      validated, atomic save
 *   POST /api/admin/upload       raw image body -> R2
 *   POST /api/admin/password     change own password
 */

const enc = new TextEncoder();
const PBKDF2_DEFAULT_ITERATIONS = 100000;  // Workers' maximum for PBKDF2. Override with the PBKDF2_ITERATIONS var if the Free plan's CPU limit bites.
const iterationsFor = (env) => Math.min(100000, Math.max(10000, Number(env && env.PBKDF2_ITERATIONS) || PBKDF2_DEFAULT_ITERATIONS));
const SESSION_TTL_SECONDS = 12 * 60 * 60;  // 12 hours
const LOGIN_WINDOW_SECONDS = 15 * 60;
const MAX_FAILS_PER_ACCOUNT = 5;
const MAX_FAILS_PER_IP = 20;
const MAX_JSON_BYTES = 1024 * 1024;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (m) => new HttpError(400, m);

/* ------------------------------------------------------------------ */
/* Entry                                                               */
/* ------------------------------------------------------------------ */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const isImage = url.pathname.startsWith('/img/');
    const cors = isImage
      ? { 'Access-Control-Allow-Origin': '*', 'Cross-Origin-Resource-Policy': 'cross-origin' }
      : corsHeaders(request, env);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: { ...cors, 'Access-Control-Max-Age': '86400' } });
    }
    try {
      const res = await route(request, env, url, ctx);
      const h = new Headers(res.headers);
      for (const [k, v] of Object.entries(cors)) h.set(k, v);
      h.set('X-Content-Type-Options', 'nosniff');
      return new Response(res.body, { status: res.status, headers: h });
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status, cors);
      console.error('Unhandled error:', e && e.stack || e);
      return json({ error: 'Server error. Please try again.' }, 500, cors);
    }
  },
};

async function route(request, env, url, ctx) {
  const { pathname } = url;
  const m = request.method;

  if (pathname === '/' && m === 'GET') return json({ ok: true, service: 'precioust-cms' });

  if (pathname.startsWith('/img/') && (m === 'GET' || m === 'HEAD')) return serveImage(request, env, pathname);

  if (pathname === '/api/content' && m === 'GET') {
    return json(await readContent(env, false), 200, { 'Cache-Control': 'no-cache' });
  }
  if (pathname === '/api/setup' && m === 'POST') return setup(request, env);
  if (pathname === '/api/auth/login' && m === 'POST') return login(request, env, ctx);

  // everything below requires a valid session
  if (pathname.startsWith('/api/auth/') || pathname.startsWith('/api/admin/')) {
    const user = await requireUser(request, env);
    if (pathname === '/api/auth/me' && m === 'GET') return json({ email: user.email, role: user.role });
    if (pathname === '/api/auth/logout' && m === 'POST') {
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(user.tokenHash).run();
      return json({ ok: true });
    }
    if (pathname === '/api/admin/content' && m === 'GET') {
      return json(await readContent(env, true), 200, { 'Cache-Control': 'no-store' });
    }
    if (pathname === '/api/admin/content' && m === 'PUT') return saveContent(request, env, url);
    if (pathname === '/api/admin/upload' && m === 'POST') return upload(request, env, url);
    if (pathname === '/api/admin/password' && m === 'POST') return changePassword(request, env, user);
  }
  throw new HttpError(404, 'Not found');
}

/* ------------------------------------------------------------------ */
/* CORS / responses                                                    */
/* ------------------------------------------------------------------ */
function corsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  const allowed = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
  const h = { 'Vary': 'Origin' };
  if (origin && allowed.includes(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Access-Control-Allow-Methods'] = 'GET, POST, PUT, OPTIONS';
    h['Access-Control-Allow-Headers'] = 'Authorization, Content-Type';
  }
  return h;
}
function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...extra },
  });
}
async function readJson(request, limit = MAX_JSON_BYTES) {
  const len = Number(request.headers.get('Content-Length') || 0);
  if (len > limit) throw new HttpError(413, 'Request too large.');
  const text = await request.text();
  if (text.length > limit) throw new HttpError(413, 'Request too large.');
  try { return JSON.parse(text); } catch { throw bad('Invalid JSON.'); }
}

/* ------------------------------------------------------------------ */
/* Crypto helpers                                                      */
/* ------------------------------------------------------------------ */
const toB64 = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const fromB64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const toHex = (u8) => [...u8].map(b => b.toString(16).padStart(2, '0')).join('');

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
}
async function hashPassword(password, iterations) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, iterations);
  return `pbkdf2$${iterations}$${toB64(salt)}$${toB64(hash)}`;
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
  return r === 0;
}
async function verifyPassword(password, stored) {
  try {
    const [scheme, iter, salt, hash] = String(stored).split('$');
    if (scheme !== 'pbkdf2') return false;
    const got = await pbkdf2(password, fromB64(salt), Number(iter));
    return safeEqual(got, fromB64(hash));
  } catch { return false; }
}
async function sha256Hex(text) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(text))));
}
function tokenEq(a, b) { return safeEqual(enc.encode(a), enc.encode(b)); }

// Used to keep response time similar when the email does not exist.
const dummyHash = (env) => `pbkdf2$${iterationsFor(env)}$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`;

function validEmail(e) { return typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e); }
function validPassword(p) {
  if (typeof p !== 'string' || p.length < 12 || p.length > 200) throw bad('Password must be 12–200 characters.');
}

/* ------------------------------------------------------------------ */
/* Auth                                                                */
/* ------------------------------------------------------------------ */
async function setup(request, env) {
  if (!env.SETUP_TOKEN) throw new HttpError(403, 'Setup is disabled.');
  const body = await readJson(request, 10_000);
  const email = String(body.email || '').trim().toLowerCase();
  if (typeof body.token !== 'string' || !tokenEq(body.token, env.SETUP_TOKEN)) throw new HttpError(403, 'Invalid setup token.');
  if (!validEmail(email)) throw bad('Enter a valid email address.');
  validPassword(body.password);
  const hash = await hashPassword(body.password, iterationsFor(env));
  // Atomic: only inserts if there are no administrators yet.
  const r = await env.DB.prepare(
    `INSERT INTO admin_users (email, password_hash, role)
     SELECT ?1, ?2, 'owner' WHERE NOT EXISTS (SELECT 1 FROM admin_users)`
  ).bind(email, hash).run();
  if (!r.meta.changes) throw new HttpError(403, 'An administrator already exists. Setup is closed.');
  return json({ ok: true, message: 'Owner account created. You can now sign in.' }, 201);
}

async function login(request, env, ctx) {
  const body = await readJson(request, 10_000);
  const email = String(body.email || '').trim().toLowerCase();
  const password = typeof body.password === 'string' ? body.password : '';
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const now = Math.floor(Date.now() / 1000);
  const since = now - LOGIN_WINDOW_SECONDS;
  const acctKey = `a|${email.slice(0, 254)}`;
  const ipKey = `i|${ip}`;

  const counts = await env.DB.batch([
    env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE key = ? AND at > ?').bind(acctKey, since),
    env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE key = ? AND at > ?').bind(ipKey, since),
  ]);
  if (counts[0].results[0].n >= MAX_FAILS_PER_ACCOUNT || counts[1].results[0].n >= MAX_FAILS_PER_IP) {
    throw new HttpError(429, 'Too many failed attempts. Please wait 15 minutes and try again.');
  }

  const user = validEmail(email)
    ? await env.DB.prepare('SELECT id, email, role, password_hash FROM admin_users WHERE email = ?').bind(email).first()
    : null;
  const ok = await verifyPassword(password, user ? user.password_hash : dummyHash(env));
  if (!user || !ok) {
    await env.DB.batch([
      env.DB.prepare('INSERT INTO login_attempts (key, at) VALUES (?, ?)').bind(acctKey, now),
      env.DB.prepare('INSERT INTO login_attempts (key, at) VALUES (?, ?)').bind(ipKey, now),
    ]);
    throw new HttpError(401, 'Incorrect email or password.');
  }

  const token = toB64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const tokenHash = await sha256Hex(token);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM login_attempts WHERE key = ?').bind(acctKey),
    env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now),
    env.DB.prepare('DELETE FROM login_attempts WHERE at < ?').bind(since),
    env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').bind(tokenHash, user.id, now + SESSION_TTL_SECONDS),
  ]);
  return json({ token, email: user.email, role: user.role, expiresIn: SESSION_TTL_SECONDS });
}

async function requireUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(auth);
  if (!m) throw new HttpError(401, 'Please sign in.');
  const tokenHash = await sha256Hex(m[1]);
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.role FROM sessions s JOIN admin_users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  ).bind(tokenHash, now).first();
  if (!row) throw new HttpError(401, 'Your session has expired. Please sign in again.');
  return { ...row, tokenHash };
}

async function changePassword(request, env, user) {
  const body = await readJson(request, 10_000);
  validPassword(body.newPassword);
  const row = await env.DB.prepare('SELECT password_hash FROM admin_users WHERE id = ?').bind(user.id).first();
  if (!(await verifyPassword(String(body.currentPassword || ''), row.password_hash))) throw new HttpError(403, 'Current password is incorrect.');
  const hash = await hashPassword(body.newPassword, iterationsFor(env));
  await env.DB.batch([
    env.DB.prepare('UPDATE admin_users SET password_hash = ? WHERE id = ?').bind(hash, user.id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?').bind(user.id, user.tokenHash),
  ]);
  return json({ ok: true });
}

/* ------------------------------------------------------------------ */
/* Content: read                                                       */
/* ------------------------------------------------------------------ */
const parseArr = (s) => { try { const v = JSON.parse(s); return Array.isArray(v) ? v : []; } catch { return []; } };

async function readContent(env, includeUnpublished) {
  const [dr, cr, pr, gr, sr] = await env.DB.batch([
    env.DB.prepare(`SELECT * FROM dresses ${includeUnpublished ? '' : 'WHERE published = 1'} ORDER BY sort_order, rowid`),
    env.DB.prepare('SELECT * FROM categories ORDER BY sort_order, rowid'),
    env.DB.prepare('SELECT * FROM pricing_tiers ORDER BY sort_order, id'),
    env.DB.prepare('SELECT * FROM guideline_sections ORDER BY sort_order, id'),
    env.DB.prepare('SELECT key, value FROM settings'),
  ]);
  const settings = {};
  for (const { key, value } of sr.results) settings[key] = value;
  if ('bookingDurationDays' in settings) settings.bookingDurationDays = Number(settings.bookingDurationDays) || 4;
  return {
    settings,
    categories: cr.results.map(c => ({ key: c.name, tagline: c.tagline, image: c.image_url })),
    pricingTiers: pr.results.map(p => ({ tier: p.tier, price: p.price })),
    guidelineSections: gr.results.map(g => g.body_type === 'paragraph'
      ? { heading: g.heading, type: 'paragraph', text: g.body_text }
      : { heading: g.heading, type: 'list', items: parseArr(g.items) }),
    dresses: dr.results.map(d => ({
      id: d.id, name: d.name, category: d.category, colour: d.colour,
      sizes: parseArr(d.sizes), price: d.price,
      available: !!d.available, published: !!d.published,
      images: parseArr(d.images), bookings: parseArr(d.bookings),
      createdAt: d.created_at, updatedAt: d.updated_at,
    })),
  };
}

/* ------------------------------------------------------------------ */
/* Content: validate + save                                            */
/* ------------------------------------------------------------------ */
const str = (v, max, label, { required = false } = {}) => {
  const s = typeof v === 'string' ? v.trim() : (v == null ? '' : String(v).trim());
  if (required && !s) throw bad(`${label} is required.`);
  if (s.length > max) throw bad(`${label} is too long (max ${max} characters).`);
  return s;
};
const isoDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s + 'T00:00:00Z'));

function cleanUrl(u, label, ownOrigin) {
  const s = str(u, 1000, label);
  if (!s) return '';
  const own = ownOrigin && s.startsWith(ownOrigin + '/img/') && /^[A-Za-z0-9:/_.-]+$/.test(s);   // this Worker's own uploaded photos
  if (!own && !/^https:\/\/[^\s]+$/i.test(s) && !/^\/img\/[A-Za-z0-9/_.-]+$/.test(s)) {
    throw bad(`${label}: images must be https:// links or uploaded photos.`);
  }
  return s;
}

function validateContent(c, ownOrigin) {
  if (!c || typeof c !== 'object') throw bad('Invalid content.');
  const arr = (k, max) => {
    const v = c[k] == null ? [] : c[k];
    if (!Array.isArray(v)) throw bad(`${k} must be a list.`);
    if (v.length > max) throw bad(`Too many items in ${k} (max ${max}).`);
    return v;
  };

  const categories = arr('categories', 30).map((x, i) => ({
    name: str(x.key, 80, `Category ${i + 1} name`, { required: true }),
    tagline: str(x.tagline, 200, 'Category tagline'),
    image_url: cleanUrl(x.image, 'Category photo', ownOrigin),
  }));
  const catNames = new Set();
  for (const c2 of categories) { if (catNames.has(c2.name)) throw bad(`Two categories are both called “${c2.name}”.`); catNames.add(c2.name); }

  const ids = new Set();
  const dresses = arr('dresses', 1000).map((d, i) => {
    const label = `Dress ${i + 1}`;
    const name = str(d.name, 120, `${label} name`, { required: true });
    const id = str(d.id, 64, `${name} id`, { required: true });
    if (!/^[A-Za-z0-9_-]+$/.test(id)) throw bad(`${name}: invalid id.`);
    if (ids.has(id)) throw bad(`Duplicate dress id “${id}”.`);
    ids.add(id);
    const category = str(d.category, 80, `${name} category`, { required: true });
    if (!catNames.has(category)) throw bad(`${name}: category “${category}” does not exist.`);
    const price = Number(d.price);
    if (!Number.isFinite(price) || price < 0 || price > 1_000_000) throw bad(`${name}: price must be a number between 0 and 1 000 000.`);
    const sizes = Array.isArray(d.sizes) ? d.sizes : [];
    if (sizes.length > 12) throw bad(`${name}: too many sizes.`);
    const images = Array.isArray(d.images) ? d.images : [];
    if (images.length > 20) throw bad(`${name}: too many photos (max 20).`);
    const bookings = Array.isArray(d.bookings) ? d.bookings : [];
    if (bookings.length > 200) throw bad(`${name}: too many bookings.`);
    return {
      id, name, category,
      colour: str(d.colour, 60, `${name} colour`),
      sizes: JSON.stringify(sizes.map(s => str(s, 10, `${name} size`)).filter(Boolean)),
      price: Math.round(price),
      available: d.available === false ? 0 : 1,
      published: d.published === false ? 0 : 1,
      images: JSON.stringify(images.map(u => cleanUrl(u, `${name} photo`, ownOrigin)).filter(Boolean)),
      bookings: JSON.stringify(bookings.filter(b => b && String(b.start || '').trim() !== '').map(b => {
        // blank rows (e.g. an empty placeholder) are dropped; malformed dates are rejected
        if (!isoDate(b.start)) throw bad(`${name}: a booking has an invalid start date (use YYYY-MM-DD).`);
        const out = { start: b.start };
        if (b.days != null && b.days !== '') {
          const n = Number(b.days);
          if (!Number.isInteger(n) || n < 1 || n > 60) throw bad(`${name}: booking days must be 1–60.`);
          out.days = n;
        }
        return out;
      })),
    };
  });

  const pricing = arr('pricingTiers', 50).map((p, i) => ({
    tier: str(p.tier, 120, `Price row ${i + 1} name`), price: str(p.price, 120, `Price row ${i + 1} price`),
  }));
  const guidelines = arr('guidelineSections', 50).map((g, i) => {
    const type = g.type === 'paragraph' ? 'paragraph' : 'list';
    const items = Array.isArray(g.items) ? g.items : [];
    if (items.length > 50) throw bad(`Guideline ${i + 1}: too many bullet points.`);
    return {
      heading: str(g.heading, 150, `Guideline ${i + 1} heading`),
      body_type: type,
      body_text: str(g.text, 5000, `Guideline ${i + 1} text`),
      items: JSON.stringify(items.map(t => str(t, 500, `Guideline ${i + 1} item`)).filter(Boolean)),
    };
  });

  const s = c.settings && typeof c.settings === 'object' ? c.settings : {};
  const settings = [];
  for (const [k, v] of Object.entries(s)) {
    if (!/^[a-zA-Z][a-zA-Z0-9]{0,40}$/.test(k)) throw bad(`Invalid setting name “${k}”.`);
    if (v != null && typeof v === 'object') throw bad(`Setting “${k}” must be text.`);
    let val = str(v, 2000, k);
    if (k === 'whatsappNumber') { val = val.replace(/\D/g, ''); if (val && (val.length < 8 || val.length > 15)) throw bad('WhatsApp number must be 8–15 digits, with country code and no +.'); }
    if (k === 'bookingDurationDays') { const n = Number(val); if (!Number.isInteger(n) || n < 1 || n > 60) throw bad('Booking duration must be 1–60 days.'); val = String(n); }
    settings.push({ key: k, value: val });
  }
  return { categories, dresses, pricing, guidelines, settings };
}

async function saveContent(request, env, url) {
  const body = await readJson(request);
  const v = validateContent(body, url.origin);
  const j = (rows, f) => JSON.stringify(rows.map((r, i) => ({ ...f(r), o: i })));
  const db = env.DB;

  // One atomic batch: either everything saves or nothing does.
  await db.batch([
    db.prepare(`DELETE FROM dresses WHERE id NOT IN (SELECT json_extract(value,'$.id') FROM json_each(?1))`)
      .bind(j(v.dresses, r => r)),
    db.prepare(
      `INSERT INTO dresses (id,name,category,colour,sizes,price,available,published,images,bookings,sort_order,updated_at)
       SELECT json_extract(value,'$.id'), json_extract(value,'$.name'), json_extract(value,'$.category'), json_extract(value,'$.colour'),
              json_extract(value,'$.sizes'), json_extract(value,'$.price'), json_extract(value,'$.available'), json_extract(value,'$.published'),
              json_extract(value,'$.images'), json_extract(value,'$.bookings'), json_extract(value,'$.o'), strftime('%Y-%m-%dT%H:%M:%fZ','now')
       FROM json_each(?1) WHERE true
       ON CONFLICT(id) DO UPDATE SET name=excluded.name, category=excluded.category, colour=excluded.colour, sizes=excluded.sizes,
         price=excluded.price, available=excluded.available, published=excluded.published, images=excluded.images,
         bookings=excluded.bookings, sort_order=excluded.sort_order,
         updated_at = CASE WHEN dresses.name IS excluded.name AND dresses.category IS excluded.category AND dresses.colour IS excluded.colour
              AND dresses.sizes IS excluded.sizes AND dresses.price IS excluded.price AND dresses.available IS excluded.available
              AND dresses.published IS excluded.published AND dresses.images IS excluded.images AND dresses.bookings IS excluded.bookings
              THEN dresses.updated_at ELSE excluded.updated_at END`)
      .bind(j(v.dresses, r => r)),

    db.prepare('DELETE FROM categories'),
    db.prepare(`INSERT INTO categories (name,tagline,image_url,sort_order)
       SELECT json_extract(value,'$.name'), json_extract(value,'$.tagline'), json_extract(value,'$.image_url'), json_extract(value,'$.o')
       FROM json_each(?1) WHERE true`).bind(j(v.categories, r => r)),

    db.prepare('DELETE FROM pricing_tiers'),
    db.prepare(`INSERT INTO pricing_tiers (tier,price,sort_order)
       SELECT json_extract(value,'$.tier'), json_extract(value,'$.price'), json_extract(value,'$.o')
       FROM json_each(?1) WHERE true`).bind(j(v.pricing, r => r)),

    db.prepare('DELETE FROM guideline_sections'),
    db.prepare(`INSERT INTO guideline_sections (heading,body_type,body_text,items,sort_order)
       SELECT json_extract(value,'$.heading'), json_extract(value,'$.body_type'), json_extract(value,'$.body_text'),
              json_extract(value,'$.items'), json_extract(value,'$.o')
       FROM json_each(?1) WHERE true`).bind(j(v.guidelines, r => r)),

    db.prepare('DELETE FROM settings'),
    db.prepare(`INSERT INTO settings (key,value)
       SELECT json_extract(value,'$.key'), json_extract(value,'$.value') FROM json_each(?1) WHERE true`)
      .bind(JSON.stringify(v.settings)),
  ]);
  return json({ ok: true, savedAt: new Date().toISOString(), counts: { dresses: v.dresses.length } });
}

/* ------------------------------------------------------------------ */
/* Images (R2)                                                         */
/* ------------------------------------------------------------------ */
function sniffImage(b) {
  if (b.length > 12 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return { ext: 'jpg', type: 'image/jpeg' };
  if (b.length > 12 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47) return { ext: 'png', type: 'image/png' };
  if (b.length > 12 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return { ext: 'gif', type: 'image/gif' };
  if (b.length > 12 && String.fromCharCode(...b.slice(0, 4)) === 'RIFF' && String.fromCharCode(...b.slice(8, 12)) === 'WEBP') return { ext: 'webp', type: 'image/webp' };
  return null;
}

async function upload(request, env, url) {
  const maxBytes = (Number(env.MAX_UPLOAD_MB) || 8) * 1024 * 1024;
  const declared = Number(request.headers.get('Content-Length') || 0);
  if (!declared) throw new HttpError(411, 'Content-Length required.');
  if (declared > maxBytes) throw new HttpError(413, `Image is larger than ${Math.round(maxBytes / 1048576)} MB.`);
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.length === 0) throw bad('Empty file.');
  if (buf.length > maxBytes) throw new HttpError(413, `Image is larger than ${Math.round(maxBytes / 1048576)} MB.`);
  const kind = sniffImage(buf);   // trust the file's bytes, not the client's claim
  if (!kind) throw new HttpError(415, 'Only JPEG, PNG, WebP or GIF images are allowed.');

  const year = new Date().getUTCFullYear();
  const key = `${year}/${crypto.randomUUID()}.${kind.ext}`;
  await env.IMAGES.put(key, buf, {
    httpMetadata: { contentType: kind.type, cacheControl: 'public, max-age=31536000, immutable' },
  });
  // Optional: serve photos straight from an R2 custom domain (does not use the Worker's request quota).
  const base = /^https:\/\/[A-Za-z0-9.-]+(\/[A-Za-z0-9/_.-]*)?$/.test(env.PUBLIC_IMAGE_BASE || '') ? env.PUBLIC_IMAGE_BASE.replace(/\/+$/, '') : `${url.origin}/img`;
  return json({ ok: true, key, url: `${base}/${key}` }, 201);
}

async function serveImage(request, env, pathname) {
  const key = pathname.slice(5);
  if (!/^\d{4}\/[a-f0-9-]{36}\.(jpg|png|gif|webp)$/.test(key)) throw new HttpError(404, 'Not found');
  const obj = await env.IMAGES.get(key);
  if (!obj) throw new HttpError(404, 'Not found');
  const headers = new Headers();
  obj.writeHttpMetadata(headers);
  headers.set('ETag', obj.httpEtag);
  if (request.headers.get('If-None-Match') === obj.httpEtag) return new Response(null, { status: 304, headers });
  return new Response(request.method === 'HEAD' ? null : obj.body, { headers });
}
