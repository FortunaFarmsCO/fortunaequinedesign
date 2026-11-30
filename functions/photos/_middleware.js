// Password protection and photo storage for /photos (the private photo page).
// Setup lives in the Cloudflare dashboard, never in this repo:
//   KV binding  PHOTOS          -> a KV namespace that holds the photos, their order and the viewer passwords
//   Secret      ADMIN_PASSWORD  -> your own password for /photos/manage (upload, order, delete, viewer passwords)
// Viewer passwords are made on the manage page; each has a name and an expiry date (default 30 days).
// If PHOTOS or ADMIN_PASSWORD is missing, every /photos page shows "not set up yet" (it never opens up).

const COOKIE = 'fed_private';
const MAX_AGE = 60 * 60 * 24 * 30; // stay signed in for 30 days
const INDEX_KEY = 'index';
const PW_KEY = 'passwords';
const DAY = 86400000;
// An expiry date "YYYY-MM-DD" means the password works through the end of that day, Colorado time.
const endOf = d => Date.parse(d + 'T23:59:59-07:00');
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const enc = new TextEncoder();

const NOINDEX = { 'X-Robots-Tag': 'noindex, nofollow, noimageindex', 'Referrer-Policy': 'same-origin' };
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...NOINDEX } });

async function sign(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function readCookie(req) {
  const m = (req.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : '';
}
async function readPws(env) { return (await env.PHOTOS.get(PW_KEY, 'json')) || []; }
const writePws = (env, list) => env.PHOTOS.put(PW_KEY, JSON.stringify(list));
// The cookie is "admin.signature" or "v-<passwordId>.signature", signed with ADMIN_PASSWORD.
// A viewer cookie only works while that viewer password still exists and hasn't expired,
// so deleting or expiring a password locks that person out right away.
async function roleOf(req, env) {
  const [who, sig] = readCookie(req).split('.');
  if (!who || !sig || !same(sig, await sign(env.ADMIN_PASSWORD, who))) return null;
  if (who === 'admin') return 'admin';
  if (who.startsWith('v-')) {
    const pw = (await readPws(env)).find(p => p.id === who.slice(2));
    if (pw && endOf(pw.exp) > Date.now()) return 'view';
  }
  return null;
}
async function cookieFor(who, env, maxAge = MAX_AGE) {
  return `${COOKIE}=${who}.${await sign(env.ADMIN_PASSWORD, who)}; Path=/photos; Max-Age=${Math.max(60, Math.floor(maxAge))}; HttpOnly; Secure; SameSite=Lax`;
}

const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
function page(title, body, status = 200) {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow,noimageindex">
<title>${esc(title)} | Fortuna Equine Design</title><link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@700;800&family=Montserrat:wght@500;600&family=Inter:wght@400;600;700&display=swap">
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;font:16px/1.55 Inter,system-ui,sans-serif;color:#112442;
background:radial-gradient(900px 480px at 78% 18%,rgba(79,144,210,.38),transparent 60%),linear-gradient(160deg,#16305A 0%,#112442 55%,#0B1A33 100%)}
.box{background:#fff;border-radius:20px;padding:32px 28px;width:100%;max-width:400px;box-shadow:0 40px 70px -20px rgba(0,0,0,.55)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:22px}.brand img{height:44px}.brand b{display:block;font:600 17px/1.1 Montserrat,sans-serif;letter-spacing:.42em;color:#022A5D}
.brand span{display:block;font:500 10.5px/1.5 Montserrat,sans-serif;letter-spacing:.36em;color:#5695CF}
h1{font:800 24px/1.2 'Plus Jakarta Sans',Inter,sans-serif;margin:0 0 8px}p{color:#4A5B74;margin:0 0 18px}
label{display:grid;gap:6px;font-weight:600;font-size:14px}input{font:inherit;border:1px solid #C9D5E4;border-radius:10px;padding:11px 12px;width:100%}
button{margin-top:16px;width:100%;font:inherit;font-weight:700;color:#fff;border:0;border-radius:12px;padding:13px;cursor:pointer;background:linear-gradient(180deg,#63A2E2 0%,#3F7FC2 100%)}
input:focus-visible,button:focus-visible{outline:3px solid #4F90D2;outline-offset:2px}.err{background:#FBEAEA;color:#8A1F1F;border-radius:10px;padding:9px 12px;font-size:14px}
a{color:#2E6BAE}</style></head><body><main class="box">
<div class="brand"><img src="/img/fortuna-mark.png" alt=""><div><b>FORTUNA</b><span>EQUINE DESIGN</span></div></div>${body}</main></body></html>`,
    { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...NOINDEX } });
}
function loginPage(next, { error = false, admin = false } = {}) {
  return page('Private photos', `<h1>${admin ? 'Manage photos' : 'Private photos'}</h1>
<p>${admin ? 'Enter your manager password to add, order and remove photos.' : 'Please enter the password you were given to see these photos.'}</p>
${error === 'expired' ? '<p class="err" role="alert">That password has expired. Please ask Caroline for a new one.</p>' : error ? '<p class="err" role="alert">That password didn’t work. Please try again.</p>' : ''}
<form method="post" action="/photos/login"><input type="hidden" name="next" value="${esc(next)}">
<label for="pw">Password<input id="pw" name="password" type="password" autocomplete="current-password" required autofocus></label>
<button type="submit">Open</button></form>`, error ? 401 : 200);
}
const safeNext = n => (typeof n === 'string' && /^\/photos(\/[\w\-\/]*)?$/.test(n)) ? n : '/photos/';

async function readIndex(env) { return (await env.PHOTOS.get(INDEX_KEY, 'json')) || []; }
const writeIndex = (env, list) => env.PHOTOS.put(INDEX_KEY, JSON.stringify(list));
const newId = () => Date.now().toString(36) + '-' + crypto.getRandomValues(new Uint32Array(1))[0].toString(36);
const ID_RE = /^[a-z0-9]+-[a-z0-9]+$/;
const MAX_BYTES = 20 * 1024 * 1024; // KV allows 25 MB per value; the upload page shrinks photos well below this

export async function onRequest(ctx) {
  const { request: req, env, next } = ctx;
  const url = new URL(req.url);
  const path = url.pathname;

  if (!env.PHOTOS || !env.ADMIN_PASSWORD) {
    return page('Not set up yet', '<h1>Not set up yet</h1><p>This private page hasn’t been switched on yet.</p>', 503);
  }

  if (path === '/photos/login' && req.method === 'POST') {
    const form = await req.formData();
    const pw = String(form.get('password') || '');
    const to = safeNext(String(form.get('next') || ''));
    const wantsAdmin = to.startsWith('/photos/manage');
    let who = null, maxAge = MAX_AGE, error = true;
    if (same(pw, env.ADMIN_PASSWORD)) who = 'admin';
    else if (!wantsAdmin) {
      const hit = (await readPws(env)).find(p => same(pw, p.pw));
      if (hit) {
        const left = endOf(hit.exp) - Date.now();
        if (left > 0) { who = 'v-' + hit.id; maxAge = Math.min(MAX_AGE, left / 1000); }
        else error = 'expired';
      }
    }
    if (!who) {
      await new Promise(r => setTimeout(r, 800)); // slow down guessing
      return loginPage(to, { error, admin: wantsAdmin });
    }
    return new Response(null, { status: 303, headers: { Location: to, 'Set-Cookie': await cookieFor(who, env, maxAge), ...NOINDEX } });
  }
  if (path === '/photos/logout') {
    return new Response(null, { status: 303, headers: { Location: '/photos/', 'Set-Cookie': `${COOKIE}=; Path=/photos; Max-Age=0; HttpOnly; Secure; SameSite=Lax` } });
  }

  const role = await roleOf(req, env);
  const wantsAdmin = path.startsWith('/photos/manage') || path.startsWith('/photos/api/admin');
  if (!role || (wantsAdmin && role !== 'admin')) {
    if (path.startsWith('/photos/api') || path.startsWith('/photos/img')) return json({ error: 'signed out' }, 401);
    return loginPage(path === '/photos' ? '/photos/' : path, { admin: wantsAdmin });
  }

  // Photos: /photos/img/<id> (full size) and /photos/img/<id>/t (thumbnail)
  const im = path.match(/^\/photos\/img\/([a-z0-9-]+)(\/t)?$/);
  if (im && req.method === 'GET') {
    const { value, metadata } = await env.PHOTOS.getWithMetadata((im[2] ? 't:' : 'i:') + im[1], 'arrayBuffer');
    if (!value) return new Response('Not found', { status: 404, headers: NOINDEX });
    return new Response(value, { headers: { 'Content-Type': (metadata && metadata.type) || 'image/jpeg',
      'Cache-Control': 'private, max-age=31536000, immutable', ...NOINDEX } });
  }

  if (path === '/photos/api/list' && req.method === 'GET') return json({ photos: await readIndex(env), admin: role === 'admin' });

  if (path === '/photos/api/admin/upload' && req.method === 'POST') {
    const form = await req.formData();
    const full = form.get('full'), thumb = form.get('thumb');
    if (!(full instanceof File) || !(thumb instanceof File)) return json({ error: 'missing file' }, 400);
    if (full.size > MAX_BYTES || thumb.size > MAX_BYTES) return json({ error: 'photo too large' }, 413);
    const okType = t => /^image\/(jpeg|png|webp)$/.test(t);
    if (!okType(full.type) || !okType(thumb.type)) return json({ error: 'not a photo' }, 415);
    const id = newId();
    await env.PHOTOS.put('i:' + id, await full.arrayBuffer(), { metadata: { type: full.type } });
    await env.PHOTOS.put('t:' + id, await thumb.arrayBuffer(), { metadata: { type: thumb.type } });
    const item = { id, w: +form.get('w') || 0, h: +form.get('h') || 0, caption: String(form.get('caption') || '').slice(0, 300),
      name: String(form.get('name') || '').slice(0, 200), added: new Date().toISOString() };
    const list = await readIndex(env);
    list.push(item);
    await writeIndex(env, list);
    return json({ ok: true, photo: item });
  }

  // Save order and captions: body {photos:[{id, caption}]} in the order to show them
  if (path === '/photos/api/admin/order' && req.method === 'PUT') {
    const body = await req.json().catch(() => null);
    if (!body || !Array.isArray(body.photos)) return json({ error: 'bad request' }, 400);
    const byId = new Map((await readIndex(env)).map(p => [p.id, p]));
    const seen = new Set(), list = [];
    for (const p of body.photos) {
      const cur = p && byId.get(p.id);
      if (!cur || seen.has(p.id)) continue;
      seen.add(p.id);
      list.push({ ...cur, caption: typeof p.caption === 'string' ? p.caption.slice(0, 300) : cur.caption });
    }
    for (const [id, p] of byId) if (!seen.has(id)) list.push(p); // never lose a photo the page didn't know about
    await writeIndex(env, list);
    return json({ ok: true, photos: list });
  }

  // Viewer passwords: {id, label, pw, exp:"YYYY-MM-DD", created}
  if (path === '/photos/api/admin/passwords' && req.method === 'GET') return json({ passwords: await readPws(env) });
  if (path === '/photos/api/admin/passwords' && req.method === 'POST') {
    const b = await req.json().catch(() => null);
    const pw = b && String(b.pw || '').trim();
    if (!pw || pw.length < 6 || pw.length > 100) return json({ error: 'The password needs at least 6 characters.' }, 400);
    if (!b || !DATE_RE.test(b.exp || '')) return json({ error: 'Please pick an expiry date.' }, 400);
    if (same(pw, env.ADMIN_PASSWORD)) return json({ error: 'That is your manager password. Please pick a different one.' }, 400);
    const list = await readPws(env);
    if (list.some(p => same(pw, p.pw))) return json({ error: 'That password is already in use. Please pick a different one.' }, 400);
    const item = { id: newId(), label: String(b.label || '').trim().slice(0, 120), pw, exp: b.exp, created: new Date().toISOString() };
    list.push(item); await writePws(env, list);
    return json({ ok: true, passwords: list });
  }
  const pwm = path.match(/^\/photos\/api\/admin\/passwords\/([a-z0-9-]+)$/);
  if (pwm && ID_RE.test(pwm[1]) && (req.method === 'PUT' || req.method === 'DELETE')) {
    let list = await readPws(env);
    if (req.method === 'DELETE') list = list.filter(p => p.id !== pwm[1]);
    else {
      const b = await req.json().catch(() => null), cur = list.find(p => p.id === pwm[1]);
      if (!cur) return json({ error: 'not found' }, 404);
      if (b && DATE_RE.test(b.exp || '')) cur.exp = b.exp;
      if (b && typeof b.label === 'string') cur.label = b.label.trim().slice(0, 120);
    }
    await writePws(env, list);
    return json({ ok: true, passwords: list });
  }

  const del = path.match(/^\/photos\/api\/admin\/photo\/([a-z0-9-]+)$/);
  if (del && req.method === 'DELETE' && ID_RE.test(del[1])) {
    const list = (await readIndex(env)).filter(p => p.id !== del[1]);
    await writeIndex(env, list);
    await env.PHOTOS.delete('i:' + del[1]);
    await env.PHOTOS.delete('t:' + del[1]);
    return json({ ok: true, photos: list });
  }

  if (path.startsWith('/photos/api') || path.startsWith('/photos/img')) return json({ error: 'not found' }, 404);

  // The two pages themselves are plain files in /photos; add the no-index headers to them.
  const res = await next();
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(NOINDEX)) out.headers.set(k, v);
  out.headers.set('Cache-Control', 'no-store');
  return out;
}
