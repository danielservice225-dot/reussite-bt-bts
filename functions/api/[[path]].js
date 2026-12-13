const COOKIE = 'reussite_session';
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const ITERATIONS = 210000;
const enc = new TextEncoder();
const subjects = new Set(['Mathématiques', 'Économie-Droit', 'Culture générale', 'Informatique', 'Gestion']);
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }
  });
}
function b64(bytes) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function unb64(value) {
  const base = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base + '='.repeat((4 - base.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
async function passwordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' }, key, 256);
  return 'pbkdf2$' + ITERATIONS + '$' + b64(salt) + '$' + b64(bits);
}
async function verifyPassword(password, stored) {
  const [algorithm, rounds, saltText, hashText] = String(stored || '').split('$');
  const count = Number(rounds);
  if (algorithm !== 'pbkdf2' || !Number.isInteger(count) || count < 100000 || count > 1000000 || !saltText || !hashText) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unb64(saltText), iterations: count, hash: 'SHA-256' }, key, 256);
  const actual = new Uint8Array(bits), expected = unb64(hashText);
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
  return diff === 0;
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const body = b64(enc.encode(JSON.stringify(payload)));
  return body + '.' + b64(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
}
async function verify(token, secret) {
  try {
    const [body, signature] = String(token || '').split('.');
    if (!body || !signature) return null;
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('HMAC', key, unb64(signature), enc.encode(body))) return null;
    const payload = JSON.parse(new TextDecoder().decode(unb64(body)));
    return payload.exp > Math.floor(Date.now() / 1000) ? payload : null;
  } catch { return null; }
}
function cookieValue(request) {
  const match = (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith(COOKIE + '='));
  return match ? decodeURIComponent(match.slice(COOKIE.length + 1)) : '';
}
function setCookie(token, secure) {
  return COOKIE + '=' + encodeURIComponent(token) + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + SESSION_SECONDS + (secure ? '; Secure' : '');
}
function clearCookie(secure) {
  return COOKIE + '=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' + (secure ? '; Secure' : '');
}
function publicUser(user) {
  return { id: user.id, nom_complet: user.nom_complet, email: user.email, filiere: user.filiere, role: user.role, created_at: user.created_at };
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}
async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12000) throw new Error('Requête trop volumineuse.');
  return request.json();
}
async function sessionFor(request, env) {
  const session = await verify(cookieValue(request), env.AUTH_SECRET);
  return session && Number.isInteger(Number(session.sub)) ? { id: Number(session.sub) } : null;
}
async function deviceHash(request) {
  const key = request.headers.get('X-Device-Key') || '';
  if (!uuidPattern.test(key)) return null;
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(key));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}
function parseDate(value) {
  const date = value ? new Date(value) : new Date();
  return Number.isNaN(date.getTime()) ? new Date().toISOString() : date.toISOString();
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const secure = url.protocol === 'https:';
  if (!env.DB) return json({ error: 'La liaison D1 DB n’est pas configurée dans Cloudflare Worker.' }, 503);
  if (!env.AUTH_SECRET || env.AUTH_SECRET.length < 32) {
    return json({ error: 'Le secret AUTH_SECRET doit contenir au moins 32 caractères dans les variables d’environnement Cloudflare.' }, 503);
  }

  try {
    if (request.method === 'GET' && path === '/api/health') {
      const result = await env.DB.prepare("SELECT COUNT(*) AS tables FROM sqlite_master WHERE type = 'table'").first();
      return json({ ok: true, database: 'Cloudflare D1', tables: Number(result?.tables || 0) });
    }

    if (request.method === 'GET' && path === '/api/courses') {
      const { results = [] } = await env.DB.prepare(
        'SELECT id, titre, matiere, niveau, description, fichier_url, created_at FROM cours WHERE publie = 1 ORDER BY created_at DESC LIMIT 100'
      ).all();
      return json({ courses: results });
    }

    if (request.method === 'POST' && path === '/api/quiz-results/sync') {
      const hash = await deviceHash(request);
      if (!hash) return json({ error: 'Identifiant de synchronisation invalide.' }, 400);
      const session = await sessionFor(request, env);
      const body = await readJson(request);
      if (!body || !Array.isArray(body.results) || body.results.length > 200) return json({ error: 'Format de résultats invalide.' }, 400);
      let saved = 0;
      for (const item of body.results) {
        const score = Number(item?.score);
        if (!item || !uuidPattern.test(String(item.id || '')) || !subjects.has(item.subject) || !Number.isInteger(score) || score < 0 || score > 20) continue;
        const date = parseDate(item.date);
        const result = await env.DB.prepare(
          'INSERT INTO scores_quiz (eleve_id, matiere, score, total, result_uid, device_key_hash, quiz_date, created_at) VALUES (?, ?, ?, 20, ?, ?, ?, ?) ON CONFLICT(result_uid) DO UPDATE SET eleve_id = COALESCE(scores_quiz.eleve_id, excluded.eleve_id)'
        ).bind(session?.id ?? null, item.subject, score, item.id, hash, date, date).run();
        if (result.success) saved++;
      }
      return json({ ok: true, saved, received: body.results.length });
    }

    if (request.method === 'GET' && path === '/api/quiz-results') {
      const hash = await deviceHash(request);
      if (!hash) return json({ error: 'Identifiant de synchronisation invalide.' }, 400);
      const session = await sessionFor(request, env);
      const accountId = session?.id ?? -1;
      const { results = [] } = await env.DB.prepare(
        'SELECT result_uid AS id, matiere AS subject, score, total, COALESCE(quiz_date, created_at) AS date FROM scores_quiz WHERE device_key_hash = ? OR eleve_id = ? ORDER BY COALESCE(quiz_date, created_at) DESC LIMIT 500'
      ).bind(hash, accountId).all();
      return json({ results });
    }

    if (request.method === 'POST' && path === '/api/auth/register') {
      const body = await readJson(request);
      const name = String(body.nom_complet || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const filiere = String(body.filiere || '').trim().slice(0, 100);
      const password = String(body.password || '');
      if (name.length < 2 || name.length > 150) return json({ error: 'Indiquez votre nom complet.' }, 400);
      if (!validEmail(email)) return json({ error: 'Adresse e-mail invalide.' }, 400);
      if (password.length < 10 || password.length > 128) return json({ error: 'Le mot de passe doit contenir au moins 10 caractères.' }, 400);
      const hash = await passwordHash(password);
      const result = await env.DB.prepare(
        "INSERT INTO utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, role) VALUES (?, ?, ?, ?, 'eleve') ON CONFLICT(email) DO NOTHING"
      ).bind(name, email, hash, filiere || null).run();
      if (!result.success || result.meta.changes !== 1) return json({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, role, created_at FROM utilisateurs WHERE email = ?'
      ).bind(email).first();
      const token = await sign({ sub: user.id, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
      return json({ ok: true, user: publicUser(user) }, 201, { 'Set-Cookie': setCookie(token, secure) });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, mot_de_passe_hash, filiere, role, created_at FROM utilisateurs WHERE email = ? LIMIT 1'
      ).bind(email).first();
      if (!user || !await verifyPassword(password, user.mot_de_passe_hash)) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const token = await sign({ sub: user.id, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
      return json({ ok: true, user: publicUser(user) }, 200, { 'Set-Cookie': setCookie(token, secure) });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      return json({ ok: true }, 200, { 'Set-Cookie': clearCookie(secure) });
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
