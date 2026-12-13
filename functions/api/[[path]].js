import { neon } from '@neondatabase/serverless';

const COOKIE = 'reussite_session';
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const ITERATIONS = 210000;
const enc = new TextEncoder();

function response(data, status = 200, headers = {}) {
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
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' }, material, 256);
  return 'pbkdf2$' + ITERATIONS + '$' + b64(salt) + '$' + b64(bits);
}
async function verifyPassword(password, stored) {
  const [algorithm, rounds, saltText, hashText] = String(stored || '').split('$');
  if (algorithm !== 'pbkdf2' || Number(rounds) < 100000 || !saltText || !hashText) return false;
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unb64(saltText), iterations: Number(rounds), hash: 'SHA-256' }, material, 256);
  const actual = new Uint8Array(bits), expected = unb64(hashText);
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
  return diff === 0;
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const body = b64(enc.encode(JSON.stringify(payload)));
  const signature = b64(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  return body + '.' + signature;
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
function cookieValue(request, name) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : '';
}
function sessionCookie(token, secure) {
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

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '');
  const secure = url.protocol === 'https:';
  if (!env.DATABASE_URL || !env.AUTH_SECRET || env.AUTH_SECRET.length < 32) {
    return response({ error: 'Configuration serveur incomplète.' }, 503);
  }
  const sql = neon(env.DATABASE_URL);

  try {
    if (request.method === 'POST' && path === '/api/auth/register') {
      const body = await readJson(request);
      const name = String(body.nom_complet || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const filiere = String(body.filiere || '').trim().slice(0, 100);
      const password = String(body.password || '');
      if (name.length < 2 || name.length > 150) return response({ error: 'Indiquez votre nom complet.' }, 400);
      if (!validEmail(email)) return response({ error: 'Adresse e-mail invalide.' }, 400);
      if (password.length < 10 || password.length > 128) return response({ error: 'Le mot de passe doit contenir au moins 10 caractères.' }, 400);
      const hash = await passwordHash(password);
      const inserted = await sql`INSERT INTO public.utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, role) VALUES (${name}, ${email}, ${hash}, ${filiere || null}, 'eleve') ON CONFLICT (email) DO NOTHING RETURNING id, nom_complet, email, filiere, role, created_at`;
      if (!inserted.length) return response({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = inserted[0];
      const token = await sign({ sub: user.id, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
      return response({ ok: true, user: publicUser(user) }, 201, { 'Set-Cookie': sessionCookie(token, secure) });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return response({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const rows = await sql`SELECT id, nom_complet, email, mot_de_passe_hash, filiere, role, created_at FROM public.utilisateurs WHERE email = ${email} LIMIT 1`;
      if (!rows.length || !await verifyPassword(password, rows[0].mot_de_passe_hash)) {
        return response({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      }
      const user = rows[0];
      const token = await sign({ sub: user.id, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
      return response({ ok: true, user: publicUser(user) }, 200, { 'Set-Cookie': sessionCookie(token, secure) });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await verify(cookieValue(request, COOKIE), env.AUTH_SECRET);
      if (!session) return response({ user: null }, 200);
      const rows = await sql`SELECT id, nom_complet, email, filiere, role, created_at FROM public.utilisateurs WHERE id = ${session.sub} LIMIT 1`;
      return response({ user: rows.length ? publicUser(rows[0]) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      return response({ ok: true }, 200, { 'Set-Cookie': clearCookie(secure) });
    }

    return response({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Auth API error:', error);
    return response({ error: 'Le service est momentanément indisponible. Réessayez plus tard.' }, 500);
  }
}
