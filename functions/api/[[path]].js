import { argon2id, argon2Verify } from 'hash-wasm';
const COOKIE = 'reussite_session';
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const ITERATIONS = 210000;
const enc = new TextEncoder();
const subjects = new Set(['Mathématiques', 'Économie-Droit', 'Culture générale', 'Informatique', 'Gestion']);
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function json(data, status = 200, headers = {}) {
  const responseHeaders = new Headers({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() === 'set-cookie' && Array.isArray(value)) value.forEach(cookie => responseHeaders.append('Set-Cookie', cookie));
    else responseHeaders.set(name, String(value));
  }
  return new Response(JSON.stringify(data), { status, headers: responseHeaders });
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
  return argon2id({ password, salt, parallelism: 1, iterations: 3, memorySize: 19456, hashLength: 32, outputType: 'encoded' });
}
async function verifyPassword(password, stored) {
  const value = String(stored || '');
  if (value.startsWith('$argon2id$')) {
    try { return await argon2Verify({ password, hash: value }); } catch { return false; }
  }
  // Compatibility path for accounts created before the Argon2id migration.
  const [algorithm, rounds, saltText, hashText] = value.split('$');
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
  return { id: user.id, nom_complet: user.nom_complet, email: user.email, filiere: user.filiere, niveau: user.niveau || null, role: user.role, created_at: user.created_at };
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}
async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12000) throw new Error('Requête trop volumineuse.');
  return request.json();
}
async function digestText(value) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(String(value)));
  return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}
function readCookie(request, name) {
  const item = (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
function csrfCookie(value, secure, clear = false) {
  return 'reussite_csrf=' + (clear ? '' : encodeURIComponent(value)) +
    '; Path=/; SameSite=Strict; Max-Age=' + (clear ? 0 : SESSION_SECONDS) + (secure ? '; Secure' : '');
}
async function createSession(userId, env) {
  const sid = crypto.randomUUID();
  const csrf = b64(crypto.getRandomValues(new Uint8Array(32)));
  const expires = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const token = await sign({ sub: Number(userId), sid, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
  await env.DB.prepare('INSERT INTO sessions (id, utilisateur_id, token_hash, csrf_hash, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(sid, Number(userId), await digestText(token), await digestText(csrf), expires).run();
  return { token, csrf };
}
async function sessionFor(request, env) {
  const token = cookieValue(request);
  const payload = await verify(token, env.AUTH_SECRET);
  if (!payload || !payload.sid || !Number.isInteger(Number(payload.sub))) return null;
  const row = await env.DB.prepare(
    'SELECT id, utilisateur_id, csrf_hash FROM sessions WHERE id = ? AND utilisateur_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1'
  ).bind(payload.sid, Number(payload.sub), await digestText(token), new Date().toISOString()).first();
  if (!row) return null;
  return { id: Number(row.utilisateur_id), sid: row.id, csrfHash: row.csrf_hash };
}
async function csrfValid(request, session) {
  if (!session) return false;
  const header = request.headers.get('X-CSRF-Token') || '';
  const cookie = readCookie(request, 'reussite_csrf');
  if (!header || !cookie || header !== cookie) return false;
  return (await digestText(header)) === session.csrfHash;
}
async function rateLimit(env, request, scope, identity, limit = 8) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = await digestText(scope + ':' + ip + ':' + String(identity || '').toLowerCase());
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT attempts, window_started_at, blocked_until FROM auth_rate_limits WHERE id = ?').bind(key).first();
  if (row?.blocked_until && Number(row.blocked_until) > now) return false;
  if (!row || now - Number(row.window_started_at) >= 900) {
    await env.DB.prepare('INSERT INTO auth_rate_limits (id, attempts, window_started_at, blocked_until) VALUES (?, 1, ?, NULL) ON CONFLICT(id) DO UPDATE SET attempts = 1, window_started_at = excluded.window_started_at, blocked_until = NULL')
      .bind(key, now).run();
    return true;
  }
  const attempts = Number(row.attempts) + 1;
  await env.DB.prepare('UPDATE auth_rate_limits SET attempts = ?, blocked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .bind(attempts, attempts >= limit ? now + 900 : null, key).run();
  return attempts < limit;
}
function teacherRole(user) { return user && (user.role === 'enseignant' || user.role === 'admin'); }
async function currentUser(request, env) {
  const session = await sessionFor(request, env);
  if (!session) return null;
  const user = await env.DB.prepare('SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ?').bind(session.id).first();
  return user ? { ...user, session } : null;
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
  const mutating = ['POST','PUT','PATCH','DELETE'].includes(request.method);
  const origin = request.headers.get('Origin');
  if (mutating && ((origin && origin !== url.origin) || request.headers.get('Sec-Fetch-Site') === 'cross-site' || request.headers.get('X-Requested-With') !== 'XMLHttpRequest')) {
    return json({ error: 'Requête refusée : contrôle CSRF.' }, 403);
  }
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
        'SELECT id, titre, matiere, niveau, description, contenu, fichier_url, exercices_json, created_at, updated_at FROM cours WHERE publie = 1 ORDER BY created_at DESC LIMIT 100'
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
      const niveau = ['BT','BTS'].includes(String(body.niveau || '').toUpperCase()) ? String(body.niveau).toUpperCase() : null;
      const password = String(body.password || '');
      if (name.length < 2 || name.length > 150) return json({ error: 'Indiquez votre nom complet.' }, 400);
      if (!validEmail(email)) return json({ error: 'Adresse e-mail invalide.' }, 400);
      if (password.length < 10 || password.length > 128) return json({ error: 'Le mot de passe doit contenir au moins 10 caractères.' }, 400);
      if (!await rateLimit(env, request, 'register', email, 5)) return json({ error: 'Trop de tentatives de création de compte. Réessayez dans 15 minutes.' }, 429);
      const hash = await passwordHash(password);
      const result = await env.DB.prepare(
        "INSERT INTO utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, niveau, role) VALUES (?, ?, ?, ?, ?, 'eleve') ON CONFLICT(email) DO NOTHING"
      ).bind(name, email, hash, filiere || null, niveau).run();
      if (!result.success || result.meta.changes !== 1) return json({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ?'
      ).bind(email).first();
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 201, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      if (!await rateLimit(env, request, 'login', email, 8)) return json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' }, 429);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, mot_de_passe_hash, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ? LIMIT 1'
      ).bind(email).first();
      if (!user || !await verifyPassword(password, user.mot_de_passe_hash)) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      if (String(user.mot_de_passe_hash || '').startsWith('pbkdf2$')) {
        const upgradedHash = await passwordHash(password);
        await env.DB.prepare('UPDATE utilisateurs SET mot_de_passe_hash = ? WHERE id = ?').bind(upgradedHash, user.id).run();
      }
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 200, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      const session = await sessionFor(request, env);
      if (session && !await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      if (session) await env.DB.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?').bind(session.sid).run();
      return json({ ok: true }, 200, { 'Set-Cookie': [clearCookie(secure), csrfCookie('', secure, true)] });
    }

    if (request.method === 'GET' && path === '/api/matieres') {
      const filiere = url.searchParams.get('filiere');
      const niveau = url.searchParams.get('niveau');
      const rows = await env.DB.prepare(
        `SELECT m.id, m.nom, m.description, m.filiere, m.niveau, m.icone_svg,
          (SELECT COUNT(*) FROM cours c WHERE c.matiere = m.nom AND c.publie = 1) AS cours_count,
          (SELECT COUNT(*) FROM quiz q WHERE q.matiere_id = m.id AND q.publie = 1) AS quiz_count
         FROM matieres m WHERE m.actif = 1
         AND (? IS NULL OR m.filiere = ?) AND (? IS NULL OR m.niveau = ?)
         ORDER BY m.nom LIMIT 200`
      ).bind(filiere, filiere, niveau, niveau).all();
      return json({ matieres: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/quizzes') {
      const subjectId = Number(url.searchParams.get('matiere_id') || 0);
      const rows = await env.DB.prepare(
        'SELECT q.id, q.titre, q.description, q.duree_secondes, q.niveau, m.nom AS matiere, (SELECT COUNT(*) FROM questions x WHERE x.quiz_id=q.id) AS questions_count FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.publie=1 AND (?=0 OR q.matiere_id=?) ORDER BY q.created_at DESC LIMIT 100'
      ).bind(subjectId, subjectId).all();
      return json({ quizzes: rows.results || [] });
    }

    const quizMatch = path.match(/^\/api\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && quizMatch) {
      const quizId = Number(quizMatch[1]);
      const quiz = await env.DB.prepare('SELECT q.id,q.titre,q.description,q.duree_secondes,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.id=? AND q.publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const { results = [] } = await env.DB.prepare('SELECT id,enonce,type,points,ordre FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const questions = [];
      for (const question of results) {
        const answers = await env.DB.prepare('SELECT id,texte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(question.id).all();
        questions.push({ ...question, reponses: answers.results || [] });
      }
      return json({ quiz, questions });
    }

    if (request.method === 'POST' && quizMatch) {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      if (!await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const quizId = Number(quizMatch[1]);
      const body = await readJson(request);
      const attempt = String(body.tentative_uid || '');
      if (!uuidPattern.test(attempt) || !Array.isArray(body.reponses) || body.reponses.length > 100) return json({ error: 'Soumission invalide.' }, 400);
      const quiz = await env.DB.prepare('SELECT id,matiere_id,titre FROM quiz WHERE id=? AND publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const questions = await env.DB.prepare('SELECT id,enonce,type,points,reponse_attendue,tolerance,explication FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      if (!questions.results?.length) return json({ error: 'Ce quiz ne contient aucune question.' }, 409);
      const submitted = new Map(body.reponses.map(x => [Number(x.question_id), x.valeur]));
      let earned = 0, maximum = 0, correctCount = 0;
      const correction = [];
      for (const question of questions.results) {
        const pts = Math.max(0, Number(question.points) || 1); maximum += pts;
        const value = submitted.get(Number(question.id));
        let correct = false, expected = question.reponse_attendue;
        if (question.type === 'qcm_simple' || question.type === 'vrai_faux') {
          const answer = await env.DB.prepare('SELECT id,texte FROM reponses WHERE question_id=? AND est_correcte=1 LIMIT 1').bind(question.id).first();
          expected = answer?.texte || null; correct = answer && Number(value) === Number(answer.id);
        } else if (question.type === 'qcm_multiple') {
          const answerRows = await env.DB.prepare('SELECT id FROM reponses WHERE question_id=? AND est_correcte=1 ORDER BY id').bind(question.id).all();
          const expectedIds = (answerRows.results || []).map(x => Number(x.id)).sort((a,b)=>a-b);
          const actualIds = Array.isArray(value) ? value.map(Number).sort((a,b)=>a-b) : [];
          correct = expectedIds.length > 0 && JSON.stringify(expectedIds) === JSON.stringify(actualIds);
          expected = expectedIds;
        } else if (question.type === 'numerique') {
          const numeric = Number(value), target = Number(question.reponse_attendue);
          correct = value !== null && value !== '' && Number.isFinite(numeric) && Number.isFinite(target) && Math.abs(numeric-target) <= Math.max(0,Number(question.tolerance)||0);
        } else if (question.type === 'texte_libre') {
          const norm = x => String(x ?? '').trim().toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,' ');
          correct = norm(value) !== '' && norm(value) === norm(question.reponse_attendue);
        }
        if (correct) { earned += pts; correctCount++; }
        correction.push({ question_id: question.id, enonce: question.enonce, correct, valeur: value ?? null, reponse_attendue: expected, explication: question.explication || null, points_obtenus: correct ? pts : 0, points: pts });
      }
      const score = maximum ? Math.round((earned / maximum) * 2000) / 100 : 0;
      const duration = Math.max(0, Math.min(86400, Number(body.duree_secondes) || 0));
      const insert = await env.DB.prepare('INSERT INTO resultats (utilisateur_id,quiz_id,score,date_passage,bonnes_reponses,total_questions,pourcentage,duree_secondes,reponses_json,tentative_uid,created_at) VALUES (?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tentative_uid) DO NOTHING')
        .bind(session.id, quizId, score, correctCount, questions.results.length, score*5, duration, JSON.stringify(body.reponses), attempt).run();
      const saved = await env.DB.prepare('SELECT id,score,date_passage,bonnes_reponses,total_questions,duree_secondes FROM resultats WHERE tentative_uid=?').bind(attempt).first();
      if (!insert.meta?.changes && !saved) return json({ error: 'Impossible d’enregistrer ce résultat.' }, 500);
      return json({ ok: true, resultat: saved, correction, reussi: Number(saved.score) >= 12 });
    }

    if (request.method === 'GET' && path === '/api/results') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const rows = await env.DB.prepare('SELECT r.id,r.quiz_id,q.titre AS quiz,m.nom AS matiere,r.score,r.bonnes_reponses,r.total_questions,r.pourcentage,r.duree_secondes,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 500').bind(session.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/progression') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const summary = await env.DB.prepare('SELECT COUNT(*) AS quiz_completes, COALESCE(AVG(score),0) AS moyenne, COALESCE(MAX(score),0) AS meilleur_score, SUM(CASE WHEN score>=12 THEN 1 ELSE 0 END) AS reussites FROM resultats WHERE utilisateur_id=?').bind(session.id).first();
      const subjects = await env.DB.prepare('SELECT m.id,m.nom,COUNT(r.id) AS quiz_completes,COALESCE(AVG(r.score),0) AS moyenne,SUM(CASE WHEN r.score>=12 THEN 1 ELSE 0 END) AS reussites FROM matieres m LEFT JOIN quiz q ON q.matiere_id=m.id LEFT JOIN resultats r ON r.quiz_id=q.id AND r.utilisateur_id=? GROUP BY m.id,m.nom ORDER BY m.nom').bind(session.id).all();
      const recent = await env.DB.prepare('SELECT r.id,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 20').bind(session.id).all();
      const user = await env.DB.prepare('SELECT nom_complet,filiere,niveau FROM utilisateurs WHERE id=?').bind(session.id).first();
      return json({ utilisateur:user, resume:summary, matieres:subjects.results || [], activites:recent.results || [] });
    }

    if (request.method === 'GET' && path === '/api/teacher/results') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT r.id,u.nom_complet,u.email,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN utilisateurs u ON u.id=r.utilisateur_id JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE (?=1 OR q.auteur_id=?) ORDER BY r.date_passage DESC LIMIT 500').bind(user.role==='admin'?1:0,user.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'POST' && path === '/api/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const body = await readJson(request);
      const titre=String(body.titre||'').trim(), matiere=String(body.matiere||'').trim(), niveau=String(body.niveau||'BT-BTS').trim();
      if (titre.length<3 || titre.length>180 || !matiere || niveau.length>50) return json({ error: 'Informations du cours invalides.' }, 400);
      const result=await env.DB.prepare('INSERT INTO cours (auteur_id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,updated_at) VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(user.id,titre,matiere,niveau,String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0).run();
      return json({ ok:true, id:result.meta.last_row_id },201);
    }

    const courseMatch=path.match(/^\/api\/courses\/(\d+)$/);
    if (request.method === 'GET' && courseMatch) {
      const row=await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,created_at,updated_at FROM cours WHERE id=? AND publie=1').bind(Number(courseMatch[1])).first();
      return row?json({ cours:row }):json({ error:'Cours introuvable.' },404);
    }
    if (courseMatch && ['PUT','DELETE'].includes(request.method)) {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const id=Number(courseMatch[1]);
      const existing=await env.DB.prepare('SELECT id,auteur_id FROM cours WHERE id=?').bind(id).first();
      if(!existing)return json({error:'Cours introuvable.'},404);
      if(user.role!=='admin' && existing.auteur_id!==null && Number(existing.auteur_id)!==user.id)return json({error:'Modification non autorisée.'},403);
      if(request.method==='DELETE'){await env.DB.prepare('DELETE FROM cours WHERE id=?').bind(id).run();return json({ok:true});}
      const body=await readJson(request);
      await env.DB.prepare('UPDATE cours SET titre=?,matiere=?,niveau=?,description=?,contenu=?,fichier_url=?,exercices_json=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(String(body.titre||'').trim(),String(body.matiere||'').trim(),String(body.niveau||'BT-BTS'),String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0,id).run();
      return json({ok:true});
    }

    if (request.method === 'GET' && path === '/api/teacher/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,created_at,updated_at FROM cours WHERE auteur_id=? OR ?=1 ORDER BY created_at DESC LIMIT 200').bind(user.id,user.role==='admin'?1:0).all();
      return json({ cours: rows.results || [] });
    }

    const teacherQuizMatch = path.match(/^\/api\/teacher\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && teacherQuizMatch) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const quizId = Number(teacherQuizMatch[1]);
      const quiz = await env.DB.prepare('SELECT id,auteur_id,titre,description,matiere_id,duree_secondes,niveau,publie FROM quiz WHERE id=?').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && quiz.auteur_id !== null && Number(quiz.auteur_id) !== user.id) return json({ error: 'Consultation non autorisée.' }, 403);
      const questions = await env.DB.prepare('SELECT id,enonce,explication,ordre,type,points,reponse_attendue,tolerance FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const full = [];
      for (const q of questions.results || []) {
        const answers = await env.DB.prepare('SELECT texte,est_correcte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(q.id).all();
        full.push({ ...q, reponses: answers.results || [] });
      }
      return json({ quiz, questions: full });
    }
    if (teacherQuizMatch && ['PUT','DELETE'].includes(request.method)) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const id = Number(teacherQuizMatch[1]);
      const existing = await env.DB.prepare('SELECT id,auteur_id FROM quiz WHERE id=?').bind(id).first();
      if (!existing) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && existing.auteur_id !== null && Number(existing.auteur_id) !== user.id) return json({ error: 'Modification non autorisée.' }, 403);
      if (request.method === 'DELETE') {
        await env.DB.prepare('DELETE FROM quiz WHERE id=?').bind(id).run();
        return json({ ok: true });
      }
      const body = await readJson(request);
      const title = String(body.titre || '').trim();
      const subjectId = Number(body.matiere_id);
      if (title.length < 3 || title.length > 180 || !Number.isInteger(subjectId)) return json({ error: 'Informations du quiz invalides.' }, 400);
      const replaceQuestions = Array.isArray(body.questions);
      const questionList = replaceQuestions ? body.questions : [];
      const allowedTypes = new Set(['qcm_simple','qcm_multiple','vrai_faux','texte_libre','numerique']);
      if (replaceQuestions && (!questionList.length || questionList.length > 100)) return json({ error: 'La liste de questions est invalide.' }, 400);
      for (const item of questionList) {
        const type = String(item?.type || 'qcm_simple');
        if (!item || String(item.enonce || '').trim().length < 3 || !allowedTypes.has(type)) return json({ error: 'Une question possède un énoncé ou un type invalide.' }, 400);
        if (['qcm_simple','qcm_multiple','vrai_faux'].includes(type)) {
          const answers = Array.isArray(item.reponses) ? item.reponses : [];
          const correct = answers.filter(a => a && a.est_correcte === true).length;
          if (answers.length < 2 || answers.some(a => !String(a?.texte || '').trim()) || correct < 1 || (type !== 'qcm_multiple' && correct !== 1)) return json({ error: 'Les réponses d’un QCM sont invalides.' }, 400);
        }
        if (['texte_libre','numerique'].includes(type) && item.reponse_attendue == null) return json({ error: 'Une réponse attendue est obligatoire.' }, 400);
      }
      await env.DB.prepare('UPDATE quiz SET titre=?,description=?,matiere_id=?,duree_secondes=?,niveau=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(title,String(body.description||'').slice(0,2000),subjectId,Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),String(body.niveau||'BT-BTS'),body.publie===true?1:0,id).run();
      if (replaceQuestions) {
        const statements = [env.DB.prepare('DELETE FROM questions WHERE quiz_id=?').bind(id)];
        for (const [index,item] of questionList.entries()) {
          statements.push(env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)')
            .bind(id,String(item.enonce).slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)));
          for (const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) {
            statements.push(env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) SELECT id,?,?,? FROM questions WHERE quiz_id=? AND ordre=?')
              .bind(String(answer.texte).slice(0,1000),answer.est_correcte===true?1:0,order,id,index));
          }
        }
        await env.DB.batch(statements);
      }
      return json({ ok: true });
    }

    if (request.method === 'GET' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      const rows=await env.DB.prepare('SELECT q.id,q.titre,q.description,q.matiere_id,q.duree_secondes,q.publie,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE (?=1 OR q.auteur_id=?) ORDER BY q.created_at DESC LIMIT 200').bind(user.role==='admin'?1:0,user.id).all();
      return json({quizzes:rows.results||[]});
    }
    if (request.method === 'POST' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const body=await readJson(request);
      const title=String(body.titre||'').trim(), subjectId=Number(body.matiere_id);
      const questionList=Array.isArray(body.questions)?body.questions:[];
      const allowedTypes=new Set(['qcm_simple','qcm_multiple','vrai_faux','texte_libre','numerique']);
      if(title.length<3||title.length>180||!Number.isInteger(subjectId)||questionList.length<1||questionList.length>100)return json({error:'Informations du quiz ou liste de questions invalides.'},400);
      for(const item of questionList){
        const type=String(item?.type||'qcm_simple');
        if(!item||String(item.enonce||'').trim().length<3||!allowedTypes.has(type))return json({error:'Une question possède un énoncé ou un type invalide.'},400);
        if(['qcm_simple','vrai_faux','qcm_multiple'].includes(type)){
          const answers=Array.isArray(item.reponses)?item.reponses:[];
          const correct=answers.filter(a=>a&&a.est_correcte===true).length;
          if(answers.length<2||answers.some(a=>!String(a?.texte||'').trim())||correct<1||(type!=='qcm_multiple'&&correct!==1))return json({error:'Chaque QCM doit proposer au moins deux réponses valides et un nombre de bonnes réponses cohérent.'},400);
        }
        if(['texte_libre','numerique'].includes(type)&&item.reponse_attendue==null)return json({error:'Une réponse attendue est obligatoire pour les questions ouvertes.'},400);
      }
      const created=await env.DB.prepare('INSERT INTO quiz (matiere_id,titre,description,duree_secondes,publie,auteur_id,niveau,updated_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(subjectId,title,String(body.description||'').slice(0,2000),Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),body.publie===true?1:0,user.id,String(body.niveau||'BT-BTS')).run();
      const quizId=Number(created.meta.last_row_id);
      for(const [index,item] of questionList.entries()){
        const q=await env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)').bind(quizId,String(item.enonce||'').slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)).run();
        const questionId=Number(q.meta.last_row_id);
        for(const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) await env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) VALUES (?,?,?,?)').bind(questionId,String(answer.texte||'').slice(0,1000),answer.est_correcte===true?1:0,order).run();
      }
      return json({ok:true,id:quizId},201);
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
)) {
    try { return await argon2Verify({ password, hash: value }); } catch { return false; }
  }
  // Compatibility path for accounts created before the Argon2id migration.
  const [algorithm, rounds, saltText, hashText] = value.split('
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
  return { id: user.id, nom_complet: user.nom_complet, email: user.email, filiere: user.filiere, niveau: user.niveau || null, role: user.role, created_at: user.created_at };
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}
async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12000) throw new Error('Requête trop volumineuse.');
  return request.json();
}
async function digestText(value) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(String(value)));
  return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}
function readCookie(request, name) {
  const item = (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
function csrfCookie(value, secure, clear = false) {
  return 'reussite_csrf=' + (clear ? '' : encodeURIComponent(value)) +
    '; Path=/; SameSite=Strict; Max-Age=' + (clear ? 0 : SESSION_SECONDS) + (secure ? '; Secure' : '');
}
async function createSession(userId, env) {
  const sid = crypto.randomUUID();
  const csrf = b64(crypto.getRandomValues(new Uint8Array(32)));
  const expires = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const token = await sign({ sub: Number(userId), sid, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
  await env.DB.prepare('INSERT INTO sessions (id, utilisateur_id, token_hash, csrf_hash, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(sid, Number(userId), await digestText(token), await digestText(csrf), expires).run();
  return { token, csrf };
}
async function sessionFor(request, env) {
  const token = cookieValue(request);
  const payload = await verify(token, env.AUTH_SECRET);
  if (!payload || !payload.sid || !Number.isInteger(Number(payload.sub))) return null;
  const row = await env.DB.prepare(
    'SELECT id, utilisateur_id, csrf_hash FROM sessions WHERE id = ? AND utilisateur_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1'
  ).bind(payload.sid, Number(payload.sub), await digestText(token), new Date().toISOString()).first();
  if (!row) return null;
  return { id: Number(row.utilisateur_id), sid: row.id, csrfHash: row.csrf_hash };
}
async function csrfValid(request, session) {
  if (!session) return false;
  const header = request.headers.get('X-CSRF-Token') || '';
  const cookie = readCookie(request, 'reussite_csrf');
  if (!header || !cookie || header !== cookie) return false;
  return (await digestText(header)) === session.csrfHash;
}
async function rateLimit(env, request, scope, identity, limit = 8) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = await digestText(scope + ':' + ip + ':' + String(identity || '').toLowerCase());
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT attempts, window_started_at, blocked_until FROM auth_rate_limits WHERE id = ?').bind(key).first();
  if (row?.blocked_until && Number(row.blocked_until) > now) return false;
  if (!row || now - Number(row.window_started_at) >= 900) {
    await env.DB.prepare('INSERT INTO auth_rate_limits (id, attempts, window_started_at, blocked_until) VALUES (?, 1, ?, NULL) ON CONFLICT(id) DO UPDATE SET attempts = 1, window_started_at = excluded.window_started_at, blocked_until = NULL')
      .bind(key, now).run();
    return true;
  }
  const attempts = Number(row.attempts) + 1;
  await env.DB.prepare('UPDATE auth_rate_limits SET attempts = ?, blocked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .bind(attempts, attempts >= limit ? now + 900 : null, key).run();
  return attempts < limit;
}
function teacherRole(user) { return user && (user.role === 'enseignant' || user.role === 'admin'); }
async function currentUser(request, env) {
  const session = await sessionFor(request, env);
  if (!session) return null;
  const user = await env.DB.prepare('SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ?').bind(session.id).first();
  return user ? { ...user, session } : null;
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
  const mutating = ['POST','PUT','PATCH','DELETE'].includes(request.method);
  const origin = request.headers.get('Origin');
  if (mutating && ((origin && origin !== url.origin) || request.headers.get('Sec-Fetch-Site') === 'cross-site' || request.headers.get('X-Requested-With') !== 'XMLHttpRequest')) {
    return json({ error: 'Requête refusée : contrôle CSRF.' }, 403);
  }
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
      if (!await rateLimit(env, request, 'register', email, 5)) return json({ error: 'Trop de tentatives de création de compte. Réessayez dans 15 minutes.' }, 429);
      const hash = await passwordHash(password);
      const result = await env.DB.prepare(
        "INSERT INTO utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, role) VALUES (?, ?, ?, ?, 'eleve') ON CONFLICT(email) DO NOTHING"
      ).bind(name, email, hash, filiere || null).run();
      if (!result.success || result.meta.changes !== 1) return json({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ?'
      ).bind(email).first();
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 201, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      if (!await rateLimit(env, request, 'login', email, 8)) return json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' }, 429);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, mot_de_passe_hash, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ? LIMIT 1'
      ).bind(email).first();
      if (!user || !await verifyPassword(password, user.mot_de_passe_hash)) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 200, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      const session = await sessionFor(request, env);
      if (session && !await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      if (session) await env.DB.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?').bind(session.sid).run();
      return json({ ok: true }, 200, { 'Set-Cookie': [clearCookie(secure), csrfCookie('', secure, true)] });
    }

    if (request.method === 'GET' && path === '/api/matieres') {
      const filiere = url.searchParams.get('filiere');
      const niveau = url.searchParams.get('niveau');
      const rows = await env.DB.prepare(
        `SELECT m.id, m.nom, m.description, m.filiere, m.niveau, m.icone_svg,
          (SELECT COUNT(*) FROM cours c WHERE c.matiere = m.nom AND c.publie = 1) AS cours_count,
          (SELECT COUNT(*) FROM quiz q WHERE q.matiere_id = m.id AND q.publie = 1) AS quiz_count
         FROM matieres m WHERE m.actif = 1
         AND (? IS NULL OR m.filiere = ?) AND (? IS NULL OR m.niveau = ?)
         ORDER BY m.nom LIMIT 200`
      ).bind(filiere, filiere, niveau, niveau).all();
      return json({ matieres: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/quizzes') {
      const subjectId = Number(url.searchParams.get('matiere_id') || 0);
      const rows = await env.DB.prepare(
        'SELECT q.id, q.titre, q.description, q.duree_secondes, q.niveau, m.nom AS matiere, (SELECT COUNT(*) FROM questions x WHERE x.quiz_id=q.id) AS questions_count FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.publie=1 AND (?=0 OR q.matiere_id=?) ORDER BY q.created_at DESC LIMIT 100'
      ).bind(subjectId, subjectId).all();
      return json({ quizzes: rows.results || [] });
    }

    const quizMatch = path.match(/^\/api\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && quizMatch) {
      const quizId = Number(quizMatch[1]);
      const quiz = await env.DB.prepare('SELECT q.id,q.titre,q.description,q.duree_secondes,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.id=? AND q.publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const { results = [] } = await env.DB.prepare('SELECT id,enonce,type,points,ordre FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const questions = [];
      for (const question of results) {
        const answers = await env.DB.prepare('SELECT id,texte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(question.id).all();
        questions.push({ ...question, reponses: answers.results || [] });
      }
      return json({ quiz, questions });
    }

    if (request.method === 'POST' && quizMatch) {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      if (!await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const quizId = Number(quizMatch[1]);
      const body = await readJson(request);
      const attempt = String(body.tentative_uid || '');
      if (!uuidPattern.test(attempt) || !Array.isArray(body.reponses) || body.reponses.length > 100) return json({ error: 'Soumission invalide.' }, 400);
      const quiz = await env.DB.prepare('SELECT id,matiere_id,titre FROM quiz WHERE id=? AND publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const questions = await env.DB.prepare('SELECT id,enonce,type,points,reponse_attendue,tolerance,explication FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      if (!questions.results?.length) return json({ error: 'Ce quiz ne contient aucune question.' }, 409);
      const submitted = new Map(body.reponses.map(x => [Number(x.question_id), x.valeur]));
      let earned = 0, maximum = 0, correctCount = 0;
      const correction = [];
      for (const question of questions.results) {
        const pts = Math.max(0, Number(question.points) || 1); maximum += pts;
        const value = submitted.get(Number(question.id));
        let correct = false, expected = question.reponse_attendue;
        if (question.type === 'qcm_simple' || question.type === 'vrai_faux') {
          const answer = await env.DB.prepare('SELECT id,texte FROM reponses WHERE question_id=? AND est_correcte=1 LIMIT 1').bind(question.id).first();
          expected = answer?.texte || null; correct = answer && Number(value) === Number(answer.id);
        } else if (question.type === 'qcm_multiple') {
          const answerRows = await env.DB.prepare('SELECT id FROM reponses WHERE question_id=? AND est_correcte=1 ORDER BY id').bind(question.id).all();
          const expectedIds = (answerRows.results || []).map(x => Number(x.id)).sort((a,b)=>a-b);
          const actualIds = Array.isArray(value) ? value.map(Number).sort((a,b)=>a-b) : [];
          correct = expectedIds.length > 0 && JSON.stringify(expectedIds) === JSON.stringify(actualIds);
          expected = expectedIds;
        } else if (question.type === 'numerique') {
          const numeric = Number(value), target = Number(question.reponse_attendue);
          correct = value !== null && value !== '' && Number.isFinite(numeric) && Number.isFinite(target) && Math.abs(numeric-target) <= Math.max(0,Number(question.tolerance)||0);
        } else if (question.type === 'texte_libre') {
          const norm = x => String(x ?? '').trim().toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,' ');
          correct = norm(value) !== '' && norm(value) === norm(question.reponse_attendue);
        }
        if (correct) { earned += pts; correctCount++; }
        correction.push({ question_id: question.id, enonce: question.enonce, correct, valeur: value ?? null, reponse_attendue: expected, explication: question.explication || null, points_obtenus: correct ? pts : 0, points: pts });
      }
      const score = maximum ? Math.round((earned / maximum) * 2000) / 100 : 0;
      const duration = Math.max(0, Math.min(86400, Number(body.duree_secondes) || 0));
      const insert = await env.DB.prepare('INSERT INTO resultats (utilisateur_id,quiz_id,score,date_passage,bonnes_reponses,total_questions,pourcentage,duree_secondes,reponses_json,tentative_uid,created_at) VALUES (?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tentative_uid) DO NOTHING')
        .bind(session.id, quizId, score, correctCount, questions.results.length, score*5, duration, JSON.stringify(body.reponses), attempt).run();
      const saved = await env.DB.prepare('SELECT id,score,date_passage,bonnes_reponses,total_questions,duree_secondes FROM resultats WHERE tentative_uid=?').bind(attempt).first();
      if (!insert.meta?.changes && !saved) return json({ error: 'Impossible d’enregistrer ce résultat.' }, 500);
      return json({ ok: true, resultat: saved, correction, reussi: Number(saved.score) >= 12 });
    }

    if (request.method === 'GET' && path === '/api/results') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const rows = await env.DB.prepare('SELECT r.id,r.quiz_id,q.titre AS quiz,m.nom AS matiere,r.score,r.bonnes_reponses,r.total_questions,r.pourcentage,r.duree_secondes,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 500').bind(session.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/progression') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const summary = await env.DB.prepare('SELECT COUNT(*) AS quiz_completes, COALESCE(AVG(score),0) AS moyenne, COALESCE(MAX(score),0) AS meilleur_score, SUM(CASE WHEN score>=12 THEN 1 ELSE 0 END) AS reussites FROM resultats WHERE utilisateur_id=?').bind(session.id).first();
      const subjects = await env.DB.prepare('SELECT m.id,m.nom,COUNT(r.id) AS quiz_completes,COALESCE(AVG(r.score),0) AS moyenne,SUM(CASE WHEN r.score>=12 THEN 1 ELSE 0 END) AS reussites FROM matieres m LEFT JOIN quiz q ON q.matiere_id=m.id LEFT JOIN resultats r ON r.quiz_id=q.id AND r.utilisateur_id=? GROUP BY m.id,m.nom ORDER BY m.nom').bind(session.id).all();
      const recent = await env.DB.prepare('SELECT r.id,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 10').bind(session.id).all();
      const user = await env.DB.prepare('SELECT nom_complet,filiere,niveau FROM utilisateurs WHERE id=?').bind(session.id).first();
      return json({ utilisateur:user, resume:summary, matieres:subjects.results || [], activites:recent.results || [] });
    }

    if (request.method === 'GET' && path === '/api/teacher/results') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT r.id,u.nom_complet,u.email,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN utilisateurs u ON u.id=r.utilisateur_id JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id ORDER BY r.date_passage DESC LIMIT 500').all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'POST' && path === '/api/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const body = await readJson(request);
      const titre=String(body.titre||'').trim(), matiere=String(body.matiere||'').trim(), niveau=String(body.niveau||'BT-BTS').trim();
      if (titre.length<3 || titre.length>180 || !matiere || niveau.length>50) return json({ error: 'Informations du cours invalides.' }, 400);
      const result=await env.DB.prepare('INSERT INTO cours (auteur_id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,updated_at) VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(user.id,titre,matiere,niveau,String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0).run();
      return json({ ok:true, id:result.meta.last_row_id },201);
    }

    const courseMatch=path.match(/^\/api\/courses\/(\d+)$/);
    if (request.method === 'GET' && courseMatch) {
      const row=await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,created_at,updated_at FROM cours WHERE id=? AND publie=1').bind(Number(courseMatch[1])).first();
      return row?json({ cours:row }):json({ error:'Cours introuvable.' },404);
    }
    if (courseMatch && ['PUT','DELETE'].includes(request.method)) {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const id=Number(courseMatch[1]);
      const existing=await env.DB.prepare('SELECT id,auteur_id FROM cours WHERE id=?').bind(id).first();
      if(!existing)return json({error:'Cours introuvable.'},404);
      if(user.role!=='admin' && existing.auteur_id!==null && Number(existing.auteur_id)!==user.id)return json({error:'Modification non autorisée.'},403);
      if(request.method==='DELETE'){await env.DB.prepare('DELETE FROM cours WHERE id=?').bind(id).run();return json({ok:true});}
      const body=await readJson(request);
      await env.DB.prepare('UPDATE cours SET titre=?,matiere=?,niveau=?,description=?,contenu=?,fichier_url=?,exercices_json=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(String(body.titre||'').trim(),String(body.matiere||'').trim(),String(body.niveau||'BT-BTS'),String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0,id).run();
      return json({ok:true});
    }

    if (request.method === 'GET' && path === '/api/teacher/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,created_at,updated_at FROM cours WHERE auteur_id=? OR ?=1 ORDER BY created_at DESC LIMIT 200').bind(user.id,user.role==='admin'?1:0).all();
      return json({ cours: rows.results || [] });
    }

    const teacherQuizMatch = path.match(/^\/api\/teacher\/quizzes\/(\d+)$/);
    if (teacherQuizMatch && ['PUT','DELETE'].includes(request.method)) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const id = Number(teacherQuizMatch[1]);
      const existing = await env.DB.prepare('SELECT id,auteur_id FROM quiz WHERE id=?').bind(id).first();
      if (!existing) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && existing.auteur_id !== null && Number(existing.auteur_id) !== user.id) return json({ error: 'Modification non autorisée.' }, 403);
      if (request.method === 'DELETE') {
        await env.DB.prepare('DELETE FROM quiz WHERE id=?').bind(id).run();
        return json({ ok: true });
      }
      const body = await readJson(request);
      const title = String(body.titre || '').trim();
      const subjectId = Number(body.matiere_id);
      if (title.length < 3 || title.length > 180 || !Number.isInteger(subjectId)) return json({ error: 'Informations du quiz invalides.' }, 400);
      await env.DB.prepare('UPDATE quiz SET titre=?,description=?,matiere_id=?,duree_secondes=?,niveau=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(title,String(body.description||'').slice(0,2000),subjectId,Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),String(body.niveau||'BT-BTS'),body.publie===true?1:0,id).run();
      return json({ ok: true });
    }

    if (request.method === 'GET' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      const rows=await env.DB.prepare('SELECT q.id,q.titre,q.description,q.matiere_id,q.duree_secondes,q.publie,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id ORDER BY q.created_at DESC LIMIT 200').all();
      return json({quizzes:rows.results||[]});
    }
    if (request.method === 'POST' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const body=await readJson(request);
      const title=String(body.titre||'').trim(), subjectId=Number(body.matiere_id);
      if(title.length<3||title.length>180||!Number.isInteger(subjectId))return json({error:'Informations du quiz invalides.'},400);
      const created=await env.DB.prepare('INSERT INTO quiz (matiere_id,titre,description,duree_secondes,publie,auteur_id,niveau,updated_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(subjectId,title,String(body.description||'').slice(0,2000),Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),body.publie===true?1:0,user.id,String(body.niveau||'BT-BTS')).run();
      const quizId=Number(created.meta.last_row_id);
      for(const [index,item] of (Array.isArray(body.questions)?body.questions:[]).entries()){
        const q=await env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)').bind(quizId,String(item.enonce||'').slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)).run();
        const questionId=Number(q.meta.last_row_id);
        for(const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) await env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) VALUES (?,?,?,?)').bind(questionId,String(answer.texte||'').slice(0,1000),answer.est_correcte===true?1:0,order).run();
      }
      return json({ok:true,id:quizId},201);
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
);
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
  return { id: user.id, nom_complet: user.nom_complet, email: user.email, filiere: user.filiere, niveau: user.niveau || null, role: user.role, created_at: user.created_at };
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}
async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12000) throw new Error('Requête trop volumineuse.');
  return request.json();
}
async function digestText(value) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(String(value)));
  return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}
function readCookie(request, name) {
  const item = (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
function csrfCookie(value, secure, clear = false) {
  return 'reussite_csrf=' + (clear ? '' : encodeURIComponent(value)) +
    '; Path=/; SameSite=Strict; Max-Age=' + (clear ? 0 : SESSION_SECONDS) + (secure ? '; Secure' : '');
}
async function createSession(userId, env) {
  const sid = crypto.randomUUID();
  const csrf = b64(crypto.getRandomValues(new Uint8Array(32)));
  const expires = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const token = await sign({ sub: Number(userId), sid, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
  await env.DB.prepare('INSERT INTO sessions (id, utilisateur_id, token_hash, csrf_hash, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(sid, Number(userId), await digestText(token), await digestText(csrf), expires).run();
  return { token, csrf };
}
async function sessionFor(request, env) {
  const token = cookieValue(request);
  const payload = await verify(token, env.AUTH_SECRET);
  if (!payload || !payload.sid || !Number.isInteger(Number(payload.sub))) return null;
  const row = await env.DB.prepare(
    'SELECT id, utilisateur_id, csrf_hash FROM sessions WHERE id = ? AND utilisateur_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1'
  ).bind(payload.sid, Number(payload.sub), await digestText(token), new Date().toISOString()).first();
  if (!row) return null;
  return { id: Number(row.utilisateur_id), sid: row.id, csrfHash: row.csrf_hash };
}
async function csrfValid(request, session) {
  if (!session) return false;
  const header = request.headers.get('X-CSRF-Token') || '';
  const cookie = readCookie(request, 'reussite_csrf');
  if (!header || !cookie || header !== cookie) return false;
  return (await digestText(header)) === session.csrfHash;
}
async function rateLimit(env, request, scope, identity, limit = 8) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = await digestText(scope + ':' + ip + ':' + String(identity || '').toLowerCase());
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT attempts, window_started_at, blocked_until FROM auth_rate_limits WHERE id = ?').bind(key).first();
  if (row?.blocked_until && Number(row.blocked_until) > now) return false;
  if (!row || now - Number(row.window_started_at) >= 900) {
    await env.DB.prepare('INSERT INTO auth_rate_limits (id, attempts, window_started_at, blocked_until) VALUES (?, 1, ?, NULL) ON CONFLICT(id) DO UPDATE SET attempts = 1, window_started_at = excluded.window_started_at, blocked_until = NULL')
      .bind(key, now).run();
    return true;
  }
  const attempts = Number(row.attempts) + 1;
  await env.DB.prepare('UPDATE auth_rate_limits SET attempts = ?, blocked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .bind(attempts, attempts >= limit ? now + 900 : null, key).run();
  return attempts < limit;
}
function teacherRole(user) { return user && (user.role === 'enseignant' || user.role === 'admin'); }
async function currentUser(request, env) {
  const session = await sessionFor(request, env);
  if (!session) return null;
  const user = await env.DB.prepare('SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ?').bind(session.id).first();
  return user ? { ...user, session } : null;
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
  const mutating = ['POST','PUT','PATCH','DELETE'].includes(request.method);
  const origin = request.headers.get('Origin');
  if (mutating && ((origin && origin !== url.origin) || request.headers.get('Sec-Fetch-Site') === 'cross-site' || request.headers.get('X-Requested-With') !== 'XMLHttpRequest')) {
    return json({ error: 'Requête refusée : contrôle CSRF.' }, 403);
  }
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
      if (!await rateLimit(env, request, 'register', email, 5)) return json({ error: 'Trop de tentatives de création de compte. Réessayez dans 15 minutes.' }, 429);
      const hash = await passwordHash(password);
      const result = await env.DB.prepare(
        "INSERT INTO utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, role) VALUES (?, ?, ?, ?, 'eleve') ON CONFLICT(email) DO NOTHING"
      ).bind(name, email, hash, filiere || null).run();
      if (!result.success || result.meta.changes !== 1) return json({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ?'
      ).bind(email).first();
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 201, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      if (!await rateLimit(env, request, 'login', email, 8)) return json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' }, 429);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, mot_de_passe_hash, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ? LIMIT 1'
      ).bind(email).first();
      if (!user || !await verifyPassword(password, user.mot_de_passe_hash)) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 200, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      const session = await sessionFor(request, env);
      if (session && !await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      if (session) await env.DB.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?').bind(session.sid).run();
      return json({ ok: true }, 200, { 'Set-Cookie': [clearCookie(secure), csrfCookie('', secure, true)] });
    }

    if (request.method === 'GET' && path === '/api/matieres') {
      const filiere = url.searchParams.get('filiere');
      const niveau = url.searchParams.get('niveau');
      const rows = await env.DB.prepare(
        `SELECT m.id, m.nom, m.description, m.filiere, m.niveau, m.icone_svg,
          (SELECT COUNT(*) FROM cours c WHERE c.matiere = m.nom AND c.publie = 1) AS cours_count,
          (SELECT COUNT(*) FROM quiz q WHERE q.matiere_id = m.id AND q.publie = 1) AS quiz_count
         FROM matieres m WHERE m.actif = 1
         AND (? IS NULL OR m.filiere = ?) AND (? IS NULL OR m.niveau = ?)
         ORDER BY m.nom LIMIT 200`
      ).bind(filiere, filiere, niveau, niveau).all();
      return json({ matieres: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/quizzes') {
      const subjectId = Number(url.searchParams.get('matiere_id') || 0);
      const rows = await env.DB.prepare(
        'SELECT q.id, q.titre, q.description, q.duree_secondes, q.niveau, m.nom AS matiere, (SELECT COUNT(*) FROM questions x WHERE x.quiz_id=q.id) AS questions_count FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.publie=1 AND (?=0 OR q.matiere_id=?) ORDER BY q.created_at DESC LIMIT 100'
      ).bind(subjectId, subjectId).all();
      return json({ quizzes: rows.results || [] });
    }

    const quizMatch = path.match(/^\/api\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && quizMatch) {
      const quizId = Number(quizMatch[1]);
      const quiz = await env.DB.prepare('SELECT q.id,q.titre,q.description,q.duree_secondes,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.id=? AND q.publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const { results = [] } = await env.DB.prepare('SELECT id,enonce,type,points,ordre FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const questions = [];
      for (const question of results) {
        const answers = await env.DB.prepare('SELECT id,texte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(question.id).all();
        questions.push({ ...question, reponses: answers.results || [] });
      }
      return json({ quiz, questions });
    }

    if (request.method === 'POST' && quizMatch) {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      if (!await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const quizId = Number(quizMatch[1]);
      const body = await readJson(request);
      const attempt = String(body.tentative_uid || '');
      if (!uuidPattern.test(attempt) || !Array.isArray(body.reponses) || body.reponses.length > 100) return json({ error: 'Soumission invalide.' }, 400);
      const quiz = await env.DB.prepare('SELECT id,matiere_id,titre FROM quiz WHERE id=? AND publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const questions = await env.DB.prepare('SELECT id,enonce,type,points,reponse_attendue,tolerance,explication FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      if (!questions.results?.length) return json({ error: 'Ce quiz ne contient aucune question.' }, 409);
      const submitted = new Map(body.reponses.map(x => [Number(x.question_id), x.valeur]));
      let earned = 0, maximum = 0, correctCount = 0;
      const correction = [];
      for (const question of questions.results) {
        const pts = Math.max(0, Number(question.points) || 1); maximum += pts;
        const value = submitted.get(Number(question.id));
        let correct = false, expected = question.reponse_attendue;
        if (question.type === 'qcm_simple' || question.type === 'vrai_faux') {
          const answer = await env.DB.prepare('SELECT id,texte FROM reponses WHERE question_id=? AND est_correcte=1 LIMIT 1').bind(question.id).first();
          expected = answer?.texte || null; correct = answer && Number(value) === Number(answer.id);
        } else if (question.type === 'qcm_multiple') {
          const answerRows = await env.DB.prepare('SELECT id FROM reponses WHERE question_id=? AND est_correcte=1 ORDER BY id').bind(question.id).all();
          const expectedIds = (answerRows.results || []).map(x => Number(x.id)).sort((a,b)=>a-b);
          const actualIds = Array.isArray(value) ? value.map(Number).sort((a,b)=>a-b) : [];
          correct = expectedIds.length > 0 && JSON.stringify(expectedIds) === JSON.stringify(actualIds);
          expected = expectedIds;
        } else if (question.type === 'numerique') {
          const numeric = Number(value), target = Number(question.reponse_attendue);
          correct = value !== null && value !== '' && Number.isFinite(numeric) && Number.isFinite(target) && Math.abs(numeric-target) <= Math.max(0,Number(question.tolerance)||0);
        } else if (question.type === 'texte_libre') {
          const norm = x => String(x ?? '').trim().toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,' ');
          correct = norm(value) !== '' && norm(value) === norm(question.reponse_attendue);
        }
        if (correct) { earned += pts; correctCount++; }
        correction.push({ question_id: question.id, enonce: question.enonce, correct, valeur: value ?? null, reponse_attendue: expected, explication: question.explication || null, points_obtenus: correct ? pts : 0, points: pts });
      }
      const score = maximum ? Math.round((earned / maximum) * 2000) / 100 : 0;
      const duration = Math.max(0, Math.min(86400, Number(body.duree_secondes) || 0));
      const insert = await env.DB.prepare('INSERT INTO resultats (utilisateur_id,quiz_id,score,date_passage,bonnes_reponses,total_questions,pourcentage,duree_secondes,reponses_json,tentative_uid,created_at) VALUES (?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tentative_uid) DO NOTHING')
        .bind(session.id, quizId, score, correctCount, questions.results.length, score*5, duration, JSON.stringify(body.reponses), attempt).run();
      const saved = await env.DB.prepare('SELECT id,score,date_passage,bonnes_reponses,total_questions,duree_secondes FROM resultats WHERE tentative_uid=?').bind(attempt).first();
      if (!insert.meta?.changes && !saved) return json({ error: 'Impossible d’enregistrer ce résultat.' }, 500);
      return json({ ok: true, resultat: saved, correction, reussi: Number(saved.score) >= 12 });
    }

    if (request.method === 'GET' && path === '/api/results') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const rows = await env.DB.prepare('SELECT r.id,r.quiz_id,q.titre AS quiz,m.nom AS matiere,r.score,r.bonnes_reponses,r.total_questions,r.pourcentage,r.duree_secondes,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 500').bind(session.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/progression') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const summary = await env.DB.prepare('SELECT COUNT(*) AS quiz_completes, COALESCE(AVG(score),0) AS moyenne, COALESCE(MAX(score),0) AS meilleur_score, SUM(CASE WHEN score>=12 THEN 1 ELSE 0 END) AS reussites FROM resultats WHERE utilisateur_id=?').bind(session.id).first();
      const subjects = await env.DB.prepare('SELECT m.id,m.nom,COUNT(r.id) AS quiz_completes,COALESCE(AVG(r.score),0) AS moyenne,SUM(CASE WHEN r.score>=12 THEN 1 ELSE 0 END) AS reussites FROM matieres m LEFT JOIN quiz q ON q.matiere_id=m.id LEFT JOIN resultats r ON r.quiz_id=q.id AND r.utilisateur_id=? GROUP BY m.id,m.nom ORDER BY m.nom').bind(session.id).all();
      const recent = await env.DB.prepare('SELECT r.id,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 10').bind(session.id).all();
      const user = await env.DB.prepare('SELECT nom_complet,filiere,niveau FROM utilisateurs WHERE id=?').bind(session.id).first();
      return json({ utilisateur:user, resume:summary, matieres:subjects.results || [], activites:recent.results || [] });
    }

    if (request.method === 'GET' && path === '/api/teacher/results') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT r.id,u.nom_complet,u.email,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN utilisateurs u ON u.id=r.utilisateur_id JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id ORDER BY r.date_passage DESC LIMIT 500').all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'POST' && path === '/api/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const body = await readJson(request);
      const titre=String(body.titre||'').trim(), matiere=String(body.matiere||'').trim(), niveau=String(body.niveau||'BT-BTS').trim();
      if (titre.length<3 || titre.length>180 || !matiere || niveau.length>50) return json({ error: 'Informations du cours invalides.' }, 400);
      const result=await env.DB.prepare('INSERT INTO cours (auteur_id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,updated_at) VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(user.id,titre,matiere,niveau,String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0).run();
      return json({ ok:true, id:result.meta.last_row_id },201);
    }

    const courseMatch=path.match(/^\/api\/courses\/(\d+)$/);
    if (request.method === 'GET' && courseMatch) {
      const row=await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,created_at,updated_at FROM cours WHERE id=? AND publie=1').bind(Number(courseMatch[1])).first();
      return row?json({ cours:row }):json({ error:'Cours introuvable.' },404);
    }
    if (courseMatch && ['PUT','DELETE'].includes(request.method)) {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const id=Number(courseMatch[1]);
      const existing=await env.DB.prepare('SELECT id,auteur_id FROM cours WHERE id=?').bind(id).first();
      if(!existing)return json({error:'Cours introuvable.'},404);
      if(user.role!=='admin' && existing.auteur_id!==null && Number(existing.auteur_id)!==user.id)return json({error:'Modification non autorisée.'},403);
      if(request.method==='DELETE'){await env.DB.prepare('DELETE FROM cours WHERE id=?').bind(id).run();return json({ok:true});}
      const body=await readJson(request);
      await env.DB.prepare('UPDATE cours SET titre=?,matiere=?,niveau=?,description=?,contenu=?,fichier_url=?,exercices_json=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(String(body.titre||'').trim(),String(body.matiere||'').trim(),String(body.niveau||'BT-BTS'),String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0,id).run();
      return json({ok:true});
    }

    if (request.method === 'GET' && path === '/api/teacher/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,created_at,updated_at FROM cours WHERE auteur_id=? OR ?=1 ORDER BY created_at DESC LIMIT 200').bind(user.id,user.role==='admin'?1:0).all();
      return json({ cours: rows.results || [] });
    }

    const teacherQuizMatch = path.match(/^\/api\/teacher\/quizzes\/(\d+)$/);
    if (teacherQuizMatch && ['PUT','DELETE'].includes(request.method)) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const id = Number(teacherQuizMatch[1]);
      const existing = await env.DB.prepare('SELECT id,auteur_id FROM quiz WHERE id=?').bind(id).first();
      if (!existing) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && existing.auteur_id !== null && Number(existing.auteur_id) !== user.id) return json({ error: 'Modification non autorisée.' }, 403);
      if (request.method === 'DELETE') {
        await env.DB.prepare('DELETE FROM quiz WHERE id=?').bind(id).run();
        return json({ ok: true });
      }
      const body = await readJson(request);
      const title = String(body.titre || '').trim();
      const subjectId = Number(body.matiere_id);
      if (title.length < 3 || title.length > 180 || !Number.isInteger(subjectId)) return json({ error: 'Informations du quiz invalides.' }, 400);
      await env.DB.prepare('UPDATE quiz SET titre=?,description=?,matiere_id=?,duree_secondes=?,niveau=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(title,String(body.description||'').slice(0,2000),subjectId,Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),String(body.niveau||'BT-BTS'),body.publie===true?1:0,id).run();
      return json({ ok: true });
    }

    if (request.method === 'GET' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      const rows=await env.DB.prepare('SELECT q.id,q.titre,q.description,q.matiere_id,q.duree_secondes,q.publie,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id ORDER BY q.created_at DESC LIMIT 200').all();
      return json({quizzes:rows.results||[]});
    }
    if (request.method === 'POST' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const body=await readJson(request);
      const title=String(body.titre||'').trim(), subjectId=Number(body.matiere_id);
      if(title.length<3||title.length>180||!Number.isInteger(subjectId))return json({error:'Informations du quiz invalides.'},400);
      const created=await env.DB.prepare('INSERT INTO quiz (matiere_id,titre,description,duree_secondes,publie,auteur_id,niveau,updated_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(subjectId,title,String(body.description||'').slice(0,2000),Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),body.publie===true?1:0,user.id,String(body.niveau||'BT-BTS')).run();
      const quizId=Number(created.meta.last_row_id);
      for(const [index,item] of (Array.isArray(body.questions)?body.questions:[]).entries()){
        const q=await env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)').bind(quizId,String(item.enonce||'').slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)).run();
        const questionId=Number(q.meta.last_row_id);
        for(const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) await env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) VALUES (?,?,?,?)').bind(questionId,String(answer.texte||'').slice(0,1000),answer.est_correcte===true?1:0,order).run();
      }
      return json({ok:true,id:quizId},201);
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
)) {
        const upgradedHash = await passwordHash(password);
        await env.DB.prepare('UPDATE utilisateurs SET mot_de_passe_hash = ? WHERE id = ?').bind(upgradedHash, user.id).run();
      }
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 200, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      const session = await sessionFor(request, env);
      if (session && !await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      if (session) await env.DB.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?').bind(session.sid).run();
      return json({ ok: true }, 200, { 'Set-Cookie': [clearCookie(secure), csrfCookie('', secure, true)] });
    }

    if (request.method === 'GET' && path === '/api/matieres') {
      const filiere = url.searchParams.get('filiere');
      const niveau = url.searchParams.get('niveau');
      const rows = await env.DB.prepare(
        `SELECT m.id, m.nom, m.description, m.filiere, m.niveau, m.icone_svg,
          (SELECT COUNT(*) FROM cours c WHERE c.matiere = m.nom AND c.publie = 1) AS cours_count,
          (SELECT COUNT(*) FROM quiz q WHERE q.matiere_id = m.id AND q.publie = 1) AS quiz_count
         FROM matieres m WHERE m.actif = 1
         AND (? IS NULL OR m.filiere = ?) AND (? IS NULL OR m.niveau = ?)
         ORDER BY m.nom LIMIT 200`
      ).bind(filiere, filiere, niveau, niveau).all();
      return json({ matieres: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/quizzes') {
      const subjectId = Number(url.searchParams.get('matiere_id') || 0);
      const rows = await env.DB.prepare(
        'SELECT q.id, q.titre, q.description, q.duree_secondes, q.niveau, m.nom AS matiere, (SELECT COUNT(*) FROM questions x WHERE x.quiz_id=q.id) AS questions_count FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.publie=1 AND (?=0 OR q.matiere_id=?) ORDER BY q.created_at DESC LIMIT 100'
      ).bind(subjectId, subjectId).all();
      return json({ quizzes: rows.results || [] });
    }

    const quizMatch = path.match(/^\/api\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && quizMatch) {
      const quizId = Number(quizMatch[1]);
      const quiz = await env.DB.prepare('SELECT q.id,q.titre,q.description,q.duree_secondes,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.id=? AND q.publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const { results = [] } = await env.DB.prepare('SELECT id,enonce,type,points,ordre FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const questions = [];
      for (const question of results) {
        const answers = await env.DB.prepare('SELECT id,texte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(question.id).all();
        questions.push({ ...question, reponses: answers.results || [] });
      }
      return json({ quiz, questions });
    }

    if (request.method === 'POST' && quizMatch) {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      if (!await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const quizId = Number(quizMatch[1]);
      const body = await readJson(request);
      const attempt = String(body.tentative_uid || '');
      if (!uuidPattern.test(attempt) || !Array.isArray(body.reponses) || body.reponses.length > 100) return json({ error: 'Soumission invalide.' }, 400);
      const quiz = await env.DB.prepare('SELECT id,matiere_id,titre FROM quiz WHERE id=? AND publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const questions = await env.DB.prepare('SELECT id,enonce,type,points,reponse_attendue,tolerance,explication FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      if (!questions.results?.length) return json({ error: 'Ce quiz ne contient aucune question.' }, 409);
      const submitted = new Map(body.reponses.map(x => [Number(x.question_id), x.valeur]));
      let earned = 0, maximum = 0, correctCount = 0;
      const correction = [];
      for (const question of questions.results) {
        const pts = Math.max(0, Number(question.points) || 1); maximum += pts;
        const value = submitted.get(Number(question.id));
        let correct = false, expected = question.reponse_attendue;
        if (question.type === 'qcm_simple' || question.type === 'vrai_faux') {
          const answer = await env.DB.prepare('SELECT id,texte FROM reponses WHERE question_id=? AND est_correcte=1 LIMIT 1').bind(question.id).first();
          expected = answer?.texte || null; correct = answer && Number(value) === Number(answer.id);
        } else if (question.type === 'qcm_multiple') {
          const answerRows = await env.DB.prepare('SELECT id FROM reponses WHERE question_id=? AND est_correcte=1 ORDER BY id').bind(question.id).all();
          const expectedIds = (answerRows.results || []).map(x => Number(x.id)).sort((a,b)=>a-b);
          const actualIds = Array.isArray(value) ? value.map(Number).sort((a,b)=>a-b) : [];
          correct = expectedIds.length > 0 && JSON.stringify(expectedIds) === JSON.stringify(actualIds);
          expected = expectedIds;
        } else if (question.type === 'numerique') {
          const numeric = Number(value), target = Number(question.reponse_attendue);
          correct = value !== null && value !== '' && Number.isFinite(numeric) && Number.isFinite(target) && Math.abs(numeric-target) <= Math.max(0,Number(question.tolerance)||0);
        } else if (question.type === 'texte_libre') {
          const norm = x => String(x ?? '').trim().toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,' ');
          correct = norm(value) !== '' && norm(value) === norm(question.reponse_attendue);
        }
        if (correct) { earned += pts; correctCount++; }
        correction.push({ question_id: question.id, enonce: question.enonce, correct, valeur: value ?? null, reponse_attendue: expected, explication: question.explication || null, points_obtenus: correct ? pts : 0, points: pts });
      }
      const score = maximum ? Math.round((earned / maximum) * 2000) / 100 : 0;
      const duration = Math.max(0, Math.min(86400, Number(body.duree_secondes) || 0));
      const insert = await env.DB.prepare('INSERT INTO resultats (utilisateur_id,quiz_id,score,date_passage,bonnes_reponses,total_questions,pourcentage,duree_secondes,reponses_json,tentative_uid,created_at) VALUES (?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tentative_uid) DO NOTHING')
        .bind(session.id, quizId, score, correctCount, questions.results.length, score*5, duration, JSON.stringify(body.reponses), attempt).run();
      const saved = await env.DB.prepare('SELECT id,score,date_passage,bonnes_reponses,total_questions,duree_secondes FROM resultats WHERE tentative_uid=?').bind(attempt).first();
      if (!insert.meta?.changes && !saved) return json({ error: 'Impossible d’enregistrer ce résultat.' }, 500);
      return json({ ok: true, resultat: saved, correction, reussi: Number(saved.score) >= 12 });
    }

    if (request.method === 'GET' && path === '/api/results') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const rows = await env.DB.prepare('SELECT r.id,r.quiz_id,q.titre AS quiz,m.nom AS matiere,r.score,r.bonnes_reponses,r.total_questions,r.pourcentage,r.duree_secondes,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 500').bind(session.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/progression') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const summary = await env.DB.prepare('SELECT COUNT(*) AS quiz_completes, COALESCE(AVG(score),0) AS moyenne, COALESCE(MAX(score),0) AS meilleur_score, SUM(CASE WHEN score>=12 THEN 1 ELSE 0 END) AS reussites FROM resultats WHERE utilisateur_id=?').bind(session.id).first();
      const subjects = await env.DB.prepare('SELECT m.id,m.nom,COUNT(r.id) AS quiz_completes,COALESCE(AVG(r.score),0) AS moyenne,SUM(CASE WHEN r.score>=12 THEN 1 ELSE 0 END) AS reussites FROM matieres m LEFT JOIN quiz q ON q.matiere_id=m.id LEFT JOIN resultats r ON r.quiz_id=q.id AND r.utilisateur_id=? GROUP BY m.id,m.nom ORDER BY m.nom').bind(session.id).all();
      const recent = await env.DB.prepare('SELECT r.id,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 10').bind(session.id).all();
      const user = await env.DB.prepare('SELECT nom_complet,filiere,niveau FROM utilisateurs WHERE id=?').bind(session.id).first();
      return json({ utilisateur:user, resume:summary, matieres:subjects.results || [], activites:recent.results || [] });
    }

    if (request.method === 'GET' && path === '/api/teacher/results') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT r.id,u.nom_complet,u.email,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN utilisateurs u ON u.id=r.utilisateur_id JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id ORDER BY r.date_passage DESC LIMIT 500').all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'POST' && path === '/api/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const body = await readJson(request);
      const titre=String(body.titre||'').trim(), matiere=String(body.matiere||'').trim(), niveau=String(body.niveau||'BT-BTS').trim();
      if (titre.length<3 || titre.length>180 || !matiere || niveau.length>50) return json({ error: 'Informations du cours invalides.' }, 400);
      const result=await env.DB.prepare('INSERT INTO cours (auteur_id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,updated_at) VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(user.id,titre,matiere,niveau,String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0).run();
      return json({ ok:true, id:result.meta.last_row_id },201);
    }

    const courseMatch=path.match(/^\/api\/courses\/(\d+)$/);
    if (request.method === 'GET' && courseMatch) {
      const row=await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,created_at,updated_at FROM cours WHERE id=? AND publie=1').bind(Number(courseMatch[1])).first();
      return row?json({ cours:row }):json({ error:'Cours introuvable.' },404);
    }
    if (courseMatch && ['PUT','DELETE'].includes(request.method)) {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const id=Number(courseMatch[1]);
      const existing=await env.DB.prepare('SELECT id,auteur_id FROM cours WHERE id=?').bind(id).first();
      if(!existing)return json({error:'Cours introuvable.'},404);
      if(user.role!=='admin' && existing.auteur_id!==null && Number(existing.auteur_id)!==user.id)return json({error:'Modification non autorisée.'},403);
      if(request.method==='DELETE'){await env.DB.prepare('DELETE FROM cours WHERE id=?').bind(id).run();return json({ok:true});}
      const body=await readJson(request);
      await env.DB.prepare('UPDATE cours SET titre=?,matiere=?,niveau=?,description=?,contenu=?,fichier_url=?,exercices_json=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(String(body.titre||'').trim(),String(body.matiere||'').trim(),String(body.niveau||'BT-BTS'),String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0,id).run();
      return json({ok:true});
    }

    if (request.method === 'GET' && path === '/api/teacher/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,created_at,updated_at FROM cours WHERE auteur_id=? OR ?=1 ORDER BY created_at DESC LIMIT 200').bind(user.id,user.role==='admin'?1:0).all();
      return json({ cours: rows.results || [] });
    }

    const teacherQuizMatch = path.match(/^\/api\/teacher\/quizzes\/(\d+)$/);
    if (teacherQuizMatch && ['PUT','DELETE'].includes(request.method)) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const id = Number(teacherQuizMatch[1]);
      const existing = await env.DB.prepare('SELECT id,auteur_id FROM quiz WHERE id=?').bind(id).first();
      if (!existing) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && existing.auteur_id !== null && Number(existing.auteur_id) !== user.id) return json({ error: 'Modification non autorisée.' }, 403);
      if (request.method === 'DELETE') {
        await env.DB.prepare('DELETE FROM quiz WHERE id=?').bind(id).run();
        return json({ ok: true });
      }
      const body = await readJson(request);
      const title = String(body.titre || '').trim();
      const subjectId = Number(body.matiere_id);
      if (title.length < 3 || title.length > 180 || !Number.isInteger(subjectId)) return json({ error: 'Informations du quiz invalides.' }, 400);
      await env.DB.prepare('UPDATE quiz SET titre=?,description=?,matiere_id=?,duree_secondes=?,niveau=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(title,String(body.description||'').slice(0,2000),subjectId,Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),String(body.niveau||'BT-BTS'),body.publie===true?1:0,id).run();
      return json({ ok: true });
    }

    if (request.method === 'GET' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      const rows=await env.DB.prepare('SELECT q.id,q.titre,q.description,q.matiere_id,q.duree_secondes,q.publie,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id ORDER BY q.created_at DESC LIMIT 200').all();
      return json({quizzes:rows.results||[]});
    }
    if (request.method === 'POST' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const body=await readJson(request);
      const title=String(body.titre||'').trim(), subjectId=Number(body.matiere_id);
      if(title.length<3||title.length>180||!Number.isInteger(subjectId))return json({error:'Informations du quiz invalides.'},400);
      const created=await env.DB.prepare('INSERT INTO quiz (matiere_id,titre,description,duree_secondes,publie,auteur_id,niveau,updated_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(subjectId,title,String(body.description||'').slice(0,2000),Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),body.publie===true?1:0,user.id,String(body.niveau||'BT-BTS')).run();
      const quizId=Number(created.meta.last_row_id);
      for(const [index,item] of (Array.isArray(body.questions)?body.questions:[]).entries()){
        const q=await env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)').bind(quizId,String(item.enonce||'').slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)).run();
        const questionId=Number(q.meta.last_row_id);
        for(const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) await env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) VALUES (?,?,?,?)').bind(questionId,String(answer.texte||'').slice(0,1000),answer.est_correcte===true?1:0,order).run();
      }
      return json({ok:true,id:quizId},201);
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
)) {
    try { return await argon2Verify({ password, hash: value }); } catch { return false; }
  }
  // Compatibility path for accounts created before the Argon2id migration.
  const [algorithm, rounds, saltText, hashText] = value.split('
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
  return { id: user.id, nom_complet: user.nom_complet, email: user.email, filiere: user.filiere, niveau: user.niveau || null, role: user.role, created_at: user.created_at };
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}
async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12000) throw new Error('Requête trop volumineuse.');
  return request.json();
}
async function digestText(value) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(String(value)));
  return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}
function readCookie(request, name) {
  const item = (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
function csrfCookie(value, secure, clear = false) {
  return 'reussite_csrf=' + (clear ? '' : encodeURIComponent(value)) +
    '; Path=/; SameSite=Strict; Max-Age=' + (clear ? 0 : SESSION_SECONDS) + (secure ? '; Secure' : '');
}
async function createSession(userId, env) {
  const sid = crypto.randomUUID();
  const csrf = b64(crypto.getRandomValues(new Uint8Array(32)));
  const expires = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const token = await sign({ sub: Number(userId), sid, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
  await env.DB.prepare('INSERT INTO sessions (id, utilisateur_id, token_hash, csrf_hash, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(sid, Number(userId), await digestText(token), await digestText(csrf), expires).run();
  return { token, csrf };
}
async function sessionFor(request, env) {
  const token = cookieValue(request);
  const payload = await verify(token, env.AUTH_SECRET);
  if (!payload || !payload.sid || !Number.isInteger(Number(payload.sub))) return null;
  const row = await env.DB.prepare(
    'SELECT id, utilisateur_id, csrf_hash FROM sessions WHERE id = ? AND utilisateur_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1'
  ).bind(payload.sid, Number(payload.sub), await digestText(token), new Date().toISOString()).first();
  if (!row) return null;
  return { id: Number(row.utilisateur_id), sid: row.id, csrfHash: row.csrf_hash };
}
async function csrfValid(request, session) {
  if (!session) return false;
  const header = request.headers.get('X-CSRF-Token') || '';
  const cookie = readCookie(request, 'reussite_csrf');
  if (!header || !cookie || header !== cookie) return false;
  return (await digestText(header)) === session.csrfHash;
}
async function rateLimit(env, request, scope, identity, limit = 8) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = await digestText(scope + ':' + ip + ':' + String(identity || '').toLowerCase());
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT attempts, window_started_at, blocked_until FROM auth_rate_limits WHERE id = ?').bind(key).first();
  if (row?.blocked_until && Number(row.blocked_until) > now) return false;
  if (!row || now - Number(row.window_started_at) >= 900) {
    await env.DB.prepare('INSERT INTO auth_rate_limits (id, attempts, window_started_at, blocked_until) VALUES (?, 1, ?, NULL) ON CONFLICT(id) DO UPDATE SET attempts = 1, window_started_at = excluded.window_started_at, blocked_until = NULL')
      .bind(key, now).run();
    return true;
  }
  const attempts = Number(row.attempts) + 1;
  await env.DB.prepare('UPDATE auth_rate_limits SET attempts = ?, blocked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .bind(attempts, attempts >= limit ? now + 900 : null, key).run();
  return attempts < limit;
}
function teacherRole(user) { return user && (user.role === 'enseignant' || user.role === 'admin'); }
async function currentUser(request, env) {
  const session = await sessionFor(request, env);
  if (!session) return null;
  const user = await env.DB.prepare('SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ?').bind(session.id).first();
  return user ? { ...user, session } : null;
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
  const mutating = ['POST','PUT','PATCH','DELETE'].includes(request.method);
  const origin = request.headers.get('Origin');
  if (mutating && ((origin && origin !== url.origin) || request.headers.get('Sec-Fetch-Site') === 'cross-site' || request.headers.get('X-Requested-With') !== 'XMLHttpRequest')) {
    return json({ error: 'Requête refusée : contrôle CSRF.' }, 403);
  }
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
      if (!await rateLimit(env, request, 'register', email, 5)) return json({ error: 'Trop de tentatives de création de compte. Réessayez dans 15 minutes.' }, 429);
      const hash = await passwordHash(password);
      const result = await env.DB.prepare(
        "INSERT INTO utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, role) VALUES (?, ?, ?, ?, 'eleve') ON CONFLICT(email) DO NOTHING"
      ).bind(name, email, hash, filiere || null).run();
      if (!result.success || result.meta.changes !== 1) return json({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ?'
      ).bind(email).first();
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 201, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      if (!await rateLimit(env, request, 'login', email, 8)) return json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' }, 429);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, mot_de_passe_hash, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ? LIMIT 1'
      ).bind(email).first();
      if (!user || !await verifyPassword(password, user.mot_de_passe_hash)) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 200, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      const session = await sessionFor(request, env);
      if (session && !await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      if (session) await env.DB.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?').bind(session.sid).run();
      return json({ ok: true }, 200, { 'Set-Cookie': [clearCookie(secure), csrfCookie('', secure, true)] });
    }

    if (request.method === 'GET' && path === '/api/matieres') {
      const filiere = url.searchParams.get('filiere');
      const niveau = url.searchParams.get('niveau');
      const rows = await env.DB.prepare(
        `SELECT m.id, m.nom, m.description, m.filiere, m.niveau, m.icone_svg,
          (SELECT COUNT(*) FROM cours c WHERE c.matiere = m.nom AND c.publie = 1) AS cours_count,
          (SELECT COUNT(*) FROM quiz q WHERE q.matiere_id = m.id AND q.publie = 1) AS quiz_count
         FROM matieres m WHERE m.actif = 1
         AND (? IS NULL OR m.filiere = ?) AND (? IS NULL OR m.niveau = ?)
         ORDER BY m.nom LIMIT 200`
      ).bind(filiere, filiere, niveau, niveau).all();
      return json({ matieres: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/quizzes') {
      const subjectId = Number(url.searchParams.get('matiere_id') || 0);
      const rows = await env.DB.prepare(
        'SELECT q.id, q.titre, q.description, q.duree_secondes, q.niveau, m.nom AS matiere, (SELECT COUNT(*) FROM questions x WHERE x.quiz_id=q.id) AS questions_count FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.publie=1 AND (?=0 OR q.matiere_id=?) ORDER BY q.created_at DESC LIMIT 100'
      ).bind(subjectId, subjectId).all();
      return json({ quizzes: rows.results || [] });
    }

    const quizMatch = path.match(/^\/api\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && quizMatch) {
      const quizId = Number(quizMatch[1]);
      const quiz = await env.DB.prepare('SELECT q.id,q.titre,q.description,q.duree_secondes,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.id=? AND q.publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const { results = [] } = await env.DB.prepare('SELECT id,enonce,type,points,ordre FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const questions = [];
      for (const question of results) {
        const answers = await env.DB.prepare('SELECT id,texte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(question.id).all();
        questions.push({ ...question, reponses: answers.results || [] });
      }
      return json({ quiz, questions });
    }

    if (request.method === 'POST' && quizMatch) {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      if (!await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const quizId = Number(quizMatch[1]);
      const body = await readJson(request);
      const attempt = String(body.tentative_uid || '');
      if (!uuidPattern.test(attempt) || !Array.isArray(body.reponses) || body.reponses.length > 100) return json({ error: 'Soumission invalide.' }, 400);
      const quiz = await env.DB.prepare('SELECT id,matiere_id,titre FROM quiz WHERE id=? AND publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const questions = await env.DB.prepare('SELECT id,enonce,type,points,reponse_attendue,tolerance,explication FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      if (!questions.results?.length) return json({ error: 'Ce quiz ne contient aucune question.' }, 409);
      const submitted = new Map(body.reponses.map(x => [Number(x.question_id), x.valeur]));
      let earned = 0, maximum = 0, correctCount = 0;
      const correction = [];
      for (const question of questions.results) {
        const pts = Math.max(0, Number(question.points) || 1); maximum += pts;
        const value = submitted.get(Number(question.id));
        let correct = false, expected = question.reponse_attendue;
        if (question.type === 'qcm_simple' || question.type === 'vrai_faux') {
          const answer = await env.DB.prepare('SELECT id,texte FROM reponses WHERE question_id=? AND est_correcte=1 LIMIT 1').bind(question.id).first();
          expected = answer?.texte || null; correct = answer && Number(value) === Number(answer.id);
        } else if (question.type === 'qcm_multiple') {
          const answerRows = await env.DB.prepare('SELECT id FROM reponses WHERE question_id=? AND est_correcte=1 ORDER BY id').bind(question.id).all();
          const expectedIds = (answerRows.results || []).map(x => Number(x.id)).sort((a,b)=>a-b);
          const actualIds = Array.isArray(value) ? value.map(Number).sort((a,b)=>a-b) : [];
          correct = expectedIds.length > 0 && JSON.stringify(expectedIds) === JSON.stringify(actualIds);
          expected = expectedIds;
        } else if (question.type === 'numerique') {
          const numeric = Number(value), target = Number(question.reponse_attendue);
          correct = value !== null && value !== '' && Number.isFinite(numeric) && Number.isFinite(target) && Math.abs(numeric-target) <= Math.max(0,Number(question.tolerance)||0);
        } else if (question.type === 'texte_libre') {
          const norm = x => String(x ?? '').trim().toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,' ');
          correct = norm(value) !== '' && norm(value) === norm(question.reponse_attendue);
        }
        if (correct) { earned += pts; correctCount++; }
        correction.push({ question_id: question.id, enonce: question.enonce, correct, valeur: value ?? null, reponse_attendue: expected, explication: question.explication || null, points_obtenus: correct ? pts : 0, points: pts });
      }
      const score = maximum ? Math.round((earned / maximum) * 2000) / 100 : 0;
      const duration = Math.max(0, Math.min(86400, Number(body.duree_secondes) || 0));
      const insert = await env.DB.prepare('INSERT INTO resultats (utilisateur_id,quiz_id,score,date_passage,bonnes_reponses,total_questions,pourcentage,duree_secondes,reponses_json,tentative_uid,created_at) VALUES (?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tentative_uid) DO NOTHING')
        .bind(session.id, quizId, score, correctCount, questions.results.length, score*5, duration, JSON.stringify(body.reponses), attempt).run();
      const saved = await env.DB.prepare('SELECT id,score,date_passage,bonnes_reponses,total_questions,duree_secondes FROM resultats WHERE tentative_uid=?').bind(attempt).first();
      if (!insert.meta?.changes && !saved) return json({ error: 'Impossible d’enregistrer ce résultat.' }, 500);
      return json({ ok: true, resultat: saved, correction, reussi: Number(saved.score) >= 12 });
    }

    if (request.method === 'GET' && path === '/api/results') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const rows = await env.DB.prepare('SELECT r.id,r.quiz_id,q.titre AS quiz,m.nom AS matiere,r.score,r.bonnes_reponses,r.total_questions,r.pourcentage,r.duree_secondes,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 500').bind(session.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/progression') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const summary = await env.DB.prepare('SELECT COUNT(*) AS quiz_completes, COALESCE(AVG(score),0) AS moyenne, COALESCE(MAX(score),0) AS meilleur_score, SUM(CASE WHEN score>=12 THEN 1 ELSE 0 END) AS reussites FROM resultats WHERE utilisateur_id=?').bind(session.id).first();
      const subjects = await env.DB.prepare('SELECT m.id,m.nom,COUNT(r.id) AS quiz_completes,COALESCE(AVG(r.score),0) AS moyenne,SUM(CASE WHEN r.score>=12 THEN 1 ELSE 0 END) AS reussites FROM matieres m LEFT JOIN quiz q ON q.matiere_id=m.id LEFT JOIN resultats r ON r.quiz_id=q.id AND r.utilisateur_id=? GROUP BY m.id,m.nom ORDER BY m.nom').bind(session.id).all();
      const recent = await env.DB.prepare('SELECT r.id,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 10').bind(session.id).all();
      const user = await env.DB.prepare('SELECT nom_complet,filiere,niveau FROM utilisateurs WHERE id=?').bind(session.id).first();
      return json({ utilisateur:user, resume:summary, matieres:subjects.results || [], activites:recent.results || [] });
    }

    if (request.method === 'GET' && path === '/api/teacher/results') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT r.id,u.nom_complet,u.email,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN utilisateurs u ON u.id=r.utilisateur_id JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id ORDER BY r.date_passage DESC LIMIT 500').all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'POST' && path === '/api/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const body = await readJson(request);
      const titre=String(body.titre||'').trim(), matiere=String(body.matiere||'').trim(), niveau=String(body.niveau||'BT-BTS').trim();
      if (titre.length<3 || titre.length>180 || !matiere || niveau.length>50) return json({ error: 'Informations du cours invalides.' }, 400);
      const result=await env.DB.prepare('INSERT INTO cours (auteur_id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,updated_at) VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(user.id,titre,matiere,niveau,String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0).run();
      return json({ ok:true, id:result.meta.last_row_id },201);
    }

    const courseMatch=path.match(/^\/api\/courses\/(\d+)$/);
    if (request.method === 'GET' && courseMatch) {
      const row=await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,created_at,updated_at FROM cours WHERE id=? AND publie=1').bind(Number(courseMatch[1])).first();
      return row?json({ cours:row }):json({ error:'Cours introuvable.' },404);
    }
    if (courseMatch && ['PUT','DELETE'].includes(request.method)) {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const id=Number(courseMatch[1]);
      const existing=await env.DB.prepare('SELECT id,auteur_id FROM cours WHERE id=?').bind(id).first();
      if(!existing)return json({error:'Cours introuvable.'},404);
      if(user.role!=='admin' && existing.auteur_id!==null && Number(existing.auteur_id)!==user.id)return json({error:'Modification non autorisée.'},403);
      if(request.method==='DELETE'){await env.DB.prepare('DELETE FROM cours WHERE id=?').bind(id).run();return json({ok:true});}
      const body=await readJson(request);
      await env.DB.prepare('UPDATE cours SET titre=?,matiere=?,niveau=?,description=?,contenu=?,fichier_url=?,exercices_json=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(String(body.titre||'').trim(),String(body.matiere||'').trim(),String(body.niveau||'BT-BTS'),String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0,id).run();
      return json({ok:true});
    }

    if (request.method === 'GET' && path === '/api/teacher/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,created_at,updated_at FROM cours WHERE auteur_id=? OR ?=1 ORDER BY created_at DESC LIMIT 200').bind(user.id,user.role==='admin'?1:0).all();
      return json({ cours: rows.results || [] });
    }

    const teacherQuizMatch = path.match(/^\/api\/teacher\/quizzes\/(\d+)$/);
    if (teacherQuizMatch && ['PUT','DELETE'].includes(request.method)) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const id = Number(teacherQuizMatch[1]);
      const existing = await env.DB.prepare('SELECT id,auteur_id FROM quiz WHERE id=?').bind(id).first();
      if (!existing) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && existing.auteur_id !== null && Number(existing.auteur_id) !== user.id) return json({ error: 'Modification non autorisée.' }, 403);
      if (request.method === 'DELETE') {
        await env.DB.prepare('DELETE FROM quiz WHERE id=?').bind(id).run();
        return json({ ok: true });
      }
      const body = await readJson(request);
      const title = String(body.titre || '').trim();
      const subjectId = Number(body.matiere_id);
      if (title.length < 3 || title.length > 180 || !Number.isInteger(subjectId)) return json({ error: 'Informations du quiz invalides.' }, 400);
      await env.DB.prepare('UPDATE quiz SET titre=?,description=?,matiere_id=?,duree_secondes=?,niveau=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(title,String(body.description||'').slice(0,2000),subjectId,Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),String(body.niveau||'BT-BTS'),body.publie===true?1:0,id).run();
      return json({ ok: true });
    }

    if (request.method === 'GET' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      const rows=await env.DB.prepare('SELECT q.id,q.titre,q.description,q.matiere_id,q.duree_secondes,q.publie,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id ORDER BY q.created_at DESC LIMIT 200').all();
      return json({quizzes:rows.results||[]});
    }
    if (request.method === 'POST' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const body=await readJson(request);
      const title=String(body.titre||'').trim(), subjectId=Number(body.matiere_id);
      if(title.length<3||title.length>180||!Number.isInteger(subjectId))return json({error:'Informations du quiz invalides.'},400);
      const created=await env.DB.prepare('INSERT INTO quiz (matiere_id,titre,description,duree_secondes,publie,auteur_id,niveau,updated_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(subjectId,title,String(body.description||'').slice(0,2000),Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),body.publie===true?1:0,user.id,String(body.niveau||'BT-BTS')).run();
      const quizId=Number(created.meta.last_row_id);
      for(const [index,item] of (Array.isArray(body.questions)?body.questions:[]).entries()){
        const q=await env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)').bind(quizId,String(item.enonce||'').slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)).run();
        const questionId=Number(q.meta.last_row_id);
        for(const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) await env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) VALUES (?,?,?,?)').bind(questionId,String(answer.texte||'').slice(0,1000),answer.est_correcte===true?1:0,order).run();
      }
      return json({ok:true,id:quizId},201);
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
);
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
  return { id: user.id, nom_complet: user.nom_complet, email: user.email, filiere: user.filiere, niveau: user.niveau || null, role: user.role, created_at: user.created_at };
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 150;
}
async function readJson(request) {
  const length = Number(request.headers.get('content-length') || 0);
  if (length > 12000) throw new Error('Requête trop volumineuse.');
  return request.json();
}
async function digestText(value) {
  const bytes = await crypto.subtle.digest('SHA-256', enc.encode(String(value)));
  return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}
function readCookie(request, name) {
  const item = (request.headers.get('Cookie') || '').split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
function csrfCookie(value, secure, clear = false) {
  return 'reussite_csrf=' + (clear ? '' : encodeURIComponent(value)) +
    '; Path=/; SameSite=Strict; Max-Age=' + (clear ? 0 : SESSION_SECONDS) + (secure ? '; Secure' : '');
}
async function createSession(userId, env) {
  const sid = crypto.randomUUID();
  const csrf = b64(crypto.getRandomValues(new Uint8Array(32)));
  const expires = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const token = await sign({ sub: Number(userId), sid, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.AUTH_SECRET);
  await env.DB.prepare('INSERT INTO sessions (id, utilisateur_id, token_hash, csrf_hash, expires_at) VALUES (?, ?, ?, ?, ?)')
    .bind(sid, Number(userId), await digestText(token), await digestText(csrf), expires).run();
  return { token, csrf };
}
async function sessionFor(request, env) {
  const token = cookieValue(request);
  const payload = await verify(token, env.AUTH_SECRET);
  if (!payload || !payload.sid || !Number.isInteger(Number(payload.sub))) return null;
  const row = await env.DB.prepare(
    'SELECT id, utilisateur_id, csrf_hash FROM sessions WHERE id = ? AND utilisateur_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1'
  ).bind(payload.sid, Number(payload.sub), await digestText(token), new Date().toISOString()).first();
  if (!row) return null;
  return { id: Number(row.utilisateur_id), sid: row.id, csrfHash: row.csrf_hash };
}
async function csrfValid(request, session) {
  if (!session) return false;
  const header = request.headers.get('X-CSRF-Token') || '';
  const cookie = readCookie(request, 'reussite_csrf');
  if (!header || !cookie || header !== cookie) return false;
  return (await digestText(header)) === session.csrfHash;
}
async function rateLimit(env, request, scope, identity, limit = 8) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = await digestText(scope + ':' + ip + ':' + String(identity || '').toLowerCase());
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT attempts, window_started_at, blocked_until FROM auth_rate_limits WHERE id = ?').bind(key).first();
  if (row?.blocked_until && Number(row.blocked_until) > now) return false;
  if (!row || now - Number(row.window_started_at) >= 900) {
    await env.DB.prepare('INSERT INTO auth_rate_limits (id, attempts, window_started_at, blocked_until) VALUES (?, 1, ?, NULL) ON CONFLICT(id) DO UPDATE SET attempts = 1, window_started_at = excluded.window_started_at, blocked_until = NULL')
      .bind(key, now).run();
    return true;
  }
  const attempts = Number(row.attempts) + 1;
  await env.DB.prepare('UPDATE auth_rate_limits SET attempts = ?, blocked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .bind(attempts, attempts >= limit ? now + 900 : null, key).run();
  return attempts < limit;
}
function teacherRole(user) { return user && (user.role === 'enseignant' || user.role === 'admin'); }
async function currentUser(request, env) {
  const session = await sessionFor(request, env);
  if (!session) return null;
  const user = await env.DB.prepare('SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ?').bind(session.id).first();
  return user ? { ...user, session } : null;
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
  const mutating = ['POST','PUT','PATCH','DELETE'].includes(request.method);
  const origin = request.headers.get('Origin');
  if (mutating && ((origin && origin !== url.origin) || request.headers.get('Sec-Fetch-Site') === 'cross-site' || request.headers.get('X-Requested-With') !== 'XMLHttpRequest')) {
    return json({ error: 'Requête refusée : contrôle CSRF.' }, 403);
  }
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
      if (!await rateLimit(env, request, 'register', email, 5)) return json({ error: 'Trop de tentatives de création de compte. Réessayez dans 15 minutes.' }, 429);
      const hash = await passwordHash(password);
      const result = await env.DB.prepare(
        "INSERT INTO utilisateurs (nom_complet, email, mot_de_passe_hash, filiere, role) VALUES (?, ?, ?, ?, 'eleve') ON CONFLICT(email) DO NOTHING"
      ).bind(name, email, hash, filiere || null).run();
      if (!result.success || result.meta.changes !== 1) return json({ error: 'Un compte utilise déjà cette adresse e-mail.' }, 409);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ?'
      ).bind(email).first();
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 201, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'POST' && path === '/api/auth/login') {
      const body = await readJson(request);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!validEmail(email) || !password || password.length > 128) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      if (!await rateLimit(env, request, 'login', email, 8)) return json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' }, 429);
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, mot_de_passe_hash, filiere, niveau, role, created_at FROM utilisateurs WHERE email = ? LIMIT 1'
      ).bind(email).first();
      if (!user || !await verifyPassword(password, user.mot_de_passe_hash)) return json({ error: 'E-mail ou mot de passe incorrect.' }, 401);
      const created = await createSession(user.id, env);
      return json({ ok: true, user: publicUser(user) }, 200, {
        'Set-Cookie': [setCookie(created.token, secure), csrfCookie(created.csrf, secure)]
      });
    }

    if (request.method === 'GET' && path === '/api/auth/me') {
      const session = await sessionFor(request, env);
      if (!session) return json({ user: null });
      const user = await env.DB.prepare(
        'SELECT id, nom_complet, email, filiere, niveau, role, created_at FROM utilisateurs WHERE id = ? LIMIT 1'
      ).bind(session.id).first();
      return json({ user: user ? publicUser(user) : null });
    }

    if (request.method === 'POST' && path === '/api/auth/logout') {
      const session = await sessionFor(request, env);
      if (session && !await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      if (session) await env.DB.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = ?').bind(session.sid).run();
      return json({ ok: true }, 200, { 'Set-Cookie': [clearCookie(secure), csrfCookie('', secure, true)] });
    }

    if (request.method === 'GET' && path === '/api/matieres') {
      const filiere = url.searchParams.get('filiere');
      const niveau = url.searchParams.get('niveau');
      const rows = await env.DB.prepare(
        `SELECT m.id, m.nom, m.description, m.filiere, m.niveau, m.icone_svg,
          (SELECT COUNT(*) FROM cours c WHERE c.matiere = m.nom AND c.publie = 1) AS cours_count,
          (SELECT COUNT(*) FROM quiz q WHERE q.matiere_id = m.id AND q.publie = 1) AS quiz_count
         FROM matieres m WHERE m.actif = 1
         AND (? IS NULL OR m.filiere = ?) AND (? IS NULL OR m.niveau = ?)
         ORDER BY m.nom LIMIT 200`
      ).bind(filiere, filiere, niveau, niveau).all();
      return json({ matieres: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/quizzes') {
      const subjectId = Number(url.searchParams.get('matiere_id') || 0);
      const rows = await env.DB.prepare(
        'SELECT q.id, q.titre, q.description, q.duree_secondes, q.niveau, m.nom AS matiere, (SELECT COUNT(*) FROM questions x WHERE x.quiz_id=q.id) AS questions_count FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.publie=1 AND (?=0 OR q.matiere_id=?) ORDER BY q.created_at DESC LIMIT 100'
      ).bind(subjectId, subjectId).all();
      return json({ quizzes: rows.results || [] });
    }

    const quizMatch = path.match(/^\/api\/quizzes\/(\d+)$/);
    if (request.method === 'GET' && quizMatch) {
      const quizId = Number(quizMatch[1]);
      const quiz = await env.DB.prepare('SELECT q.id,q.titre,q.description,q.duree_secondes,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id WHERE q.id=? AND q.publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const { results = [] } = await env.DB.prepare('SELECT id,enonce,type,points,ordre FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      const questions = [];
      for (const question of results) {
        const answers = await env.DB.prepare('SELECT id,texte,ordre FROM reponses WHERE question_id=? ORDER BY ordre,id').bind(question.id).all();
        questions.push({ ...question, reponses: answers.results || [] });
      }
      return json({ quiz, questions });
    }

    if (request.method === 'POST' && quizMatch) {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      if (!await csrfValid(request, session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const quizId = Number(quizMatch[1]);
      const body = await readJson(request);
      const attempt = String(body.tentative_uid || '');
      if (!uuidPattern.test(attempt) || !Array.isArray(body.reponses) || body.reponses.length > 100) return json({ error: 'Soumission invalide.' }, 400);
      const quiz = await env.DB.prepare('SELECT id,matiere_id,titre FROM quiz WHERE id=? AND publie=1').bind(quizId).first();
      if (!quiz) return json({ error: 'Quiz introuvable.' }, 404);
      const questions = await env.DB.prepare('SELECT id,enonce,type,points,reponse_attendue,tolerance,explication FROM questions WHERE quiz_id=? ORDER BY ordre,id').bind(quizId).all();
      if (!questions.results?.length) return json({ error: 'Ce quiz ne contient aucune question.' }, 409);
      const submitted = new Map(body.reponses.map(x => [Number(x.question_id), x.valeur]));
      let earned = 0, maximum = 0, correctCount = 0;
      const correction = [];
      for (const question of questions.results) {
        const pts = Math.max(0, Number(question.points) || 1); maximum += pts;
        const value = submitted.get(Number(question.id));
        let correct = false, expected = question.reponse_attendue;
        if (question.type === 'qcm_simple' || question.type === 'vrai_faux') {
          const answer = await env.DB.prepare('SELECT id,texte FROM reponses WHERE question_id=? AND est_correcte=1 LIMIT 1').bind(question.id).first();
          expected = answer?.texte || null; correct = answer && Number(value) === Number(answer.id);
        } else if (question.type === 'qcm_multiple') {
          const answerRows = await env.DB.prepare('SELECT id FROM reponses WHERE question_id=? AND est_correcte=1 ORDER BY id').bind(question.id).all();
          const expectedIds = (answerRows.results || []).map(x => Number(x.id)).sort((a,b)=>a-b);
          const actualIds = Array.isArray(value) ? value.map(Number).sort((a,b)=>a-b) : [];
          correct = expectedIds.length > 0 && JSON.stringify(expectedIds) === JSON.stringify(actualIds);
          expected = expectedIds;
        } else if (question.type === 'numerique') {
          const numeric = Number(value), target = Number(question.reponse_attendue);
          correct = value !== null && value !== '' && Number.isFinite(numeric) && Number.isFinite(target) && Math.abs(numeric-target) <= Math.max(0,Number(question.tolerance)||0);
        } else if (question.type === 'texte_libre') {
          const norm = x => String(x ?? '').trim().toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/\s+/g,' ');
          correct = norm(value) !== '' && norm(value) === norm(question.reponse_attendue);
        }
        if (correct) { earned += pts; correctCount++; }
        correction.push({ question_id: question.id, enonce: question.enonce, correct, valeur: value ?? null, reponse_attendue: expected, explication: question.explication || null, points_obtenus: correct ? pts : 0, points: pts });
      }
      const score = maximum ? Math.round((earned / maximum) * 2000) / 100 : 0;
      const duration = Math.max(0, Math.min(86400, Number(body.duree_secondes) || 0));
      const insert = await env.DB.prepare('INSERT INTO resultats (utilisateur_id,quiz_id,score,date_passage,bonnes_reponses,total_questions,pourcentage,duree_secondes,reponses_json,tentative_uid,created_at) VALUES (?,?,?,CURRENT_TIMESTAMP,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tentative_uid) DO NOTHING')
        .bind(session.id, quizId, score, correctCount, questions.results.length, score*5, duration, JSON.stringify(body.reponses), attempt).run();
      const saved = await env.DB.prepare('SELECT id,score,date_passage,bonnes_reponses,total_questions,duree_secondes FROM resultats WHERE tentative_uid=?').bind(attempt).first();
      if (!insert.meta?.changes && !saved) return json({ error: 'Impossible d’enregistrer ce résultat.' }, 500);
      return json({ ok: true, resultat: saved, correction, reussi: Number(saved.score) >= 12 });
    }

    if (request.method === 'GET' && path === '/api/results') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const rows = await env.DB.prepare('SELECT r.id,r.quiz_id,q.titre AS quiz,m.nom AS matiere,r.score,r.bonnes_reponses,r.total_questions,r.pourcentage,r.duree_secondes,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 500').bind(session.id).all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'GET' && path === '/api/progression') {
      const session = await sessionFor(request, env);
      if (!session) return json({ error: 'Authentification requise.' }, 401);
      const summary = await env.DB.prepare('SELECT COUNT(*) AS quiz_completes, COALESCE(AVG(score),0) AS moyenne, COALESCE(MAX(score),0) AS meilleur_score, SUM(CASE WHEN score>=12 THEN 1 ELSE 0 END) AS reussites FROM resultats WHERE utilisateur_id=?').bind(session.id).first();
      const subjects = await env.DB.prepare('SELECT m.id,m.nom,COUNT(r.id) AS quiz_completes,COALESCE(AVG(r.score),0) AS moyenne,SUM(CASE WHEN r.score>=12 THEN 1 ELSE 0 END) AS reussites FROM matieres m LEFT JOIN quiz q ON q.matiere_id=m.id LEFT JOIN resultats r ON r.quiz_id=q.id AND r.utilisateur_id=? GROUP BY m.id,m.nom ORDER BY m.nom').bind(session.id).all();
      const recent = await env.DB.prepare('SELECT r.id,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id WHERE r.utilisateur_id=? ORDER BY r.date_passage DESC LIMIT 10').bind(session.id).all();
      const user = await env.DB.prepare('SELECT nom_complet,filiere,niveau FROM utilisateurs WHERE id=?').bind(session.id).first();
      return json({ utilisateur:user, resume:summary, matieres:subjects.results || [], activites:recent.results || [] });
    }

    if (request.method === 'GET' && path === '/api/teacher/results') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT r.id,u.nom_complet,u.email,q.titre AS quiz,m.nom AS matiere,r.score,r.date_passage FROM resultats r JOIN utilisateurs u ON u.id=r.utilisateur_id JOIN quiz q ON q.id=r.quiz_id JOIN matieres m ON m.id=q.matiere_id ORDER BY r.date_passage DESC LIMIT 500').all();
      return json({ resultats: rows.results || [] });
    }

    if (request.method === 'POST' && path === '/api/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const body = await readJson(request);
      const titre=String(body.titre||'').trim(), matiere=String(body.matiere||'').trim(), niveau=String(body.niveau||'BT-BTS').trim();
      if (titre.length<3 || titre.length>180 || !matiere || niveau.length>50) return json({ error: 'Informations du cours invalides.' }, 400);
      const result=await env.DB.prepare('INSERT INTO cours (auteur_id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,updated_at) VALUES (?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(user.id,titre,matiere,niveau,String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0).run();
      return json({ ok:true, id:result.meta.last_row_id },201);
    }

    const courseMatch=path.match(/^\/api\/courses\/(\d+)$/);
    if (request.method === 'GET' && courseMatch) {
      const row=await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,created_at,updated_at FROM cours WHERE id=? AND publie=1').bind(Number(courseMatch[1])).first();
      return row?json({ cours:row }):json({ error:'Cours introuvable.' },404);
    }
    if (courseMatch && ['PUT','DELETE'].includes(request.method)) {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const id=Number(courseMatch[1]);
      const existing=await env.DB.prepare('SELECT id,auteur_id FROM cours WHERE id=?').bind(id).first();
      if(!existing)return json({error:'Cours introuvable.'},404);
      if(user.role!=='admin' && existing.auteur_id!==null && Number(existing.auteur_id)!==user.id)return json({error:'Modification non autorisée.'},403);
      if(request.method==='DELETE'){await env.DB.prepare('DELETE FROM cours WHERE id=?').bind(id).run();return json({ok:true});}
      const body=await readJson(request);
      await env.DB.prepare('UPDATE cours SET titre=?,matiere=?,niveau=?,description=?,contenu=?,fichier_url=?,exercices_json=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(String(body.titre||'').trim(),String(body.matiere||'').trim(),String(body.niveau||'BT-BTS'),String(body.description||'').slice(0,2000),String(body.contenu||''),String(body.fichier_url||'').slice(0,1000),JSON.stringify(Array.isArray(body.exercices)?body.exercices:[]),body.publie===true?1:0,id).run();
      return json({ok:true});
    }

    if (request.method === 'GET' && path === '/api/teacher/courses') {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      const rows = await env.DB.prepare('SELECT id,titre,matiere,niveau,description,contenu,fichier_url,exercices_json,publie,created_at,updated_at FROM cours WHERE auteur_id=? OR ?=1 ORDER BY created_at DESC LIMIT 200').bind(user.id,user.role==='admin'?1:0).all();
      return json({ cours: rows.results || [] });
    }

    const teacherQuizMatch = path.match(/^\/api\/teacher\/quizzes\/(\d+)$/);
    if (teacherQuizMatch && ['PUT','DELETE'].includes(request.method)) {
      const user = await currentUser(request, env);
      if (!teacherRole(user)) return json({ error: 'Accès enseignant requis.' }, 403);
      if (!await csrfValid(request, user.session)) return json({ error: 'Jeton CSRF invalide.' }, 403);
      const id = Number(teacherQuizMatch[1]);
      const existing = await env.DB.prepare('SELECT id,auteur_id FROM quiz WHERE id=?').bind(id).first();
      if (!existing) return json({ error: 'Quiz introuvable.' }, 404);
      if (user.role !== 'admin' && existing.auteur_id !== null && Number(existing.auteur_id) !== user.id) return json({ error: 'Modification non autorisée.' }, 403);
      if (request.method === 'DELETE') {
        await env.DB.prepare('DELETE FROM quiz WHERE id=?').bind(id).run();
        return json({ ok: true });
      }
      const body = await readJson(request);
      const title = String(body.titre || '').trim();
      const subjectId = Number(body.matiere_id);
      if (title.length < 3 || title.length > 180 || !Number.isInteger(subjectId)) return json({ error: 'Informations du quiz invalides.' }, 400);
      await env.DB.prepare('UPDATE quiz SET titre=?,description=?,matiere_id=?,duree_secondes=?,niveau=?,publie=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
        .bind(title,String(body.description||'').slice(0,2000),subjectId,Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),String(body.niveau||'BT-BTS'),body.publie===true?1:0,id).run();
      return json({ ok: true });
    }

    if (request.method === 'GET' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      const rows=await env.DB.prepare('SELECT q.id,q.titre,q.description,q.matiere_id,q.duree_secondes,q.publie,m.nom AS matiere FROM quiz q JOIN matieres m ON m.id=q.matiere_id ORDER BY q.created_at DESC LIMIT 200').all();
      return json({quizzes:rows.results||[]});
    }
    if (request.method === 'POST' && path === '/api/teacher/quizzes') {
      const user=await currentUser(request,env);
      if(!teacherRole(user))return json({error:'Accès enseignant requis.'},403);
      if(!await csrfValid(request,user.session))return json({error:'Jeton CSRF invalide.'},403);
      const body=await readJson(request);
      const title=String(body.titre||'').trim(), subjectId=Number(body.matiere_id);
      if(title.length<3||title.length>180||!Number.isInteger(subjectId))return json({error:'Informations du quiz invalides.'},400);
      const created=await env.DB.prepare('INSERT INTO quiz (matiere_id,titre,description,duree_secondes,publie,auteur_id,niveau,updated_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)').bind(subjectId,title,String(body.description||'').slice(0,2000),Math.max(0,Math.min(86400,Number(body.duree_secondes)||0)),body.publie===true?1:0,user.id,String(body.niveau||'BT-BTS')).run();
      const quizId=Number(created.meta.last_row_id);
      for(const [index,item] of (Array.isArray(body.questions)?body.questions:[]).entries()){
        const q=await env.DB.prepare('INSERT INTO questions (quiz_id,enonce,explication,ordre,type,points,reponse_attendue,tolerance) VALUES (?,?,?,?,?,?,?,?)').bind(quizId,String(item.enonce||'').slice(0,2000),String(item.explication||'').slice(0,2000),index,String(item.type||'qcm_simple'),Math.max(0.1,Number(item.points)||1),item.reponse_attendue==null?null:String(item.reponse_attendue),Math.max(0,Number(item.tolerance)||0)).run();
        const questionId=Number(q.meta.last_row_id);
        for(const [order,answer] of (Array.isArray(item.reponses)?item.reponses:[]).entries()) await env.DB.prepare('INSERT INTO reponses (question_id,texte,est_correcte,ordre) VALUES (?,?,?,?)').bind(questionId,String(answer.texte||'').slice(0,1000),answer.est_correcte===true?1:0,order).run();
      }
      return json({ok:true,id:quizId},201);
    }

    return json({ error: 'Route introuvable.' }, 404);
  } catch (error) {
    console.error('Réussite BT-BTS D1 API:', error);
    return json({ error: 'Le service est momentanément indisponible. Vérifiez la configuration D1 et réessayez.' }, 500);
  }
}
