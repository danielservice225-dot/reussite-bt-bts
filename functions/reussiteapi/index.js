import { Pool } from 'pg';
import { attachDatabasePool } from '@neon/functions';
import { createHash } from 'node:crypto';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
attachDatabasePool(pool);

const allowedOrigins = new Set([
  'https://danielservice225-dot.github.io',
  'http://localhost:5500',
  'http://127.0.0.1:5500'
]);
const subjects = new Set(['Mathématiques', 'Économie-Droit', 'Culture générale', 'Informatique', 'Gestion']);
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function json(data, status = 200, origin = '') {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Vary': 'Origin'
  };
  if (origin && (allowedOrigins.has(origin) || origin.endsWith('.github.io'))) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Device-Key';
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function getDeviceHash(request) {
  const key = request.headers.get('x-device-key') || '';
  if (!uuidPattern.test(key)) return null;
  return createHash('sha256').update(key).digest('hex');
}

function parseDate(value) {
  const date = value ? new Date(value) : new Date();
  return Number.isNaN(date.getTime()) ? new Date() : date;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const origin = request.headers.get('origin') || '';

    if (request.method === 'OPTIONS') {
      return json({}, 204, origin);
    }

    try {
      if (request.method === 'GET' && url.pathname.endsWith('/health')) {
        const result = await pool.query('SELECT current_database() AS database, NOW() AS server_time');
        return json({ ok: true, database: result.rows[0].database, serverTime: result.rows[0].server_time }, 200, origin);
      }

      if (request.method === 'GET' && url.pathname.endsWith('/courses')) {
        const result = await pool.query(
          'SELECT id, titre, matiere, niveau, description, fichier_url, created_at FROM public.cours ORDER BY created_at DESC LIMIT 100'
        );
        return json({ courses: result.rows }, 200, origin);
      }

      if (request.method === 'POST' && url.pathname.endsWith('/quiz-results/sync')) {
        const deviceHash = getDeviceHash(request);
        if (!deviceHash) return json({ error: 'Identifiant de synchronisation invalide.' }, 400, origin);

        const body = await request.json().catch(() => null);
        if (!body || !Array.isArray(body.results) || body.results.length > 200) {
          return json({ error: 'Format de résultats invalide.' }, 400, origin);
        }

        let saved = 0;
        for (const item of body.results) {
          if (!item || !uuidPattern.test(String(item.id || '')) ||
              !subjects.has(item.subject) ||
              !Number.isInteger(Number(item.score)) ||
              Number(item.score) < 0 || Number(item.score) > 20) {
            continue;
          }

          const date = parseDate(item.date);
          const result = await pool.query(
            `INSERT INTO public.scores_quiz
              (eleve_id, matiere, score, total, result_uid, device_key_hash, quiz_date, created_at)
             VALUES (NULL, $1, $2, 20, $3::uuid, $4, $5::timestamp, $5::timestamp)
             ON CONFLICT (result_uid) DO NOTHING
             RETURNING result_uid`,
            [item.subject, Number(item.score), item.id, deviceHash, date]
          );
          saved += result.rowCount || 0;
        }

        return json({ ok: true, saved, received: body.results.length }, 200, origin);
      }

      if (request.method === 'GET' && url.pathname.endsWith('/quiz-results')) {
        const deviceHash = getDeviceHash(request);
        if (!deviceHash) return json({ error: 'Identifiant de synchronisation invalide.' }, 400, origin);

        const result = await pool.query(
          `SELECT result_uid::text AS id, matiere AS subject, score, total,
                  COALESCE(quiz_date, created_at) AS date
             FROM public.scores_quiz
            WHERE device_key_hash = $1
            ORDER BY COALESCE(quiz_date, created_at) DESC
            LIMIT 500`,
          [deviceHash]
        );
        return json({ results: result.rows }, 200, origin);
      }

      return json({ error: 'Route introuvable.' }, 404, origin);
    } catch (error) {
      console.error('Réussite API error:', error);
      return json({ error: 'Le service de données est momentanément indisponible.' }, 500, origin);
    }
  }
};

process.once('SIGINT', () => {
  pool.end().catch(error => console.error('Pool shutdown error:', error));
});
