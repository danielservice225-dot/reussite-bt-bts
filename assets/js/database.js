(function () {
  'use strict';

  const RESULTS_KEY = 'reussite-bt-bts:quiz-results:v1';
  const DEVICE_KEY = 'reussite-bt-bts:device-key:v1';
  const API_BASE = String(window.REUSSITE_API_BASE || '').replace(/\/+$/, '');
  const SUBJECTS = ['Mathématiques', 'Économie-Droit', 'Culture générale', 'Informatique', 'Gestion'];

  function readLocalResults() {
    try {
      const value = JSON.parse(localStorage.getItem(RESULTS_KEY) || '[]');
      return Array.isArray(value) ? value.filter(Boolean) : [];
    } catch (_) {
      return [];
    }
  }

  function writeLocalResults(results) {
    // Keep the existing storage key and all legacy fields intact.
    localStorage.setItem(RESULTS_KEY, JSON.stringify(results));
    window.dispatchEvent(new CustomEvent('reussite:results-updated', { detail: { count: results.length } }));
  }

  function deviceKey() {
    let key = localStorage.getItem(DEVICE_KEY);
    if (!key) {
      key = window.crypto && crypto.randomUUID
        ? crypto.randomUUID()
        : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
            const r = Math.random() * 16 | 0;
            return (c === 'x' ? r : (r & 3 | 8)).toString(16);
          });
      localStorage.setItem(DEVICE_KEY, key);
    }
    return key;
  }

  function ensureServerIds(results) {
    let changed = false;
    const normalized = results.map(result => {
      if (result.serverId) return result;
      changed = true;
      return { ...result, serverId: window.crypto && crypto.randomUUID
        ? crypto.randomUUID()
        : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
            const r = Math.random() * 16 | 0;
            return (c === 'x' ? r : (r & 3 | 8)).toString(16);
          }) };
    });
    if (changed) writeLocalResults(normalized);
    return normalized;
  }

  function setStatus(message, state) {
    let node = document.getElementById('reussite-db-status');
    if (!node) {
      node = document.createElement('div');
      node.id = 'reussite-db-status';
      node.setAttribute('role', 'status');
      node.style.cssText = 'position:fixed;right:14px;bottom:14px;z-index:9999;max-width:min(340px,calc(100vw - 28px));padding:9px 13px;border:1px solid #dbe5f4;border-radius:12px;background:#fff;color:#334155;box-shadow:0 8px 28px rgba(9,30,66,.12);font:600 12px/1.45 system-ui,sans-serif;transition:opacity .2s';
      document.body.appendChild(node);
    }
    node.textContent = message;
    node.style.borderColor = state === 'ok' ? '#86efac' : state === 'error' ? '#fca5a5' : '#dbe5f4';
    node.style.color = state === 'ok' ? '#166534' : state === 'error' ? '#991b1b' : '#334155';
  }

  async function request(path, options = {}) {
    if (!API_BASE) throw new Error('API_NOT_CONFIGURED');
    const response = await fetch(API_BASE + path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {})
      }
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || 'Erreur API (' + response.status + ')');
    return payload;
  }

  async function syncResults() {
    if (!API_BASE) {
      setStatus('Résultats conservés sur cet appareil — synchronisation serveur en attente.', 'pending');
      return { synced: false, reason: 'not-configured' };
    }

    const results = ensureServerIds(readLocalResults());
    if (!results.length) {
      setStatus('Base de données connectée. Vos prochains résultats seront synchronisés.', 'ok');
    } else {
      setStatus('Synchronisation de vos résultats en cours…', 'pending');
    }

    try {
      await request('/quiz-results/sync', {
        method: 'POST',
        headers: { 'X-Device-Key': deviceKey() },
        body: JSON.stringify({
          results: results.map(item => ({
            id: item.serverId,
            subject: item.subject,
            score: Number(item.score),
            total: 20,
            date: item.date
          }))
        })
      });

      const remote = await request('/quiz-results', {
        headers: { 'X-Device-Key': deviceKey() }
      });

      const merged = readLocalResults();
      const known = new Set(merged.map(item => item.serverId || item.id));
      for (const item of (remote.results || [])) {
        if (!known.has(item.id)) {
          merged.push({
            id: item.id,
            serverId: item.id,
            subject: item.subject,
            score: Number(item.score),
            total: Number(item.total) || 20,
            passed: Number(item.score) >= 12,
            date: item.date
          });
        }
      }
      writeLocalResults(merged);
      setStatus('Base connectée · ' + (remote.results || []).length + ' résultat(s) synchronisé(s).', 'ok');
      return { synced: true, count: (remote.results || []).length };
    } catch (error) {
      console.error('Synchronisation Réussite BT-BTS :', error);
      setStatus('Résultats conservés sur cet appareil. Synchronisation indisponible.', 'error');
      return { synced: false, reason: error.message };
    }
  }

  async function loadCourses() {
    if (!API_BASE) return [];
    try {
      const data = await request('/courses');
      const courses = Array.isArray(data.courses) ? data.courses : [];
      window.dispatchEvent(new CustomEvent('reussite:courses-loaded', { detail: { courses } }));
      return courses;
    } catch (error) {
      console.warn('Chargement des cours depuis Neon impossible :', error);
      return [];
    }
  }

  window.ReussiteDatabase = {
    isConfigured: Boolean(API_BASE),
    sync: syncResults,
    loadCourses,
    getLocalResults: readLocalResults,
    deviceKey
  };

  document.addEventListener('DOMContentLoaded', () => {
    if (!API_BASE) {
      setStatus('Mode local actif · vos résultats restent sauvegardés sur cet appareil.', 'pending');
      return;
    }
    syncResults();
    loadCourses();
  });
})();
