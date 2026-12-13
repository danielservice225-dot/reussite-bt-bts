(function () {
  'use strict';

  const RESULTS_KEY = 'reussite-bt-bts:quiz-results:v1';
  const DEVICE_KEY = 'reussite-bt-bts:device-key:v1';
  const API_BASE = String(window.REUSSITE_API_BASE || '/api').replace(/\/+$/, '');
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

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, character => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[character]);
  }

  function safeFileUrl(value) {
    try {
      const url = new URL(value, window.location.href);
      return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '';
    } catch (_) {
      return '';
    }
  }

  function renderDatabaseCourses(courses) {
    if (!courses.length || !/matieres\.html$|enseignant\.html$/.test(window.location.pathname)) return;
    const main = document.querySelector('main');
    if (!main || document.getElementById('d1-courses-section')) return;
    const section = document.createElement('section');
    section.id = 'd1-courses-section';
    section.className = 'pad bg-white';
    const cards = courses.map(course => {
      const title = escapeHtml(course.titre);
      const subject = escapeHtml(course.matiere);
      const level = escapeHtml(course.niveau);
      const description = escapeHtml(course.description || 'Ressource pédagogique publiée par un enseignant.');
      const content = escapeHtml(course.contenu || '');
      const fileUrl = safeFileUrl(course.fichier_url);
      let exerciseCount = 0;
      try { exerciseCount = Array.isArray(JSON.parse(course.exercices_json || '[]')) ? JSON.parse(course.exercices_json || '[]').length : 0; } catch (_) {}
      return '<article style="border:1px solid rgba(255,255,255,.78);border-radius:20px;padding:22px;background:rgba(255,255,255,.78);box-shadow:0 12px 30px rgba(9,30,66,.07);backdrop-filter:blur(14px)">' +
        '<p style="font-size:11px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;color:#1d5bff">' + subject + ' · ' + level + '</p>' +
        '<h3 style="margin-top:10px;font-size:18px;font-weight:800;color:#091e42">' + title + '</h3>' +
        '<p style="margin-top:8px;font-size:13px;line-height:1.7;color:#64748b">' + description + '</p>' +
        (content ? '<details style="margin-top:14px"><summary style="cursor:pointer;font-size:13px;font-weight:800;color:#1d5bff">Consulter le contenu du cours</summary><div style="margin-top:10px;white-space:pre-wrap;font-size:13px;line-height:1.8;color:#334155">' + content + '</div></details>' : '') +
        '<p style="margin-top:12px;font-size:11px;color:#64748b">' + exerciseCount + ' exercice(s) associé(s)</p>' +
        (fileUrl ? '<a href="' + escapeHtml(fileUrl) + '" target="_blank" rel="noopener noreferrer" style="display:inline-flex;margin-top:14px;color:#1d5bff;font-weight:800;font-size:13px">Ouvrir le support pédagogique ↗</a>' : '') +
        '</article>';
    }).join('');
    section.innerHTML = '<div class="wrap" style="width:min(1160px,calc(100% - 32px));margin-inline:auto">' +
      '<p style="font-size:11px;font-weight:800;letter-spacing:.12em;text-transform:uppercase;color:#1d5bff">Ressources connectées à Cloudflare D1</p>' +
      '<h2 style="margin-top:10px;font-size:clamp(24px,3vw,34px);font-weight:800;color:#091e42">Cours publiés par les enseignants</h2>' +
      '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:16px;margin-top:24px">' + cards + '</div></div>';
    main.appendChild(section);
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

  function csrfToken() {
    const item = document.cookie.split(';').map(x => x.trim()).find(x => x.startsWith('reussite_csrf='));
    return item ? decodeURIComponent(item.slice('reussite_csrf='.length)) : '';
  }

  async function request(path, options = {}) {
    if (!API_BASE) throw new Error('API_NOT_CONFIGURED');
    const response = await fetch(API_BASE + path, {
      credentials: 'same-origin',
      ...options,
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        ...(options.method && options.method !== 'GET' ? { 'X-CSRF-Token': csrfToken() } : {}),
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
      setStatus('Cloudflare D1 connecté. Vos prochains résultats seront synchronisés.', 'ok');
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
      setStatus('Cloudflare D1 connecté · ' + (remote.results || []).length + ' résultat(s) synchronisé(s).', 'ok');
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
      renderDatabaseCourses(courses);
      return courses;
    } catch (error) {
      console.warn('Chargement des cours depuis Cloudflare D1 impossible :', error);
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
    // Quiz results are now submitted directly to the authenticated D1 API.
    // Do not promote legacy browser-only scores into the authoritative student history.
    loadCourses();
  });
})();
