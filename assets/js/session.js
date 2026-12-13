(function () {
  'use strict';
  const links = [...document.querySelectorAll('a[href="auth.html"], a[href="/auth.html"]')];
  if (!links.length) {
    const nav = document.querySelector('header nav');
    if (nav) {
      const link = document.createElement('a');
      link.href = 'auth.html';
      link.textContent = 'Connexion / Inscription';
      link.className = 'text-sm font-extrabold text-brand';
      nav.appendChild(link);
      links.push(link);
    }
  }

  function csrfToken() {
    const item = document.cookie.split(';').map(x => x.trim()).find(x => x.startsWith('reussite_csrf='));
    return item ? decodeURIComponent(item.slice('reussite_csrf='.length)) : '';
  }

  fetch('/api/auth/me', { credentials: 'same-origin', cache: 'no-store' })
    .then(response => response.ok ? response.json() : null)
    .then(data => {
      if (!data || !data.user) return;
      links.forEach(link => {
        link.href = '#deconnexion';
        link.textContent = 'Déconnexion';
        link.setAttribute('aria-label', 'Déconnexion du compte');
        link.addEventListener('click', async event => {
          event.preventDefault();
          if (link.dataset.busy === '1') return;
          link.dataset.busy = '1';
          link.textContent = 'Déconnexion…';
          try {
            const response = await fetch('/api/auth/logout', {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'X-CSRF-Token': csrfToken() },
              body: '{}'
            });
            if (!response.ok) throw new Error('La déconnexion a échoué.');
            window.location.assign('auth.html#connexion');
          } catch (error) {
            link.dataset.busy = '0';
            link.textContent = 'Déconnexion';
            window.alert(error.message || 'Impossible de se déconnecter. Réessayez.');
          }
        });
      });
    })
    .catch(() => {});
})();
