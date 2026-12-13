(() => {
  const nav = document.querySelector('header nav, .site-header nav, nav[aria-label="Navigation principale"]');
  if (!nav || nav.dataset.modernMenuReady === 'true') return;
  nav.dataset.modernMenuReady = 'true';
  nav.classList.add('site-nav-modern');
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'mobile-menu-toggle';
  button.setAttribute('aria-label', 'Ouvrir le menu');
  button.setAttribute('aria-expanded', 'false');
  button.setAttribute('aria-controls', 'site-primary-navigation');
  button.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg><span>Menu</span>';
  nav.id = nav.id || 'site-primary-navigation';
  nav.parentElement.insertBefore(button, nav);
  const close = () => {
    nav.classList.remove('is-open');
    button.setAttribute('aria-expanded', 'false');
    button.setAttribute('aria-label', 'Ouvrir le menu');
  };
  button.addEventListener('click', () => {
    const open = !nav.classList.contains('is-open');
    nav.classList.toggle('is-open', open);
    button.setAttribute('aria-expanded', String(open));
    button.setAttribute('aria-label', open ? 'Fermer le menu' : 'Ouvrir le menu');
  });
  nav.addEventListener('click', event => { if (event.target.closest('a')) close(); });
  document.addEventListener('keydown', event => { if (event.key === 'Escape') close(); });
  window.addEventListener('resize', () => { if (window.innerWidth > 900) close(); });
})();