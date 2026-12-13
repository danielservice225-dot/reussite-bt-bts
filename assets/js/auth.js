(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const loginForm = $('loginForm');
  const registerForm = $('registerForm');
  const message = $('authMessage');

  function showMessage(text, type) {
    message.textContent = text;
    message.className = 'mb-5 rounded-xl px-4 py-3 text-sm font-semibold ' +
      (type === 'error' ? 'bg-red-50 text-red-700 border border-red-100' : 'bg-emerald-50 text-emerald-700 border border-emerald-100');
    message.hidden = false;
  }
  async function api(path, body) {
    const response = await fetch('/api/auth/' + path, {
      method: body ? 'POST' : 'GET',
      credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' } : {},
      body: body ? JSON.stringify(body) : undefined
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'Une erreur est survenue.');
    return data;
  }
  function setMode(mode) {
    const register = mode === 'register';
    loginForm.hidden = register;
    registerForm.hidden = !register;
    $('loginTab').classList.toggle('active-tab', !register);
    $('registerTab').classList.toggle('active-tab', register);
    $('authTitle').textContent = register ? 'Créez votre compte' : 'Heureux de vous revoir';
    $('authSubtitle').textContent = register ? 'Rejoignez Réussite BT-BTS et retrouvez vos progrès.' : 'Connectez-vous pour retrouver votre espace de révision.';
    message.hidden = true;
    history.replaceState(null, '', register ? '#inscription' : '#connexion');
  }
  $('loginTab').addEventListener('click', () => setMode('login'));
  $('registerTab').addEventListener('click', () => setMode('register'));
  document.querySelectorAll('[data-toggle-password]').forEach(button => {
    button.addEventListener('click', () => {
      const input = $(button.dataset.togglePassword);
      input.type = input.type === 'password' ? 'text' : 'password';
      button.textContent = input.type === 'password' ? 'Afficher' : 'Masquer';
    });
  });
  loginForm.addEventListener('submit', async event => {
    event.preventDefault();
    const button = loginForm.querySelector('button[type=submit]');
    button.disabled = true; button.textContent = 'Connexion…';
    try {
      await api('login', { email: $('loginEmail').value, password: $('loginPassword').value });
      location.href = 'progression.html';
    } catch (error) { showMessage(error.message, 'error'); }
    finally { button.disabled = false; button.textContent = 'Se connecter'; }
  });
  registerForm.addEventListener('submit', async event => {
    event.preventDefault();
    if ($('registerPassword').value !== $('confirmPassword').value) {
      showMessage('Les deux mots de passe ne correspondent pas.', 'error'); return;
    }
    const button = registerForm.querySelector('button[type=submit]');
    button.disabled = true; button.textContent = 'Création du compte…';
    try {
      await api('register', {
        nom_complet: $('fullName').value,
        email: $('registerEmail').value,
        filiere: $('filiere').value,
        niveau: $('niveau').value,
        password: $('registerPassword').value
      });
      location.href = 'progression.html';
    } catch (error) { showMessage(error.message, 'error'); }
    finally { button.disabled = false; button.textContent = 'Créer mon compte'; }
  });

  api('me').then(data => {
    if (data.user) location.replace('progression.html');
  }).catch(() => {});
  if (location.hash === '#inscription') setMode('register');
})();
