# Authentification Cloudflare D1 — Réussite BT-BTS

## Architecture
Le site et son API sont déployés par le Worker `reussite-bt-bts`. Les fichiers statiques sont servis par le binding `ASSETS`, les routes `/api/*` sont traitées par `src/index.js` et `functions/api/[[path]].js`, et les données sont stockées dans la base D1 `reussite-bt-bts-db` via le binding `DB`.

## Secret requis
Le Worker doit posséder un secret Cloudflare nommé `AUTH_SECRET` (au moins 32 caractères aléatoires). Il est configuré comme secret du Worker et ne doit jamais être commité dans GitHub, placé dans un fichier du dépôt ou exposé au navigateur.

## Déploiement
Le dépôt est construit depuis la branche `main` avec `npx wrangler deploy`. Le fichier `wrangler.toml` déclare le Worker, les fichiers statiques et la liaison D1. Après chaque déploiement, vérifier :
- `GET /api/health` : indique que l'API et D1 répondent.
- `GET /api/auth/me` sans session : renvoie `{"user":null}`.
- Inscription, connexion et déconnexion depuis `auth.html`.
- Synchronisation des quiz depuis `quiz.html` et affichage depuis `progression.html`.

## Sécurité
- Les mots de passe sont hachés côté serveur avec PBKDF2-SHA-256 et un sel aléatoire.
- La session est un jeton HMAC signé dans un cookie HttpOnly, SameSite=Lax et Secure en HTTPS.
- L'inscription publique crée uniquement un compte `eleve`.
- Les résultats des quiz sont synchronisés de façon idempotente par identifiant de résultat.
- Ne jamais enregistrer de mot de passe ni de secret dans localStorage.
