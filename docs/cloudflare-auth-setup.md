# Authentification Cloudflare — Réussite BT-BTS

## Variables Cloudflare obligatoires
Dans Cloudflare Dashboard → Workers & Pages → projet Pages → Settings → Variables and Secrets, créer deux **Secrets** (pas des variables publiques) :

- `DATABASE_URL` : chaîne de connexion PostgreSQL Neon avec SSL.
- `AUTH_SECRET` : secret aléatoire d'au moins 32 caractères (idéalement 64 octets aléatoires encodés en hexadécimal).

Ne jamais placer ces valeurs dans GitHub, dans un fichier du dépôt ou dans le code JavaScript du navigateur.

## Déploiement
1. Configurer le dépôt GitHub comme source du projet Cloudflare Pages.
2. Définir le répertoire de sortie sur la racine du dépôt (`.`) et laisser la commande de build vide pour le site statique.
3. Ajouter les deux secrets ci-dessus dans Cloudflare.
4. Déployer la branche contenant ces changements.
5. Vérifier `/api/auth/me` : la réponse attendue sans session est `{"user":null}`.

La fonction Pages `functions/api/[[path]].js` expose les routes :
- `GET /api/health`\n- `GET /api/courses`\n- `POST /api/quiz-results/sync`\n- `GET /api/quiz-results`\n- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/auth/me`
- `POST /api/auth/logout`

## Sécurité et rôles
- Les mots de passe sont hachés côté serveur avec PBKDF2-SHA-256 (210 000 itérations) et un sel aléatoire.
- La session est un jeton HMAC signé dans un cookie HttpOnly, Secure en HTTPS et SameSite=Lax.
- L'inscription publique crée uniquement un compte `eleve`. Le rôle `enseignant` ne peut pas être choisi depuis le formulaire.
- Aucun mot de passe ni secret n'est transmis au stockage local du navigateur.
