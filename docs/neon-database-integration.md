# Réussite BT-BTS — Neon integration

## Architecture

- Static HTML pages remain compatible with GitHub Pages.
- `functions/reussiteapi/index.js` is the Node.js 24 Neon Function.
- Neon injects `DATABASE_URL`; it is never stored in browser code or committed to Git.
- `assets/js/database.js` keeps the existing localStorage key `reussite-bt-bts:quiz-results:v1`, assigns stable server IDs, synchronizes results, and merges server results back without deleting local records.
- `api-config.js` is generated after the Neon Function is deployed.

## API

- `GET /health` — database health check.
- `GET /courses` — public course list.
- `POST /quiz-results/sync` — idempotent device-scoped result synchronization.
- `GET /quiz-results` — results belonging to the calling device key.

The device key is stored locally under `reussite-bt-bts:device-key:v1`; only its SHA-256 hash is stored in Neon. This is anonymous per-device synchronization, not a cross-device student account. Existing results remain in localStorage and are merged with server results.

## Deployment

1. Add a GitHub Actions repository secret named `NEON_API_KEY`.
2. Merge this integration branch into `main`.
3. The workflow installs dependencies, deploys the `reussiteapi` Neon Function to project `wandering-feather-69279748` / branch `production`, reads its invocation URL, and updates `api-config.js`.
4. GitHub Pages then serves the five pages with the generated API endpoint.

Never put a Neon connection string, API key, or password in HTML, JavaScript, or a public repository.

## Scope

Quiz results and course reading are connected. Teacher account registration/login, teacher-only course creation, and linking anonymous device results to a named student account are separate features and must be implemented before exposing student records across devices.
