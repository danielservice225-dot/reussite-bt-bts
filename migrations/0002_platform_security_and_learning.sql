-- RÉUSSITE BT-BTS — extension fonctionnelle non destructive
-- Les tables et données historiques sont conservées. À appliquer une seule fois via Wrangler.

ALTER TABLE utilisateurs ADD COLUMN niveau TEXT;

ALTER TABLE matieres ADD COLUMN filiere TEXT;
ALTER TABLE matieres ADD COLUMN niveau TEXT;
ALTER TABLE matieres ADD COLUMN icone_svg TEXT;
ALTER TABLE matieres ADD COLUMN actif INTEGER NOT NULL DEFAULT 1;

ALTER TABLE cours ADD COLUMN contenu TEXT;
ALTER TABLE cours ADD COLUMN exercices_json TEXT;
ALTER TABLE cours ADD COLUMN updated_at TEXT;

ALTER TABLE quiz ADD COLUMN duree_secondes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE quiz ADD COLUMN publie INTEGER NOT NULL DEFAULT 0;
ALTER TABLE quiz ADD COLUMN auteur_id INTEGER;
ALTER TABLE quiz ADD COLUMN niveau TEXT;
ALTER TABLE quiz ADD COLUMN updated_at TEXT;

ALTER TABLE questions ADD COLUMN type TEXT NOT NULL DEFAULT 'qcm_simple';
ALTER TABLE questions ADD COLUMN points REAL NOT NULL DEFAULT 1;
ALTER TABLE questions ADD COLUMN reponse_attendue TEXT;
ALTER TABLE questions ADD COLUMN tolerance REAL NOT NULL DEFAULT 0;

ALTER TABLE resultats ADD COLUMN bonnes_reponses INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resultats ADD COLUMN total_questions INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resultats ADD COLUMN pourcentage REAL NOT NULL DEFAULT 0;
ALTER TABLE resultats ADD COLUMN duree_secondes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE resultats ADD COLUMN reponses_json TEXT;
ALTER TABLE resultats ADD COLUMN tentative_uid TEXT;
ALTER TABLE resultats ADD COLUMN created_at TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_resultats_tentative_uid
  ON resultats(tentative_uid);
CREATE TABLE IF NOT EXISTS reponses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  question_id INTEGER NOT NULL,
  texte TEXT NOT NULL,
  est_correcte INTEGER NOT NULL DEFAULT 0 CHECK (est_correcte IN (0,1)),
  ordre INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (question_id) REFERENCES questions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_answers_question ON reponses(question_id, ordre);

CREATE INDEX IF NOT EXISTS idx_resultats_user_date
  ON resultats(utilisateur_id, date_passage DESC);
CREATE INDEX IF NOT EXISTS idx_quiz_subject_published
  ON quiz(matiere_id, publie, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_courses_subject_level
  ON cours(matiere, niveau, publie, created_at DESC);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  utilisateur_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (utilisateur_id) REFERENCES utilisateurs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_expiry
  ON sessions(utilisateur_id, expires_at, revoked_at);

CREATE TABLE IF NOT EXISTS auth_rate_limits (
  id TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_started_at INTEGER NOT NULL,
  blocked_until INTEGER,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
