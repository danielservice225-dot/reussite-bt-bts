-- Réussite BT-BTS — Cloudflare D1 initial schema
-- Apply with: npx wrangler d1 migrations apply reussite-bt-bts-db --remote

CREATE TABLE IF NOT EXISTS utilisateurs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nom_complet TEXT NOT NULL,
  email TEXT NOT NULL COLLATE NOCASE UNIQUE,
  mot_de_passe_hash TEXT NOT NULL,
  filiere TEXT,
  niveau TEXT,
  role TEXT NOT NULL DEFAULT 'eleve' CHECK (role IN ('eleve','enseignant','admin')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS matieres (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nom TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS quiz (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  matiere_id INTEGER NOT NULL,
  titre TEXT NOT NULL,
  description TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (matiere_id) REFERENCES matieres(id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  quiz_id INTEGER NOT NULL,
  enonce TEXT NOT NULL,
  explication TEXT,
  ordre INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (quiz_id) REFERENCES quiz(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reponses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  question_id INTEGER NOT NULL,
  texte TEXT NOT NULL,
  est_correcte INTEGER NOT NULL DEFAULT 0 CHECK (est_correcte IN (0,1)),
  ordre INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (question_id) REFERENCES questions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scores_quiz (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  eleve_id INTEGER,
  matiere TEXT NOT NULL,
  score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 20),
  total INTEGER NOT NULL DEFAULT 20 CHECK (total > 0),
  result_uid TEXT NOT NULL UNIQUE,
  device_key_hash TEXT NOT NULL,
  quiz_date TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (eleve_id) REFERENCES utilisateurs(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS resultats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  utilisateur_id INTEGER NOT NULL,
  quiz_id INTEGER NOT NULL,
  score REAL NOT NULL CHECK (score BETWEEN 0 AND 20),
  date_passage TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (utilisateur_id) REFERENCES utilisateurs(id) ON DELETE CASCADE,
  FOREIGN KEY (quiz_id) REFERENCES quiz(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS progression (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  utilisateur_id INTEGER NOT NULL,
  matiere_id INTEGER NOT NULL,
  moyenne REAL NOT NULL DEFAULT 0 CHECK (moyenne BETWEEN 0 AND 20),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (utilisateur_id, matiere_id),
  FOREIGN KEY (utilisateur_id) REFERENCES utilisateurs(id) ON DELETE CASCADE,
  FOREIGN KEY (matiere_id) REFERENCES matieres(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cours (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  auteur_id INTEGER,
  titre TEXT NOT NULL,
  matiere TEXT NOT NULL,
  niveau TEXT NOT NULL DEFAULT 'BT-BTS',
  description TEXT,
  fichier_url TEXT,
  publie INTEGER NOT NULL DEFAULT 0 CHECK (publie IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (auteur_id) REFERENCES utilisateurs(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_scores_device_date ON scores_quiz(device_key_hash, quiz_date DESC);
CREATE INDEX IF NOT EXISTS idx_scores_student_date ON scores_quiz(eleve_id, quiz_date DESC);
CREATE INDEX IF NOT EXISTS idx_courses_published ON cours(publie, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_questions_quiz ON questions(quiz_id, ordre);
CREATE INDEX IF NOT EXISTS idx_answers_question ON reponses(question_id, ordre);
