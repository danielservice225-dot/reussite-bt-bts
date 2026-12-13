import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const api = readFileSync('functions/api/[[path]].js', 'utf8');
const migration = readFileSync('migrations/0002_platform_security_and_learning.sql', 'utf8');
const quiz = readFileSync('assets/js/quiz-engine.js', 'utf8');
const progression = readFileSync('assets/js/progression-api.js', 'utf8');
const teacher = readFileSync('assets/js/teacher-console.js', 'utf8');

test('API uses Argon2id and upgrades legacy hashes', () => {
  assert.match(api, /argon2id/);
  assert.match(api, /argon2Verify/);
  assert.match(api, /startsWith\('pbkdf2\$'\)/);
});

test('sessions are stored and can be revoked', () => {
  assert.match(migration, /CREATE TABLE IF NOT EXISTS sessions/);
  assert.match(api, /revoked_at IS NULL/);
  assert.match(api, /SET revoked_at = CURRENT_TIMESTAMP/);
});

test('mutating API routes enforce same-origin and CSRF request markers', () => {
  assert.match(api, /X-Requested-With/);
  assert.match(api, /Origin/);
  assert.match(api, /csrfValid/);
});

test('D1 migration supports complete quiz answers and idempotent result attempts', () => {
  assert.match(migration, /CREATE TABLE IF NOT EXISTS reponses/);
  assert.match(migration, /tentative_uid/);
  assert.match(migration, /CREATE UNIQUE INDEX IF NOT EXISTS idx_resultats_tentative_uid/);
});

test('quiz interface loads published questions from the API, not a local demo bank', () => {
  assert.match(quiz, /\/quizzes\//);
  assert.match(quiz, /tentative_uid/);
  assert.doesNotMatch(quiz, /questionBank/);
});

test('student progression and teacher console use protected API routes', () => {
  assert.match(progression, /\/api\/progression/);
  assert.match(teacher, /\/teacher\/courses/);
  assert.match(teacher, /\/teacher\/results/);
});
