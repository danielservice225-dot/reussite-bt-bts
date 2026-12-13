-- Additive migration for device-scoped, idempotent quiz-result synchronization.
-- Existing localStorage results are not deleted or rewritten by this migration.
ALTER TABLE public.scores_quiz
  ADD COLUMN IF NOT EXISTS result_uid UUID;

ALTER TABLE public.scores_quiz
  ADD COLUMN IF NOT EXISTS device_key_hash TEXT;

ALTER TABLE public.scores_quiz
  ADD COLUMN IF NOT EXISTS quiz_date TIMESTAMP;

ALTER TABLE public.scores_quiz
  ALTER COLUMN device_key_hash TYPE TEXT
  USING rtrim(device_key_hash::text);

CREATE UNIQUE INDEX IF NOT EXISTS scores_quiz_result_uid_key
  ON public.scores_quiz(result_uid);

CREATE INDEX IF NOT EXISTS scores_quiz_device_key_hash_idx
  ON public.scores_quiz(device_key_hash, quiz_date DESC);
