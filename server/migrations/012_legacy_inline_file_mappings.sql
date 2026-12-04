-- Inline legacy attachments were stored as base64 ciphertext inside encrypted messages.
-- Allow resolving both URL-backed and inline ciphertext without rewriting immutable envelopes.
ALTER TABLE conversation_legacy_files
  DROP CONSTRAINT conversation_legacy_files_pkey;

ALTER TABLE conversation_legacy_files
  ALTER COLUMN legacy_url_hash DROP NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS conversation_legacy_files_url_unique
  ON conversation_legacy_files(conversation_id, legacy_url_hash);

ALTER TABLE conversation_legacy_files
  ADD COLUMN IF NOT EXISTS legacy_ciphertext_hash CHAR(64);

ALTER TABLE conversation_legacy_files
  ADD CONSTRAINT conversation_legacy_files_one_key_check
  CHECK ((legacy_url_hash IS NOT NULL) <> (legacy_ciphertext_hash IS NOT NULL));

ALTER TABLE conversation_legacy_files
  ADD CONSTRAINT conversation_legacy_files_ciphertext_hash_check
  CHECK (legacy_ciphertext_hash IS NULL OR legacy_ciphertext_hash ~ '^[0-9a-f]{64}$');

CREATE UNIQUE INDEX IF NOT EXISTS conversation_legacy_files_ciphertext_unique
  ON conversation_legacy_files(conversation_id, legacy_ciphertext_hash);
