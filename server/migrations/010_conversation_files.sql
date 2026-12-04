-- Encrypted attachments live in private S3-compatible object storage.
-- Only metadata is stored in PostgreSQL; object bytes are ciphertext from the browser.

CREATE TABLE IF NOT EXISTS conversation_files (
  file_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  owner_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  object_key TEXT NOT NULL UNIQUE,
  encrypted_size BIGINT NOT NULL CHECK (encrypted_size BETWEEN 1 AND 419430400),
  content_type TEXT NOT NULL CHECK (length(content_type) BETWEEN 1 AND 120),
  original_name TEXT NOT NULL CHECK (length(original_name) BETWEEN 1 AND 255),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','deleted')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ready_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '30 minutes')
);
CREATE INDEX IF NOT EXISTS conversation_files_conversation_idx
  ON conversation_files(conversation_id, created_at DESC)
  WHERE status='ready';
CREATE INDEX IF NOT EXISTS conversation_files_pending_idx
  ON conversation_files(expires_at) WHERE status='pending';
