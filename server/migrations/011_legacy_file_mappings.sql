-- Resolve old ntfy attachment URLs to private migrated file records.
-- Store only a SHA-256 digest of the old URL, never the URL itself.
CREATE TABLE IF NOT EXISTS conversation_legacy_files (
  conversation_id UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  legacy_url_hash CHAR(64) NOT NULL CHECK (legacy_url_hash ~ '^[0-9a-f]{64}$'),
  file_id UUID NOT NULL REFERENCES conversation_files(file_id) ON DELETE CASCADE,
  created_by TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (conversation_id, legacy_url_hash),
  UNIQUE (file_id)
);
CREATE INDEX IF NOT EXISTS conversation_legacy_files_file_idx
  ON conversation_legacy_files(file_id);
