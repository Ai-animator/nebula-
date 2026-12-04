-- Map old Firebase topic IDs to the new authorized conversation records.
-- This does not store plaintext; imported message bodies remain AES-GCM envelopes.

CREATE TABLE IF NOT EXISTS legacy_conversation_mappings (
  provider TEXT NOT NULL CHECK (provider IN ('firebase')),
  legacy_topic_id TEXT NOT NULL CHECK (length(legacy_topic_id) BETWEEN 1 AND 180),
  conversation_id UUID NOT NULL UNIQUE REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('dm','group','channel')),
  imported_by TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  imported_count INTEGER NOT NULL DEFAULT 0 CHECK (imported_count >= 0),
  last_imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(provider,legacy_topic_id)
);
