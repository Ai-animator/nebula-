-- Authenticated conversations and encrypted message transport.
-- Apply only after 001 schema.draft.sql and 002_auth.sql on a NEW/test database.
-- The server stores opaque AES-GCM envelopes; it never receives plaintext message bodies.

CREATE TABLE IF NOT EXISTS conversations (
  conversation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  kind TEXT NOT NULL CHECK (kind IN ('dm', 'group', 'channel')),
  dm_pair_key TEXT UNIQUE,
  title TEXT,
  created_by TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  invite_token_hash TEXT UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (
    (kind = 'dm' AND dm_pair_key IS NOT NULL AND invite_token_hash IS NULL)
    OR
    (kind IN ('group', 'channel') AND dm_pair_key IS NULL)
  )
);

CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
  joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  left_at TIMESTAMPTZ,
  PRIMARY KEY (conversation_id, public_id)
);
CREATE INDEX IF NOT EXISTS conversation_members_user_idx
  ON conversation_members(public_id, conversation_id) WHERE left_at IS NULL;

CREATE TABLE IF NOT EXISTS conversation_messages (
  message_seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  conversation_id UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  sender_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  client_message_id TEXT NOT NULL CHECK (length(client_message_id) BETWEEN 1 AND 120),
  envelope JSONB NOT NULL CHECK (
    jsonb_typeof(envelope) = 'object'
    AND jsonb_typeof(envelope->'iv') = 'string'
    AND jsonb_typeof(envelope->'ct') = 'string'
  ),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (conversation_id, sender_public_id, client_message_id)
);
CREATE INDEX IF NOT EXISTS conversation_messages_page_idx
  ON conversation_messages(conversation_id, message_seq);

CREATE INDEX IF NOT EXISTS conversations_updated_idx
  ON conversations(updated_at DESC);
