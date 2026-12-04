-- NEBULA target PostgreSQL schema (draft, migration branch only)
-- This is a proposed destination schema, NOT connected to production.
-- Validate against the full NOVA Worker implementation before importing balances.

CREATE TABLE IF NOT EXISTS app_users (
  public_id TEXT PRIMARY KEY,
  auth_subject TEXT NOT NULL UNIQUE,
  contact TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disabled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS profiles (
  public_id TEXT PRIMARY KEY REFERENCES app_users(public_id) ON DELETE CASCADE,
  auth_subject TEXT NOT NULL,
  profile JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS profiles_auth_subject_idx ON profiles(auth_subject);

-- Mirrors Firestore t/{topic}/p/{autoId}; payload is the parsed form of old field d.
CREATE TABLE IF NOT EXISTS topic_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  topic TEXT NOT NULL,
  event_ts BIGINT NOT NULL,
  auth_subject TEXT NOT NULL,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS topic_events_topic_ts_idx ON topic_events(topic, event_ts, id);
CREATE INDEX IF NOT EXISTS topic_events_auth_subject_idx ON topic_events(auth_subject);

CREATE TABLE IF NOT EXISTS rooms (
  room_id TEXT PRIMARY KEY,
  owner_auth_subject TEXT NOT NULL,
  title TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  is_channel BOOLEAN NOT NULL DEFAULT FALSE,
  avatar TEXT,
  member_count INTEGER NOT NULL DEFAULT 0 CHECK (member_count >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS room_members (
  room_id TEXT NOT NULL REFERENCES rooms(room_id) ON DELETE CASCADE,
  auth_subject TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (room_id, auth_subject)
);
CREATE INDEX IF NOT EXISTS room_members_auth_subject_idx ON room_members(auth_subject);

-- Store binary data in a Russian S3-compatible bucket; keep only metadata here.
CREATE TABLE IF NOT EXISTS user_music (
  public_id TEXT PRIMARY KEY REFERENCES app_users(public_id) ON DELETE CASCADE,
  object_key TEXT NOT NULL,
  content_type TEXT NOT NULL,
  byte_size BIGINT NOT NULL CHECK (byte_size >= 0),
  title TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS stored_files (
  file_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_auth_subject TEXT NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  content_type TEXT,
  byte_size BIGINT NOT NULL CHECK (byte_size >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- NOVA Stars: append-only ledger. Do not edit balances directly from the browser.
CREATE TABLE IF NOT EXISTS nova_wallets (
  public_id TEXT PRIMARY KEY REFERENCES app_users(public_id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS nova_ledger (
  transaction_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  public_id TEXT NOT NULL REFERENCES nova_wallets(public_id),
  amount BIGINT NOT NULL CHECK (amount <> 0),
  reason TEXT NOT NULL,
  reference_id TEXT,
  idempotency_key TEXT NOT NULL UNIQUE,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS nova_ledger_public_id_created_idx
  ON nova_ledger(public_id, created_at, transaction_id);

CREATE TABLE IF NOT EXISTS promo_codes (
  promo_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code_hash TEXT NOT NULL UNIQUE,
  reward_amount BIGINT NOT NULL CHECK (reward_amount > 0),
  max_redemptions INTEGER NOT NULL CHECK (max_redemptions > 0),
  redemption_count INTEGER NOT NULL DEFAULT 0
    CHECK (redemption_count >= 0 AND redemption_count <= max_redemptions),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS promo_redemptions (
  promo_id UUID NOT NULL REFERENCES promo_codes(promo_id),
  public_id TEXT NOT NULL REFERENCES app_users(public_id),
  ledger_transaction_id UUID NOT NULL UNIQUE REFERENCES nova_ledger(transaction_id),
  redeemed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (promo_id, public_id)
);

-- Gift purchases/claims should reference a ledger transaction, never trust client-sent prices.
CREATE TABLE IF NOT EXISTS gift_transactions (
  gift_transaction_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  sender_public_id TEXT NOT NULL REFERENCES app_users(public_id),
  recipient_public_id TEXT NOT NULL REFERENCES app_users(public_id),
  gift_code TEXT NOT NULL,
  ledger_transaction_id UUID REFERENCES nova_ledger(transaction_id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS gift_transactions_recipient_created_idx
  ON gift_transactions(recipient_public_id, created_at DESC);
