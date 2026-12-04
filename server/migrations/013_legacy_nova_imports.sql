-- One-time, signed import of legacy Cloudflare D1 NOVA balances and inventory.
CREATE TABLE IF NOT EXISTS legacy_nova_imports (
  provider TEXT NOT NULL CHECK (provider='firebase'),
  provider_subject TEXT NOT NULL,
  public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  payload_hash CHAR(64) NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  exported_at TIMESTAMPTZ NOT NULL,
  wallet_snapshot JSONB NOT NULL,
  imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(provider,provider_subject),
  UNIQUE(public_id)
);
