-- Public ECDH keys used by the NEBULA client for end-to-end encrypted DMs.
-- Private keys must remain on user devices and are never stored by this API.

CREATE TABLE IF NOT EXISTS user_encryption_keys (
  public_id TEXT PRIMARY KEY REFERENCES app_users(public_id) ON DELETE CASCADE,
  algorithm TEXT NOT NULL DEFAULT 'ECDH-P256' CHECK (algorithm = 'ECDH-P256'),
  public_jwk JSONB NOT NULL CHECK (
    jsonb_typeof(public_jwk) = 'object'
    AND public_jwk->>'kty' = 'EC'
    AND public_jwk->>'crv' = 'P-256'
    AND jsonb_typeof(public_jwk->'x') = 'string'
    AND jsonb_typeof(public_jwk->'y') = 'string'
  ),
  fingerprint TEXT NOT NULL UNIQUE,
  key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
