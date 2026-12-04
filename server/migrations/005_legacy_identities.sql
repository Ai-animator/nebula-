-- Link an authenticated legacy Firebase UID to a newly-created NEBULA API account.
-- The UID is accepted only after the API verifies a fresh Firebase ID token.

CREATE TABLE IF NOT EXISTS legacy_identities (
  provider TEXT NOT NULL CHECK (provider IN ('firebase')),
  provider_subject TEXT NOT NULL,
  public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, provider_subject),
  UNIQUE (provider, public_id),
  CHECK (length(provider_subject) BETWEEN 1 AND 128)
);
CREATE INDEX IF NOT EXISTS legacy_identities_public_id_idx
  ON legacy_identities(public_id);
