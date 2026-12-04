-- Public profile handles and explicit NEBULA contacts.
-- Device address-book imports are intentionally not uploaded: only user-selected NEBULA IDs.

ALTER TABLE legacy_identities
  ADD COLUMN IF NOT EXISTS profile_imported_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS profile_handles (
  handle TEXT PRIMARY KEY CHECK (handle ~ '^[a-z0-9_]{3,32}$'),
  public_id TEXT NOT NULL UNIQUE REFERENCES app_users(public_id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_contacts (
  owner_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  contact_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  label TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(owner_public_id, contact_public_id),
  CHECK(owner_public_id <> contact_public_id),
  CHECK(label IS NULL OR length(label) <= 40)
);
CREATE INDEX IF NOT EXISTS user_contacts_contact_idx ON user_contacts(contact_public_id);

-- Seed handles already present in imported profile JSON. If historical duplicates exist,
-- keep one deterministic owner and let later imports resolve collisions explicitly.
INSERT INTO profile_handles(handle,public_id)
SELECT DISTINCT ON (lower(profile->>'username'))
       lower(profile->>'username'), public_id
  FROM profiles
 WHERE profile->>'username' ~* '^[a-z0-9_]{3,32}$'
 ORDER BY lower(profile->>'username'), updated_at DESC, public_id
ON CONFLICT DO NOTHING;
