-- Bind the verified Firebase UID to the exact legacy public-profile document ID.
-- This mapping is required before importing old contact IDs and conversation participants.

ALTER TABLE legacy_identities
  ADD COLUMN IF NOT EXISTS legacy_profile_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS legacy_identities_profile_id_idx
  ON legacy_identities(legacy_profile_id)
  WHERE legacy_profile_id IS NOT NULL;

ALTER TABLE legacy_identities
  ADD CONSTRAINT legacy_profile_id_length_check
  CHECK (legacy_profile_id IS NULL OR length(legacy_profile_id) BETWEEN 1 AND 254);
