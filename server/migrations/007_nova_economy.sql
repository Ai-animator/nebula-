-- NOVA Stars ledger, gift inventory, promo rewards and marketplace.
-- This migration is for the isolated target database only. Do not apply to production
-- until the current Cloudflare Worker semantics and balances have been reconciled.

ALTER TABLE promo_codes
  ADD COLUMN IF NOT EXISTS reward_type TEXT NOT NULL DEFAULT 'stars',
  ADD COLUMN IF NOT EXISTS reward_gift_id TEXT;

ALTER TABLE promo_codes DROP CONSTRAINT IF EXISTS promo_codes_reward_amount_check;
ALTER TABLE promo_codes ADD CONSTRAINT promo_codes_reward_definition_check
  CHECK (
    (reward_type='stars' AND reward_amount > 0 AND reward_gift_id IS NULL)
    OR
    (reward_type='gift' AND reward_amount = 0 AND reward_gift_id IS NOT NULL)
  );

ALTER TABLE promo_redemptions
  ALTER COLUMN ledger_transaction_id DROP NOT NULL,
  ADD COLUMN IF NOT EXISTS gift_id TEXT;

ALTER TABLE gift_transactions
  ADD COLUMN IF NOT EXISTS is_anonymous BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS idempotency_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS gift_transactions_idempotency_idx
  ON gift_transactions(idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS nova_gift_catalog (
  gift_id TEXT PRIMARY KEY CHECK (length(gift_id) BETWEEN 1 AND 80),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  price BIGINT NOT NULL CHECK (price > 0 AND price <= 1000000000),
  icon TEXT NOT NULL DEFAULT '🎁',
  description TEXT NOT NULL DEFAULT '',
  active BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO nova_gift_catalog(gift_id,name,price,icon,description,sort_order) VALUES
  ('nova-comet','Космические кометы',50,'☄️','След кометы из далёкой галактики',10),
  ('nova-rose','Галактическая роза',100,'🌹','Редкий цветок из звёздной пыли',20),
  ('nova-heart','Сердце NOVA',150,'💜','Сияющий знак особенной связи',30),
  ('nova-crown','Звёздная корона',300,'👑','Для тех, кто сияет ярче всех',40),
  ('nova-planet','Мини-планета',500,'🪐','Маленький собственный мир',50),
  ('nova-crystal','Кристалл NEBULA',750,'💎','Кристалл с энергией туманности',60),
  ('nova-castle','Космический замок',1500,'🏰','Целая галактика',70)
ON CONFLICT(gift_id) DO NOTHING;

ALTER TABLE promo_codes
  ADD CONSTRAINT promo_codes_reward_gift_fk
  FOREIGN KEY (reward_gift_id) REFERENCES nova_gift_catalog(gift_id);
ALTER TABLE promo_redemptions
  ADD CONSTRAINT promo_redemptions_gift_fk
  FOREIGN KEY (gift_id) REFERENCES nova_gift_catalog(gift_id);

CREATE TABLE IF NOT EXISTS nova_gift_inventory (
  public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  gift_id TEXT NOT NULL REFERENCES nova_gift_catalog(gift_id) ON DELETE RESTRICT,
  quantity INTEGER NOT NULL DEFAULT 0 CHECK (quantity >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(public_id,gift_id)
);

CREATE TABLE IF NOT EXISTS nova_market_listings (
  listing_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seller_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE RESTRICT,
  buyer_public_id TEXT REFERENCES app_users(public_id) ON DELETE RESTRICT,
  gift_id TEXT NOT NULL REFERENCES nova_gift_catalog(gift_id) ON DELETE RESTRICT,
  price BIGINT NOT NULL CHECK (price > 0 AND price <= 1000000000),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','sold','cancelled')),
  action_key TEXT NOT NULL,
  buyer_action_key TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  sold_at TIMESTAMPTZ,
  cancelled_at TIMESTAMPTZ,
  UNIQUE(seller_public_id,action_key),
  UNIQUE(buyer_action_key)
);
CREATE INDEX IF NOT EXISTS nova_market_active_idx
  ON nova_market_listings(created_at DESC) WHERE status='active';
CREATE INDEX IF NOT EXISTS nova_market_seller_idx
  ON nova_market_listings(seller_public_id,created_at DESC);

CREATE TABLE IF NOT EXISTS nova_platform_ledger (
  transaction_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  amount BIGINT NOT NULL CHECK (amount <> 0),
  reason TEXT NOT NULL,
  reference_id TEXT,
  idempotency_key TEXT NOT NULL UNIQUE,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS nova_platform_ledger_created_idx
  ON nova_platform_ledger(created_at DESC);
