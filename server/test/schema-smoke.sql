-- Database smoke test run after all migrations in CI. All fixtures roll back.
BEGIN;

INSERT INTO app_users(public_id,auth_subject,contact) VALUES
  ('nb_test_a','test-subject-a','a@example.test'),
  ('nb_test_b','test-subject-b','b@example.test')
ON CONFLICT(public_id) DO NOTHING;
INSERT INTO profiles(public_id,auth_subject,profile) VALUES
  ('nb_test_a','test-subject-a','{"name":"Test Alice","username":"test_alice"}'::jsonb),
  ('nb_test_b','test-subject-b','{"name":"Test Bob","username":"test_bob"}'::jsonb)
ON CONFLICT(public_id) DO UPDATE SET profile=EXCLUDED.profile;
INSERT INTO profile_handles(handle,public_id) VALUES
  ('test_alice','nb_test_a'),('test_bob','nb_test_b')
ON CONFLICT DO NOTHING;
INSERT INTO user_contacts(owner_public_id,contact_public_id,label)
VALUES('nb_test_a','nb_test_b','Bob');

INSERT INTO legacy_identities(provider,provider_subject,public_id,legacy_profile_id)
VALUES('firebase','firebase-test-a','nb_test_a','+70000000001'),
      ('firebase','firebase-test-b','nb_test_b','+70000000002');

INSERT INTO nova_wallets(public_id) VALUES('nb_test_a'),('nb_test_b')
ON CONFLICT DO NOTHING;
WITH credit AS (
  INSERT INTO nova_ledger(public_id,amount,reason,idempotency_key,metadata)
  VALUES('nb_test_a',100,'promo_redeem','smoke-credit-a','{"bucket":"promo","description":"smoke"}'::jsonb)
  RETURNING transaction_id
)
INSERT INTO promo_codes(code_hash,reward_amount,max_redemptions,redemption_count)
VALUES('smoke-promo-hash',100,1,1);
INSERT INTO promo_redemptions(promo_id,public_id,ledger_transaction_id)
SELECT p.promo_id,'nb_test_a',l.transaction_id
  FROM promo_codes p
  JOIN nova_ledger l ON l.idempotency_key='smoke-credit-a'
 WHERE p.code_hash='smoke-promo-hash';

INSERT INTO nova_gift_inventory(public_id,gift_id,quantity)
VALUES('nb_test_a','nova-rose',2),('nb_test_b','nova-comet',1);
INSERT INTO gift_transactions(sender_public_id,recipient_public_id,gift_code,idempotency_key)
VALUES('nb_test_a','nb_test_b','nova-rose','smoke-gift-send');

INSERT INTO nova_market_listings(seller_public_id,gift_id,price,action_key)
VALUES('nb_test_a','nova-rose',100,'smoke-market-list');
INSERT INTO nova_platform_ledger(amount,reason,idempotency_key,metadata)
VALUES(13,'market_commission','smoke-market-commission','{"rate":13}'::jsonb);

INSERT INTO conversations(kind,dm_pair_key,created_by)
VALUES('dm','nb_test_a:nb_test_b','nb_test_a');
INSERT INTO conversation_members(conversation_id,public_id,role)
SELECT conversation_id,'nb_test_a','member' FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';
INSERT INTO conversation_members(conversation_id,public_id,role)
SELECT conversation_id,'nb_test_b','member' FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';
INSERT INTO conversation_messages(conversation_id,sender_public_id,client_message_id,envelope,created_at)
SELECT conversation_id,'nb_test_a','smoke-message-a',
       '{"iv":"1234567890123456","ct":"1234567890123456"}'::jsonb,now()
  FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';
INSERT INTO conversation_files(
  file_id,conversation_id,owner_public_id,object_key,encrypted_size,content_type,original_name,status,ready_at
)
SELECT '123e4567-e89b-42d3-a456-426614174099'::uuid,conversation_id,'nb_test_a',
       'encrypted/smoke/file-1',4,'image/jpeg','photo.enc','ready',now()
  FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';
INSERT INTO conversation_legacy_files(conversation_id,legacy_url_hash,file_id,created_by)
SELECT conversation_id,repeat('a',64),'123e4567-e89b-42d3-a456-426614174099'::uuid,'nb_test_a'
  FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';
INSERT INTO conversation_files(
  file_id,conversation_id,owner_public_id,object_key,encrypted_size,content_type,original_name,status,ready_at
)
SELECT '123e4567-e89b-42d3-a456-426614174098'::uuid,conversation_id,'nb_test_a',
       'encrypted/smoke/file-2',3,'application/octet-stream','tiny.enc','ready',now()
  FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';
INSERT INTO conversation_legacy_files(conversation_id,legacy_ciphertext_hash,file_id,created_by)
SELECT conversation_id,repeat('b',64),'123e4567-e89b-42d3-a456-426614174098'::uuid,'nb_test_a'
  FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';

INSERT INTO legacy_conversation_mappings(provider,legacy_topic_id,conversation_id,kind,imported_by,imported_count)
SELECT 'firebase','nebula_dm_smoke',conversation_id,'dm','nb_test_a',1
  FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b';

DO $smoke$
DECLARE
  promo_balance BIGINT;
  contact_count INTEGER;
  message_count INTEGER;
  market_count INTEGER;
  gift_count INTEGER;
  legacy_file_count INTEGER;
BEGIN
  SELECT COALESCE(SUM(amount),0) INTO promo_balance
    FROM nova_ledger WHERE public_id='nb_test_a' AND metadata->>'bucket'='promo';
  IF promo_balance <> 100 THEN RAISE EXCEPTION 'NOVA ledger balance query failed: %', promo_balance; END IF;

  SELECT COUNT(*) INTO contact_count FROM user_contacts
   WHERE owner_public_id='nb_test_a' AND contact_public_id='nb_test_b';
  IF contact_count <> 1 THEN RAISE EXCEPTION 'Contacts query failed'; END IF;

  SELECT COUNT(*) INTO message_count FROM conversation_messages
   WHERE conversation_id=(SELECT conversation_id FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b');
  IF message_count <> 1 THEN RAISE EXCEPTION 'Conversation message query failed'; END IF;

  SELECT COUNT(*) INTO market_count FROM nova_market_listings WHERE seller_public_id='nb_test_a' AND status='active';
  IF market_count <> 1 THEN RAISE EXCEPTION 'NOVA marketplace query failed'; END IF;

  SELECT COUNT(*) INTO gift_count FROM nova_gift_inventory WHERE public_id='nb_test_a' AND gift_id='nova-rose' AND quantity=2;
  IF gift_count <> 1 THEN RAISE EXCEPTION 'Gift inventory query failed'; END IF;

  SELECT COUNT(*) INTO gift_count FROM conversation_files
   WHERE owner_public_id='nb_test_a' AND status='ready' AND encrypted_size=4;
  IF gift_count <> 1 THEN RAISE EXCEPTION 'Encrypted file metadata query failed'; END IF;

  SELECT COUNT(*) INTO gift_count FROM conversation_legacy_files
   WHERE conversation_id=(SELECT conversation_id FROM conversations WHERE dm_pair_key='nb_test_a:nb_test_b')
     AND (legacy_url_hash=repeat('a',64) OR legacy_ciphertext_hash=repeat('b',64));
  IF gift_count <> 2 THEN RAISE EXCEPTION 'Legacy file mapping query failed'; END IF;

  SELECT COUNT(*) INTO legacy_file_count FROM conversation_legacy_files
   WHERE legacy_url_hash=repeat('a',64) AND file_id='123e4567-e89b-42d3-a456-426614174099'::uuid;
  IF legacy_file_count <> 1 THEN RAISE EXCEPTION 'Legacy attachment mapping query failed'; END IF;
END $smoke$;

-- Exercise the exact wallet history UNION used by the API.
SELECT amount,reason,reference_id,metadata,created_at
  FROM nova_ledger WHERE public_id='nb_test_a'
UNION ALL
SELECT 0 AS amount,'promo_gift' AS reason,promo_id::text AS reference_id,
       jsonb_build_object('gift_id',gift_id,'description','Подарок по промокоду') AS metadata,redeemed_at AS created_at
  FROM promo_redemptions WHERE public_id='nb_test_a' AND gift_id IS NOT NULL
ORDER BY created_at DESC LIMIT 100;

-- Exercise the directory and public gift collection query shapes.
SELECT u.public_id,
       jsonb_strip_nulls(jsonb_build_object('name',p.profile->'name','username',p.profile->'username')) AS profile
  FROM app_users u JOIN profiles p ON p.public_id=u.public_id
  LEFT JOIN profile_handles h ON h.public_id=u.public_id
 WHERE u.disabled_at IS NULL AND u.public_id<>'nb_test_b'
   AND (h.handle LIKE 'test_%' ESCAPE '\' OR lower(COALESCE(p.profile->>'name','')) LIKE '%test%' ESCAPE '\')
 LIMIT 30;

SELECT i.gift_id,c.name,i.quantity,latest.sender_public_id,latest.is_anonymous,
       CASE WHEN latest.is_anonymous THEN NULL ELSE sp.profile->>'name' END AS sender_name
  FROM nova_gift_inventory i
  JOIN nova_gift_catalog c USING(gift_id)
  LEFT JOIN LATERAL (
    SELECT sender_public_id,is_anonymous FROM gift_transactions gt
     WHERE gt.recipient_public_id=i.public_id AND gt.sender_public_id<>gt.recipient_public_id AND gt.gift_code=i.gift_id
     ORDER BY gt.created_at DESC LIMIT 1
  ) latest ON TRUE
  LEFT JOIN profiles sp ON sp.public_id=latest.sender_public_id
 WHERE i.public_id='nb_test_b' AND i.quantity>0;

ROLLBACK;
