import { createHmac } from "node:crypto";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";

const actionSchema = z.string().uuid();
const giftIdSchema = z.string().trim().min(1).max(80);
const promoCodeSchema = z.string().trim().regex(/^[A-Z0-9_-]{3,48}$/);
const purchaseSchema = z.object({ giftId: giftIdSchema, clientActionId: actionSchema }).strict();
const sendSchema = z.object({
  receiverPublicId: z.string().trim().min(3).max(80),
  giftId: giftIdSchema,
  clientActionId: actionSchema,
  anonymous: z.boolean().default(false)
}).strict();
const listSchema = z.object({
  giftId: giftIdSchema,
  price: z.number().int().min(1).max(1_000_000_000),
  clientActionId: actionSchema
}).strict();
const buySchema = z.object({ listingId: z.string().uuid(), clientActionId: actionSchema }).strict();
const cancelSchema = z.object({ listingId: z.string().uuid() }).strict();
const redeemSchema = z.object({ code: promoCodeSchema }).strict();
const adminPromoSchema = z.object({
  code: promoCodeSchema,
  rewardType: z.enum(["stars", "gift"]).default("stars"),
  rewardAmount: z.number().int().min(1).max(1_000_000_000).optional(),
  giftId: giftIdSchema.nullable().optional(),
  maxUses: z.number().int().min(1).max(100_000),
  expiresAt: z.number().int().positive().nullable().optional()
}).strict();

const adminIds = new Set((process.env.NOVA_ADMIN_PUBLIC_IDS || "").split(",").map(x => x.trim()).filter(Boolean));
const promoPepper = process.env.NOVA_PROMO_PEPPER || process.env.AUTH_ACCESS_SECRET || "";
const promoHash = code => {
  if (Buffer.byteLength(promoPepper) < 32) throw Object.assign(new Error("NOVA promo hashing is not configured"), { statusCode: 503 });
  return createHmac("sha256", promoPepper).update(code).digest("hex");
};
const fail = (statusCode, message) => ({ status: statusCode, error: message });

async function ensureWallet(client, publicId) {
  await client.query("INSERT INTO nova_wallets(public_id) VALUES($1) ON CONFLICT(public_id) DO NOTHING", [publicId]);
}
async function lockWallets(client, publicIds) {
  const ids = [...new Set(publicIds)].sort();
  for (const id of ids) await ensureWallet(client, id);
  await client.query(
    "SELECT public_id FROM nova_wallets WHERE public_id=ANY($1::text[]) ORDER BY public_id FOR UPDATE",
    [ids]
  );
}
async function balances(client, publicId) {
  const result = await client.query(
    `SELECT
       COALESCE(SUM(amount) FILTER (WHERE metadata->>'bucket'='promo'),0)::text AS promo,
       COALESCE(SUM(amount) FILTER (WHERE metadata->>'bucket'='purchased'),0)::text AS purchased
     FROM nova_ledger WHERE public_id=$1`,
    [publicId]
  );
  return { promoStars: Number(result.rows[0].promo), purchasedStars: Number(result.rows[0].purchased) };
}
async function addLedger(client, { publicId, amount, reason, idempotencyKey, metadata = {}, referenceId = null }) {
  const result = await client.query(
    `INSERT INTO nova_ledger(public_id,amount,reason,reference_id,idempotency_key,metadata)
     VALUES($1,$2,$3,$4,$5,$6::jsonb)
     ON CONFLICT(idempotency_key) DO NOTHING
     RETURNING transaction_id`,
    [publicId, amount, reason, referenceId, idempotencyKey, JSON.stringify(metadata)]
  );
  if (result.rowCount) return result.rows[0].transaction_id;
  const existing = await client.query(
    "SELECT transaction_id,public_id,amount,reason FROM nova_ledger WHERE idempotency_key=$1",
    [idempotencyKey]
  );
  const row = existing.rows[0];
  if (!row || row.public_id !== publicId || Number(row.amount) !== amount || row.reason !== reason) {
    throw Object.assign(new Error("Идентификатор операции уже использован"), { statusCode: 409 });
  }
  return row.transaction_id;
}
async function debitWallet(client, publicId, amount, actionKey, reason, referenceId = null, extraMetadata = {}) {
  const current = await balances(client, publicId);
  const total = current.promoStars + current.purchasedStars;
  if (!Number.isSafeInteger(total) || total < amount) return null;
  let left = amount;
  let firstLedgerId = null;
  const promoSpend = Math.min(Math.max(0, current.promoStars), left);
  if (promoSpend) {
    firstLedgerId = await addLedger(client, {
      publicId, amount: -promoSpend, reason,
      idempotencyKey: actionKey + ":promo",
      referenceId, metadata: { bucket: "promo", ...extraMetadata }
    });
    left -= promoSpend;
  }
  if (left) {
    if (current.purchasedStars < left) return null;
    const purchasedLedgerId = await addLedger(client, {
      publicId, amount: -left, reason,
      idempotencyKey: actionKey + ":purchased",
      referenceId, metadata: { bucket: "purchased", ...extraMetadata }
    });
    if (!firstLedgerId) firstLedgerId = purchasedLedgerId;
  }
  return firstLedgerId;
}
async function creditPromo(client, publicId, amount, reason, idempotencyKey, referenceId = null, metadata = {}) {
  await ensureWallet(client, publicId);
  return addLedger(client, {
    publicId, amount, reason, idempotencyKey, referenceId,
    metadata: { bucket: "promo", ...metadata }
  });
}
async function walletSnapshot(client, publicId) {
  await ensureWallet(client, publicId);
  const balance = await balances(client, publicId);
  const giftsResult = await client.query(
    `SELECT i.gift_id,c.name,c.price,c.icon,c.description AS description,i.quantity
       FROM nova_gift_inventory i JOIN nova_gift_catalog c USING(gift_id)
      WHERE i.public_id=$1 AND i.quantity>0
      ORDER BY c.sort_order,c.name`,
    [publicId]
  );
  const txResult = await client.query(
    `SELECT amount,reason,reference_id,metadata,created_at
       FROM nova_ledger WHERE public_id=$1
     UNION ALL
     SELECT 0 AS amount,'promo_gift' AS reason,promo_id::text AS reference_id,
            jsonb_build_object('gift_id',gift_id,'description','Подарок по промокоду') AS metadata,redeemed_at AS created_at
       FROM promo_redemptions WHERE public_id=$1 AND gift_id IS NOT NULL
      ORDER BY created_at DESC LIMIT 100`,
    [publicId]
  );
  return {
    ...balance,
    gifts: giftsResult.rows,
    transactions: txResult.rows.map(row => ({
      amount: Number(row.amount),
      reason: row.reason,
      description: row.metadata.description || row.reason,
      gift_id: row.metadata.gift_id || null,
      code: row.metadata.code || null,
      reference_id: row.reference_id,
      created_at: new Date(row.created_at).getTime()
    }))
  };
}
async function addInventory(client, publicId, giftId, quantity = 1) {
  await client.query(
    `INSERT INTO nova_gift_inventory(public_id,gift_id,quantity)
     VALUES($1,$2,$3)
     ON CONFLICT(public_id,gift_id) DO UPDATE
       SET quantity=nova_gift_inventory.quantity+EXCLUDED.quantity,updated_at=now()`,
    [publicId, giftId, quantity]
  );
}
function isAdmin(publicId) { return adminIds.has(publicId); }

export async function novaRoutes(app) {
  app.get("/gifts", { preHandler: app.authenticate }, async () => {
    const result = await pool.query(
      "SELECT gift_id,name,price,icon,description AS desc FROM nova_gift_catalog WHERE active=true ORDER BY sort_order,name"
    );
    return { gifts: result.rows };
  });

  app.get("/wallet", { preHandler: app.authenticate }, async request => {
    return inTransaction(async client => walletSnapshot(client, request.auth.publicId));
  });

  app.post("/redeem", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 8, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = redeemSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректный промокод" });
    try {
      const result = await inTransaction(async client => {
        const promo = await client.query(
          "SELECT promo_id,reward_type,reward_amount,reward_gift_id,max_redemptions,redemption_count,expires_at FROM promo_codes WHERE code_hash=$1 FOR UPDATE",
          [promoHash(parsed.data.code.toUpperCase())]
        );
        if (!promo.rowCount) return fail(404, "Промокод не найден");
        const p = promo.rows[0];
        if (p.expires_at && new Date(p.expires_at).getTime() <= Date.now()) return fail(410, "Срок действия промокода истёк");
        if (p.redemption_count >= p.max_redemptions) return fail(410, "Лимит активаций промокода исчерпан");
        const used = await client.query(
          "SELECT 1 FROM promo_redemptions WHERE promo_id=$1 AND public_id=$2",
          [p.promo_id, request.auth.publicId]
        );
        if (used.rowCount) return fail(409, "Вы уже активировали этот промокод");
        await ensureWallet(client, request.auth.publicId);
        let ledgerId = null;
        let giftId = null;
        if (p.reward_type === "gift") {
          giftId = p.reward_gift_id;
          await addInventory(client, request.auth.publicId, giftId, 1);
        } else {
          ledgerId = await creditPromo(
            client, request.auth.publicId, Number(p.reward_amount), "promo_redeem",
            "promo:" + p.promo_id + ":" + request.auth.publicId,
            p.promo_id,
            { code: parsed.data.code.toUpperCase(), description: "Награда по промокоду" }
          );
        }
        await client.query(
          "INSERT INTO promo_redemptions(promo_id,public_id,ledger_transaction_id,gift_id) VALUES($1,$2,$3,$4)",
          [p.promo_id, request.auth.publicId, ledgerId, giftId]
        );
        await client.query("UPDATE promo_codes SET redemption_count=redemption_count+1 WHERE promo_id=$1", [p.promo_id]);
        return { wallet: await walletSnapshot(client, request.auth.publicId), rewardType: p.reward_type, rewardAmount: Number(p.reward_amount), giftId };
      });
      if (result.status) return reply.code(result.status).send({ error: result.error });
      return { ...result.wallet, wallet: result.wallet, rewardType: result.rewardType, giftId: result.giftId, message: result.rewardType === "gift" ? "Подарок получен по промокоду 🎁" : "Промокод активирован ✦" };
    } catch (error) {
      if (error.statusCode) return reply.code(error.statusCode).send({ error: error.message });
      throw error;
    }
  });

  app.post("/gifts/purchase", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = purchaseSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректная покупка" });
    const { giftId, clientActionId } = parsed.data;
    const userId = request.auth.publicId;
    try {
      const result = await inTransaction(async client => {
        const idem = "gift-purchase:" + userId + ":" + clientActionId;
        const old = await client.query("SELECT gift_id FROM gift_transactions WHERE idempotency_key=$1", [idem]);
        if (old.rowCount) return { wallet: await walletSnapshot(client, userId), duplicate: true };
        const gift = await client.query("SELECT name,price FROM nova_gift_catalog WHERE gift_id=$1 AND active=true", [giftId]);
        if (!gift.rowCount) return fail(404, "Подарок не найден");
        await lockWallets(client, [userId]);
        const afterLock = await client.query("SELECT gift_code FROM gift_transactions WHERE idempotency_key=$1", [idem]);
        if (afterLock.rowCount) return { wallet: await walletSnapshot(client, userId), duplicate: true };
        const ledgerId = await debitWallet(client, userId, Number(gift.rows[0].price), idem, "gift_purchase", giftId, { gift_id: giftId, description: "Покупка подарка" });
        if (!ledgerId) return fail(409, "Недостаточно NOVA Stars");
        await addInventory(client, userId, giftId, 1);
        await client.query(
          "INSERT INTO gift_transactions(sender_public_id,recipient_public_id,gift_code,ledger_transaction_id,idempotency_key) VALUES($1,$1,$2,$3,$4)",
          [userId, giftId, ledgerId, idem]
        );
        return { wallet: await walletSnapshot(client, userId), duplicate: false };
      });
      if (result.status) return reply.code(result.status).send({ error: result.error });
      return { wallet: result.wallet, duplicate: result.duplicate };
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Операция уже обработана" });
      throw error;
    }
  });

  app.post("/gifts/send", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = sendSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректная отправка подарка" });
    const sender = request.auth.publicId, { receiverPublicId, giftId, clientActionId, anonymous } = parsed.data;
    if (sender === receiverPublicId) return reply.code(400).send({ error: "Нельзя отправить подарок самому себе" });
    try {
      const result = await inTransaction(async client => {
        const idem = "gift-send:" + sender + ":" + clientActionId;
        const old = await client.query("SELECT gift_code FROM gift_transactions WHERE idempotency_key=$1", [idem]);
        if (old.rowCount) return "duplicate";
        const recipient = await client.query("SELECT 1 FROM app_users WHERE public_id=$1 AND disabled_at IS NULL", [receiverPublicId]);
        if (!recipient.rowCount) return "recipient";
        const owned = await client.query(
          "SELECT quantity FROM nova_gift_inventory WHERE public_id=$1 AND gift_id=$2 FOR UPDATE",
          [sender, giftId]
        );
        const afterLock = await client.query("SELECT gift_code FROM gift_transactions WHERE idempotency_key=$1", [idem]);
        if (afterLock.rowCount) return "duplicate";
        if (!owned.rowCount || owned.rows[0].quantity < 1) return "not-owned";
        await client.query(
          "UPDATE nova_gift_inventory SET quantity=quantity-1,updated_at=now() WHERE public_id=$1 AND gift_id=$2",
          [sender, giftId]
        );
        await addInventory(client, receiverPublicId, giftId, 1);
        await client.query(
          "INSERT INTO gift_transactions(sender_public_id,recipient_public_id,gift_code,is_anonymous,idempotency_key) VALUES($1,$2,$3,$4,$5)",
          [sender, receiverPublicId, giftId, anonymous, idem]
        );
        return { status: "ok", wallet: await walletSnapshot(client, sender) };
      });
      if (result === "recipient") return reply.code(404).send({ error: "Получатель не найден" });
      if (result === "not-owned") return reply.code(409).send({ error: "Этого подарка нет в вашей коллекции" });
      if (result === "duplicate") return { ok: true, duplicate: true };
      return { ok: true, duplicate: false, wallet: result.wallet };
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Операция уже обработана" });
      throw error;
    }
  });

  app.get("/market", { preHandler: app.authenticate }, async () => {
    const result = await pool.query(
      `SELECT l.listing_id,l.seller_public_id,l.gift_id,l.price,l.created_at,
              c.name,c.icon,c.description AS desc,
              COALESCE(p.profile->>'name','Пользователь NEBULA') AS seller_name,
              p.profile->>'username' AS seller_username
         FROM nova_market_listings l
         JOIN nova_gift_catalog c ON c.gift_id=l.gift_id
         JOIN profiles p ON p.public_id=l.seller_public_id
        WHERE l.status='active'
        ORDER BY l.created_at DESC LIMIT 300`
    );
    return { listings: result.rows.map(row => ({
      listing_id: row.listing_id, seller_id: row.seller_public_id,
      gift_id: row.gift_id, price: Number(row.price), name: row.name,
      icon: row.icon, desc: row.description, seller_name: row.seller_name,
      seller_username: row.seller_username, created_at: new Date(row.created_at).getTime()
    })) };
  });

  app.post("/market/list", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = listSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Проверьте подарок и цену" });
    const seller = request.auth.publicId, { giftId, price, clientActionId } = parsed.data;
    const result = await inTransaction(async client => {
      const actionKey = "market-list:" + seller + ":" + clientActionId;
      const previous = await client.query(
        "SELECT listing_id,gift_id,price,status FROM nova_market_listings WHERE seller_public_id=$1 AND action_key=$2",
        [seller, actionKey]
      );
      if (previous.rowCount) return { listing: previous.rows[0], duplicate: true };
      const gift = await client.query("SELECT 1 FROM nova_gift_catalog WHERE gift_id=$1 AND active=true", [giftId]);
      if (!gift.rowCount) return fail(404, "Подарок не найден");
      const inventory = await client.query(
        "SELECT quantity FROM nova_gift_inventory WHERE public_id=$1 AND gift_id=$2 FOR UPDATE",
        [seller, giftId]
      );
      const afterLock = await client.query(
        "SELECT listing_id,gift_id,price,status FROM nova_market_listings WHERE seller_public_id=$1 AND action_key=$2",
        [seller, actionKey]
      );
      if (afterLock.rowCount) return { listing: afterLock.rows[0], duplicate: true };
      if (!inventory.rowCount || inventory.rows[0].quantity < 1) return fail(409, "Подарок отсутствует в коллекции");
      await client.query(
        "UPDATE nova_gift_inventory SET quantity=quantity-1,updated_at=now() WHERE public_id=$1 AND gift_id=$2",
        [seller, giftId]
      );
      const inserted = await client.query(
        "INSERT INTO nova_market_listings(seller_public_id,gift_id,price,action_key) VALUES($1,$2,$3,$4) RETURNING listing_id,gift_id,price,status",
        [seller, giftId, price, actionKey]
      );
      return { listing: inserted.rows[0], duplicate: false };
    });
    if (result.status) return reply.code(result.status).send({ error: result.error });
    return { ok: true, listing: { ...result.listing, price: Number(result.listing.price) }, duplicate: result.duplicate };
  });

  app.post("/market/cancel", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = cancelSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректное объявление" });
    const seller = request.auth.publicId;
    const result = await inTransaction(async client => {
      const listing = await client.query(
        "SELECT listing_id,gift_id,status FROM nova_market_listings WHERE listing_id=$1 AND seller_public_id=$2 FOR UPDATE",
        [parsed.data.listingId, seller]
      );
      if (!listing.rowCount) return "missing";
      if (listing.rows[0].status === "cancelled") return "duplicate";
      if (listing.rows[0].status !== "active") return "sold";
      await client.query(
        "UPDATE nova_market_listings SET status='cancelled',cancelled_at=now() WHERE listing_id=$1",
        [parsed.data.listingId]
      );
      await addInventory(client, seller, listing.rows[0].gift_id, 1);
      return "ok";
    });
    if (result === "missing") return reply.code(404).send({ error: "Объявление не найдено" });
    if (result === "sold") return reply.code(409).send({ error: "Подарок уже продан" });
    return { ok: true, duplicate: result === "duplicate", wallet: await inTransaction(client => walletSnapshot(client, seller)) };
  });

  app.post("/market/buy", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = buySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректная покупка" });
    const buyer = request.auth.publicId, { listingId, clientActionId } = parsed.data;
    try {
      const result = await inTransaction(async client => {
        const listingResult = await client.query(
          "SELECT listing_id,seller_public_id,gift_id,price,status,buyer_public_id,buyer_action_key FROM nova_market_listings WHERE listing_id=$1 FOR UPDATE",
          [listingId]
        );
        if (!listingResult.rowCount) return fail(404, "Объявление не найдено");
        const listing = listingResult.rows[0];
        const buyerKey = "market-buy:" + listingId + ":" + buyer + ":" + clientActionId;
        if (listing.status === "sold") {
          if (listing.buyer_public_id === buyer && listing.buyer_action_key === buyerKey) {
            return { duplicate: true, commission: Math.floor(Number(listing.price) * 0.13), wallet: await walletSnapshot(client, buyer) };
          }
          return fail(409, "Объявление уже продано");
        }
        if (listing.status !== "active") return fail(409, "Объявление больше недоступно");
        if (listing.seller_public_id === buyer) return fail(400, "Нельзя купить собственное объявление");
        await lockWallets(client, [buyer, listing.seller_public_id]);
        const price = Number(listing.price);
        const debited = await debitWallet(client, buyer, price, buyerKey, "market_purchase", listingId, { gift_id: listing.gift_id, description: "Покупка подарка на бирже" });
        if (!debited) return fail(409, "Недостаточно NOVA Stars");
        const commission = Math.floor(price * 0.13);
        const sellerAmount = price - commission;
        await creditPromo(client, listing.seller_public_id, sellerAmount, "market_sale",
          "market-sale:" + listingId + ":seller", listingId,
          { gift_id: listing.gift_id, description: "Продажа подарка на бирже" });
        if (commission > 0) {
          await client.query(
            "INSERT INTO nova_platform_ledger(amount,reason,reference_id,idempotency_key,metadata) VALUES($1,'market_commission',$2,$3,$4::jsonb)",
            [commission, listingId, "market-sale:" + listingId + ":commission", JSON.stringify({ rate: 13, gift_id: listing.gift_id })]
          );
        }
        await addInventory(client, buyer, listing.gift_id, 1);
        await client.query(
          "UPDATE nova_market_listings SET status='sold',buyer_public_id=$2,buyer_action_key=$3,sold_at=now() WHERE listing_id=$1",
          [listingId, buyer, buyerKey]
        );
        return { duplicate: false, commission, sellerAmount, wallet: await walletSnapshot(client, buyer) };
      });
      if (result.status) return reply.code(result.status).send({ error: result.error });
      return { ...result, wallet: result.wallet };
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Операция уже обработана" });
      throw error;
    }
  });

  app.get("/profile/gifts", { preHandler: app.authenticate }, async (request, reply) => {
    const publicId = String(request.query?.publicId || "");
    if (publicId.length < 3 || publicId.length > 80) return reply.code(400).send({ error: "Некорректный профиль" });
    const profile = await pool.query("SELECT profile FROM profiles WHERE public_id=$1", [publicId]);
    if (!profile.rowCount) return reply.code(404).send({ error: "Профиль не найден" });
    const hidden = publicId === request.auth.publicId ? [] : (Array.isArray(profile.rows[0].profile.hiddenGiftIds) ? profile.rows[0].profile.hiddenGiftIds : []);
    const giftsResult = await pool.query(
      `SELECT i.gift_id,c.name,i.quantity,
              latest.sender_public_id,latest.is_anonymous,
              CASE WHEN latest.is_anonymous THEN NULL ELSE sp.profile->>'name' END AS sender_name
         FROM nova_gift_inventory i
         JOIN nova_gift_catalog c USING(gift_id)
         LEFT JOIN LATERAL (
           SELECT sender_public_id,is_anonymous FROM gift_transactions gt
            WHERE gt.recipient_public_id=i.public_id AND gt.sender_public_id<>gt.recipient_public_id AND gt.gift_code=i.gift_id
            ORDER BY gt.created_at DESC LIMIT 1
         ) latest ON TRUE
         LEFT JOIN profiles sp ON sp.public_id=latest.sender_public_id
        WHERE i.public_id=$1 AND i.quantity>0
        ORDER BY c.sort_order,c.name`,
      [publicId]
    );
    return { gifts: giftsResult.rows.filter(row => publicId === request.auth.publicId || !hidden.includes(row.gift_id)).map(row => ({
      gift_id: row.gift_id, name: row.name, quantity: row.quantity,
      anonymous: Boolean(row.is_anonymous),
      sender_id: row.is_anonymous ? null : row.sender_public_id,
      sender_name: row.sender_name || null
    })) };
  });

  app.post("/admin/promos", { preHandler: app.authenticate }, async (request, reply) => {
    if (!isAdmin(request.auth.publicId)) return reply.code(403).send({ error: "Недостаточно прав" });
    const parsed = adminPromoSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректные параметры промокода" });
    const p = parsed.data;
    if (p.rewardType === "stars" && (!p.rewardAmount || p.giftId)) return reply.code(400).send({ error: "Для промокода звёзд укажите rewardAmount" });
    if (p.rewardType === "gift" && (!p.giftId || (p.rewardAmount && p.rewardAmount !== 1))) return reply.code(400).send({ error: "Для подарочного промокода укажите giftId" });
    if (p.expiresAt && p.expiresAt <= Math.floor(Date.now() / 1000)) return reply.code(400).send({ error: "Срок действия должен быть в будущем" });
    try {
      if (p.rewardType === "gift") {
        const gift = await pool.query("SELECT 1 FROM nova_gift_catalog WHERE gift_id=$1 AND active=true", [p.giftId]);
        if (!gift.rowCount) return reply.code(404).send({ error: "Подарок не найден" });
      }
      const result = await pool.query(
        `INSERT INTO promo_codes(code_hash,reward_amount,reward_type,reward_gift_id,max_redemptions,expires_at)
         VALUES($1,$2,$3,$4,$5,$6) RETURNING promo_id,max_redemptions,expires_at`,
        [promoHash(p.code.toUpperCase()), p.rewardType === "stars" ? p.rewardAmount : 0,
          p.rewardType, p.rewardType === "gift" ? p.giftId : null, p.maxUses,
          p.expiresAt ? new Date(p.expiresAt * 1000) : null]
      );
      return reply.code(201).send({ ok: true, promoId: result.rows[0].promo_id, rewardType: p.rewardType, maxUses: result.rows[0].max_redemptions, expiresAt: result.rows[0].expires_at });
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Такой промокод уже существует" });
      if (error.statusCode) return reply.code(error.statusCode).send({ error: error.message });
      throw error;
    }
  });

  app.get("/admin/dev-wallet", { preHandler: app.authenticate }, async (request, reply) => {
    if (!isAdmin(request.auth.publicId)) return reply.code(403).send({ error: "Недостаточно прав" });
    const result = await pool.query(
      "SELECT COALESCE(SUM(amount),0)::text AS balance FROM nova_platform_ledger"
    );
    return { devBalance: Number(result.rows[0].balance) };
  });
}
