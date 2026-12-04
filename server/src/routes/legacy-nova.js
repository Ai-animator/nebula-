import { createHash } from "node:crypto";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";
import { verifyLegacyNovaExport } from "../legacy-nova-signature.js";

const giftSchema = z.object({
  gift_id: z.string().trim().min(1).max(80).regex(/^[A-Za-z0-9_-]+$/),
  quantity: z.number().int().min(1).max(1000000),
  name: z.string().max(80).optional(),
  image_url: z.string().max(2048).nullable().optional()
}).passthrough();

const marketListingSchema = z.object({
  listing_id: z.string().uuid(),
  gift_id: z.string().trim().min(1).max(80).regex(/^[A-Za-z0-9_-]+$/),
  price: z.number().int().min(1).max(1000000000),
  created_at: z.number().int().positive()
}).passthrough();

const snapshotSchema = z.object({
  version: z.literal(1),
  firebaseUid: z.string().min(1).max(128),
  exportedAt: z.number().int().positive(),
  wallet: z.object({
    promoStars: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
    purchasedStars: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
    gifts: z.array(giftSchema).max(500),
    marketListings: z.array(marketListingSchema).max(100).optional(),
    transactions: z.array(z.record(z.string(), z.unknown())).max(50).optional(),
    receivedGifts: z.array(z.record(z.string(), z.unknown())).max(20).optional()
  }).passthrough()
}).passthrough();

const importSchema = z.object({
  payload: z.unknown(),
  signature: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
}).strict();

const fail = (statusCode, error) => ({ status: statusCode, error });

export async function legacyNovaRoutes(app) {
  app.get("/migration/legacy-nova", { preHandler: app.authenticate }, async (request, reply) => {
    const result = await pool.query(
      `SELECT wallet_snapshot,exported_at,imported_at
         FROM legacy_nova_imports
        WHERE public_id=$1`,
      [request.auth.publicId]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Архив старого кошелька NOVA не найден" });
    return {
      wallet: result.rows[0].wallet_snapshot,
      exportedAt: new Date(result.rows[0].exported_at).getTime(),
      importedAt: new Date(result.rows[0].imported_at).getTime()
    };
  });

  app.post("/migration/import-nova", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 3, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const body = importSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Некорректный подписанный экспорт NOVA" });
    const parsed = snapshotSchema.safeParse(body.data.payload);
    if (!parsed.success) return reply.code(400).send({ error: "Экспорт NOVA содержит некорректные данные" });

    const payload = body.data.payload;
    const secret = process.env.NOVA_MIGRATION_SECRET || "";
    if (Buffer.byteLength(secret) < 32) {
      return reply.code(503).send({ error: "Безопасный перенос NOVA пока не настроен" });
    }
    if (!verifyLegacyNovaExport(payload, body.data.signature, secret)) {
      return reply.code(401).send({ error: "Подпись старого экспорта NOVA не прошла проверку" });
    }
    if (payload.exportedAt > Date.now() + 30000 || Date.now() - payload.exportedAt > 10 * 60 * 1000) {
      return reply.code(410).send({ error: "Экспорт устарел. Получите новый снимок баланса." });
    }

    const linked = await pool.query(
      "SELECT public_id FROM legacy_identities WHERE provider='firebase' AND provider_subject=$1",
      [payload.firebaseUid]
    );
    if (!linked.rowCount || linked.rows[0].public_id !== request.auth.publicId) {
      return reply.code(403).send({ error: "Старый Firebase-аккаунт не связан с этой учётной записью NEBULA" });
    }

    const payloadHash = createHash("sha256").update(JSON.stringify(payload)).digest("hex");
    try {
      const result = await inTransaction(async client => {
        await client.query(
          "INSERT INTO nova_wallets(public_id) VALUES($1) ON CONFLICT(public_id) DO NOTHING",
          [request.auth.publicId]
        );
        await client.query(
          "SELECT public_id FROM nova_wallets WHERE public_id=$1 FOR UPDATE",
          [request.auth.publicId]
        );

        const previous = await client.query(
          "SELECT payload_hash FROM legacy_nova_imports WHERE provider='firebase' AND provider_subject=$1 FOR UPDATE",
          [payload.firebaseUid]
        );
        if (previous.rowCount) {
          if (previous.rows[0].payload_hash === payloadHash) return { alreadyImported: true };
          throw Object.assign(new Error("Для этого старого аккаунта NOVA уже переносились. Повторный импорт другого снимка запрещён."), { statusCode: 409 });
        }

        const [ledger, inventory, listings] = await Promise.all([
          client.query("SELECT COUNT(*)::int AS count FROM nova_ledger WHERE public_id=$1", [request.auth.publicId]),
          client.query("SELECT COUNT(*)::int AS count FROM nova_gift_inventory WHERE public_id=$1 AND quantity>0", [request.auth.publicId]),
          client.query("SELECT COUNT(*)::int AS count FROM nova_market_listings WHERE seller_public_id=$1", [request.auth.publicId])
        ]);
        if (Number(ledger.rows[0].count) || Number(inventory.rows[0].count) || Number(listings.rows[0].count)) {
          throw Object.assign(new Error("В новой учётной записи уже есть операции NOVA. Нужна ручная сверка, чтобы не начислить звёзды повторно."), { statusCode: 409 });
        }

        await client.query(
          `INSERT INTO legacy_nova_imports(provider,provider_subject,public_id,payload_hash,exported_at,wallet_snapshot)
           VALUES('firebase',$1,$2,$3,to_timestamp($4 / 1000.0),$5::jsonb)`,
          [payload.firebaseUid, request.auth.publicId, payloadHash, payload.exportedAt, JSON.stringify(payload.wallet)]
        );

        const credits = [
          ["promo", payload.wallet.promoStars],
          ["purchased", payload.wallet.purchasedStars]
        ];
        for (const [bucket, amount] of credits) {
          if (!amount) continue;
          await client.query(
            `INSERT INTO nova_ledger(public_id,amount,reason,idempotency_key,metadata)
             VALUES($1,$2,'legacy_import',$3,$4::jsonb)`,
            [request.auth.publicId, amount,
              "legacy-nova:" + payload.firebaseUid + ":" + bucket,
              JSON.stringify({ bucket, source: "firebase-d1", exportedAt: payload.exportedAt })]
          );
        }

        let importedGifts = 0;
        let skippedGifts = 0;
        let importedListings = 0;
        for (const gift of payload.wallet.gifts) {
          const giftId = gift.gift_id;
          const name = String(gift.name || giftId).trim().slice(0, 80) || giftId;
          await client.query(
            `INSERT INTO nova_gift_catalog(gift_id,name,price,icon,description,active)
             VALUES($1,$2,1,'🎁','Перенесённый подарок из старой NEBULA',false)
             ON CONFLICT(gift_id) DO NOTHING`,
            [giftId, name]
          );
          const inserted = await client.query(
            `INSERT INTO nova_gift_inventory(public_id,gift_id,quantity)
             VALUES($1,$2,$3)
             ON CONFLICT(public_id,gift_id) DO UPDATE
               SET quantity=nova_gift_inventory.quantity+EXCLUDED.quantity,updated_at=now()`,
            [request.auth.publicId, giftId, gift.quantity]
          );
          if (inserted.rowCount) importedGifts++;
          else skippedGifts++;
        }

        for (const listing of payload.wallet.marketListings || []) {
          const giftId = listing.gift_id;
          await client.query(
            `INSERT INTO nova_gift_catalog(gift_id,name,price,icon,description,active)
             VALUES($1,$1,1,'🎁','Перенесённый подарок из старой биржи',false)
             ON CONFLICT(gift_id) DO NOTHING`,
            [giftId]
          );
          const added = await client.query(
            `INSERT INTO nova_market_listings(
               listing_id,seller_public_id,gift_id,price,status,action_key,created_at
             ) VALUES($1,$2,$3,$4,'active',$5,to_timestamp($6))
             ON CONFLICT(listing_id) DO NOTHING
             RETURNING listing_id`,
            [listing.listing_id, request.auth.publicId, giftId, listing.price,
              "legacy-listing:" + listing.listing_id, listing.created_at]
          );
          if (added.rowCount) importedListings++;
        }

        return {
          alreadyImported: false,
          promoStars: payload.wallet.promoStars,
          purchasedStars: payload.wallet.purchasedStars,
          giftsImported: importedGifts,
          giftsSkipped: skippedGifts,
          listingsImported: importedListings,
          archivedTransactions: payload.wallet.transactions?.length || 0,
          archivedReceivedGifts: payload.wallet.receivedGifts?.length || 0
        };
      });
      return { ok: true, ...result };
    } catch (error) {
      if (error.statusCode) return reply.code(error.statusCode).send({ error: error.message });
      request.log.error({ err: error }, "Legacy NOVA import failed");
      return reply.code(500).send({ error: "Не удалось безопасно перенести NOVA" });
    }
  });
}
