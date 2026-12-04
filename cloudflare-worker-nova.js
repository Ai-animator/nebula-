const PROJECT_ID = "nebula-59d6f";
const ISSUER = `https://securetoken.google.com/${PROJECT_ID}`;
const JWK_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

let jwksPromise;

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json" }
  });
}

function decodePart(part) {
  const base64 = part.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return JSON.parse(new TextDecoder().decode(
    Uint8Array.from(atob(padded), c => c.charCodeAt(0))
  ));
}

async function verifyToken(request) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) throw new Error("Требуется авторизация");

  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Недействительный токен");

  const header = decodePart(parts[0]);
  const claims = decodePart(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Недействительный токен");

  const now = Math.floor(Date.now() / 1000);
  if (
    claims.iss !== ISSUER ||
    claims.aud !== PROJECT_ID ||
    !claims.sub ||
    claims.exp <= now ||
    claims.iat > now + 60
  ) throw new Error("Срок действия токена истёк или токен неверен");

  if (!jwksPromise) {
    jwksPromise = fetch(JWK_URL).then(async r => {
      if (!r.ok) throw new Error("Не удалось проверить Firebase");
      return r.json();
    });
  }

  let jwks;
  try {
    jwks = await jwksPromise;
  } catch (e) {
    jwksPromise = null;
    throw e;
  }

  const jwk = jwks.keys.find(k => k.kid === header.kid);
  if (!jwk) {
    jwksPromise = null;
    throw new Error("Ключ Firebase не найден");
  }

  const key = await crypto.subtle.importKey(
    "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]
  );
  const signatureBase64 = parts[2].replace(/-/g, "+").replace(/_/g, "/");
  const signaturePadded = signatureBase64 + "=".repeat((4 - signatureBase64.length % 4) % 4);
  const signature = Uint8Array.from(atob(signaturePadded), c => c.charCodeAt(0));

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5", key, signature,
    new TextEncoder().encode(parts[0] + "." + parts[1])
  );
  if (!valid) throw new Error("Подпись Firebase неверна");
  return claims;
}

async function signLegacyNovaExport(secret, payload) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(JSON.stringify(payload))
  );
  return btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}
async function ensureUser(DB, uid) {
  await DB.prepare("INSERT OR IGNORE INTO users (user_id) VALUES (?)").bind(uid).run();
}

async function seedGifts(DB) {
  const items = [
    ["nova-comet", "Космические кометы", 50, null],
    ["nova-rose", "Галактическая роза", 100, null],
    ["nova-heart", "Сердце NOVA", 150, null],
    ["nova-crown", "Звёздная корона", 300, null],
    ["nova-planet", "Мини-планета", 500, null],
    ["nova-crystal", "Кристалл NEBULA", 750, null],
    ["nova-castle", "Космический замок", 1500, null]
  ];
  await DB.batch(items.map(g => DB.prepare(
    "INSERT OR IGNORE INTO gifts (gift_id, name, price, image_url) VALUES (?, ?, ?, ?)"
  ).bind(...g)));
}

async function getWallet(DB, uid) {
  await ensureUser(DB, uid);
  const user = await DB.prepare(
    "SELECT promo_stars, purchased_stars FROM users WHERE user_id = ?"
  ).bind(uid).first();

  const gifts = await DB.prepare(`
    SELECT ug.gift_id, ug.quantity, COALESCE(g.name, ug.gift_id) AS name,
           g.image_url
    FROM user_gifts ug
    LEFT JOIN gifts g ON g.gift_id = ug.gift_id
    WHERE ug.user_id = ?
    ORDER BY ug.gift_id
  `).bind(uid).all();

  const transactions = await DB.prepare(`
    SELECT id, type, amount, gift_id, created_at
    FROM transactions WHERE user_id = ?
    ORDER BY id DESC LIMIT 50
  `).bind(uid).all();

  const received = await DB.prepare(`
    SELECT gt.id, gt.sender_id, gt.gift_id, gt.created_at,
           COALESCE(g.name, gt.gift_id) AS name, g.image_url
    FROM gift_transfers gt
    LEFT JOIN gifts g ON g.gift_id = gt.gift_id
    WHERE gt.receiver_id = ?
    ORDER BY gt.id DESC LIMIT 20
  `).bind(uid).all();

  return {
    promoStars: Number(user?.promo_stars || 0),
    purchasedStars: Number(user?.purchased_stars || 0),
    gifts: gifts.results || [],
    transactions: transactions.results || [],
    receivedGifts: received.results || []
  };
}

async function purchaseGift(DB, uid, body) {
  await seedGifts(DB);
  const giftId = String(body.giftId || "").trim();
  if (!/^[a-zA-Z0-9_-]{2,60}$/.test(giftId)) {
    return json({ error: "Неверный идентификатор подарка" }, 400);
  }

  const gift = await DB.prepare(
    "SELECT gift_id, name, price FROM gifts WHERE gift_id = ?"
  ).bind(giftId).first();
  if (!gift) return json({ error: "Подарок не найден в каталоге" }, 404);

  const price = Number(gift.price);
  if (!Number.isSafeInteger(price) || price < 1) {
    return json({ error: "У подарка указана неверная цена" }, 500);
  }

  await ensureUser(DB, uid);
  const results = await DB.batch([
    DB.prepare(`
      UPDATE users
      SET
        promo_stars = promo_stars - MIN(promo_stars, ?),
        purchased_stars = purchased_stars - MAX(0, ? - promo_stars),
        nova_stars = nova_stars - ?
      WHERE user_id = ? AND nova_stars >= ?
    `).bind(price, price, price, uid, price),

    DB.prepare(`
      INSERT INTO user_gifts (user_id, gift_id, quantity)
      SELECT ?, ?, 1 WHERE changes() = 1
      ON CONFLICT(user_id, gift_id)
      DO UPDATE SET quantity = quantity + 1
    `).bind(uid, giftId),

    DB.prepare(`
      INSERT INTO transactions (user_id, type, amount, gift_id)
      SELECT ?, 'gift_purchase', ?, ? WHERE changes() = 1
    `).bind(uid, price, giftId)
  ]);

  if (!results[0]?.meta?.changes) {
    return json({ error: "Недостаточно NOVA Stars" }, 400);
  }

  return json({
    success: true,
    message: "Подарок куплен",
    gift: { gift_id: gift.gift_id, name: gift.name, price },
    wallet: await getWallet(DB, uid)
  });
}

async function sendGift(DB, uid, body) {
  const receiverId = String(body.receiverId || "").trim();
  const giftId = String(body.giftId || "").trim();

  if (!receiverId || receiverId.length > 128 || !/^[a-zA-Z0-9_-]{2,60}$/.test(giftId)) {
    return json({ error: "Укажите получателя и корректный подарок" }, 400);
  }
  if (receiverId === uid) return json({ error: "Нельзя отправить подарок самому себе" }, 400);

  await ensureUser(DB, uid);
  await ensureUser(DB, receiverId);
  const results = await DB.batch([
    DB.prepare(`
      UPDATE user_gifts SET quantity = quantity - 1
      WHERE user_id = ? AND gift_id = ? AND quantity > 0
    `).bind(uid, giftId),

    DB.prepare(`
      INSERT INTO user_gifts (user_id, gift_id, quantity)
      SELECT ?, ?, 1 WHERE changes() = 1
      ON CONFLICT(user_id, gift_id)
      DO UPDATE SET quantity = quantity + 1
    `).bind(receiverId, giftId),

    DB.prepare(`
      INSERT INTO gift_transfers (sender_id, receiver_id, gift_id)
      SELECT ?, ?, ? WHERE changes() = 1
    `).bind(uid, receiverId, giftId),

    DB.prepare(`
      INSERT INTO transactions (user_id, type, amount, gift_id)
      SELECT ?, 'gift_sent', 1, ? WHERE changes() = 1
    `).bind(uid, giftId),

    DB.prepare(`
      INSERT INTO transactions (user_id, type, amount, gift_id)
      SELECT ?, 'gift_received', 1, ? WHERE changes() = 1
    `).bind(receiverId, giftId),

    DB.prepare("DELETE FROM user_gifts WHERE user_id = ? AND gift_id = ? AND quantity <= 0")
      .bind(uid, giftId)
  ]);

  if (!results[0]?.meta?.changes) {
    return json({ error: "Этого подарка нет в вашей коллекции" }, 400);
  }

  return json({
    success: true,
    message: "Подарок отправлен",
    wallet: await getWallet(DB, uid)
  });
}


const DEV_UID = "RfdyLdpBdPgcUgZKYQUgy2n6Ew52";

async function ensureMarketplaceSchema(DB) {
  await DB.prepare(`
    CREATE TABLE IF NOT EXISTS gift_market_listings (
      listing_id TEXT PRIMARY KEY,
      seller_id TEXT NOT NULL,
      gift_id TEXT NOT NULL,
      price INTEGER NOT NULL CHECK(price > 0),
      status TEXT NOT NULL DEFAULT 'active',
      buyer_id TEXT,
      created_at INTEGER NOT NULL,
      sold_at INTEGER
    )
  `).run();
  await DB.prepare("CREATE INDEX IF NOT EXISTS idx_gift_market_status_created ON gift_market_listings(status, created_at DESC)").run();
}

async function listGiftForSale(DB, uid, body) {
  const giftId = String(body.giftId || "").trim();
  const price = Number(body.price);
  if (!/^[a-zA-Z0-9_-]{2,60}$/.test(giftId) || !Number.isSafeInteger(price) || price < 1 || price > 10000000) {
    return json({ error: "Укажите подарок и цену от 1 до 10 000 000 ✦" }, 400);
  }
  await ensureUser(DB, uid);
  const listingId = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);
  const results = await DB.batch([
    DB.prepare("DELETE FROM user_gifts WHERE user_id = ? AND gift_id = ? AND quantity <= 0").bind(uid, giftId),
    DB.prepare("UPDATE user_gifts SET quantity = quantity - 1 WHERE user_id = ? AND gift_id = ? AND quantity > 0").bind(uid, giftId),
    DB.prepare(`
      INSERT INTO gift_market_listings (listing_id, seller_id, gift_id, price, status, created_at)
      SELECT ?, ?, ?, ?, 'active', ?
      WHERE EXISTS (SELECT 1 FROM user_gifts WHERE user_id = ? AND gift_id = ? AND quantity >= 0)
    `).bind(listingId, uid, giftId, price, now, uid, giftId),
    DB.prepare(`
      INSERT INTO transactions (user_id, type, amount, gift_id)
      SELECT ?, 'gift_listed', 0, ? WHERE EXISTS (
        SELECT 1 FROM gift_market_listings WHERE listing_id = ? AND seller_id = ? AND status = 'active'
      )
    `).bind(uid, giftId, listingId, uid),
    DB.prepare("DELETE FROM user_gifts WHERE user_id = ? AND gift_id = ? AND quantity <= 0").bind(uid, giftId)
  ]);
  if (!results[2]?.meta?.changes) return json({ error: "Этого подарка нет в вашей коллекции" }, 400);
  return json({ success: true, listingId, wallet: await getWallet(DB, uid) });
}

async function getMarket(DB) {
  const rows = await DB.prepare(`
    SELECT l.listing_id, l.seller_id, l.gift_id, l.price, l.created_at,
           COALESCE(g.name, l.gift_id) AS name, g.image_url
    FROM gift_market_listings l
    LEFT JOIN gifts g ON g.gift_id = l.gift_id
    WHERE l.status = 'active'
    ORDER BY l.created_at DESC LIMIT 100
  `).all();
  return { listings: rows.results || [] };
}

async function cancelMarketListing(DB, uid, body) {
  const listingId = String(body.listingId || "").trim();
  if (!listingId || listingId.length > 80) {
    return json({ error: "Некорректное объявление" }, 400);
  }
  await ensureUser(DB, uid);
  const results = await DB.batch([
    DB.prepare(`
      UPDATE gift_market_listings
      SET status = 'cancelled'
      WHERE listing_id = ? AND seller_id = ? AND status = 'active'
    `).bind(listingId, uid),
    DB.prepare(`
      INSERT INTO user_gifts (user_id, gift_id, quantity)
      SELECT seller_id, gift_id, 1
      FROM gift_market_listings
      WHERE listing_id = ? AND seller_id = ? AND status = 'cancelled'
        AND changes() = 1
      ON CONFLICT(user_id, gift_id)
      DO UPDATE SET quantity = quantity + 1
    `).bind(listingId, uid),
    DB.prepare(`
      INSERT INTO transactions (user_id, type, amount, gift_id)
      SELECT ?, 'gift_listing_cancelled', 0, gift_id
      FROM gift_market_listings
      WHERE listing_id = ? AND seller_id = ? AND status = 'cancelled'
        AND changes() = 1
    `).bind(uid, listingId, uid)
  ]);
  if (!results[0]?.meta?.changes) {
    return json({ error: "Объявление уже продано, снято или принадлежит другому пользователю" }, 409);
  }
  return json({ success: true, message: "Объявление снято", wallet: await getWallet(DB, uid) });
}

async function buyMarketGift(DB, buyerId, body) {
  const listingId = String(body.listingId || "").trim();
  if (!listingId || listingId.length > 80) return json({ error: "Некорректное объявление" }, 400);
  const listing = await DB.prepare(`
    SELECT listing_id, seller_id, gift_id, price
    FROM gift_market_listings WHERE listing_id = ? AND status = 'active'
  `).bind(listingId).first();
  if (!listing) return json({ error: "Подарок уже продан или объявление снято" }, 409);
  if (listing.seller_id === buyerId) return json({ error: "Нельзя купить собственный подарок" }, 400);
  const price = Number(listing.price);
  const commission = Math.floor(price * 13 / 100);
  const sellerAmount = price - commission;
  await ensureUser(DB, buyerId);
  await ensureUser(DB, listing.seller_id);
  await ensureUser(DB, DEV_UID);
  const now = Math.floor(Date.now() / 1000);
  const sold = "EXISTS (SELECT 1 FROM gift_market_listings WHERE listing_id = ? AND status = 'sold' AND buyer_id = ?)";
  const results = await DB.batch([
    DB.prepare(`
      UPDATE gift_market_listings SET status = 'sold', buyer_id = ?, sold_at = ?
      WHERE listing_id = ? AND status = 'active'
        AND EXISTS (SELECT 1 FROM users WHERE user_id = ? AND nova_stars >= ?)
    `).bind(buyerId, now, listingId, buyerId, price),
    DB.prepare(`
      UPDATE users
      SET promo_stars = promo_stars - MIN(promo_stars, ?),
          purchased_stars = purchased_stars - MAX(0, ? - promo_stars),
          nova_stars = nova_stars - ?
      WHERE user_id = ? AND nova_stars >= ? AND ${sold}
    `).bind(price, price, price, buyerId, price, listingId, buyerId),
    DB.prepare(`
      UPDATE users SET purchased_stars = purchased_stars + ?, nova_stars = nova_stars + ?
      WHERE user_id = ? AND ${sold}
    `).bind(sellerAmount, sellerAmount, listing.seller_id, listingId, buyerId),
    DB.prepare(`
      UPDATE users SET purchased_stars = purchased_stars + ?, nova_stars = nova_stars + ?
      WHERE user_id = ? AND ${sold}
    `).bind(commission, commission, DEV_UID, listingId, buyerId),
    DB.prepare(`
      INSERT INTO user_gifts (user_id, gift_id, quantity)
      SELECT ?, ?, 1 WHERE ${sold}
      ON CONFLICT(user_id, gift_id) DO UPDATE SET quantity = quantity + 1
    `).bind(buyerId, listing.gift_id, listingId, buyerId),
    DB.prepare(`
      INSERT INTO gift_transfers (sender_id, receiver_id, gift_id)
      SELECT ?, ?, ? WHERE ${sold}
    `).bind(listing.seller_id, buyerId, listing.gift_id, listingId, buyerId),
    DB.prepare(`INSERT INTO transactions (user_id, type, amount, gift_id) SELECT ?, 'market_purchase', ?, ? WHERE ${sold}`)
      .bind(buyerId, -price, listing.gift_id, listingId, buyerId),
    DB.prepare(`INSERT INTO transactions (user_id, type, amount, gift_id) SELECT ?, 'market_sale', ?, ? WHERE ${sold}`)
      .bind(listing.seller_id, sellerAmount, listing.gift_id, listingId, buyerId),
    DB.prepare(`INSERT INTO transactions (user_id, type, amount, gift_id) SELECT ?, 'market_commission', ?, ? WHERE ${sold}`)
      .bind(DEV_UID, commission, listing.gift_id, listingId, buyerId)
  ]);
  if (!results[0]?.meta?.changes) {
    const wallet = await getWallet(DB, buyerId);
    const available = wallet.promoStars + wallet.purchasedStars;
    return json({ error: available < price ? "Недостаточно NOVA Stars" : "Объявление уже куплено другим пользователем" }, 409);
  }
  return json({ success: true, commission, sellerAmount, wallet: await getWallet(DB, buyerId) });
}

async function getPublicGifts(DB, userId) {
  if (!userId || userId.length > 128) return json({ error: "Не указан пользователь" }, 400);
  const rows = await DB.prepare(`
    SELECT ug.gift_id, ug.quantity, COALESCE(g.name, ug.gift_id) AS name, g.image_url
    FROM user_gifts ug LEFT JOIN gifts g ON g.gift_id = ug.gift_id
    WHERE ug.user_id = ? AND ug.quantity > 0 ORDER BY ug.gift_id
  `).bind(userId).all();
  return { gifts: rows.results || [] };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return json({ status: "ok", service: "NEBULA NOVA Stars" });
    }

    try {
      if (!env.DB) throw new Error("Не подключена база DB");
      const user = await verifyToken(request);
      const uid = user.sub;
      await ensureMarketplaceSchema(env.DB);

      if (request.method === "GET" && url.pathname === "/market") {
        return json(await getMarket(env.DB));
      }

      if (request.method === "POST" && url.pathname === "/market/list") {
        return await listGiftForSale(env.DB, uid, await request.json());
      }

      if (request.method === "POST" && url.pathname === "/market/buy") {
        return await buyMarketGift(env.DB, uid, await request.json());
      }

      if (request.method === "POST" && url.pathname === "/market/cancel") {
        return await cancelMarketListing(env.DB, uid, await request.json());
      }

      if (request.method === "GET" && url.pathname === "/profile/gifts") {
        return json(await getPublicGifts(env.DB, String(url.searchParams.get("userId") || "")));
      }

      if (request.method === "GET" && url.pathname === "/migration/export") {
        const secret = env.NOVA_MIGRATION_SECRET;
        if (typeof secret !== "string" || new TextEncoder().encode(secret).length < 32) {
          return json({ error: "Экспорт NOVA временно не настроен" }, 503);
        }
        const wallet = await getWallet(env.DB, uid);
        const market = await env.DB.prepare(`
          SELECT listing_id, gift_id, price, created_at
          FROM gift_market_listings
          WHERE seller_id = ? AND status = 'active'
          ORDER BY created_at DESC LIMIT 100
        `).bind(uid).all();
        wallet.marketListings = market.results || [];
        const payload = {
          version: 1,
          firebaseUid: uid,
          exportedAt: Date.now(),
          wallet
        };
        const signature = await signLegacyNovaExport(secret, payload);
        return json({ payload, signature });
      }

      if (request.method === "GET" && url.pathname === "/wallet") {
        return json(await getWallet(env.DB, uid));
      }

      if (request.method === "GET" && url.pathname === "/gifts") {
        await seedGifts(env.DB);
        const result = await env.DB.prepare(
          "SELECT gift_id, name, price, image_url FROM gifts ORDER BY price, gift_id"
        ).all();
        return json({ gifts: result.results || [] });
      }

      if (request.method === "POST" && url.pathname === "/gifts/purchase") {
        return await purchaseGift(env.DB, uid, await request.json());
      }

      if (request.method === "POST" && url.pathname === "/gifts/send") {
        return await sendGift(env.DB, uid, await request.json());
      }

      if (request.method === "POST" && url.pathname === "/redeem") {
        const body = await request.json();
        const code = String(body.code || "").trim().toUpperCase();
        if (!/^[A-Z0-9_-]{2,48}$/.test(code)) {
          return json({ error: "Неверный формат промокода" }, 400);
        }

        await ensureUser(env.DB, uid);
        const now = Math.floor(Date.now() / 1000);
        const results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE promo_codes
            SET uses = uses + 1
            WHERE code = ? AND uses < max_uses
              AND (expires_at IS NULL OR expires_at > ?)
              AND NOT EXISTS (
                SELECT 1 FROM promo_redemptions WHERE user_id = ? AND code = ?
              )
          `).bind(code, now, uid, code),

          env.DB.prepare(`
            INSERT OR IGNORE INTO promo_redemptions (user_id, code)
            SELECT ?, code FROM promo_codes WHERE code = ? AND changes() = 1
          `).bind(uid, code),

          env.DB.prepare(`
            UPDATE users
            SET
              promo_stars = promo_stars +
                CASE WHEN (SELECT reward_type FROM promo_codes WHERE code = ?) = 'stars'
                THEN (SELECT amount FROM promo_codes WHERE code = ?) ELSE 0 END,
              nova_stars = nova_stars +
                CASE WHEN (SELECT reward_type FROM promo_codes WHERE code = ?) = 'stars'
                THEN (SELECT amount FROM promo_codes WHERE code = ?) ELSE 0 END
            WHERE user_id = ? AND changes() = 1
          `).bind(code, code, code, code, uid),

          env.DB.prepare(`
            INSERT INTO user_gifts (user_id, gift_id, quantity)
            SELECT ?, gift_id, 1 FROM promo_codes
            WHERE code = ? AND reward_type = 'gift' AND changes() = 1
            ON CONFLICT(user_id, gift_id)
            DO UPDATE SET quantity = quantity + 1
          `).bind(uid, code)
        ]);

        if (!results[0]?.meta?.changes) {
          return json({ error: "Промокод недействителен, закончился или уже использован" }, 400);
        }
        return json({ ...await getWallet(env.DB, uid), message: "Награда успешно получена!" });
      }

      if (request.method === "POST" && url.pathname === "/admin/promos") {
        if (user.admin !== true) return json({ error: "Нет прав администратора" }, 403);

        const body = await request.json();
        const code = String(body.code || "").trim().toUpperCase();
        const rewardType = body.rewardType;
        const rewardAmount = Number(body.rewardAmount);
        const giftId = String(body.giftId || "").trim();
        const maxUses = Number(body.maxUses);
        const expiresAt = body.expiresAt == null ? null : Number(body.expiresAt);

        if (!/^[A-Z0-9_-]{2,48}$/.test(code)) return json({ error: "Неверный формат кода" }, 400);
        if (!["stars", "gift"].includes(rewardType)) return json({ error: "Неверный тип награды" }, 400);
        if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100000) {
          return json({ error: "Неверное количество активаций" }, 400);
        }
        if (rewardType === "stars" &&
            (!Number.isInteger(rewardAmount) || rewardAmount < 1 || rewardAmount > 1000000)) {
          return json({ error: "Неверное количество звёзд" }, 400);
        }
        if (rewardType === "gift" && (!giftId || giftId.length > 60)) {
          return json({ error: "Укажите название подарка" }, 400);
        }
        if (expiresAt !== null &&
            (!Number.isInteger(expiresAt) || expiresAt <= Math.floor(Date.now() / 1000))) {
          return json({ error: "Неверная дата окончания" }, 400);
        }

        try {
          await env.DB.prepare(`
            INSERT INTO promo_codes (code, amount, max_uses, uses, reward_type, gift_id, expires_at)
            VALUES (?, ?, ?, 0, ?, ?, ?)
          `).bind(
            code, rewardType === "stars" ? rewardAmount : 0, maxUses,
            rewardType, rewardType === "gift" ? giftId : null, expiresAt
          ).run();
        } catch (e) {
          return json({ error: "Такой промокод уже существует" }, 409);
        }
        return json({ success: true, message: "Промокод создан" });
      }

      return json({ error: "Маршрут не найден: " + request.method + " " + url.pathname }, 404);
    } catch (e) {
      return json({ error: e.message || "Ошибка сервера" }, 500);
    }
  }
};
