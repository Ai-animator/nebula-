import { jwtVerify, createRemoteJWKSet } from "jose";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";

const FIREBASE_PROJECT_ID = String(process.env.FIREBASE_PROJECT_ID || "").trim();
const FIREBASE_WEB_API_KEY = String(process.env.FIREBASE_WEB_API_KEY || "").trim();
const FIREBASE_ISSUER = FIREBASE_PROJECT_ID
  ? `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`
  : "";
const FIREBASE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);
const linkSchema = z.object({
  idToken: z.string().min(100).max(8192),
  legacyProfileId: z.string().trim().min(1).max(254).refine(value => !value.includes("/"))
}).strict();

async function verifyFreshFirebaseToken(idToken) {
  if (!FIREBASE_PROJECT_ID || !FIREBASE_WEB_API_KEY) {
    throw Object.assign(new Error("Firebase linking is not configured"), { statusCode: 503 });
  }
  let payload;
  try {
    ({ payload } = await jwtVerify(idToken, FIREBASE_JWKS, {
      issuer: FIREBASE_ISSUER,
      audience: FIREBASE_PROJECT_ID,
      algorithms: ["RS256"]
    }));
  } catch {
    throw Object.assign(new Error("Не удалось подтвердить старый аккаунт Firebase"), { statusCode: 401 });
  }

  const uid = typeof payload.sub === "string" ? payload.sub : "";
  const authTime = Number(payload.auth_time);
  const now = Math.floor(Date.now() / 1000);
  if (!uid || uid.length > 128 || !Number.isFinite(authTime) ||
      authTime > now + 60 || now - authTime > 10 * 60) {
    throw Object.assign(new Error("Повторно войдите в старый аккаунт Firebase и сразу повторите привязку"), { statusCode: 401 });
  }
  if (!payload.firebase || typeof payload.firebase.sign_in_provider !== "string") {
    throw Object.assign(new Error("Токен Firebase не содержит подтверждённый способ входа"), { statusCode: 401 });
  }
  return { uid, authTime, signInProvider: payload.firebase.sign_in_provider };
}

async function verifyLegacyProfileOwner(idToken, uid, legacyProfileId) {
  const url = new URL(
    `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/profiles/${encodeURIComponent(legacyProfileId)}`
  );
  url.searchParams.set("key", FIREBASE_WEB_API_KEY);
  let response;
  try {
    response = await fetch(url, {
      headers: { Authorization: "Bearer " + idToken, Accept: "application/json" },
      signal: AbortSignal.timeout(8000)
    });
  } catch {
    throw Object.assign(new Error("Не удалось проверить старый профиль Firebase. Попробуйте позже."), { statusCode: 503 });
  }
  if (response.status === 404) {
    throw Object.assign(new Error("Старый профиль Firebase не найден"), { statusCode: 404 });
  }
  if (!response.ok) {
    throw Object.assign(new Error("Firebase не разрешил проверить принадлежность старого профиля"), { statusCode: response.status === 401 ? 401 : 403 });
  }
  const document = await response.json();
  const fields = document.fields || {};
  if (fields.uid?.stringValue !== uid || fields.id?.stringValue !== legacyProfileId) {
    throw Object.assign(new Error("Этот профиль NEBULA не принадлежит вошедшему аккаунту Firebase"), { statusCode: 403 });
  }
  return true;
}

export async function legacyIdentityRoutes(app) {
  app.post("/migration/link-firebase", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 5, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = linkSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Укажите действующий токен и ID старого профиля" });

    let identity;
    try {
      identity = await verifyFreshFirebaseToken(parsed.data.idToken);
      await verifyLegacyProfileOwner(parsed.data.idToken, identity.uid, parsed.data.legacyProfileId);
    } catch (error) {
      const status = error.statusCode || 401;
      return reply.code(status).send({
        error: status === 503 ? "Проверка Firebase временно недоступна или не настроена" : error.message
      });
    }

    try {
      const result = await inTransaction(async client => {
        const byFirebase = await client.query(
          "SELECT public_id,legacy_profile_id,linked_at FROM legacy_identities WHERE provider='firebase' AND provider_subject=$1 FOR UPDATE",
          [identity.uid]
        );
        if (byFirebase.rowCount) {
          const row = byFirebase.rows[0];
          if (row.public_id !== request.auth.publicId) return { status: "firebase-used" };
          if (row.legacy_profile_id !== parsed.data.legacyProfileId) return { status: "profile-mismatch" };
          return { status: "same", linkedAt: row.linked_at };
        }

        const byProfile = await client.query(
          "SELECT public_id FROM legacy_identities WHERE provider='firebase' AND legacy_profile_id=$1 FOR UPDATE",
          [parsed.data.legacyProfileId]
        );
        if (byProfile.rowCount) return { status: "profile-used" };

        const byAccount = await client.query(
          "SELECT provider_subject,legacy_profile_id,linked_at FROM legacy_identities WHERE provider='firebase' AND public_id=$1 FOR UPDATE",
          [request.auth.publicId]
        );
        if (byAccount.rowCount) return { status: "account-used" };

        const inserted = await client.query(
          "INSERT INTO legacy_identities(provider,provider_subject,public_id,legacy_profile_id) VALUES('firebase',$1,$2,$3) RETURNING linked_at",
          [identity.uid, request.auth.publicId, parsed.data.legacyProfileId]
        );
        return { status: "linked", linkedAt: inserted.rows[0].linked_at };
      });

      if (result.status === "firebase-used") return reply.code(409).send({ error: "Этот старый аккаунт Firebase уже привязан к другой учётной записи NEBULA" });
      if (result.status === "profile-used") return reply.code(409).send({ error: "Этот старый профиль NEBULA уже связан с другой учётной записью" });
      if (result.status === "profile-mismatch") return reply.code(409).send({ error: "К этому Firebase-аккаунту уже привязан другой профиль NEBULA" });
      if (result.status === "account-used") return reply.code(409).send({ error: "К этой учётной записи NEBULA уже привязан другой старый аккаунт" });
      return reply.code(result.status === "linked" ? 201 : 200).send({
        ok: true,
        provider: "firebase",
        firebaseUid: identity.uid,
        linkedAt: new Date(result.linkedAt).getTime(),
        alreadyLinked: result.status === "same"
      });
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Аккаунт уже привязан. Обновите страницу и проверьте состояние связи." });
      throw error;
    }
  });

  app.get("/migration/legacy-identities", { preHandler: app.authenticate }, async request => {
    const result = await pool.query(
      "SELECT provider,provider_subject,linked_at FROM legacy_identities WHERE public_id=$1 ORDER BY linked_at",
      [request.auth.publicId]
    );
    return {
      identities: result.rows.map(row => ({
        provider: row.provider,
        subject: row.provider_subject,
        linkedAt: new Date(row.linked_at).getTime()
      }))
    };
  });
}
