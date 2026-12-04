import { jwtVerify, createRemoteJWKSet } from "jose";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";

const FIREBASE_PROJECT_ID = String(process.env.FIREBASE_PROJECT_ID || "").trim();
const FIREBASE_ISSUER = FIREBASE_PROJECT_ID
  ? `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`
  : "";
const FIREBASE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);
const linkSchema = z.object({
  idToken: z.string().min(100).max(8192)
}).strict();

async function verifyFreshFirebaseToken(idToken) {
  if (!FIREBASE_PROJECT_ID) throw Object.assign(new Error("Firebase linking is not configured"), { statusCode: 503 });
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

export async function legacyIdentityRoutes(app) {
  app.post("/migration/link-firebase", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 5, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = linkSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректный токен старого аккаунта" });

    let identity;
    try {
      identity = await verifyFreshFirebaseToken(parsed.data.idToken);
    } catch (error) {
      return reply.code(error.statusCode || 401).send({ error: error.statusCode === 503 ? "Привязка Firebase пока не настроена на сервере" : error.message });
    }

    try {
      const result = await inTransaction(async client => {
        const byFirebase = await client.query(
          "SELECT public_id, linked_at FROM legacy_identities WHERE provider='firebase' AND provider_subject=$1 FOR UPDATE",
          [identity.uid]
        );
        if (byFirebase.rowCount) {
          const row = byFirebase.rows[0];
          return row.public_id === request.auth.publicId
            ? { status: "same", linkedAt: row.linked_at }
            : { status: "firebase-used" };
        }

        const byAccount = await client.query(
          "SELECT provider_subject, linked_at FROM legacy_identities WHERE provider='firebase' AND public_id=$1 FOR UPDATE",
          [request.auth.publicId]
        );
        if (byAccount.rowCount) return { status: "account-used" };

        const inserted = await client.query(
          "INSERT INTO legacy_identities(provider,provider_subject,public_id) VALUES('firebase',$1,$2) RETURNING linked_at",
          [identity.uid, request.auth.publicId]
        );
        return { status: "linked", linkedAt: inserted.rows[0].linked_at };
      });

      if (result.status === "firebase-used") return reply.code(409).send({ error: "Этот старый аккаунт Firebase уже привязан к другой учётной записи NEBULA" });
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
