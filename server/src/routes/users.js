import { createHash } from "node:crypto";
import { z } from "zod";
import { pool } from "../db.js";

const publicIdSchema = z.object({ publicId: z.string().trim().min(3).max(80) });
const keySchema = z.object({
  publicKey: z.object({
    kty: z.literal("EC"),
    crv: z.literal("P-256"),
    x: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    y: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
  }).strict()
}).strict();

function fingerprintOf(key) {
  return createHash("sha256")
    .update(`ECDH-P256:${key.x}:${key.y}`)
    .digest("hex");
}

export async function userRoutes(app) {
  app.get("/users/:publicId", { preHandler: app.authenticate }, async (request, reply) => {
    const params = publicIdSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный пользователь" });
    const result = await pool.query(
      `SELECT u.public_id,
              jsonb_strip_nulls(jsonb_build_object(
                'name', p.profile->'name',
                'username', p.profile->'username',
                'bio', p.profile->'bio',
                'profileStatus', p.profile->'profileStatus',
                'location', p.profile->'location',
                'website', p.profile->'website',
                'avatar', p.profile->'avatar',
                'cover', p.profile->'cover',
                'color', p.profile->'color'
              )) AS profile,
              k.public_jwk, k.fingerprint, k.key_version
         FROM app_users u
         JOIN profiles p ON p.public_id=u.public_id
         LEFT JOIN user_encryption_keys k ON k.public_id=u.public_id
        WHERE u.public_id=$1 AND u.disabled_at IS NULL`,
      [params.data.publicId]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Пользователь не найден" });
    const row = result.rows[0];
    return {
      id: row.public_id,
      profile: row.profile,
      encryption: row.public_jwk ? {
        algorithm: "ECDH-P256",
        publicKey: row.public_jwk,
        fingerprint: row.fingerprint,
        version: row.key_version
      } : null
    };
  });

  app.put("/me/encryption-key", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = keySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Ожидается публичный ключ ECDH P-256" });
    const key = parsed.data.publicKey;
    const fingerprint = fingerprintOf(key);
    try {
      const inserted = await pool.query(
        `INSERT INTO user_encryption_keys(public_id,public_jwk,fingerprint)
         VALUES($1,$2::jsonb,$3)
         ON CONFLICT(public_id) DO NOTHING
         RETURNING fingerprint,key_version`,
        [request.auth.publicId, JSON.stringify(key), fingerprint]
      );
      if (inserted.rowCount) {
        return reply.code(201).send({
          ok: true, fingerprint: inserted.rows[0].fingerprint,
          version: inserted.rows[0].key_version, created: true
        });
      }
      const existing = await pool.query(
        "SELECT fingerprint,key_version FROM user_encryption_keys WHERE public_id=$1",
        [request.auth.publicId]
      );
      const row = existing.rows[0];
      if (row && row.fingerprint === fingerprint) {
        return { ok: true, fingerprint: row.fingerprint, version: row.key_version, created: false };
      }
      return reply.code(409).send({
        error: "Для аккаунта уже зарегистрирован другой ключ. Безопасная смена ключа пока не поддерживается."
      });
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Этот публичный ключ уже привязан к другому аккаунту" });
      throw error;
    }
  });
}
