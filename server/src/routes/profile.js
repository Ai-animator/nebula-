import { z } from "zod";
import { inTransaction, pool } from "../db.js";

const imageSchema = z.string().max(600_000).refine(
  value => !value || /^https:\/\//i.test(value) || /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/i.test(value),
  "Ожидается HTTPS-ссылка или изображение JPEG/PNG/WebP"
);
const profileShape = {
  name: z.string().trim().min(1).max(40).optional(),
  username: z.string().trim().regex(/^[a-zA-Z0-9_]{3,32}$/).transform(v => v.toLowerCase()).optional(),
  bio: z.string().max(160).optional(),
  profileStatus: z.string().max(60).optional(),
  location: z.string().max(60).optional(),
  website: z.string().max(160).refine(v => !v || /^https?:\/\//i.test(v)).optional(),
  avatar: imageSchema.optional(),
  cover: imageSchema.optional(),
  color: z.string().regex(/^#[0-9a-fA-F]{6}$/).optional(),
  hiddenGiftIds: z.array(z.string().min(1).max(80)).max(200).optional()
};
const patchSchema = z.object(profileShape).strict().refine(value => Object.keys(value).length > 0);
const importSchema = z.object({ profile: z.object(profileShape).strict() }).strict();

async function saveProfile(client, publicId, profile) {
  if (profile.username) {
    const current = await client.query("SELECT public_id FROM profile_handles WHERE handle=$1 FOR UPDATE", [profile.username]);
    if (current.rowCount && current.rows[0].public_id !== publicId) {
      const error = new Error("Этот @username уже занят");
      error.statusCode = 409;
      throw error;
    }
    await client.query("DELETE FROM profile_handles WHERE public_id=$1 AND handle<>$2", [publicId, profile.username]);
    await client.query(
      "INSERT INTO profile_handles(handle,public_id) VALUES($1,$2) ON CONFLICT(handle) DO NOTHING",
      [profile.username, publicId]
    );
  }
  const updated = await client.query(
    "UPDATE profiles SET profile=profile || $2::jsonb, updated_at=now() WHERE public_id=$1 RETURNING profile",
    [publicId, JSON.stringify(profile)]
  );
  if (!updated.rowCount) {
    const error = new Error("Профиль не найден");
    error.statusCode = 404;
    throw error;
  }
  return updated.rows[0].profile;
}

export async function profileRoutes(app) {
  app.get("/me", { preHandler: app.authenticate }, async (request, reply) => {
    const result = await pool.query(
      "SELECT u.public_id, u.contact, p.profile FROM app_users u JOIN profiles p USING(public_id) WHERE u.public_id=$1 AND u.disabled_at IS NULL",
      [request.auth.publicId]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Профиль не найден" });
    const row = result.rows[0];
    return { id: row.public_id, profile: row.profile, contact: row.contact };
  });

  app.patch("/me/profile", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = patchSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректные поля профиля" });
    try {
      const profile = await inTransaction(client => saveProfile(client, request.auth.publicId, parsed.data));
      return { ok: true, profile };
    } catch (error) {
      if (error.statusCode) return reply.code(error.statusCode).send({ error: error.message });
      if (error.code === "23505") return reply.code(409).send({ error: "Этот @username уже занят" });
      throw error;
    }
  });

  app.post("/me/profile/import-legacy", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 3, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = importSchema.safeParse(request.body);
    if (!parsed.success || !Object.keys(parsed.data?.profile || {}).length) {
      return reply.code(400).send({ error: "Некорректный старый профиль" });
    }
    try {
      const result = await inTransaction(async client => {
        const linked = await client.query(
          "SELECT profile_imported_at FROM legacy_identities WHERE provider='firebase' AND public_id=$1 FOR UPDATE",
          [request.auth.publicId]
        );
        if (!linked.rowCount) return { status: "not-linked" };
        if (linked.rows[0].profile_imported_at) return { status: "already-imported", importedAt: linked.rows[0].profile_imported_at };
        const saved = await saveProfile(client, request.auth.publicId, parsed.data.profile);
        const marked = await client.query(
          "UPDATE legacy_identities SET profile_imported_at=now() WHERE provider='firebase' AND public_id=$1 RETURNING profile_imported_at",
          [request.auth.publicId]
        );
        return { status: "imported", profile: saved, importedAt: marked.rows[0].profile_imported_at };
      });
      if (result.status === "not-linked") return reply.code(409).send({ error: "Сначала привяжите старый аккаунт Firebase" });
      if (result.status === "already-imported") return reply.code(409).send({ error: "Старый профиль уже переносили. Повторный импорт отключён." });
      return { ok: true, profile: result.profile, importedAt: new Date(result.importedAt).getTime() };
    } catch (error) {
      if (error.statusCode) return reply.code(error.statusCode).send({ error: error.message });
      if (error.code === "23505") return reply.code(409).send({ error: "Этот @username уже занят" });
      throw error;
    }
  });
}
