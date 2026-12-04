import { z } from "zod";
import { pool } from "../db.js";

const patchSchema = z.object({
  name: z.string().trim().min(1).max(40).optional(),
  bio: z.string().max(160).optional(),
  avatar: z.string().max(2048).optional(),
  color: z.string().regex(/^#[0-9a-fA-F]{6}$/).optional()
}).strict().refine(value => Object.keys(value).length > 0);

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
    const result = await pool.query(
      "UPDATE profiles SET profile=profile || $2::jsonb, updated_at=now() WHERE public_id=$1 RETURNING profile",
      [request.auth.publicId, JSON.stringify(parsed.data)]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Профиль не найден" });
    return { ok: true, profile: result.rows[0].profile };
  });
}
