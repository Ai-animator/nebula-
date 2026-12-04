import { z } from "zod";
import { pool } from "../db.js";

const addSchema = z.object({
  publicId: z.string().trim().min(3).max(80),
  label: z.string().trim().max(40).optional()
}).strict();
const idSchema = z.object({ publicId: z.string().trim().min(3).max(80) });

export async function contactRoutes(app) {
  app.get("/contacts", { preHandler: app.authenticate }, async request => {
    const result = await pool.query(
      `SELECT u.public_id, c.label, c.created_at,
              jsonb_strip_nulls(jsonb_build_object(
                'name', p.profile->'name',
                'username', p.profile->'username',
                'bio', p.profile->'bio',
                'avatar', p.profile->'avatar',
                'color', p.profile->'color'
              )) AS profile
         FROM user_contacts c
         JOIN app_users u ON u.public_id=c.contact_public_id AND u.disabled_at IS NULL
         JOIN profiles p ON p.public_id=u.public_id
        WHERE c.owner_public_id=$1
        ORDER BY lower(COALESCE(c.label,p.profile->>'name','')) ASC
        LIMIT 500`,
      [request.auth.publicId]
    );
    return {
      contacts: result.rows.map(row => ({
        id: row.public_id,
        label: row.label,
        profile: row.profile,
        addedAt: new Date(row.created_at).getTime()
      }))
    };
  });

  app.post("/contacts", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = addSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Укажите корректный ID пользователя" });
    if (parsed.data.publicId === request.auth.publicId) return reply.code(400).send({ error: "Нельзя добавить самого себя" });
    const result = await pool.query(
      `INSERT INTO user_contacts(owner_public_id,contact_public_id,label)
       SELECT $1,u.public_id,$3 FROM app_users u
        WHERE u.public_id=$2 AND u.disabled_at IS NULL
       ON CONFLICT(owner_public_id,contact_public_id)
       DO UPDATE SET label=COALESCE(EXCLUDED.label,user_contacts.label)
       RETURNING contact_public_id,label,created_at`,
      [request.auth.publicId, parsed.data.publicId, parsed.data.label || null]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Пользователь не найден" });
    return reply.code(201).send({
      ok: true, id: result.rows[0].contact_public_id,
      label: result.rows[0].label,
      addedAt: new Date(result.rows[0].created_at).getTime()
    });
  });

  app.delete("/contacts/:publicId", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = idSchema.safeParse(request.params);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректный пользователь" });
    const result = await pool.query(
      "DELETE FROM user_contacts WHERE owner_public_id=$1 AND contact_public_id=$2",
      [request.auth.publicId, parsed.data.publicId]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Контакт не найден" });
    return { ok: true };
  });

  app.get("/directory", { preHandler: app.authenticate }, async (request, reply) => {
    const q = String(request.query?.q || "").trim().replace(/^@/, "").toLowerCase();
    if (q.length < 2 || q.length > 40) return reply.code(400).send({ error: "Введите минимум 2 символа" });
    const result = await pool.query(
      `SELECT u.public_id,
              jsonb_strip_nulls(jsonb_build_object(
                'name', p.profile->'name',
                'username', p.profile->'username',
                'bio', p.profile->'bio',
                'avatar', p.profile->'avatar',
                'color', p.profile->'color'
              )) AS profile
         FROM app_users u
         JOIN profiles p ON p.public_id=u.public_id
         LEFT JOIN profile_handles h ON h.public_id=u.public_id
        WHERE u.disabled_at IS NULL AND u.public_id<>$1
          AND (h.handle LIKE $2 ESCAPE '\\'
            OR lower(COALESCE(p.profile->>'name','')) LIKE $3 ESCAPE '\\')
        ORDER BY CASE WHEN h.handle=$4 THEN 0 ELSE 1 END, h.handle
        LIMIT 30`,
      [request.auth.publicId, q.replace(/[\\%_]/g, "\\$&") + "%", "%" + q.replace(/[\\%_]/g, "\\$&") + "%", q]
    );
    return {
      users: result.rows.map(row => ({ id: row.public_id, profile: row.profile }))
    };
  });
}
