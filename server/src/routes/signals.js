import { z } from "zod";
import { pool } from "../db.js";

const conversationParams = z.object({ conversationId: z.string().uuid() });
const signalParams = z.object({ conversationId: z.string().uuid(), signalId: z.string().regex(/^\\d{1,18}$/) });
const signalBody = z.object({
  targetPublicId: z.string().trim().min(3).max(80),
  signal: z.object({
    cid: z.string().trim().min(1).max(128),
    k: z.enum(["offer", "answer", "ice", "end"]),
    video: z.boolean().optional(),
    name: z.string().max(40).optional(),
    d: z.record(z.string(), z.unknown()).optional()
  }).strict().refine(value => value.k === "end" ? value.d === undefined : value.d !== undefined)
}).strict();

const epoch = value => new Date(value).getTime();

async function activeDirectMember(conversationId, publicId) {
  const result = await pool.query(
    `SELECT c.kind
       FROM conversations c
       JOIN conversation_members m ON m.conversation_id=c.conversation_id
      WHERE c.conversation_id=$1 AND m.public_id=$2 AND m.left_at IS NULL`,
    [conversationId, publicId]
  );
  return result.rows[0]?.kind === "dm";
}

export async function signalRoutes(app) {
  app.post("/conversations/:conversationId/signals", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 60, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    const params = conversationParams.safeParse(request.params);
    const parsed = signalBody.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ error: "Некорректный сигнал звонка" });
    if (!await activeDirectMember(params.data.conversationId, request.auth.publicId)) {
      return reply.code(404).send({ error: "Личная переписка не найдена" });
    }
    const target = await pool.query(
      `SELECT 1 FROM conversation_members
        WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL`,
      [params.data.conversationId, parsed.data.targetPublicId]
    );
    if (!target.rowCount || parsed.data.targetPublicId === request.auth.publicId) {
      return reply.code(404).send({ error: "Собеседник не найден в этой переписке" });
    }
    if (Buffer.byteLength(JSON.stringify(parsed.data.signal)) > 32768) {
      return reply.code(413).send({ error: "Сигнал звонка слишком большой" });
    }

    await pool.query(
      "DELETE FROM conversation_signals WHERE expires_at < now() OR consumed_at < now() - interval '10 minutes'"
    );
    const inserted = await pool.query(
      `INSERT INTO conversation_signals(conversation_id,sender_public_id,target_public_id,payload)
       VALUES($1,$2,$3,$4::jsonb)
       RETURNING signal_id,created_at,expires_at`,
      [params.data.conversationId, request.auth.publicId, parsed.data.targetPublicId, JSON.stringify(parsed.data.signal)]
    );
    const row = inserted.rows[0];
    return reply.code(201).send({
      signalId: String(row.signal_id),
      createdAt: epoch(row.created_at),
      expiresAt: epoch(row.expires_at)
    });
  });

  app.get("/conversations/:conversationId/signals", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 120, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    const params = conversationParams.safeParse(request.params);
    const afterRaw = String(request.query?.after ?? "0");
    if (!params.success || !/^\\d{1,18}$/.test(afterRaw)) {
      return reply.code(400).send({ error: "Некорректный курсор сигналов" });
    }
    if (!await activeDirectMember(params.data.conversationId, request.auth.publicId)) {
      return reply.code(404).send({ error: "Личная переписка не найдена" });
    }
    const result = await pool.query(
      `SELECT signal_id,sender_public_id,payload,created_at
         FROM conversation_signals
        WHERE conversation_id=$1 AND target_public_id=$2
          AND signal_id>$3 AND consumed_at IS NULL AND expires_at>now()
        ORDER BY signal_id ASC LIMIT 50`,
      [params.data.conversationId, request.auth.publicId, afterRaw]
    );
    const signals = result.rows.map(row => ({
      signalId: String(row.signal_id),
      fromId: row.sender_public_id,
      ts: epoch(row.created_at),
      ...row.payload
    }));
    return {
      signals,
      nextCursor: signals.length ? signals[signals.length - 1].signalId : afterRaw
    };
  });

  app.post("/conversations/:conversationId/signals/:signalId/ack", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 120, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    const params = signalParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный сигнал" });
    const updated = await pool.query(
      `UPDATE conversation_signals
          SET consumed_at=now()
        WHERE signal_id=$1 AND conversation_id=$2 AND target_public_id=$3
          AND consumed_at IS NULL`,
      [params.data.signalId, params.data.conversationId, request.auth.publicId]
    );
    if (!updated.rowCount) return reply.code(404).send({ error: "Сигнал не найден или уже обработан" });
    return { ok: true };
  });
}
