import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";

const dmSchema = z.object({ peerPublicId: z.string().trim().min(3).max(80) }).strict();
const roomSchema = z.object({
  title: z.string().trim().min(1).max(80),
  kind: z.enum(["group", "channel"]).default("group")
}).strict();
const joinSchema = z.object({ inviteCode: z.string().trim().min(20).max(100) }).strict();
const paramsSchema = z.object({ conversationId: z.string().uuid() });
const memberParamsSchema = z.object({ conversationId: z.string().uuid(), publicId: z.string().trim().min(3).max(80) });
const roleSchema = z.object({ role: z.enum(["admin", "member"]) }).strict();
const transferSchema = z.object({ newOwnerPublicId: z.string().trim().min(3).max(80) }).strict();
const titleSchema = z.object({ title: z.string().trim().min(1).max(80) }).strict();
const messageSchema = z.object({
  clientMessageId: z.string().min(1).max(120),
  envelope: z.object({
    iv: z.string().regex(/^[A-Za-z0-9+/=_-]{16,64}$/),
    ct: z.string().regex(/^[A-Za-z0-9+/=_-]{16,500000}$/)
  }).strict()
}).strict();

const hashInvite = value => createHash("sha256").update(value).digest("hex");
const epoch = value => new Date(value).getTime();

async function requireActiveMember(conversationId, publicId) {
  const result = await pool.query(
    `SELECT c.conversation_id, c.kind, c.title, c.created_by,
            m.role, m.joined_at
       FROM conversations c
       JOIN conversation_members m
         ON m.conversation_id=c.conversation_id
      WHERE c.conversation_id=$1 AND m.public_id=$2 AND m.left_at IS NULL`,
    [conversationId, publicId]
  );
  return result.rows[0] || null;
}

export async function conversationRoutes(app) {
  app.get("/conversations", { preHandler: app.authenticate }, async request => {
    const result = await pool.query(
      `SELECT c.conversation_id, c.kind, c.title, c.created_at, c.updated_at,
              m.role, m.joined_at,
              (SELECT COUNT(*)::int FROM conversation_members cm
                WHERE cm.conversation_id=c.conversation_id AND cm.left_at IS NULL) AS member_count,
              (SELECT cm2.public_id FROM conversation_members cm2
                WHERE cm2.conversation_id=c.conversation_id
                  AND cm2.public_id<>$1 AND cm2.left_at IS NULL
                ORDER BY cm2.joined_at LIMIT 1) AS peer_public_id,
              (SELECT msg.created_at FROM conversation_messages msg
                WHERE msg.conversation_id=c.conversation_id
                ORDER BY msg.message_seq DESC LIMIT 1) AS last_message_at
         FROM conversations c
         JOIN conversation_members m ON m.conversation_id=c.conversation_id
        WHERE m.public_id=$1 AND m.left_at IS NULL
        ORDER BY COALESCE(c.updated_at,c.created_at) DESC
        LIMIT 300`,
      [request.auth.publicId]
    );
    return {
      conversations: result.rows.map(row => ({
        id: row.conversation_id,
        kind: row.kind,
        title: row.title,
        role: row.role,
        peerPublicId: row.peer_public_id,
        memberCount: row.member_count,
        createdAt: epoch(row.created_at),
        lastMessageAt: row.last_message_at ? epoch(row.last_message_at) : null
      }))
    };
  });

  app.post("/conversations/dm", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = dmSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректный собеседник" });
    const self = request.auth.publicId;
    const peer = parsed.data.peerPublicId;
    if (peer === self) return reply.code(400).send({ error: "Нельзя создать личный чат с самим собой" });

    const result = await inTransaction(async client => {
      const users = await client.query(
        "SELECT public_id FROM app_users WHERE public_id=ANY($1::text[]) AND disabled_at IS NULL",
        [[self, peer]]
      );
      if (users.rowCount !== 2) return null;
      const pairKey = [self, peer].sort().join(":");
      await client.query(
        "INSERT INTO conversations(kind,dm_pair_key,created_by) VALUES('dm',$1,$2) ON CONFLICT(dm_pair_key) DO NOTHING",
        [pairKey, self]
      );
      const conversation = await client.query(
        "SELECT conversation_id FROM conversations WHERE dm_pair_key=$1",
        [pairKey]
      );
      const id = conversation.rows[0].conversation_id;
      await client.query(
        `INSERT INTO conversation_members(conversation_id,public_id,role)
         VALUES($1,$2,'member'),($1,$3,'member')
         ON CONFLICT(conversation_id,public_id) DO UPDATE SET left_at=NULL`,
        [id, self, peer]
      );
      return { id, kind: "dm", peerPublicId: peer };
    });
    if (!result) return reply.code(404).send({ error: "Пользователь не найден" });
    return reply.send(result);
  });

  app.post("/conversations/rooms", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = roomSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Проверьте название и тип сообщества" });
    const inviteCode = randomBytes(24).toString("base64url");
    const result = await inTransaction(async client => {
      const created = await client.query(
        "INSERT INTO conversations(kind,title,created_by,invite_token_hash) VALUES($1,$2,$3,$4) RETURNING conversation_id",
        [parsed.data.kind, parsed.data.title, request.auth.publicId, hashInvite(inviteCode)]
      );
      const id = created.rows[0].conversation_id;
      await client.query(
        "INSERT INTO conversation_members(conversation_id,public_id,role) VALUES($1,$2,'owner')",
        [id, request.auth.publicId]
      );
      return { id, kind: parsed.data.kind, title: parsed.data.title, role: "owner", inviteCode };
    });
    return reply.code(201).send(result);
  });

  app.post("/conversations/join", { preHandler: app.authenticate }, async (request, reply) => {
    const parsed = joinSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Код приглашения некорректен" });
    const result = await inTransaction(async client => {
      const found = await client.query(
        "SELECT conversation_id,kind,title FROM conversations WHERE invite_token_hash=$1 AND kind IN ('group','channel') FOR UPDATE",
        [hashInvite(parsed.data.inviteCode)]
      );
      if (!found.rowCount) return null;
      const row = found.rows[0];
      await client.query(
        `INSERT INTO conversation_members(conversation_id,public_id,role)
         VALUES($1,$2,'member')
         ON CONFLICT(conversation_id,public_id) DO UPDATE
           SET left_at=NULL, joined_at=CASE WHEN conversation_members.left_at IS NULL
             THEN conversation_members.joined_at ELSE now() END`,
        [row.conversation_id, request.auth.publicId]
      );
      return { id: row.conversation_id, kind: row.kind, title: row.title };
    });
    if (!result) return reply.code(404).send({ error: "Приглашение не найдено или недействительно" });
    return reply.send(result);
  });

  app.get("/conversations/:conversationId/members", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный чат" });
    const member = await requireActiveMember(params.data.conversationId, request.auth.publicId);
    if (!member) return reply.code(404).send({ error: "Чат не найден" });
    const result = await pool.query(
      `SELECT m.public_id, m.role, m.joined_at,
              COALESCE(p.profile->>'name','Участник') AS display_name
         FROM conversation_members m
         JOIN profiles p ON p.public_id=m.public_id
        WHERE m.conversation_id=$1 AND m.left_at IS NULL
        ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, m.joined_at ASC
        LIMIT 500`,
      [params.data.conversationId]
    );
    return {
      members: result.rows.map(row => ({
        publicId: row.public_id,
        displayName: row.display_name,
        role: row.role,
        joinedAt: epoch(row.joined_at)
      }))
    };
  });

  app.get("/conversations/:conversationId/messages", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный чат" });
    const member = await requireActiveMember(params.data.conversationId, request.auth.publicId);
    if (!member) return reply.code(404).send({ error: "Чат не найден" });

    const afterRaw = request.query?.after ?? "0";
    const after = /^\d{1,18}$/.test(String(afterRaw)) ? String(afterRaw) : null;
    const limitRaw = Number(request.query?.limit ?? 100);
    if (after === null || !Number.isInteger(limitRaw)) return reply.code(400).send({ error: "Некорректная страница сообщений" });
    const limit = Math.max(1, Math.min(200, limitRaw));
    const result = await pool.query(
      `SELECT msg.message_seq, msg.client_message_id, msg.sender_public_id,
              msg.envelope, msg.created_at,
              COALESCE(p.profile->>'name','Участник') AS sender_name
         FROM conversation_messages msg
         JOIN profiles p ON p.public_id=msg.sender_public_id
        WHERE msg.conversation_id=$1 AND msg.message_seq>$2
        ORDER BY msg.message_seq ASC LIMIT $3`,
      [params.data.conversationId, after, limit]
    );
    const messages = result.rows.map(row => ({
      id: row.client_message_id,
      seq: String(row.message_seq),
      fromId: row.sender_public_id,
      fromName: row.sender_name,
      ts: epoch(row.created_at),
      e: row.envelope
    }));
    return { messages, nextCursor: messages.length ? messages[messages.length - 1].seq : String(after) };
  });

  app.post("/conversations/:conversationId/messages", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 90, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const parsed = messageSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ error: "Некорректное сообщение" });
    const member = await requireActiveMember(params.data.conversationId, request.auth.publicId);
    if (!member) return reply.code(404).send({ error: "Чат не найден" });
    if (member.kind === "channel" && !["owner", "admin"].includes(member.role)) {
      return reply.code(403).send({ error: "В этом канале писать могут только администраторы" });
    }

    const result = await pool.query(
      `INSERT INTO conversation_messages(conversation_id,sender_public_id,client_message_id,envelope)
       SELECT $1,$2,$3,$4::jsonb
         FROM conversation_members cm
         JOIN conversations c ON c.conversation_id=cm.conversation_id
        WHERE cm.conversation_id=$1 AND cm.public_id=$2 AND cm.left_at IS NULL
          AND (c.kind <> 'channel' OR cm.role IN ('owner','admin'))
       ON CONFLICT(conversation_id,sender_public_id,client_message_id) DO NOTHING
       RETURNING message_seq, client_message_id, created_at`,
      [params.data.conversationId, request.auth.publicId, parsed.data.clientMessageId, JSON.stringify(parsed.data.envelope)]
    );
    let row = result.rows[0];
    if (!row) {
      const existing = await pool.query(
        `SELECT message_seq,client_message_id,created_at,envelope
           FROM conversation_messages
          WHERE conversation_id=$1 AND sender_public_id=$2 AND client_message_id=$3
            AND envelope=$4::jsonb`,
        [params.data.conversationId, request.auth.publicId, parsed.data.clientMessageId, JSON.stringify(parsed.data.envelope)]
      );
      row = existing.rows[0];
      if (!row) {
        const currentMember = await requireActiveMember(params.data.conversationId, request.auth.publicId);
        if (!currentMember) return reply.code(404).send({ error: "Чат не найден" });
        if (currentMember.kind === "channel" && !["owner", "admin"].includes(currentMember.role)) {
          return reply.code(403).send({ error: "В этом канале писать могут только администраторы" });
        }
        return reply.code(409).send({ error: "Идентификатор сообщения уже использован" });
      }
    } else {
      await pool.query("UPDATE conversations SET updated_at=now() WHERE conversation_id=$1", [params.data.conversationId]);
    }
    const profile = await pool.query(
      "SELECT COALESCE(profile->>'name','Участник') AS name FROM profiles WHERE public_id=$1",
      [request.auth.publicId]
    );
    return reply.code(result.rowCount ? 201 : 200).send({
      id: row.client_message_id,
      seq: String(row.message_seq),
      fromId: request.auth.publicId,
      fromName: profile.rows[0]?.name || "Участник",
      ts: epoch(row.created_at),
      e: row.envelope || parsed.data.envelope
    });
  });


  app.patch("/conversations/:conversationId", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const parsed = titleSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ error: "Некорректное название сообщества" });
    const result = await pool.query(
      `UPDATE conversations c SET title=$3,updated_at=now()
        FROM conversation_members m
       WHERE c.conversation_id=$1 AND c.kind IN ('group','channel')
         AND m.conversation_id=c.conversation_id AND m.public_id=$2
         AND m.left_at IS NULL AND m.role IN ('owner','admin')
       RETURNING c.conversation_id,c.title`,
      [params.data.conversationId, request.auth.publicId, parsed.data.title]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Сообщество не найдено или нет прав на изменение" });
    return { ok: true, id: result.rows[0].conversation_id, title: result.rows[0].title };
  });

  app.post("/conversations/:conversationId/invite/rotate", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректное сообщество" });
    const inviteCode = randomBytes(24).toString("base64url");
    const result = await pool.query(
      `UPDATE conversations c SET invite_token_hash=$3,updated_at=now()
        FROM conversation_members m
       WHERE c.conversation_id=$1 AND c.kind IN ('group','channel')
         AND m.conversation_id=c.conversation_id AND m.public_id=$2
         AND m.left_at IS NULL AND m.role IN ('owner','admin')
       RETURNING c.conversation_id,c.title,c.kind`,
      [params.data.conversationId, request.auth.publicId, hashInvite(inviteCode)]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Сообщество не найдено или нет прав" });
    return { ok: true, id: result.rows[0].conversation_id, title: result.rows[0].title, kind: result.rows[0].kind, inviteCode };
  });

  app.patch("/conversations/:conversationId/members/:publicId", { preHandler: app.authenticate }, async (request, reply) => {
    const params = memberParamsSchema.safeParse(request.params);
    const parsed = roleSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ error: "Некорректная роль участника" });
    if (params.data.publicId === request.auth.publicId) return reply.code(400).send({ error: "Нельзя изменить собственную роль этим способом" });
    const result = await inTransaction(async client => {
      const actor = await client.query(
        `SELECT m.role,c.kind FROM conversation_members m
          JOIN conversations c ON c.conversation_id=m.conversation_id
         WHERE m.conversation_id=$1 AND m.public_id=$2 AND m.left_at IS NULL
         FOR UPDATE OF m`,
        [params.data.conversationId, request.auth.publicId]
      );
      if (!actor.rowCount || actor.rows[0].role !== "owner" || !["group","channel"].includes(actor.rows[0].kind)) return "forbidden";
      const target = await client.query(
        "SELECT role FROM conversation_members WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL FOR UPDATE",
        [params.data.conversationId, params.data.publicId]
      );
      if (!target.rowCount) return "missing";
      if (target.rows[0].role === "owner") return "owner";
      await client.query(
        "UPDATE conversation_members SET role=$3 WHERE conversation_id=$1 AND public_id=$2",
        [params.data.conversationId, params.data.publicId, parsed.data.role]
      );
      return "ok";
    });
    if (result === "forbidden") return reply.code(403).send({ error: "Только владелец может менять роли" });
    if (result === "missing") return reply.code(404).send({ error: "Участник не найден" });
    if (result === "owner") return reply.code(409).send({ error: "Передача владения выполняется отдельной операцией" });
    return { ok: true, publicId: params.data.publicId, role: parsed.data.role };
  });

  app.delete("/conversations/:conversationId/members/:publicId", { preHandler: app.authenticate }, async (request, reply) => {
    const params = memberParamsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный участник" });
    if (params.data.publicId === request.auth.publicId) return reply.code(400).send({ error: "Для выхода используйте отдельную операцию" });
    const result = await inTransaction(async client => {
      const actor = await client.query(
        `SELECT m.role,c.kind FROM conversation_members m
          JOIN conversations c ON c.conversation_id=m.conversation_id
         WHERE m.conversation_id=$1 AND m.public_id=$2 AND m.left_at IS NULL
         FOR UPDATE OF m`,
        [params.data.conversationId, request.auth.publicId]
      );
      if (!actor.rowCount || !["owner","admin"].includes(actor.rows[0].role) || !["group","channel"].includes(actor.rows[0].kind)) return "forbidden";
      const target = await client.query(
        "SELECT role FROM conversation_members WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL FOR UPDATE",
        [params.data.conversationId, params.data.publicId]
      );
      if (!target.rowCount) return "missing";
      if (target.rows[0].role === "owner") return "owner";
      if (actor.rows[0].role === "admin" && target.rows[0].role !== "member") return "forbidden";
      await client.query(
        "UPDATE conversation_members SET left_at=now() WHERE conversation_id=$1 AND public_id=$2",
        [params.data.conversationId, params.data.publicId]
      );
      return "ok";
    });
    if (result === "forbidden") return reply.code(403).send({ error: "Недостаточно прав для удаления этого участника" });
    if (result === "missing") return reply.code(404).send({ error: "Участник не найден" });
    if (result === "owner") return reply.code(409).send({ error: "Владельца нельзя удалить из сообщества" });
    return { ok: true };
  });

  app.post("/conversations/:conversationId/transfer-owner", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const parsed = transferSchema.safeParse(request.body);
    if (!params.success || !parsed.success) return reply.code(400).send({ error: "Укажите нового владельца" });
    if (parsed.data.newOwnerPublicId === request.auth.publicId) return reply.code(400).send({ error: "Вы уже владелец" });
    const result = await inTransaction(async client => {
      const owner = await client.query(
        "SELECT role FROM conversation_members WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL FOR UPDATE",
        [params.data.conversationId, request.auth.publicId]
      );
      if (!owner.rowCount || owner.rows[0].role !== "owner") return "forbidden";
      const target = await client.query(
        "SELECT role FROM conversation_members WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL FOR UPDATE",
        [params.data.conversationId, parsed.data.newOwnerPublicId]
      );
      if (!target.rowCount) return "missing";
      await client.query(
        "UPDATE conversation_members SET role='admin' WHERE conversation_id=$1 AND public_id=$2",
        [params.data.conversationId, request.auth.publicId]
      );
      await client.query(
        "UPDATE conversation_members SET role='owner' WHERE conversation_id=$1 AND public_id=$2",
        [params.data.conversationId, parsed.data.newOwnerPublicId]
      );
      await client.query(
        "UPDATE conversations SET created_by=$2,updated_at=now() WHERE conversation_id=$1",
        [params.data.conversationId, parsed.data.newOwnerPublicId]
      );
      return "ok";
    });
    if (result === "forbidden") return reply.code(403).send({ error: "Только владелец может передать сообщество" });
    if (result === "missing") return reply.code(404).send({ error: "Новый владелец должен быть участником сообщества" });
    return { ok: true, ownerPublicId: parsed.data.newOwnerPublicId };
  });

  app.delete("/conversations/:conversationId", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректное сообщество" });
    const result = await pool.query(
      `DELETE FROM conversations c
        WHERE c.conversation_id=$1 AND c.kind IN ('group','channel')
          AND EXISTS (SELECT 1 FROM conversation_members m
            WHERE m.conversation_id=c.conversation_id AND m.public_id=$2
              AND m.role='owner' AND m.left_at IS NULL)
        RETURNING c.conversation_id`,
      [params.data.conversationId, request.auth.publicId]
    );
    if (!result.rowCount) return reply.code(404).send({ error: "Сообщество не найдено или вы не владелец" });
    return { ok: true, deleted: result.rows[0].conversation_id };
  });

  app.post("/conversations/:conversationId/leave", { preHandler: app.authenticate }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный чат" });
    const result = await inTransaction(async client => {
      const found = await client.query(
        "SELECT role FROM conversation_members WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL FOR UPDATE",
        [params.data.conversationId, request.auth.publicId]
      );
      if (!found.rowCount) return "missing";
      if (found.rows[0].role === "owner") return "owner";
      await client.query(
        "UPDATE conversation_members SET left_at=now() WHERE conversation_id=$1 AND public_id=$2",
        [params.data.conversationId, request.auth.publicId]
      );
      return "ok";
    });
    if (result === "missing") return reply.code(404).send({ error: "Участие в чате не найдено" });
    if (result === "owner") return reply.code(409).send({ error: "Владелец должен передать права или удалить сообщество" });
    return { ok: true };
  });
}
