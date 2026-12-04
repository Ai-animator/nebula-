import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";
import { fetchFirestoreDocument, listFirestoreCollection, verifyFreshFirebaseToken } from "../firebase-legacy.js";

const importSchema = z.object({
  idToken: z.string().min(100).max(8192),
  legacyRoomId: z.string().trim().min(1).max(180).regex(/^[A-Za-z0-9_-]+$/)
}).strict();

const hashInvite = value => createHash("sha256").update(value).digest("hex");
const firestoreString = value => typeof value?.stringValue === "string" ? value.stringValue : "";
const firestoreBool = value => value?.booleanValue === true;

export async function legacyRoomRoutes(app) {
  app.post("/migration/import-room", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 3, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = importSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Укажите токен Firebase и ID старого сообщества" });

    let identity;
    try {
      identity = await verifyFreshFirebaseToken(parsed.data.idToken);
    } catch (error) {
      return reply.code(error.statusCode || 401).send({ error: error.message });
    }

    const linked = await pool.query(
      `SELECT provider_subject,legacy_profile_id,public_id
         FROM legacy_identities
        WHERE provider='firebase'
          AND (public_id=$1 OR provider_subject=$2)`,
      [request.auth.publicId, identity.uid]
    );
    const self = linked.rows.find(row => row.public_id === request.auth.publicId);
    if (!self || self.provider_subject !== identity.uid || !self.legacy_profile_id) {
      return reply.code(403).send({ error: "Сначала привяжите этот Firebase-аккаунт к NEBULA" });
    }

    const roomId = parsed.data.legacyRoomId;
    let roomDocument, ownMemberDocument, memberDocuments;
    try {
      [roomDocument, ownMemberDocument, memberDocuments] = await Promise.all([
        fetchFirestoreDocument(parsed.data.idToken, ["rooms", roomId]),
        fetchFirestoreDocument(parsed.data.idToken, ["rooms", roomId, "members", identity.uid]),
        listFirestoreCollection(parsed.data.idToken, ["rooms", roomId, "members"], 500)
      ]);
    } catch (error) {
      return reply.code(error.statusCode || 503).send({ error: error.message || "Не удалось прочитать старое сообщество" });
    }

    if (!roomDocument || !ownMemberDocument) {
      return reply.code(403).send({ error: "Вы не состоите в этом старом сообществе или оно недоступно" });
    }
    const room = roomDocument.fields || {};
    const ownerUid = firestoreString(room.ownerUid);
    const title = firestoreString(room.title).trim().slice(0, 80);
    if (!ownerUid || !title || firestoreString(ownMemberDocument.fields?.uid) !== identity.uid) {
      return reply.code(409).send({ error: "Старое сообщество имеет неполные или некорректные данные" });
    }

    const mappingRows = await pool.query(
      `SELECT provider_subject,public_id,legacy_profile_id
         FROM legacy_identities
        WHERE provider='firebase' AND provider_subject = ANY($1::text[])`,
      [[...new Set([ownerUid, ...memberDocuments.map(doc => {
        const name = String(doc.name || "");
        return name.slice(name.lastIndexOf("/") + 1);
      })])]]
    );
    const byUid = new Map(mappingRows.rows.map(row => [row.provider_subject, row]));
    const owner = byUid.get(ownerUid);
    if (!owner || !owner.legacy_profile_id) {
      return reply.code(409).send({ error: "Аккаунт владельца сообщества ещё не привязан к новой NEBULA" });
    }

    const members = new Map();
    for (const document of memberDocuments) {
      const fields = document.fields || {};
      const uid = String(document.name || "").split("/").pop();
      if (!uid || firestoreString(fields.uid) !== uid) continue;
      const mapped = byUid.get(uid);
      if (!mapped) continue;
      const rawRole = firestoreString(fields.role);
      const role = uid === ownerUid ? "owner" : rawRole === "admin" ? "admin" : "member";
      members.set(mapped.public_id, { publicId: mapped.public_id, role });
    }
    if (!members.has(request.auth.publicId) || !members.has(owner.public_id)) {
      return reply.code(409).send({ error: "Не удалось подтвердить участников или владельца старого сообщества" });
    }
    members.set(owner.public_id, { publicId: owner.public_id, role: "owner" });

    const kind = firestoreBool(room.channel) ? "channel" : "group";
    const inviteCode = randomBytes(24).toString("base64url");
    try {
      const result = await inTransaction(async client => {
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["firebase-room:" + roomId]);
        const existing = await client.query(
          "SELECT conversation_id,kind FROM legacy_conversation_mappings WHERE provider='firebase' AND legacy_topic_id=$1 FOR UPDATE",
          [roomId]
        );
        if (existing.rowCount) {
          if (existing.rows[0].kind !== kind) return { status: "conflict" };
          const member = await client.query(
            "SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL",
            [existing.rows[0].conversation_id, request.auth.publicId]
          );
          if (!member.rowCount) return { status: "not-member" };
          return { status: "existing", conversationId: existing.rows[0].conversation_id };
        }

        const created = await client.query(
          `INSERT INTO conversations(kind,title,created_by,invite_token_hash)
           VALUES($1,$2,$3,$4) RETURNING conversation_id`,
          [kind, title, owner.public_id, hashInvite(inviteCode)]
        );
        const conversationId = created.rows[0].conversation_id;
        for (const member of members.values()) {
          await client.query(
            "INSERT INTO conversation_members(conversation_id,public_id,role) VALUES($1,$2,$3)",
            [conversationId, member.publicId, member.role]
          );
        }
        await client.query(
          `INSERT INTO legacy_conversation_mappings(provider,legacy_topic_id,conversation_id,kind,imported_by)
           VALUES('firebase',$1,$2,$3,$4)`,
          [roomId, conversationId, kind, request.auth.publicId]
        );
        return { status: "created", conversationId };
      });

      if (result.status === "conflict") return reply.code(409).send({ error: "Старое сообщество уже связано с другим типом чата" });
      if (result.status === "not-member") return reply.code(403).send({ error: "Вы не состоите в уже перенесённом сообществе" });
      return reply.code(result.status === "created" ? 201 : 200).send({
        ok: true,
        conversationId: result.conversationId,
        kind,
        title,
        importedMembers: result.status === "created" ? members.size : undefined,
        inviteCode: result.status === "created" ? inviteCode : undefined,
        alreadyImported: result.status === "existing",
        note: "Перенесены название и подтверждённые участники. Старые сообщения сообщества не перенесены: для них требуется отдельный перенос ключа шифрования комнаты."
      });
    } catch (error) {
      request.log.error({ err: error }, "Legacy room import failed");
      return reply.code(error.statusCode || 500).send({ error: "Не удалось безопасно перенести сообщество" });
    }
  });
}
