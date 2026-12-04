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
const firestoreNumber = value => {
  if (value?.integerValue !== undefined) return Number(value.integerValue);
  if (value?.doubleValue !== undefined) return Number(value.doubleValue);
  return NaN;
};
const envelopeSchema = z.object({
  iv: z.string().regex(/^[A-Za-z0-9+/=_-]{16,64}$/),
  ct: z.string().regex(/^[A-Za-z0-9+/=_-]{16,500000}$/)
}).strict();
function legacyMessageId(value) {
  const id = String(value || "");
  return id.length > 120 ? "legacy_" + createHash("sha256").update(id).digest("hex") : id;
}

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
          // A member may have linked their old Firebase account after the first
          // import. Add newly verified legacy members on a later idempotent pass.
          for (const roomMember of members.values()) {
            await client.query(
              `INSERT INTO conversation_members(conversation_id,public_id,role)
               VALUES($1,$2,$3) ON CONFLICT(conversation_id,public_id) DO NOTHING`,
              [existing.rows[0].conversation_id, roomMember.publicId, roomMember.role]
            );
          }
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

      // The room message payloads are already AES-GCM ciphertext. Copy envelopes
      // byte-for-byte; the old PBKDF2 room code remains client-held and is never
      // sent to this API or stored in PostgreSQL.
      let messageDocuments;
      try {
        messageDocuments = await listFirestoreCollection(parsed.data.idToken, ["t", roomId, "p"], 10000);
      } catch (error) {
        return reply.code(error.statusCode || 503).send({ error: error.message || "Не удалось прочитать старые сообщения сообщества" });
      }

      const senderByLegacyId = new Map(
        [...byUid.values()]
          .filter(row => row.legacy_profile_id && members.has(row.public_id))
          .map(row => [row.legacy_profile_id, row])
      );
      const candidates = [];
      for (const document of messageDocuments) {
        const fields = document.fields || {};
        const firebaseUid = firestoreString(fields.uid);
        const raw = firestoreString(fields.d);
        if (!firebaseUid || !raw) continue;
        let packet;
        try { packet = JSON.parse(raw); } catch { continue; }
        if (packet?.type !== "msg" || !packet.msg || typeof packet.msg !== "object") continue;
        const message = packet.msg;
        const sender = senderByLegacyId.get(String(message.fromId || ""));
        if (!sender || sender.provider_subject !== firebaseUid) continue;
        const envelope = envelopeSchema.safeParse(message.e);
        if (!envelope.success) continue;
        const timestamp = Number(message.ts || firestoreNumber(fields.ts));
        if (!Number.isFinite(timestamp) || timestamp <= 0 || timestamp > Date.now() + 60_000) continue;
        const clientMessageId = legacyMessageId(message.id);
        if (!clientMessageId) continue;
        candidates.push({ senderPublicId: sender.public_id, clientMessageId, envelope: envelope.data, timestamp });
      }
      candidates.sort((a, b) => a.timestamp - b.timestamp);

      let importedMessages = 0;
      let latestTimestamp = 0;
      await inTransaction(async client => {
        for (const message of candidates) {
          const inserted = await client.query(
            `INSERT INTO conversation_messages(
               conversation_id,sender_public_id,client_message_id,envelope,created_at
             ) VALUES($1,$2,$3,$4::jsonb,to_timestamp($5 / 1000.0))
             ON CONFLICT(conversation_id,sender_public_id,client_message_id) DO NOTHING
             RETURNING message_seq`,
            [result.conversationId, message.senderPublicId, message.clientMessageId,
              JSON.stringify(message.envelope), message.timestamp]
          );
          if (inserted.rowCount) {
            importedMessages++;
            latestTimestamp = Math.max(latestTimestamp, message.timestamp);
          }
        }
        await client.query(
          `UPDATE legacy_conversation_mappings
              SET imported_count=imported_count+$2,last_imported_at=now()
            WHERE provider='firebase' AND legacy_topic_id=$1`,
          [roomId, importedMessages]
        );
        if (latestTimestamp) {
          await client.query(
            "UPDATE conversations SET updated_at=GREATEST(updated_at,to_timestamp($2 / 1000.0)) WHERE conversation_id=$1",
            [result.conversationId, latestTimestamp]
          );
        }
      });

      return reply.code(result.status === "created" ? 201 : 200).send({
        ok: true,
        conversationId: result.conversationId,
        kind,
        title,
        importedMembers: result.status === "created" ? members.size : undefined,
        inviteCode: result.status === "created" ? inviteCode : undefined,
        importedMessages,
        alreadyImported: result.status === "existing",
        encryption: { algorithm: "AES-GCM", kdf: "PBKDF2", hash: "SHA-256", iterations: 100000, salt: "nebula-room", codeRequiredOnClient: true },
        note: "Перенесены подтверждённые участники и зашифрованные сообщения без расшифровки. Старый код комнаты остаётся только на устройствах участников и нужен для чтения истории."
      });
    } catch (error) {
      request.log.error({ err: error }, "Legacy room import failed");
      return reply.code(error.statusCode || 500).send({ error: "Не удалось безопасно перенести сообщество" });
    }
  });
}
