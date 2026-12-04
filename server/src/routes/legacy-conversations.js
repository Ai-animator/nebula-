import { createHash } from "node:crypto";
import { z } from "zod";
import { inTransaction, pool } from "../db.js";
import { fetchFirestoreDocument, listFirestoreCollection, verifyFreshFirebaseToken } from "../firebase-legacy.js";

const importSchema = z.object({
  idToken: z.string().min(100).max(8192),
  peerLegacyProfileId: z.string().trim().min(1).max(254).refine(value => !value.includes("/"))
}).strict();
const envelopeSchema = z.object({
  iv: z.string().regex(/^[A-Za-z0-9+/=_-]{16,64}$/),
  ct: z.string().regex(/^[A-Za-z0-9+/=_-]{16,500000}$/)
}).strict();

function legacyDmTopic(id1, id2) {
  const pair = [String(id1), String(id2)].sort().join("_");
  let hash = 0;
  for (let i = 0; i < pair.length; i++) hash = ((hash << 5) - hash + pair.charCodeAt(i)) | 0;
  return "nebula_dm_v30_" + Math.abs(hash).toString(36) + "_" + pair.replace(/[^a-z0-9]/gi, "").slice(0, 24);
}
function firestoreNumber(value) {
  if (value?.integerValue !== undefined) return Number(value.integerValue);
  if (value?.doubleValue !== undefined) return Number(value.doubleValue);
  return NaN;
}
function legacyMessageId(value) {
  const id = String(value || "");
  return id.length > 120 ? "legacy_" + createHash("sha256").update(id).digest("hex") : id;
}

export async function legacyConversationRoutes(app) {
  app.post("/migration/import-dm", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 3, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = importSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Укажите токен Firebase и ID старого собеседника" });

    let firebaseIdentity;
    try {
      firebaseIdentity = await verifyFreshFirebaseToken(parsed.data.idToken);
    } catch (error) {
      return reply.code(error.statusCode || 401).send({ error: error.message });
    }

    const mappings = await pool.query(
      `SELECT provider_subject,legacy_profile_id,public_id
         FROM legacy_identities
        WHERE provider='firebase'
          AND (public_id=$1 OR legacy_profile_id=$2)`,
      [request.auth.publicId, parsed.data.peerLegacyProfileId]
    );
    const self = mappings.rows.find(row => row.public_id === request.auth.publicId);
    const peer = mappings.rows.find(row => row.legacy_profile_id === parsed.data.peerLegacyProfileId);
    if (!self || self.provider_subject !== firebaseIdentity.uid || !self.legacy_profile_id) {
      return reply.code(403).send({ error: "Текущий Firebase-аккаунт не связан с этой учётной записью NEBULA" });
    }
    if (!peer || !peer.legacy_profile_id) return reply.code(409).send({ error: "Собеседник ещё не привязал старый аккаунт Firebase к новой NEBULA" });
    if (peer.public_id === request.auth.publicId || peer.legacy_profile_id === self.legacy_profile_id) {
      return reply.code(400).send({ error: "Нельзя перенести личный чат с самим собой" });
    }

    const topic = legacyDmTopic(self.legacy_profile_id, peer.legacy_profile_id);
    const pairKey = [request.auth.publicId, peer.public_id].sort().join(":");
    let conversationId;
    try {
      conversationId = await inTransaction(async client => {
        const users = await client.query(
          "SELECT public_id FROM app_users WHERE public_id=ANY($1::text[]) AND disabled_at IS NULL",
          [[request.auth.publicId, peer.public_id]]
        );
        if (users.rowCount !== 2) throw Object.assign(new Error("Один из аккаунтов недоступен"), { statusCode: 404 });
        await client.query(
          "INSERT INTO conversations(kind,dm_pair_key,created_by) VALUES('dm',$1,$2) ON CONFLICT(dm_pair_key) DO NOTHING",
          [pairKey, request.auth.publicId]
        );
        const found = await client.query("SELECT conversation_id FROM conversations WHERE dm_pair_key=$1", [pairKey]);
        const id = found.rows[0].conversation_id;
        await client.query(
          `INSERT INTO conversation_members(conversation_id,public_id,role)
           VALUES($1,$2,'member'),($1,$3,'member')
           ON CONFLICT(conversation_id,public_id) DO UPDATE SET left_at=NULL`,
          [id, request.auth.publicId, peer.public_id]
        );
        const mapping = await client.query(
          `INSERT INTO legacy_conversation_mappings(provider,legacy_topic_id,conversation_id,kind,imported_by)
           VALUES('firebase',$1,$2,'dm',$3)
           ON CONFLICT(provider,legacy_topic_id) DO NOTHING
           RETURNING conversation_id`,
          [topic, id, request.auth.publicId]
        );
        const existing = mapping.rowCount
          ? id
          : (await client.query(
              "SELECT conversation_id FROM legacy_conversation_mappings WHERE provider='firebase' AND legacy_topic_id=$1",
              [topic]
            )).rows[0]?.conversation_id;
        if (existing !== id) throw Object.assign(new Error("Старый чат уже привязан к другой новой переписке"), { statusCode: 409 });
        return id;
      });
    } catch (error) {
      return reply.code(error.statusCode || 500).send({ error: error.message || "Не удалось создать новую переписку" });
    }

    let documents;
    try {
      documents = await listFirestoreCollection(
        parsed.data.idToken,
        ["t", topic, "p"],
        10000
      );
    } catch (error) {
      return reply.code(error.statusCode || 503).send({ error: error.message || "Не удалось прочитать старую переписку" });
    }

    documents.sort((a, b) => firestoreNumber(a.fields?.ts) - firestoreNumber(b.fields?.ts));
    const senderByLegacyId = new Map([
      [self.legacy_profile_id, { publicId: self.public_id, firebaseUid: self.provider_subject }],
      [peer.legacy_profile_id, { publicId: peer.public_id, firebaseUid: peer.provider_subject }]
    ]);
    let imported = 0;
    let latestTs = 0;
    const insertResult = await inTransaction(async client => {
      for (const document of documents) {
        const fields = document.fields || {};
        const senderUid = fields.uid?.stringValue || "";
        const raw = fields.d?.stringValue;
        if (!raw || !senderUid) continue;
        let packet;
        try { packet = JSON.parse(raw); } catch { continue; }
        if (packet?.type !== "msg" || !packet.msg || typeof packet.msg !== "object") continue;
        const message = packet.msg;
        const sender = senderByLegacyId.get(String(message.fromId || ""));
        if (!sender || sender.firebaseUid !== senderUid) continue;
        const envelope = envelopeSchema.safeParse(message.e);
        if (!envelope.success) continue;
        const timestamp = Number(message.ts || firestoreNumber(fields.ts));
        if (!Number.isFinite(timestamp) || timestamp <= 0 || timestamp > Date.now() + 60_000) continue;
        const clientMessageId = legacyMessageId(message.id);
        if (!clientMessageId) continue;
        const inserted = await client.query(
          `INSERT INTO conversation_messages(
             conversation_id,sender_public_id,client_message_id,envelope,created_at
           )
           VALUES($1,$2,$3,$4::jsonb,to_timestamp($5 / 1000.0))
           ON CONFLICT(conversation_id,sender_public_id,client_message_id) DO NOTHING
           RETURNING message_seq`,
          [conversationId, sender.publicId, clientMessageId, JSON.stringify(envelope.data), timestamp]
        );
        if (inserted.rowCount) {
          imported++;
          latestTs = Math.max(latestTs, timestamp);
        }
      }
      await client.query(
        `UPDATE legacy_conversation_mappings
            SET imported_count=imported_count+$2,last_imported_at=now()
          WHERE provider='firebase' AND legacy_topic_id=$1`,
        [topic, imported]
      );
      if (latestTs) {
        await client.query(
          "UPDATE conversations SET updated_at=GREATEST(updated_at,to_timestamp($2 / 1000.0)) WHERE conversation_id=$1",
          [conversationId, latestTs]
        );
      }
      return imported;
    });

    return {
      ok: true,
      conversationId,
      importedCount: insertResult,
      scannedCount: documents.length,
      note: "Перенесены только зашифрованные сообщения из личной переписки; открытый текст сервер не получает."
    };
  });

  // Import legacy group/channel metadata and only those members who have
  // independently linked their Firebase identity to a new NEBULA account.
  // Legacy room message bodies are deliberately not imported here: their
  // PBKDF2 room-key format is different from the new AES-GCM envelope format.
  const roomImportSchema = z.object({
    idToken: z.string().min(100).max(8192),
    roomId: z.string().trim().min(1).max(180).regex(/^[A-Za-z0-9_-]+$/)
  }).strict();

  app.post("/migration/import-room", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 3, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = roomImportSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Укажите токен Firebase и ID старого сообщества" });

    let identity;
    try {
      identity = await verifyFreshFirebaseToken(parsed.data.idToken);
    } catch (error) {
      return reply.code(error.statusCode || 401).send({ error: error.message });
    }

    let roomDocument, memberDocuments;
    try {
      [roomDocument, memberDocuments] = await Promise.all([
        fetchFirestoreDocument(parsed.data.idToken, ["rooms", parsed.data.roomId]),
        listFirestoreCollection(parsed.data.idToken, ["rooms", parsed.data.roomId, "members"], 500)
      ]);
    } catch (error) {
      return reply.code(error.statusCode || 503).send({ error: error.message || "Не удалось прочитать старое сообщество" });
    }
    if (!roomDocument) return reply.code(404).send({ error: "Старое сообщество не найдено" });

    const fields = roomDocument.fields || {};
    const ownerUid = fields.ownerUid?.stringValue || "";
    const title = String(fields.title?.stringValue || "").trim();
    const isChannel = fields.channel?.booleanValue === true;
    if (!ownerUid || !title || title.length > 80) {
      return reply.code(422).send({ error: "Старое сообщество содержит некорректные данные" });
    }

    const memberRows = memberDocuments.map(document => {
      const memberFields = document.fields || {};
      const documentId = String(document.name || "").split("/").pop();
      const uid = memberFields.uid?.stringValue || documentId;
      const role = memberFields.role?.stringValue || "member";
      return { uid, documentId, role };
    }).filter(member => member.uid && member.uid === member.documentId &&
      ["owner", "admin", "member"].includes(member.role));

    const currentMember = memberRows.find(member => member.uid === identity.uid);
    if (!currentMember) {
      return reply.code(403).send({ error: "Вы не состоите в этом старом сообществе" });
    }

    const legacyUids = [...new Set(memberRows.map(member => member.uid))];
    const linked = await pool.query(
      `SELECT li.provider_subject, li.legacy_profile_id, li.public_id
         FROM legacy_identities li
         JOIN app_users u ON u.public_id=li.public_id AND u.disabled_at IS NULL
        WHERE li.provider='firebase' AND li.provider_subject=ANY($1::text[])`,
      [legacyUids]
    );
    const byUid = new Map(linked.rows.map(row => [row.provider_subject, row]));
    const self = linked.rows.find(row =>
      row.provider_subject === identity.uid && row.public_id === request.auth.publicId
    );
    if (!self || !self.legacy_profile_id) {
      return reply.code(403).send({ error: "Сначала привяжите этот Firebase-аккаунт к текущему аккаунту NEBULA" });
    }

    const owner = byUid.get(ownerUid);
    if (!owner) {
      return reply.code(409).send({ error: "Владелец сообщества ещё не привязал старый аккаунт. Перенос сообщества пока невозможен" });
    }
    const ownerMember = memberRows.find(member => member.uid === ownerUid);
    if (!ownerMember || ownerMember.role !== "owner") {
      return reply.code(422).send({ error: "В старом сообществе не подтверждена роль владельца" });
    }

    const mappedMembers = memberRows
      .map(member => ({ member, account: byUid.get(member.uid) }))
      .filter(item => item.account)
      .map(({ member, account }) => ({
        publicId: account.public_id,
        role: member.uid === ownerUid ? "owner" : member.role === "admin" ? "admin" : "member"
      }));
    if (!mappedMembers.some(member => member.publicId === request.auth.publicId)) {
      return reply.code(403).send({ error: "Текущий аккаунт не найден среди перенесённых участников" });
    }

    try {
      const result = await inTransaction(async client => {
        await client.query(
          `INSERT INTO conversations(kind,title,created_by)
           VALUES($1,$2,$3)
           ON CONFLICT DO NOTHING`,
          [isChannel ? "channel" : "group", title, owner.public_id]
        );

        // Reuse a previous import if one exists. The legacy room ID is the
        // exact topic ID used by the old client, not a user-supplied chat ID.
        const existing = await client.query(
          "SELECT conversation_id,kind FROM legacy_conversation_mappings WHERE provider='firebase' AND legacy_topic_id=$1 FOR UPDATE",
          [parsed.data.roomId]
        );
        let conversationId;
        if (existing.rowCount) {
          if (existing.rows[0].kind !== (isChannel ? "channel" : "group")) {
            throw Object.assign(new Error("Старое сообщество уже связано с перепиской другого типа"), { statusCode: 409 });
          }
          conversationId = existing.rows[0].conversation_id;
        } else {
          const created = await client.query(
            `SELECT conversation_id FROM conversations
              WHERE kind=$1 AND title=$2 AND created_by=$3
                AND created_at=(SELECT max(created_at) FROM conversations WHERE kind=$1 AND title=$2 AND created_by=$3)
              LIMIT 1`,
            [isChannel ? "channel" : "group", title, owner.public_id]
          );
          conversationId = created.rows[0]?.conversation_id;
          if (!conversationId) throw new Error("Не удалось создать новую переписку");
          await client.query(
            `INSERT INTO legacy_conversation_mappings(provider,legacy_topic_id,conversation_id,kind,imported_by)
             VALUES('firebase',$1,$2,$3,$4)`,
            [parsed.data.roomId, conversationId, isChannel ? "channel" : "group", request.auth.publicId]
          );
        }

        let importedMembers = 0;
        for (const member of mappedMembers) {
          const inserted = await client.query(
            `INSERT INTO conversation_members(conversation_id,public_id,role)
             VALUES($1,$2,$3)
             ON CONFLICT(conversation_id,public_id) DO NOTHING`,
            [conversationId, member.publicId, member.role]
          );
          importedMembers += inserted.rowCount;
        }
        await client.query(
          `UPDATE legacy_conversation_mappings
              SET last_imported_at=now()
            WHERE provider='firebase' AND legacy_topic_id=$1`,
          [parsed.data.roomId]
        );
        return { conversationId, importedMembers };
      });

      return {
        ok: true,
        conversationId: result.conversationId,
        importedMemberCount: result.importedMembers,
        scannedMemberCount: memberRows.length,
        skippedUnlinkedMemberCount: memberRows.length - mappedMembers.length,
        messagesImported: false,
        note: "Перенесены только сообщество и участники, чьи аккаунты уже привязаны. Старые сообщения комнаты пока не переносятся из-за отдельного формата шифрования."
      };
    } catch (error) {
      if (error.statusCode) return reply.code(error.statusCode).send({ error: error.message });
      if (error.code === "23505") return reply.code(409).send({ error: "Это старое сообщество уже перенесено в другой аккаунт" });
      throw error;
    }
  });

}
