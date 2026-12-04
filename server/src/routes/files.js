import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { HeadObjectCommand, PutObjectCommand, GetObjectCommand } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { pool } from "../db.js";
import { requireStorage, s3, storageBucket } from "../storage.js";

const createSchema = z.object({
  conversationId: z.string().uuid(),
  encryptedSize: z.number().int().min(1).max(419430400),
  contentType: z.string().trim().min(1).max(120),
  originalName: z.string().trim().min(1).max(255)
}).strict();
const fileParams = z.object({ fileId: z.string().uuid() });
const legacyLinkSchema = z.object({
  legacyUrl: z.string().url().max(2048).optional(),
  ciphertextHash: z.string().regex(/^[a-f0-9]{64}$/).optional()
}).strict().refine(value => Boolean(value.legacyUrl) !== Boolean(value.ciphertextHash));
const legacyResolveSchema = z.object({
  conversationId: z.string().uuid(),
  urlHash: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  ciphertextHash: z.string().regex(/^[a-f0-9]{64}$/).optional()
}).strict().refine(value => Boolean(value.urlHash) !== Boolean(value.ciphertextHash));

function normalizeLegacyAttachmentUrl(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== "https:" || url.origin !== "https://ntfy.sh" ||
      url.username || url.password || url.search || url.hash || url.pathname === "/") return null;
  return url.href;
}
const epoch = value => new Date(value).getTime();

async function memberOf(conversationId, publicId) {
  const result = await pool.query(
    `SELECT 1 FROM conversation_members
      WHERE conversation_id=$1 AND public_id=$2 AND left_at IS NULL`,
    [conversationId, publicId]
  );
  return result.rowCount > 0;
}

export async function fileRoutes(app) {
  app.post("/files/:fileId/legacy-link", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 30, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    const params = fileParams.safeParse(request.params);
    const parsed = legacyLinkSchema.safeParse(request.body);
    if (!params.success || !parsed.success) {
      return reply.code(400).send({ error: "Некорректные параметры привязки старого файла" });
    }
    const legacyUrl = parsed.data.legacyUrl ? normalizeLegacyAttachmentUrl(parsed.data.legacyUrl) : null;
    const ciphertextHash = parsed.data.ciphertextHash || null;
    if (parsed.data.legacyUrl && !legacyUrl) {
      return reply.code(400).send({ error: "Разрешены только прямые ссылки ntfy.sh без перенаправлений" });
    }

    const owned = await pool.query(
      `SELECT f.conversation_id
         FROM conversation_files f
         JOIN conversation_members m
           ON m.conversation_id=f.conversation_id
          AND m.public_id=$2 AND m.left_at IS NULL
        WHERE f.file_id=$1 AND f.owner_public_id=$2 AND f.status='ready'`,
      [params.data.fileId, request.auth.publicId]
    );
    if (!owned.rowCount) return reply.code(404).send({ error: "Готовый файл не найден" });

    const conversationId = owned.rows[0].conversation_id;
    if (legacyUrl) {
      const urlHash = createHash("sha256").update(legacyUrl).digest("hex");
      await pool.query(
        `INSERT INTO conversation_legacy_files(conversation_id,legacy_url_hash,file_id,created_by)
         VALUES($1,$2,$3,$4) ON CONFLICT(conversation_id,legacy_url_hash) DO NOTHING`,
        [conversationId, urlHash, params.data.fileId, request.auth.publicId]
      );
      const linked = await pool.query(
        "SELECT file_id FROM conversation_legacy_files WHERE conversation_id=$1 AND legacy_url_hash=$2",
        [conversationId, urlHash]
      );
      if (linked.rows[0]?.file_id !== params.data.fileId) {
        return reply.code(409).send({ error: "Эта старая ссылка уже привязана к другому файлу" });
      }
      return { ok: true, conversationId, fileId: params.data.fileId, urlHash };
    }

    await pool.query(
      `INSERT INTO conversation_legacy_files(conversation_id,legacy_ciphertext_hash,file_id,created_by)
       VALUES($1,$2,$3,$4) ON CONFLICT(conversation_id,legacy_ciphertext_hash) DO NOTHING`,
      [conversationId, ciphertextHash, params.data.fileId, request.auth.publicId]
    );
    const linked = await pool.query(
      "SELECT file_id FROM conversation_legacy_files WHERE conversation_id=$1 AND legacy_ciphertext_hash=$2",
      [conversationId, ciphertextHash]
    );
    if (linked.rows[0]?.file_id !== params.data.fileId) {
      return reply.code(409).send({ error: "Эти данные старого файла уже привязаны к другому объекту" });
    }
    return { ok: true, conversationId, fileId: params.data.fileId, ciphertextHash };
  });

  app.get("/files/legacy-resolve", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 120, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    const parsed = legacyResolveSchema.safeParse(request.query);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректные параметры поиска старого файла" });
    if (!await memberOf(parsed.data.conversationId, request.auth.publicId)) {
      return reply.code(404).send({ error: "Чат не найден" });
    }
    const found = await pool.query(
      `SELECT f.file_id,f.encrypted_size,f.content_type,f.original_name
         FROM conversation_legacy_files l
         JOIN conversation_files f ON f.file_id=l.file_id AND f.status='ready'
        WHERE l.conversation_id=$1
          AND (($2::text IS NOT NULL AND l.legacy_url_hash=$2)
            OR ($3::text IS NOT NULL AND l.legacy_ciphertext_hash=$3))`,
      [parsed.data.conversationId, parsed.data.urlHash || null, parsed.data.ciphertextHash || null]
    );
    if (!found.rowCount) return reply.code(404).send({ error: "Перенесённый файл не найден" });
    const file = found.rows[0];
    return { file: { id: file.file_id, size: Number(file.encrypted_size), contentType: file.content_type, name: file.original_name } };
  });
  app.post("/files/upload-url", {
    preHandler: app.authenticate,
    config: { rateLimit: { max: 30, timeWindow: "1 minute" } }
  }, async (request, reply) => {
    requireStorage();
    const parsed = createSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректные параметры файла" });
    if (!await memberOf(parsed.data.conversationId, request.auth.publicId)) {
      return reply.code(404).send({ error: "Чат не найден" });
    }
    const fileId = randomUUID();
    const objectKey = `encrypted/${parsed.data.conversationId}/${fileId}`;
    const contentType = parsed.data.contentType.replace(/[\r\n]/g, "").slice(0, 120);
    const originalName = parsed.data.originalName.replace(/[\r\n\\/]/g, "_").slice(0, 255);
    const inserted = await pool.query(
      `INSERT INTO conversation_files(
         file_id,conversation_id,owner_public_id,object_key,encrypted_size,content_type,original_name
       ) VALUES($1,$2,$3,$4,$5,$6,$7)
       RETURNING created_at,expires_at`,
      [fileId, parsed.data.conversationId, request.auth.publicId, objectKey,
       parsed.data.encryptedSize, contentType, originalName]
    );
    const command = new PutObjectCommand({
      Bucket: storageBucket,
      Key: objectKey,
      ContentType: "application/octet-stream",
      ContentLength: parsed.data.encryptedSize,
      Metadata: { "nebula-file-id": fileId, "nebula-owner": request.auth.publicId }
    });
    const uploadUrl = await getSignedUrl(s3, command, { expiresIn: 600 });
    return reply.code(201).send({
      fileId, uploadUrl, method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      expiresAt: epoch(inserted.rows[0].expires_at)
    });
  });

  app.post("/files/:fileId/complete", { preHandler: app.authenticate }, async (request, reply) => {
    requireStorage();
    const params = fileParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный ID файла" });
    const found = await pool.query(
      `SELECT file_id,object_key,encrypted_size,content_type,original_name,status,expires_at
         FROM conversation_files
        WHERE file_id=$1 AND owner_public_id=$2`,
      [params.data.fileId, request.auth.publicId]
    );
    const file = found.rows[0];
    if (!file || file.status === "deleted") return reply.code(404).send({ error: "Файл не найден" });
    if (file.status === "ready") return { ok: true, file: { id: file.file_id, size: Number(file.encrypted_size), contentType: file.content_type, name: file.original_name } };
    if (new Date(file.expires_at).getTime() < Date.now()) return reply.code(410).send({ error: "Срок загрузки истёк" });
    let head;
    try {
      head = await s3.send(new HeadObjectCommand({ Bucket: storageBucket, Key: file.object_key }));
    } catch {
      return reply.code(409).send({ error: "Файл ещё не загружен" });
    }
    if (Number(head.ContentLength) !== Number(file.encrypted_size) ||
        head.Metadata?.["nebula-file-id"] !== file.file_id ||
        head.Metadata?.["nebula-owner"] !== request.auth.publicId) {
      return reply.code(422).send({ error: "Загруженный файл не прошёл проверку размера и владельца" });
    }
    await pool.query(
      "UPDATE conversation_files SET status='ready',ready_at=now() WHERE file_id=$1 AND owner_public_id=$2 AND status='pending'",
      [file.file_id, request.auth.publicId]
    );
    return {
      ok: true,
      file: { id: file.file_id, size: Number(file.encrypted_size), contentType: file.content_type, name: file.original_name }
    };
  });

  app.get("/files/:fileId/download-url", { preHandler: app.authenticate }, async (request, reply) => {
    requireStorage();
    const params = fileParams.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: "Некорректный ID файла" });
    const found = await pool.query(
      `SELECT file_id,conversation_id,object_key,encrypted_size,content_type,original_name
         FROM conversation_files WHERE file_id=$1 AND status='ready'`,
      [params.data.fileId]
    );
    const file = found.rows[0];
    if (!file || !await memberOf(file.conversation_id, request.auth.publicId)) {
      return reply.code(404).send({ error: "Файл не найден" });
    }
    const downloadUrl = await getSignedUrl(
      s3,
      new GetObjectCommand({ Bucket: storageBucket, Key: file.object_key, ResponseContentType: "application/octet-stream" }),
      { expiresIn: 300 }
    );
    return {
      downloadUrl,
      expiresIn: 300,
      file: { id: file.file_id, size: Number(file.encrypted_size), contentType: file.content_type, name: file.original_name }
    };
  });
}
