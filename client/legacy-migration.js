import { migrateLegacyAccount, importLegacyDirectMessages, importLegacyOnlineRoom, deriveLegacyRoomKey, deriveDirectMessageKey, decryptEnvelope as decryptApiEnvelope } from "./nebula-api.js";
import { migrateLegacyEncryptedFile, resolveLegacyEncryptedFile } from "./legacy-file-migration.js";

const MAX_MESSAGES = 10000;
const MAX_PAGES = 100;

export async function migrateLegacyConversationAttachments({
  api, conversationId, decryptEnvelope, pageSize = 100,
  maxMessages = MAX_MESSAGES, includeVanish = false, onProgress
} = {}) {
  if (!api?.authenticated || typeof api.listMessages !== "function" ||
      typeof decryptEnvelope !== "function" ||
      typeof api.uploadEncryptedFile !== "function") {
    throw new TypeError("Нужны авторизованный API и функция расшифровки старых сообщений на устройстве");
  }
  if (typeof conversationId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(conversationId)) {
    throw new TypeError("Некорректный ID новой переписки");
  }
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 200 ||
      !Number.isInteger(maxMessages) || maxMessages < 1 || maxMessages > MAX_MESSAGES) {
    throw new RangeError("Некорректные ограничения переноса");
  }

  const result = { scanned: 0, attachments: 0, migrated: 0, alreadyPresent: 0, skippedVanish: 0, failed: [] };
  let cursor = "0";
  for (let page = 0; page < MAX_PAGES && result.scanned < maxMessages; page++) {
    const requestedAfter = cursor;
    const batch = await api.listMessages(conversationId, {
      after: requestedAfter, limit: Math.min(pageSize, maxMessages - result.scanned)
    });
    const messages = Array.isArray(batch?.messages) ? batch.messages : [];
    if (!messages.length) break;

    for (const message of messages) {
      result.scanned++;
      let decoded;
      try { decoded = await decryptEnvelope(message.e, message); }
      catch (error) {
        result.failed.push({ messageId: message.id, reason: "decrypt", error: String(error?.message || error) });
        continue;
      }
      if (decoded?.op !== "m" || decoded.kind !== "file" || !decoded.file) continue;
      result.attachments++;
      if (decoded.file.vanish && !includeVanish) {
        result.skippedVanish++;
        continue;
      }
      try {
        const migrated = await migrateLegacyEncryptedFile({
          api, conversationId, legacyFile: decoded.file
        });
        if (migrated.alreadyMigrated) result.alreadyPresent++;
        else result.migrated++;
      } catch (error) {
        result.failed.push({ messageId: message.id, reason: "attachment", error: String(error?.message || error) });
      }
      if (typeof onProgress === "function") {
        onProgress({ ...result, failed: result.failed.slice() });
      }
    }

    const nextCursor = String(batch.nextCursor || messages[messages.length - 1]?.seq || requestedAfter);
    if (!batch.nextCursor || nextCursor === requestedAfter || messages.length < pageSize) break;
    cursor = nextCursor;
  }
  return result;
}

export async function loadLegacyAttachmentFromStorage({ api, conversationId, legacyFile } = {}) {
  const mapped = await resolveLegacyEncryptedFile({ api, conversationId, legacyFile });
  if (!mapped?.id) throw new Error("Старое вложение ещё не перенесено в хранилище NEBULA");
  const downloaded = await api.downloadEncryptedFile(mapped.id);
  return {
    ...legacyFile,
    storage: "nebula-s3",
    fileId: mapped.id,
    encryptedBlob: downloaded.encryptedBlob,
    encryptedSize: downloaded.file?.size ?? downloaded.encryptedBlob.size
  };
}

export async function decryptLegacyAttachment({ key, legacyFile, encryptedBlob } = {}) {
  if (!key || !legacyFile?.iv || !(encryptedBlob instanceof Blob)) {
    throw new TypeError("Недостаточно данных для расшифровки старого вложения");
  }
  const iv = Uint8Array.from(atob(legacyFile.iv), character => character.charCodeAt(0));
  if (iv.byteLength !== 12) throw new TypeError("Некорректный AES-GCM IV старого вложения");
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    await encryptedBlob.arrayBuffer()
  );
  return new Blob([plaintext], { type: legacyFile.type || "application/octet-stream" });
}


export async function migrateLegacyAccountData({
  api, firebaseUser, legacyUser, chats, legacyDirectory,
  resolveLegacyDirectKey, includeNova = true, novaWorkerUrl, fetchImpl = globalThis.fetch, onProgress
} = {}) {
  const chatList = Array.isArray(chats) ? chats : chats && typeof chats === "object" ? Object.values(chats) : null;
  if (!api?.authenticated || !firebaseUser?.getIdToken || !legacyUser || !chatList) {
    throw new TypeError("Нужны активная сессия, старый профиль и список старых переписок");
  }
  const accountResult = await migrateLegacyAccount(api, firebaseUser, legacyUser);
  const summary = {
    account: accountResult,
    chatsScanned: chatList.length,
    chatsImported: 0,
    messagesImported: 0,
    attachmentsMigrated: 0,
    attachmentsAlreadyPresent: 0,
    attachmentsSkippedVanish: 0,
    conversations: [],
    novaImport: null,
    failures: []
  };

  for (const chat of chatList) {
    if (!chat || typeof chat !== "object") continue;
    let imported;
    let key;
    try {
      if (chat.type === "dm" && typeof chat.peerId === "string" && chat.peerId) {
        imported = await importLegacyDirectMessages(api, firebaseUser, chat.peerId);
        if (typeof resolveLegacyDirectKey === "function") {
          key = await resolveLegacyDirectKey(chat, legacyUser);
        } else {
          const peer = legacyDirectory?.[chat.peerId];
          if (!legacyUser.priv || !peer?.pub) {
            summary.failures.push({ chatId: chat.id || null, reason: "missing-direct-encryption-key" });
            continue;
          }
          const privateKey = await crypto.subtle.importKey(
            "jwk", legacyUser.priv, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]
          );
          key = await deriveDirectMessageKey(privateKey, peer.pub);
        }
      } else if (chat.type === "room" && chat.onlineRoom === true &&
                 typeof chat.id === "string" && typeof chat.code === "string") {
        imported = await importLegacyOnlineRoom(api, firebaseUser, chat.id, chat.code);
        key = await deriveLegacyRoomKey(chat.code);
      } else {
        continue;
      }

      if (!imported?.conversationId) throw new Error("Сервер не вернул ID перенесённой переписки");
      summary.chatsImported++;
      summary.messagesImported += Number(imported.importedCount ?? imported.importedMessages ?? 0);
      summary.conversations.push({
        legacyChatId: chat.id,
        conversationId: imported.conversationId,
        kind: chat.type
      });

      const attachments = await migrateLegacyConversationAttachments({
        api,
        conversationId: imported.conversationId,
        decryptEnvelope: envelope => decryptApiEnvelope(key, envelope),
        onProgress: progress => {
          if (typeof onProgress === "function") {
            onProgress({
              phase: "attachments",
              chatId: chat.id,
              conversationId: imported.conversationId,
              ...progress
            });
          }
        }
      });
      summary.attachmentsMigrated += attachments.migrated;
      summary.attachmentsAlreadyPresent += attachments.alreadyPresent;
      summary.attachmentsSkippedVanish += attachments.skippedVanish;
      for (const failure of attachments.failed) {
        summary.failures.push({ chatId: chat.id, ...failure });
      }
      if (typeof onProgress === "function") {
        onProgress({ phase: "chat-complete", chatId: chat.id, conversationId: imported.conversationId });
      }
    } catch (error) {
      summary.failures.push({
        chatId: chat.id || null,
        reason: "chat-migration",
        error: String(error?.message || error)
      });
    }
  }
  return summary;
}


export const LEGACY_NOVA_WORKER_URL =
  "https://red-recipe-27e1nebula-nova-stars.vannlegok.workers.dev";

export async function migrateLegacyNova({
  api, firebaseUser, workerUrl = LEGACY_NOVA_WORKER_URL,
  fetchImpl = globalThis.fetch
} = {}) {
  if (!api?.authenticated || typeof api.importLegacyNovaSnapshot !== "function" ||
      !firebaseUser?.getIdToken || typeof fetchImpl !== "function") {
    throw new TypeError("Нужны активная сессия NEBULA, Firebase-пользователь и клиент загрузки");
  }
  let endpoint;
  try { endpoint = new URL(workerUrl); } catch { throw new TypeError("Некорректный адрес старого NOVA Worker"); }
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password ||
      endpoint.search || endpoint.hash) {
    throw new TypeError("Экспорт NOVA разрешён только с HTTPS Worker");
  }
  const idToken = await firebaseUser.getIdToken(true);
  const response = await fetchImpl(endpoint.origin + "/migration/export", {
    method: "GET",
    headers: { Authorization: "Bearer " + idToken, Accept: "application/json" },
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer"
  });
  let exported = null;
  try { exported = await response.json(); } catch {}
  if (!response.ok || !exported?.payload || !exported?.signature) {
    throw new Error(exported?.error || "Старый NOVA Worker не выдал подписанный экспорт");
  }
  return api.importLegacyNovaSnapshot(exported.payload, exported.signature);
}
