const MAX_ENCRYPTED_FILE_BYTES = 419430400;
const LEGACY_FILE_ORIGIN = "https://ntfy.sh";
const CONVERSATION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function decodeLegacyBase64(value) {
  const input = String(value || "");
  if (!input || input.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(input)) {
    throw new TypeError("Некорректные данные старого зашифрованного файла");
  }
  const binary = atob(input);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function readLimitedBody(response, maxBytes) {
  if (!response.body?.getReader) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > maxBytes) throw new RangeError("Старое вложение превышает допустимый размер");
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new RangeError("Старое вложение превышает допустимый размер");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

function validateLegacyUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new TypeError("Некорректная ссылка старого вложения"); }
  if (url.protocol !== "https:" || url.origin !== LEGACY_FILE_ORIGIN ||
      url.username || url.password || url.hash || url.pathname === "/" ||
      url.search) {
    throw new TypeError("Разрешены только прямые ссылки на старые вложения ntfy.sh");
  }
  return url.href;
}

/**
 * Moves the original AES-GCM ciphertext from the legacy ntfy attachment store
 * into private S3 storage. It never decrypts the payload or sends plaintext to
 * the API. The caller must separately update the imported message reference.
 */
async function ciphertextSha256(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function resolveLegacyEncryptedFile({ api, conversationId, legacyFile } = {}) {
  if (!api || typeof legacyFile !== "object" || !legacyFile) throw new TypeError("Не найден старый файл");
  try {
    let result;
    if (typeof legacyFile.url === "string" && legacyFile.url) {
      if (typeof api.resolveLegacyFile !== "function") throw new TypeError("Клиент API не поддерживает поиск старых ссылок");
      result = await api.resolveLegacyFile(conversationId, validateLegacyUrl(legacyFile.url));
    } else if (typeof legacyFile.data === "string" && legacyFile.data) {
      if (typeof api.resolveLegacyFileByCiphertextHash !== "function") throw new TypeError("Клиент API не поддерживает поиск старых файлов");
      const bytes = decodeLegacyBase64(legacyFile.data);
      result = await api.resolveLegacyFileByCiphertextHash(conversationId, await ciphertextSha256(bytes));
    } else {
      return null;
    }
    return result?.file?.id ? result.file : null;
  } catch (error) {
    if (error?.status === 404) return null;
    throw error;
  }
}
export async function migrateLegacyEncryptedFile({
  api, conversationId, legacyFile, fetchImpl = globalThis.fetch,
  maxBytes = MAX_ENCRYPTED_FILE_BYTES
} = {}) {
  if (!api || typeof api.uploadEncryptedFile !== "function") {
    throw new TypeError("Нужен авторизованный клиент NEBULA API");
  }
  if (!CONVERSATION_ID.test(String(conversationId || ""))) {
    throw new TypeError("Некорректный ID новой переписки");
  }
  if (!legacyFile || typeof legacyFile !== "object") {
    throw new TypeError("Не найдено старое вложение");
  }
  if (typeof fetchImpl !== "function") throw new TypeError("Fetch недоступен");
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_ENCRYPTED_FILE_BYTES) {
    throw new RangeError("Некорректный лимит размера файла");
  }

  const existing = await resolveLegacyEncryptedFile({ api, conversationId, legacyFile });
  if (existing) {
    return {
      storage: "nebula-s3", fileId: existing.id, encryptedSize: existing.size,
      iv: legacyFile.iv, name: existing.name || legacyFile.name || "file",
      type: String(legacyFile.type || "application/octet-stream").slice(0, 120),
      size: Number.isFinite(Number(legacyFile.size)) ? Number(legacyFile.size) : null,
      circle: legacyFile.circle === true, vanish: legacyFile.vanish === true,
      legacyUrl: legacyFile.url || null, alreadyMigrated: true
    };
  }

  let encryptedBytes;
  let legacyUrl = null;
  const inlineCiphertext = typeof legacyFile.data === "string" && Boolean(legacyFile.data);
  const inlineCiphertext = typeof legacyFile.data === "string" && Boolean(legacyFile.data);
  if (typeof legacyFile.data === "string" && legacyFile.data) {
    encryptedBytes = decodeLegacyBase64(legacyFile.data);
  } else {
    legacyUrl = validateLegacyUrl(legacyFile.url);
    const response = await fetchImpl(legacyUrl, {
      method: "GET",
      redirect: "error",
      credentials: "omit",
      referrerPolicy: "no-referrer"
    });
    if (!response.ok) throw new Error("Не удалось получить старое зашифрованное вложение");
    const declaredSize = Number(response.headers?.get?.("content-length") || 0);
    if (declaredSize > maxBytes) throw new RangeError("Старое вложение превышает допустимый размер");
    encryptedBytes = await readLimitedBody(response, maxBytes);
  }

  if (!encryptedBytes.byteLength || encryptedBytes.byteLength > maxBytes) {
    throw new RangeError("Размер зашифрованного вложения вне допустимого диапазона");
  }
  if (typeof legacyFile.iv !== "string" || !/^[A-Za-z0-9+/]{16}$/.test(legacyFile.iv)) {
    throw new TypeError("У старого вложения отсутствует корректный AES-GCM IV");
  }
  const ivBytes = atob(legacyFile.iv);
  if (ivBytes.length !== 12) throw new TypeError("Некорректная длина AES-GCM IV");

  const originalName = String(legacyFile.name || "file").replace(/[\\/\r\n]/g, "_").slice(0, 255) || "file";
  const result = await api.uploadEncryptedFile(
    conversationId,
    new Blob([encryptedBytes], { type: "application/octet-stream" }),
    originalName,
    "application/octet-stream"
  );
  if (!result?.ok || !result.file?.id) throw new Error("Новое хранилище не подтвердило загрузку");
  if (legacyUrl) {
    if (typeof api.linkLegacyFile !== "function") {
      throw new TypeError("Клиент API не поддерживает привязку старых ссылок");
    }
    await api.linkLegacyFile(result.file.id, legacyUrl);
  } else if (inlineCiphertext) {
    if (typeof api.linkLegacyFileByCiphertextHash !== "function") {
      throw new TypeError("Клиент API не поддерживает привязку старых файлов");
    }
    const ciphertextHash = await ciphertextSha256(encryptedBytes);
    await api.linkLegacyFileByCiphertextHash(result.file.id, ciphertextHash);
  } else if (inlineCiphertext) {
    if (typeof api.linkLegacyFileByCiphertextHash !== "function") {
      throw new TypeError("Клиент API не поддерживает привязку старых файлов");
    }
    const digest = await crypto.subtle.digest("SHA-256", encryptedBytes);
    const ciphertextHash = [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
    await api.linkLegacyFileByCiphertextHash(result.file.id, ciphertextHash);
  }

  return {
    storage: "nebula-s3",
    fileId: result.file.id,
    encryptedSize: encryptedBytes.byteLength,
    iv: legacyFile.iv,
    name: originalName,
    type: String(legacyFile.type || "application/octet-stream").slice(0, 120),
    size: Number.isFinite(Number(legacyFile.size)) ? Number(legacyFile.size) : null,
    circle: legacyFile.circle === true,
    vanish: legacyFile.vanish === true,
    legacyUrl
  };
}
