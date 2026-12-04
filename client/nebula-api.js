const encoder = new TextEncoder();
const decoder = new TextDecoder();
const DB_NAME = "nebula-secure-v1";
const STORE_NAME = "identity";
const KEY_RECORD = "ecdh-p256";

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromBase64Url(value) {
  const normalized = String(value).replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  return Uint8Array.from(atob(padded), char => char.charCodeAt(0));
}
async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

function openKeyDb() {
  if (!globalThis.indexedDB) throw new Error("Это устройство не поддерживает защищённое локальное хранилище ключей");
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE_NAME)) request.result.createObjectStore(STORE_NAME);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Не удалось открыть хранилище ключей"));
  });
}
async function keyStore(mode, operation) {
  const db = await openKeyDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, mode);
      const store = tx.objectStore(STORE_NAME);
      const request = operation(store);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("Ошибка хранилища ключей"));
      tx.onabort = () => reject(tx.error || new Error("Операция с ключом отменена"));
    });
  } finally { db.close(); }
}

export class NebulaApiError extends Error {
  constructor(message, status = 0, payload = null) {
    super(message);
    this.name = "NebulaApiError";
    this.status = status;
    this.payload = payload;
  }
}

export function createNebulaApi({ baseUrl, fetchImpl = globalThis.fetch } = {}) {
  const secureUrl = typeof baseUrl === "string" && /^https:\/\//.test(baseUrl);
  const localDevUrl = typeof baseUrl === "string" && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(baseUrl);
  if (!secureUrl && !localDevUrl) throw new TypeError("Укажите HTTPS-адрес NEBULA API (HTTP разрешён только для localhost)");
  if (typeof fetchImpl !== "function") throw new TypeError("Fetch недоступен");
  const base = baseUrl.replace(/\/+$/, "");
  let accessToken = null;
  let refreshPromise = null;

  async function raw(path, options = {}) {
    const response = await fetchImpl(base + path, {
      ...options,
      credentials: "include",
      headers: { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers }
    });
    let payload = null;
    const type = response.headers && response.headers.get ? response.headers.get("content-type") || "" : "";
    if (type.includes("json")) {
      try { payload = await response.json(); } catch (_) {}
    }
    if (!response.ok) throw new NebulaApiError(payload?.error || `Ошибка API (${response.status})`, response.status, payload);
    return payload;
  }

  async function refresh() {
    if (!refreshPromise) {
      refreshPromise = raw("/v1/auth/refresh", { method: "POST" })
        .then(data => { accessToken = data.accessToken; return accessToken; })
        .catch(error => { accessToken = null; throw error; })
        .finally(() => { refreshPromise = null; });
    }
    return refreshPromise;
  }

  async function request(path, options = {}, retry = true) {
    const headers = { ...(options.headers || {}) };
    if (accessToken) headers.Authorization = "Bearer " + accessToken;
    try {
      return await raw(path, { ...options, headers });
    } catch (error) {
      if (error.status === 401 && retry && path !== "/v1/auth/refresh") {
        await refresh();
        return request(path, options, false);
      }
      throw error;
    }
  }

  return Object.freeze({
    get authenticated() { return Boolean(accessToken); },
    setAccessToken(token) { accessToken = token || null; },
    async restoreSession() { await refresh(); return true; },
    async register({ email, password, displayName }) {
      return request("/v1/auth/register", { method: "POST", body: JSON.stringify({ email, password, displayName }) }, false);
    },
    async verifyEmail(token) {
      return request("/v1/auth/verify-email", { method: "POST", body: JSON.stringify({ token }) }, false);
    },
    async login({ email, password }) {
      const data = await request("/v1/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }, false);
      accessToken = data.accessToken;
      return data;
    },
    async logout() {
      try { await request("/v1/auth/logout", { method: "POST" }, false); }
      finally { accessToken = null; }
    },
    me: () => request("/v1/me"),
    updateProfile: profile => request("/v1/me/profile", { method: "PATCH", body: JSON.stringify(profile) }),
    importLegacyProfile: profile => request("/v1/me/profile/import-legacy", { method: "POST", body: JSON.stringify({ profile }) }),
    searchDirectory: query => request("/v1/directory?q=" + encodeURIComponent(query)),
    listContacts: () => request("/v1/contacts"),
    addContact: (publicId, label) => request("/v1/contacts", { method: "POST", body: JSON.stringify({ publicId, ...(label ? { label } : {}) }) }),
    removeContact: publicId => request("/v1/contacts/" + encodeURIComponent(publicId), { method: "DELETE" }),
    linkFirebaseIdentity: (idToken, legacyProfileId) => request("/v1/migration/link-firebase", { method: "POST", body: JSON.stringify({ idToken, legacyProfileId }) }),
    listLegacyIdentities: () => request("/v1/migration/legacy-identities"),
    importLegacyDm: (idToken, peerLegacyProfileId) => request("/v1/migration/import-dm", { method: "POST", body: JSON.stringify({ idToken, peerLegacyProfileId }) }),
    importLegacyRoom: (idToken, legacyRoomId) => request("/v1/migration/import-room", { method: "POST", body: JSON.stringify({ idToken, legacyRoomId }) }),
    getUser: publicId => request("/v1/users/" + encodeURIComponent(publicId)),
    registerEncryptionKey: publicKey => request("/v1/me/encryption-key", { method: "PUT", body: JSON.stringify({ publicKey }) }),
    getNovaWallet: () => request("/v1/wallet"),
    importLegacyNovaSnapshot: (payload, signature) => request("/v1/migration/import-nova", { method: "POST", body: JSON.stringify({ payload, signature }) }),
    getLegacyNovaArchive: () => request("/v1/migration/legacy-nova"),
    getNovaGifts: () => request("/v1/gifts"),
    redeemNovaCode: code => request("/v1/redeem", { method: "POST", body: JSON.stringify({ code }) }),
    buyNovaGift: giftId => request("/v1/gifts/purchase", { method: "POST", body: JSON.stringify({ giftId, clientActionId: crypto.randomUUID() }) }),
    sendNovaGift: (receiverPublicId, giftId, anonymous = false) => request("/v1/gifts/send", { method: "POST", body: JSON.stringify({ receiverPublicId, giftId, anonymous, clientActionId: crypto.randomUUID() }) }),
    getNovaMarket: () => request("/v1/market"),
    listNovaGift: (giftId, price) => request("/v1/market/list", { method: "POST", body: JSON.stringify({ giftId, price, clientActionId: crypto.randomUUID() }) }),
    buyNovaListing: listingId => request("/v1/market/buy", { method: "POST", body: JSON.stringify({ listingId, clientActionId: crypto.randomUUID() }) }),
    cancelNovaListing: listingId => request("/v1/market/cancel", { method: "POST", body: JSON.stringify({ listingId }) }),
    getProfileGifts: publicId => request("/v1/profile/gifts?publicId=" + encodeURIComponent(publicId)),
    createNovaPromo: promo => request("/v1/admin/promos", { method: "POST", body: JSON.stringify(promo) }),
    getNovaDevBalance: () => request("/v1/admin/dev-wallet"),
    async createDm(peerPublicId) {
      return request("/v1/conversations/dm", { method: "POST", body: JSON.stringify({ peerPublicId }) });
    },
    async createRoom(title, kind = "group") {
      return request("/v1/conversations/rooms", { method: "POST", body: JSON.stringify({ title, kind }) });
    },
    async joinRoom(inviteCode) {
      return request("/v1/conversations/join", { method: "POST", body: JSON.stringify({ inviteCode }) });
    },
    createFileUploadUrl: input => request("/v1/files/upload-url", { method: "POST", body: JSON.stringify(input) }),
    completeFileUpload: fileId => request("/v1/files/" + encodeURIComponent(fileId) + "/complete", { method: "POST" }),
    async uploadEncryptedFile(conversationId, encryptedBlob, originalName, contentType = "application/octet-stream") {
      if (!(encryptedBlob instanceof Blob) || encryptedBlob.size < 1) throw new TypeError("Нужен непустой зашифрованный файл");
      const upload = await request("/v1/files/upload-url", {
        method: "POST",
        body: JSON.stringify({
          conversationId, encryptedSize: encryptedBlob.size,
          contentType, originalName: String(originalName || "file").slice(0, 255)
        })
      });
      const response = await fetchImpl(upload.uploadUrl, {
        method: "PUT", headers: upload.headers || { "Content-Type": "application/octet-stream" }, body: encryptedBlob
      });
      if (!response.ok) throw new NebulaApiError("Не удалось загрузить зашифрованный файл", response.status);
      return request("/v1/files/" + encodeURIComponent(upload.fileId) + "/complete", { method: "POST" });
    },
    async downloadEncryptedFile(fileId) {
      const result = await request("/v1/files/" + encodeURIComponent(fileId) + "/download-url");
      const response = await fetchImpl(result.downloadUrl);
      if (!response.ok) throw new NebulaApiError("Не удалось скачать зашифрованный файл", response.status);
      return { file: result.file, encryptedBlob: await response.blob() };
    },
    async linkLegacyFile(fileId, legacyUrl) {
      let url;
      try { url = new URL(legacyUrl); } catch { throw new TypeError("Некорректная ссылка старого вложения"); }
      if (url.protocol !== "https:" || url.origin !== "https://ntfy.sh" ||
          url.username || url.password || url.search || url.hash || url.pathname === "/") {
        throw new TypeError("Разрешены только прямые ссылки ntfy.sh");
      }
      return request("/v1/files/" + encodeURIComponent(fileId) + "/legacy-link", {
        method: "POST", body: JSON.stringify({ legacyUrl: url.href })
      });
    },
    async linkLegacyFileByCiphertextHash(fileId, ciphertextHash) {
      if (!/^[a-f0-9]{64}$/.test(String(ciphertextHash || ""))) throw new TypeError("Некорректный отпечаток старого файла");
      return request("/v1/files/" + encodeURIComponent(fileId) + "/legacy-link", {
        method: "POST", body: JSON.stringify({ ciphertextHash })
      });
    },
    async resolveLegacyFile(conversationId, legacyUrl) {
      let url;
      try { url = new URL(legacyUrl); } catch { throw new TypeError("Некорректная ссылка старого вложения"); }
      if (url.protocol !== "https:" || url.origin !== "https://ntfy.sh" ||
          url.username || url.password || url.search || url.hash || url.pathname === "/") {
        throw new TypeError("Разрешены только прямые ссылки ntfy.sh");
      }
      const urlHash = await sha256Hex(url.href);
      return request("/v1/files/legacy-resolve?conversationId=" +
        encodeURIComponent(conversationId) + "&urlHash=" + urlHash);
    },
    resolveLegacyFileByCiphertextHash: (conversationId, ciphertextHash) => {
      if (!/^[a-f0-9]{64}$/.test(String(ciphertextHash || ""))) throw new TypeError("Некорректный отпечаток старого файла");
      return request("/v1/files/legacy-resolve?conversationId=" +
        encodeURIComponent(conversationId) + "&ciphertextHash=" + ciphertextHash);
    },
    listConversations: () => request("/v1/conversations"),
    listMembers: conversationId => request("/v1/conversations/" + encodeURIComponent(conversationId) + "/members"),
    listMessages: (conversationId, { after = "0", limit = 100 } = {}) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/messages?after=" + encodeURIComponent(after) + "&limit=" + encodeURIComponent(limit)),
    sendCallSignal: (conversationId, targetPublicId, signal) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/signals", {
        method: "POST", body: JSON.stringify({ targetPublicId, signal })
      }),
    listCallSignals: (conversationId, { after = "0" } = {}) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/signals?after=" + encodeURIComponent(after)),
    ackCallSignal: (conversationId, signalId) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/signals/" + encodeURIComponent(signalId) + "/ack", { method: "POST" }),
    sendEnvelope: (conversationId, clientMessageId, envelope) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/messages", {
        method: "POST", body: JSON.stringify({ clientMessageId, envelope })
      }),
    renameConversation: (conversationId, title) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId), { method: "PATCH", body: JSON.stringify({ title }) }),
    rotateInvite: conversationId =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/invite/rotate", { method: "POST" }),
    setMemberRole: (conversationId, publicId, role) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/members/" + encodeURIComponent(publicId), { method: "PATCH", body: JSON.stringify({ role }) }),
    removeMember: (conversationId, publicId) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/members/" + encodeURIComponent(publicId), { method: "DELETE" }),
    transferOwnership: (conversationId, newOwnerPublicId) =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/transfer-owner", { method: "POST", body: JSON.stringify({ newOwnerPublicId }) }),
    deleteConversation: conversationId =>
      request("/v1/conversations/" + encodeURIComponent(conversationId), { method: "DELETE" }),
    leaveConversation: conversationId =>
      request("/v1/conversations/" + encodeURIComponent(conversationId) + "/leave", { method: "POST" })
  });
}

export async function createLocalEncryptionIdentity() {
  if (!globalThis.crypto?.subtle) throw new Error("Для шифрования нужен современный браузер и HTTPS");
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicKey = { kty: exported.kty, crv: exported.crv, x: exported.x, y: exported.y };
  const fingerprint = await sha256Hex(`ECDH-P256:${publicKey.x}:${publicKey.y}`);
  return { privateKey: pair.privateKey, publicKey, fingerprint };
}

export async function ensureEncryptionIdentity(api, publicId) {
  let saved = await keyStore("readonly", store => store.get(KEY_RECORD));
  const serverUser = await api.getUser(publicId);
  if (saved) {
    if (!serverUser.encryption) {
      await api.registerEncryptionKey(saved.publicKey);
    } else if (serverUser.encryption.fingerprint !== saved.fingerprint) {
      throw new Error("Отпечаток ключа на сервере не совпадает с ключом этого устройства. Не продолжаем, чтобы не потерять доступ к зашифрованным чатам.");
    }
    return saved;
  }
  if (serverUser.encryption) {
    throw new Error("У аккаунта уже есть ключ шифрования, но на этом устройстве нет приватного ключа. Нужен вход с устройства, где ключ был создан; новый ключ автоматически не подменяем.");
  }

  const identity = await createLocalEncryptionIdentity();
  await keyStore("readwrite", store => store.put(identity, KEY_RECORD));
  try {
    const result = await api.registerEncryptionKey(identity.publicKey);
    if (result.fingerprint !== identity.fingerprint) throw new Error("Сервер вернул другой отпечаток ключа");
    return identity;
  } catch (error) {
    await keyStore("readwrite", store => store.delete(KEY_RECORD));
    throw error;
  }
}

// Retain the ECDH identity already used by the Firebase client during staged account migration.
export async function adoptLegacyEncryptionIdentity(api, publicId, publicJwk, privateJwk) {
  if (!publicJwk || publicJwk.kty !== "EC" || publicJwk.crv !== "P-256" ||
      !publicJwk.x || !publicJwk.y || !privateJwk?.d) {
    throw new TypeError("Старый ключ NEBULA не является парой ECDH P-256");
  }
  const cleanPublicJwk = { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y };
  const fingerprint = await sha256Hex(`ECDH-P256:${cleanPublicJwk.x}:${cleanPublicJwk.y}`);
  const existing = await keyStore("readonly", store => store.get(KEY_RECORD));
  if (existing && existing.fingerprint !== fingerprint) {
    throw new Error("На этом устройстве уже сохранён другой ключ NEBULA. Не заменяем его автоматически.");
  }

  const serverUser = await api.getUser(publicId);
  if (serverUser.encryption && serverUser.encryption.fingerprint !== fingerprint) {
    throw new Error("Ключ на сервере отличается от старого ключа Firebase. Миграцию останавливаем, чтобы не потерять доступ к перепискам.");
  }
  if (!serverUser.encryption) await api.registerEncryptionKey(cleanPublicJwk);
  if (existing) return existing;

  const privateKey = await crypto.subtle.importKey(
    "jwk", privateJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]
  );
  const identity = { privateKey, publicKey: cleanPublicJwk, fingerprint };
  await keyStore("readwrite", store => store.put(identity, KEY_RECORD));
  return identity;
}


const LEGACY_PROFILE_FIELDS = [
  "name", "username", "bio", "profileStatus", "location",
  "website", "avatar", "cover", "color", "hiddenGiftIds"
];

// Call only after the user has recently reauthenticated with Firebase.
// The server checks Firebase auth_time and binds the verified UID to this API account.
export async function migrateLegacyAccount(api, firebaseUser, legacyUser) {
  if (!api?.authenticated || !firebaseUser?.getIdToken || !legacyUser || typeof legacyUser.id !== "string" || !legacyUser.id) {
    throw new TypeError("Нужны активная сессия NEBULA API, старый Firebase-пользователь и его профиль");
  }
  const idToken = await firebaseUser.getIdToken(true);
  const link = await api.linkFirebaseIdentity(idToken, legacyUser.id);
  const profile = Object.fromEntries(
    LEGACY_PROFILE_FIELDS
      .filter(field => legacyUser[field] !== undefined && legacyUser[field] !== null)
      .map(field => [field, legacyUser[field]])
  );
  if (Object.keys(profile).length) await api.importLegacyProfile(profile);

  const account = await api.me();
  if (legacyUser.pub && legacyUser.priv) {
    await adoptLegacyEncryptionIdentity(api, account.id, legacyUser.pub, legacyUser.priv);
  }
  return { account, link, encryptionMigrated: Boolean(legacyUser.pub && legacyUser.priv) };
}


export async function importLegacyDirectMessages(api, firebaseUser, peerLegacyProfileId) {
  if (!api?.authenticated || !firebaseUser?.getIdToken ||
      typeof peerLegacyProfileId !== "string" || !peerLegacyProfileId) {
    throw new TypeError("Нужны активная сессия NEBULA API, Firebase-пользователь и ID старого собеседника");
  }
  const idToken = await firebaseUser.getIdToken(true);
  return api.importLegacyDm(idToken, peerLegacyProfileId);
}

export async function legacyRoomTopicForCode(roomCode) {
  const code = String(roomCode || "").trim().toLowerCase();
  if (code.length < 6 || code.length > 180) throw new TypeError("Старый код сообщества должен содержать от 6 до 180 символов");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode("nebula-room:" + code)));
  const suffix = [...digest.slice(0, 12)].map(byte => byte.toString(16).padStart(2, "0")).join("");
  return "nebula_room_v31_" + suffix;
}

export async function deriveLegacyRoomKey(roomCode) {
  const code = String(roomCode || "").trim().toLowerCase();
  if (code.length < 6 || code.length > 180) throw new TypeError("Некорректный старый код сообщества");
  const base = await crypto.subtle.importKey("raw", encoder.encode(code), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: encoder.encode("nebula-room"), iterations: 100000, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function getLegacyRoomCode(conversationId) {
  if (typeof conversationId !== "string" || !/^[0-9a-f-]{36}$/i.test(conversationId)) {
    throw new TypeError("Некорректный ID нового сообщества");
  }
  return (await keyStore("readonly", store => store.get("legacy-room-code:" + conversationId))) || null;
}

export async function importLegacyOnlineRoom(api, firebaseUser, legacyRoomId, legacyRoomCode, { persistCode = true } = {}) {
  if (!api?.authenticated || !firebaseUser?.getIdToken ||
      typeof legacyRoomId !== "string" || !legacyRoomId ||
      typeof legacyRoomCode !== "string") {
    throw new TypeError("Нужны активная сессия NEBULA API, Firebase-пользователь, ID и старый код сообщества");
  }
  const normalizedCode = legacyRoomCode.trim().toLowerCase();
  const expectedTopic = await legacyRoomTopicForCode(normalizedCode);
  if (expectedTopic !== legacyRoomId) throw new TypeError("Старый код не соответствует ID сообщества");
  const idToken = await firebaseUser.getIdToken(true);
  const result = await api.importLegacyRoom(idToken, legacyRoomId);
  if (!result?.ok || !result.conversationId) throw new Error("Сервер не подтвердил перенос сообщества");
  if (persistCode) {
    await keyStore("readwrite", store => store.put(normalizedCode, "legacy-room-code:" + result.conversationId));
  }
  return { ...result, legacyEncryptionReady: true, legacyCodeStored: persistCode };
}

export async function deriveDirectMessageKey(privateKey, peerPublicJwk) {
  const peerPublicKey = await crypto.subtle.importKey("jwk", peerPublicJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  return crypto.subtle.deriveKey(
    { name: "ECDH", public: peerPublicKey },
    privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptEnvelope(key, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return { iv: toBase64Url(iv), ct: toBase64Url(ciphertext) };
}

export async function decryptEnvelope(key, envelope) {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64Url(envelope.iv) },
    key,
    fromBase64Url(envelope.ct)
  );
  return JSON.parse(decoder.decode(plaintext));
}
