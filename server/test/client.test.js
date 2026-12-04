import test from "node:test";
import assert from "node:assert/strict";
import { createNebulaApi, NebulaApiError, createLocalEncryptionIdentity, deriveDirectMessageKey, deriveLegacyRoomKey, legacyRoomTopicForCode, encryptEnvelope, decryptEnvelope, migrateLegacyAccount, importLegacyDirectMessages, importLegacyOnlineRoom } from "../../client/nebula-api.js";
import { migrateLegacyEncryptedFile } from "../../client/legacy-file-migration.js";
import { migrateLegacyConversationAttachments, loadLegacyAttachmentFromStorage, decryptLegacyAttachment, migrateLegacyAccountData, migrateLegacyNova, LEGACY_NOVA_WORKER_URL } from "../../client/legacy-migration.js";
import { sendLegacyCallSignal, pollLegacyCallSignals } from "../../client/call-signaling-bridge.js";

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" }
  });
}

test("API client requires HTTPS", () => {
  assert.throws(() => createNebulaApi({ baseUrl: "http://example.test", fetchImpl: fetch }), TypeError);
  assert.doesNotThrow(() => createNebulaApi({ baseUrl: "http://localhost:8080", fetchImpl: fetch }));
  assert.doesNotThrow(() => createNebulaApi({ baseUrl: "https://api.example.test", fetchImpl: fetch }));
});

test("login stores access token and sends it to authenticated routes", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      if (url.endsWith("/v1/auth/login")) return jsonResponse({ accessToken: "access-1", expiresIn: 900 });
      return jsonResponse({ id: "nb_user_123" });
    }
  });

  await api.login({ email: "user@example.test", password: "correct horse battery" });
  assert.equal(api.authenticated, true);
  const me = await api.me();
  assert.equal(me.id, "nb_user_123");
  assert.equal(calls[1].options.headers.Authorization, "Bearer access-1");
  assert.equal(calls[1].options.credentials, "include");
});

test("expired access token is refreshed once and the request is retried", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      if (url.endsWith("/v1/auth/login")) return jsonResponse({ accessToken: "expired-token" });
      if (url.endsWith("/v1/auth/refresh")) return jsonResponse({ accessToken: "fresh-token" });
      if (calls.filter(call => call.url.endsWith("/v1/me")).length === 1) return jsonResponse({ error: "expired" }, 401);
      return jsonResponse({ id: "nb_user_123" });
    }
  });

  await api.login({ email: "user@example.test", password: "correct horse battery" });
  const me = await api.me();
  assert.equal(me.id, "nb_user_123");
  assert.equal(calls.filter(call => call.url.endsWith("/v1/auth/refresh")).length, 1);
  const meCalls = calls.filter(call => call.url.endsWith("/v1/me"));
  assert.equal(meCalls.length, 2);
  assert.equal(meCalls[0].options.headers.Authorization, "Bearer expired-token");
  assert.equal(meCalls[1].options.headers.Authorization, "Bearer fresh-token");
});

test("API errors retain HTTP status and server message", async () => {
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async () => jsonResponse({ error: "Чат не найден" }, 404)
  });
  await assert.rejects(api.me(), error => {
    assert.ok(error instanceof NebulaApiError);
    assert.equal(error.status, 404);
    assert.equal(error.message, "Чат не найден");
    return true;
  });
});

test("ECDH P-256 peers derive compatible AES-GCM keys and exchange encrypted envelopes", async () => {
  const alice = await createLocalEncryptionIdentity();
  const bob = await createLocalEncryptionIdentity();
  assert.equal(alice.privateKey.extractable, false);
  assert.deepEqual(Object.keys(alice.publicKey).sort(), ["crv", "kty", "x", "y"]);
  assert.equal(alice.publicKey.crv, "P-256");
  assert.equal(alice.publicKey.x.length, 43);
  assert.equal(alice.publicKey.y.length, 43);
  const aliceKey = await deriveDirectMessageKey(alice.privateKey, bob.publicKey);
  const bobKey = await deriveDirectMessageKey(bob.privateKey, alice.publicKey);
  const payload = { op: "m", kind: "text", text: "hello nebula" };
  const envelope = await encryptEnvelope(aliceKey, payload);
  assert.notEqual(envelope.ct, JSON.stringify(payload));
  assert.deepEqual(await decryptEnvelope(bobKey, envelope), payload);
});

test("public ECDH key registration uses the authenticated API endpoint", async () => {
  let captured;
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return jsonResponse({ ok: true, fingerprint: "a".repeat(64), version: 1 });
    }
  });
  api.setAccessToken("access-token");
  const publicKey = { kty: "EC", crv: "P-256", x: "x".repeat(43), y: "y".repeat(43) };
  await api.registerEncryptionKey(publicKey);
  assert.equal(captured.url, "https://api.example.test/v1/me/encryption-key");
  assert.equal(captured.options.method, "PUT");
  assert.equal(captured.options.headers.Authorization, "Bearer access-token");
  assert.deepEqual(JSON.parse(captured.options.body), { publicKey });
});

test("legacy Firebase linking sends the ID token only in an authenticated POST body", async () => {
  let captured;
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return jsonResponse({ ok: true, provider: "firebase", firebaseUid: "legacy-uid" }, 201);
    }
  });
  api.setAccessToken("new-api-access-token");
  await api.linkFirebaseIdentity("firebase-id-token", "+79990000000");
  assert.equal(captured.url, "https://api.example.test/v1/migration/link-firebase");
  assert.equal(captured.options.method, "POST");
  assert.equal(captured.options.headers.Authorization, "Bearer new-api-access-token");
  assert.deepEqual(JSON.parse(captured.options.body), { idToken: "firebase-id-token", legacyProfileId: "+79990000000" });
});

test("profile import and contacts use authenticated API endpoints", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return jsonResponse({ ok: true, contacts: [] });
    }
  });
  api.setAccessToken("access-token");
  await api.importLegacyProfile({ name: "Old profile", username: "old_user" });
  await api.searchDirectory("@somebody");
  await api.listContacts();
  await api.addContact("nb_user_123", "Friend");
  await api.removeContact("nb_user_123");
  assert.deepEqual(calls.map(x => x.url), [
    "https://api.example.test/v1/me/profile/import-legacy",
    "https://api.example.test/v1/directory?q=%40somebody",
    "https://api.example.test/v1/contacts",
    "https://api.example.test/v1/contacts",
    "https://api.example.test/v1/contacts/nb_user_123"
  ]);
  assert.equal(calls[0].options.method, "POST");
  assert.deepEqual(JSON.parse(calls[0].options.body), {
    profile: { name: "Old profile", username: "old_user" }
  });
  assert.equal(calls[3].options.method, "POST");
  assert.equal(calls[4].options.method, "DELETE");
  for (const call of calls) assert.equal(call.options.headers.Authorization, "Bearer access-token");
});

test("legacy account migration imports only allowlisted public profile fields", async () => {
  const calls = [];
  const api = {
    authenticated: true,
    async linkFirebaseIdentity(token, profileId) { calls.push(["link", token, profileId]); return { ok: true }; },
    async importLegacyProfile(profile) { calls.push(["profile", profile]); return { ok: true }; },
    async me() { return { id: "nb_new_123" }; }
  };
  const firebaseUser = { async getIdToken(forceRefresh) { assert.equal(forceRefresh, true); return "fresh-firebase-token"; } };
  const legacyUser = {
    id: "+79990000000", name: "Old name", username: "old_name", bio: "Hello",
    phone: "+79990000000", email: "private@example.test",
    priv: { d: "must-not-be-sent" }
  };
  const result = await migrateLegacyAccount(api, firebaseUser, legacyUser);
  assert.equal(result.account.id, "nb_new_123");
  assert.equal(result.encryptionMigrated, false);
  assert.deepEqual(calls, [
    ["link", "fresh-firebase-token", "+79990000000"],
    ["profile", { name: "Old name", username: "old_name", bio: "Hello" }]
  ]);
});

test("community administration calls use scoped conversation routes", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return jsonResponse({ ok: true });
    }
  });
  api.setAccessToken("access-token");
  await api.renameConversation("room-1", "New title");
  await api.rotateInvite("room-1");
  await api.setMemberRole("room-1", "nb_user_2", "admin");
  await api.removeMember("room-1", "nb_user_2");
  await api.transferOwnership("room-1", "nb_user_2");
  await api.deleteConversation("room-1");
  assert.deepEqual(calls.map(x => [x.options.method, x.url]), [
    ["PATCH", "https://api.example.test/v1/conversations/room-1"],
    ["POST", "https://api.example.test/v1/conversations/room-1/invite/rotate"],
    ["PATCH", "https://api.example.test/v1/conversations/room-1/members/nb_user_2"],
    ["DELETE", "https://api.example.test/v1/conversations/room-1/members/nb_user_2"],
    ["POST", "https://api.example.test/v1/conversations/room-1/transfer-owner"],
    ["DELETE", "https://api.example.test/v1/conversations/room-1"]
  ]);
  assert.deepEqual(JSON.parse(calls[0].options.body), { title: "New title" });
  assert.deepEqual(JSON.parse(calls[2].options.body), { role: "admin" });
  assert.deepEqual(JSON.parse(calls[4].options.body), { newOwnerPublicId: "nb_user_2" });
  for (const call of calls) assert.equal(call.options.headers.Authorization, "Bearer access-token");
});

test("NOVA wallet, gift, promo and market methods call the isolated API", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return jsonResponse({ ok: true, wallet: { promoStars: 0, purchasedStars: 0 } });
    }
  });
  api.setAccessToken("nova-access");
  await api.getNovaWallet();
  await api.getNovaGifts();
  await api.redeemNovaCode("NEBULA2026");
  await api.buyNovaGift("nova-comet");
  await api.sendNovaGift("nb_receiver_123", "nova-rose", true);
  await api.getNovaMarket();
  await api.listNovaGift("nova-heart", 150);
  await api.buyNovaListing("00000000-0000-4000-8000-000000000001");
  await api.cancelNovaListing("00000000-0000-4000-8000-000000000001");
  await api.getProfileGifts("nb_receiver_123");
  await api.createNovaPromo({ code: "PROMO2026", rewardType: "stars", rewardAmount: 50, maxUses: 5, expiresAt: null });
  await api.getNovaDevBalance();
  assert.deepEqual(calls.map(x => x.url), [
    "https://api.example.test/v1/wallet",
    "https://api.example.test/v1/gifts",
    "https://api.example.test/v1/redeem",
    "https://api.example.test/v1/gifts/purchase",
    "https://api.example.test/v1/gifts/send",
    "https://api.example.test/v1/market",
    "https://api.example.test/v1/market/list",
    "https://api.example.test/v1/market/buy",
    "https://api.example.test/v1/market/cancel",
    "https://api.example.test/v1/profile/gifts?publicId=nb_receiver_123",
    "https://api.example.test/v1/admin/promos",
    "https://api.example.test/v1/admin/dev-wallet"
  ]);
  assert.equal(calls[3].options.method, "POST");
  assert.equal(calls[4].options.method, "POST");
  assert.equal(calls[7].options.method, "POST");
  assert.equal(calls[8].options.method, "POST");
  for (const call of calls) assert.equal(call.options.headers.Authorization, "Bearer nova-access");
  for (const index of [3,4,6,7]) {
    const body = JSON.parse(calls[index].options.body);
    assert.match(body.clientActionId, /^[0-9a-f-]{36}$/i);
  }
});

test("legacy DM import requires a fresh Firebase token and posts only the peer legacy ID", async () => {
  let call;
  const api = {
    authenticated: true,
    async importLegacyDm(idToken, peerLegacyProfileId) {
      call = { idToken, peerLegacyProfileId };
      return { ok: true, importedCount: 2 };
    }
  };
  const firebaseUser = { async getIdToken(forceRefresh) {
    assert.equal(forceRefresh, true);
    return "fresh-firebase-token";
  } };
  const result = await importLegacyDirectMessages(api, firebaseUser, "+79991112233");
  assert.deepEqual(call, { idToken: "fresh-firebase-token", peerLegacyProfileId: "+79991112233" });
  assert.equal(result.importedCount, 2);
});

test("legacy community import uses a fresh Firebase token and the room ID", async () => {
  let call;
  const api = {
    authenticated: true,
    async importLegacyRoom(idToken, legacyRoomId) {
      call = { idToken, legacyRoomId };
      return { ok: true, conversationId: "123e4567-e89b-42d3-a456-426614174001", importedMemberCount: 2, skippedUnlinkedMemberCount: 1 };
    }
  };
  const firebaseUser = { async getIdToken(forceRefresh) {
    assert.equal(forceRefresh, true);
    return "fresh-firebase-token";
  } };
  const code = "abcdef123456";
  const legacyRoomId = await legacyRoomTopicForCode(code);
  const result = await importLegacyOnlineRoom(api, firebaseUser, legacyRoomId, code, { persistCode: false });
  assert.deepEqual(call, { idToken: "fresh-firebase-token", legacyRoomId });
  assert.equal(result.importedMemberCount, 2);
  assert.equal(result.legacyEncryptionReady, true);
  assert.equal(result.legacyCodeStored, false);
});

test("encrypted file upload uses a signed object URL then finalizes through the authenticated API", async () => {
  const calls = [];
  const encrypted = new Blob([new Uint8Array([1, 2, 3, 4])], { type: "application/octet-stream" });
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options = {}) => {
      calls.push({ url, options });
      if (url.endsWith("/v1/files/upload-url")) {
        return jsonResponse({
          fileId: "123e4567-e89b-42d3-a456-426614174000",
          uploadUrl: "https://storage.example.test/signed-put",
          headers: { "Content-Type": "application/octet-stream" }
        }, 201);
      }
      if (url === "https://storage.example.test/signed-put") return new Response(null, { status: 200 });
      if (url.endsWith("/complete")) return jsonResponse({ ok: true, file: { id: "123e4567-e89b-42d3-a456-426614174000", size: 4 } });
      throw new Error("Unexpected request " + url);
    }
  });
  api.setAccessToken("access-token");
  const result = await api.uploadEncryptedFile(
    "123e4567-e89b-42d3-a456-426614174001", encrypted, "photo.enc", "image/jpeg"
  );
  assert.equal(result.ok, true);
  assert.equal(calls.length, 3);
  assert.equal(calls[0].options.headers.Authorization, "Bearer access-token");
  assert.equal(calls[0].options.method, "POST");
  assert.equal(calls[1].options.method, "PUT");
  assert.equal(calls[1].options.body, encrypted);
  assert.equal(calls[1].options.headers.Authorization, undefined);
  assert.equal(calls[2].options.method, "POST");
});

test("legacy room migration helper forces a fresh Firebase token", async () => {
  let captured;
  const api = {
    authenticated: true,
    async importLegacyRoom(idToken, legacyRoomId) {
      captured = { idToken, legacyRoomId };
      return { ok: true, conversationId: "123e4567-e89b-42d3-a456-426614174001", importedMembers: 3 };
    }
  };
  const firebaseUser = { async getIdToken(forceRefresh) {
    assert.equal(forceRefresh, true);
    return "fresh-firebase-token";
  } };
  const code = "roomcode12345";
  const legacyRoomId = await legacyRoomTopicForCode(code);
  const result = await importLegacyOnlineRoom(api, firebaseUser, legacyRoomId, code, { persistCode: false });
  assert.deepEqual(captured, { idToken: "fresh-firebase-token", legacyRoomId });
  assert.equal(result.importedMembers, 3);
  assert.equal(result.legacyCodeStored, false);
  await assert.rejects(
    importLegacyOnlineRoom(api, firebaseUser, "legacy-room-123", code, { persistCode: false }),
    /не соответствует ID сообщества/
  );
});


test("legacy encrypted attachment migration copies ciphertext from ntfy without decrypting it", async () => {
  let uploaded;
  let sourceRequest;
  let linked;
  const api = {
    async uploadEncryptedFile(conversationId, blob, name, contentType) {
      uploaded = { conversationId, blob, name, contentType, bytes: [...new Uint8Array(await blob.arrayBuffer())] };
      return { ok: true, file: { id: "123e4567-e89b-42d3-a456-426614174099" } };
    },
    async linkLegacyFile(fileId, legacyUrl) { linked = { fileId, legacyUrl }; return { ok: true }; }
  };
  const migrated = await migrateLegacyEncryptedFile({
    api,
    conversationId: "123e4567-e89b-42d3-a456-426614174001",
    legacyFile: {
      url: "https://ntfy.sh/file/legacy-ciphertext",
      iv: "AAAAAAAAAAAAAAAA",
      name: "photo.jpg",
      type: "image/jpeg",
      size: 321
    },
    fetchImpl: async (url, options) => {
      sourceRequest = { url, options };
      return new Response(new Uint8Array([9, 8, 7, 6]), {
        headers: { "content-length": "4" }
      });
    }
  });
  assert.equal(sourceRequest.url, "https://ntfy.sh/file/legacy-ciphertext");
  assert.equal(sourceRequest.options.redirect, "error");
  assert.equal(sourceRequest.options.credentials, "omit");
  assert.equal(uploaded.conversationId, "123e4567-e89b-42d3-a456-426614174001");
  assert.deepEqual(uploaded.bytes, [9, 8, 7, 6]);
  assert.equal(uploaded.name, "photo.jpg");
  assert.equal(uploaded.contentType, "application/octet-stream");
  assert.equal(migrated.storage, "nebula-s3");
  assert.equal(migrated.fileId, "123e4567-e89b-42d3-a456-426614174099");
  assert.equal(migrated.iv, "AAAAAAAAAAAAAAAA");
  assert.equal(migrated.encryptedSize, 4);
  assert.deepEqual(linked, {
    fileId: "123e4567-e89b-42d3-a456-426614174099",
    legacyUrl: "https://ntfy.sh/file/legacy-ciphertext"
  });
});

test("legacy attachment migration accepts inline ciphertext and rejects untrusted URLs", async () => {
  let uploads = 0;
  const api = {
    async uploadEncryptedFile(_conversationId, blob) {
      uploads++;
      assert.deepEqual([...new Uint8Array(await blob.arrayBuffer())], [1, 2, 3]);
      return { ok: true, file: { id: "123e4567-e89b-42d3-a456-426614174099" } };
    },
    async linkLegacyFileByCiphertextHash(fileId, ciphertextHash) {
      assert.equal(fileId, "123e4567-e89b-42d3-a456-426614174099");
      assert.match(ciphertextHash, /^[a-f0-9]{64}$/);
      this.linkedHash = ciphertextHash;
      return { ok: true };
    }
  };
  const base = {
    api,
    conversationId: "123e4567-e89b-42d3-a456-426614174001",
    fetchImpl: async () => { throw new Error("Inline ciphertext must not fetch a URL"); }
  };
  const migrated = await migrateLegacyEncryptedFile({
    ...base,
    legacyFile: { data: "AQID", iv: "AAAAAAAAAAAAAAAA", name: "tiny.bin" }
  });
  assert.equal(migrated.encryptedSize, 3);
  assert.match(api.linkedHash, /^[a-f0-9]{64}$/);
  await assert.rejects(
    migrateLegacyEncryptedFile({
      ...base,
      legacyFile: { url: "https://attacker.example/file", iv: "AAAAAAAAAAAAAAAA", name: "bad.bin" }
    }),
    /только прямые ссылки/
  );
  assert.equal(uploads, 1);
});


test("legacy attachment migration enforces its byte limit while streaming", async () => {
  let uploads = 0;
  const api = { async uploadEncryptedFile() { uploads++; return { ok: true, file: { id: "123e4567-e89b-42d3-a456-426614174099" } }; } };
  await assert.rejects(
    migrateLegacyEncryptedFile({
      api,
      conversationId: "123e4567-e89b-42d3-a456-426614174001",
      legacyFile: { url: "https://ntfy.sh/file/too-large", iv: "AAAAAAAAAAAAAAAA" },
      maxBytes: 3,
      fetchImpl: async () => new Response(new Uint8Array([1, 2, 3, 4]))
    }),
    /превышает допустимый размер/
  );
  assert.equal(uploads, 0);
});


test("legacy file mapping methods hash URLs and use membership-scoped endpoints", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options = {}) => {
      calls.push({ url, options });
      return jsonResponse({ ok: true, file: { id: "123e4567-e89b-42d3-a456-426614174099" } });
    }
  });
  api.setAccessToken("mapping-access");
  const legacyUrl = "https://ntfy.sh/file/legacy-ciphertext";
  await api.linkLegacyFile("123e4567-e89b-42d3-a456-426614174099", legacyUrl);
  const resolved = await api.resolveLegacyFile("123e4567-e89b-42d3-a456-426614174001", legacyUrl);
  assert.equal(calls[0].url, "https://api.example.test/v1/files/123e4567-e89b-42d3-a456-426614174099/legacy-link");
  assert.equal(calls[0].options.method, "POST");
  assert.deepEqual(JSON.parse(calls[0].options.body), { legacyUrl });
  assert.match(calls[1].url, /^https:\/\/api\.example\.test\/v1\/files\/legacy-resolve\?conversationId=123e4567-e89b-42d3-a456-426614174001&urlHash=[a-f0-9]{64}$/);
  assert.equal(resolved.ok, true);
  await api.linkLegacyFileByCiphertextHash("123e4567-e89b-42d3-a456-426614174099", "b".repeat(64));
  const inlineResolved = await api.resolveLegacyFileByCiphertextHash("123e4567-e89b-42d3-a456-426614174001", "b".repeat(64));
  assert.deepEqual(JSON.parse(calls[2].options.body), { ciphertextHash: "b".repeat(64) });
  assert.match(calls[3].url, /&ciphertextHash=b{64}$/);
  assert.equal(inlineResolved.ok, true);
  for (const call of calls) assert.equal(call.options.headers.Authorization, "Bearer mapping-access");
  await assert.rejects(api.linkLegacyFile("file-1", "https://attacker.example/file"), /только прямые ссылки/);
});


test("legacy group room code reproduces the original topic and PBKDF2 AES-GCM key", async () => {
  const code = "AbCdEf123456";
  const topic = await legacyRoomTopicForCode(code);
  assert.match(topic, /^nebula_room_v31_[a-f0-9]{24}$/);
  assert.equal(await legacyRoomTopicForCode("  abcdef123456  "), topic);
  await assert.rejects(legacyRoomTopicForCode("short"), /от 6 до 180/);
  const oldKey = await deriveLegacyRoomKey(code);
  const importedKey = await deriveLegacyRoomKey("  abcdef123456  ");
  const envelope = await encryptEnvelope(oldKey, {
    op: "m", kind: "text", text: "Старое сообщение группы"
  });
  assert.deepEqual(await decryptEnvelope(importedKey, envelope), {
    op: "m", kind: "text", text: "Старое сообщение группы"
  });
  const unrelatedKey = await deriveLegacyRoomKey("different-room-code");
  await assert.rejects(decryptEnvelope(unrelatedKey, envelope));
});


test("conversation attachment migration scans encrypted messages and migrates inline files idempotently", async () => {
  let uploaded = 0;
  let linked = 0;
  let pageCalls = 0;
  const api = {
    authenticated: true,
    async listMessages(_conversationId, { after, limit }) {
      pageCalls++;
      assert.equal(limit, 1);
      if (after === "0") return {
        messages: [{ id: "legacy-1", seq: "1", e: { iv: "old", ct: "old" } }],
        nextCursor: "1"
      };
      return { messages: [], nextCursor: after };
    },
    async uploadEncryptedFile(_conversationId, blob) {
      uploaded++;
      assert.deepEqual([...new Uint8Array(await blob.arrayBuffer())], [1, 2, 3]);
      return { ok: true, file: { id: "123e4567-e89b-42d3-a456-426614174099" } };
    },
    async linkLegacyFileByCiphertextHash(_fileId, hash) {
      linked++;
      assert.match(hash, /^[a-f0-9]{64}$/);
      return { ok: true };
    }
  };
  const result = await migrateLegacyConversationAttachments({
    api,
    conversationId: "123e4567-e89b-42d3-a456-426614174001",
    pageSize: 1,
    decryptEnvelope: async () => ({
      op: "m", kind: "file",
      file: { data: "AQID", iv: "AAAAAAAAAAAAAAAA", name: "tiny.bin", type: "application/octet-stream" }
    })
  });
  assert.equal(result.scanned, 1);
  assert.equal(result.attachments, 1);
  assert.equal(result.migrated, 1);
  assert.equal(result.failed.length, 0);
  assert.equal(uploaded, 1);
  assert.equal(linked, 1);
  assert.equal(pageCalls, 2);
});

test("conversation attachment migration preserves vanish semantics by skipping ephemeral files", async () => {
  const result = await migrateLegacyConversationAttachments({
    api: {
      authenticated: true,
      async listMessages() {
        return { messages: [{ id: "legacy-vanish", seq: "1", e: {} }], nextCursor: "1" };
      },
      async uploadEncryptedFile() { throw new Error("Vanish files must not be copied by default"); }
    },
    conversationId: "123e4567-e89b-42d3-a456-426614174001",
    decryptEnvelope: async () => ({
      op: "m", kind: "file", file: { url: "https://ntfy.sh/file/once", iv: "AAAAAAAAAAAAAAAA", vanish: "once" }
    })
  });
  assert.equal(result.skippedVanish, 1);
  assert.equal(result.migrated, 0);
});

test("legacy attachment retrieval downloads ciphertext and decrypts only on the client", async () => {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(7), "AES-GCM", false, ["encrypt", "decrypt"]);
  const iv = new Uint8Array(12).fill(3);
  const plaintext = new TextEncoder().encode("private attachment");
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  const ivBase64 = btoa(String.fromCharCode(...iv));
  let downloadedId;
  const api = {
    async resolveLegacyFile(_conversationId, url) {
      assert.equal(url, "https://ntfy.sh/file/old");
      return { file: { id: "123e4567-e89b-42d3-a456-426614174099", size: ciphertext.byteLength } };
    },
    async downloadEncryptedFile(fileId) {
      downloadedId = fileId;
      return { file: { size: ciphertext.byteLength }, encryptedBlob: new Blob([ciphertext]) };
    }
  };
  const legacyFile = { url: "https://ntfy.sh/file/old", iv: ivBase64, type: "text/plain" };
  const stored = await loadLegacyAttachmentFromStorage({
    api, conversationId: "123e4567-e89b-42d3-a456-426614174001", legacyFile
  });
  const decrypted = await decryptLegacyAttachment({ key, legacyFile, encryptedBlob: stored.encryptedBlob });
  assert.equal(await decrypted.text(), "private attachment");
  assert.equal(downloadedId, "123e4567-e89b-42d3-a456-426614174099");
});


test("account migration links legacy identity and imports eligible chats while skipping local rooms", async () => {
  const calls = [];
  const api = {
    authenticated: true,
    async linkFirebaseIdentity(token, profileId) {
      calls.push(["link", token, profileId]);
      return { ok: true };
    },
    async importLegacyProfile(profile) {
      calls.push(["profile", profile]);
      return { ok: true };
    },
    async me() { return { id: "nb_user_123" }; },
    async importLegacyDm(token, peerId) {
      calls.push(["dm", token, peerId]);
      return {
        ok: true, conversationId: "123e4567-e89b-42d3-a456-426614174001",
        importedCount: 4
      };
    },
    async listMessages() { return { messages: [], nextCursor: "0" }; },
    async uploadEncryptedFile() { throw new Error("No attachments expected"); }
  };
  const result = await migrateLegacyAccountData({
    api,
    firebaseUser: { async getIdToken(force) {
      assert.equal(force, true);
      return "fresh-firebase-token";
    } },
    legacyUser: { id: "legacy-profile", name: "Old name", username: "old_user" },
    chats: [
      { id: "dm-old", type: "dm", peerId: "legacy-peer" },
      { id: "local-room", type: "room", onlineRoom: false }
    ],
    includeNova: false,
    resolveLegacyDirectKey: async () => await crypto.subtle.importKey(
      "raw", new Uint8Array(32).fill(9), "AES-GCM", false, ["encrypt", "decrypt"]
    )
  });
  assert.equal(result.chatsScanned, 2);
  assert.equal(result.chatsImported, 1);
  assert.equal(result.messagesImported, 4);
  assert.equal(result.failures.length, 0);
  assert.deepEqual(calls.map(x => x[0]), ["link", "profile", "dm"]);
});


test("legacy NOVA migration requests a fresh Firebase token and forwards the signed snapshot unchanged", async () => {
  let request;
  let imported;
  const payload = {
    version: 1, firebaseUid: "firebase-user", exportedAt: Date.now(),
    wallet: { promoStars: 100, purchasedStars: 50, gifts: [], transactions: [], receivedGifts: [] }
  };
  const api = {
    authenticated: true,
    async importLegacyNovaSnapshot(snapshot, signature) {
      imported = { snapshot, signature };
      return { ok: true, promoStars: 100, purchasedStars: 50 };
    }
  };
  const result = await migrateLegacyNova({
    api,
    firebaseUser: { async getIdToken(force) {
      assert.equal(force, true);
      return "fresh-firebase-id-token";
    } },
    fetchImpl: async (url, options) => {
      request = { url, options };
      return jsonResponse({ payload, signature: "A".repeat(43) });
    }
  });
  assert.equal(request.url, LEGACY_NOVA_WORKER_URL + "/migration/export");
  assert.equal(request.options.headers.Authorization, "Bearer fresh-firebase-id-token");
  assert.equal(request.options.credentials, "omit");
  assert.deepEqual(imported, { snapshot: payload, signature: "A".repeat(43) });
  assert.equal(result.promoStars, 100);
  await assert.rejects(migrateLegacyNova({
    api, firebaseUser: { getIdToken: async () => "token" },
    workerUrl: "http://insecure.example", fetchImpl: async () => jsonResponse({})
  }), /только с HTTPS/);
});


test("call signaling client sends only conversation-scoped offer and acknowledgement requests", async () => {
  const calls = [];
  const api = createNebulaApi({
    baseUrl: "https://api.example.test",
    fetchImpl: async (url, options = {}) => {
      calls.push({ url, options });
      if (url.includes("/signals?")) return jsonResponse({ signals: [], nextCursor: "0" });
      return jsonResponse({ ok: true, signalId: "7" }, options.method === "POST" ? 201 : 200);
    }
  });
  api.setAccessToken("call-access");
  const conversationId = "123e4567-e89b-42d3-a456-426614174001";
  const signal = { cid: "call-1", k: "offer", video: true, name: "Alice", d: { type: "offer", sdp: "v=0" } };
  await api.sendCallSignal(conversationId, "nb_peer_123", signal);
  const pending = await api.listCallSignals(conversationId, { after: "6" });
  await api.ackCallSignal(conversationId, "7");
  assert.equal(calls[0].url, "https://api.example.test/v1/conversations/" + conversationId + "/signals");
  assert.deepEqual(JSON.parse(calls[0].options.body), { targetPublicId: "nb_peer_123", signal });
  assert.match(calls[1].url, /\/signals\?after=6$/);
  assert.equal(pending.nextCursor, "0");
  assert.equal(calls[2].url, "https://api.example.test/v1/conversations/" + conversationId + "/signals/7/ack");
  for (const call of calls) assert.equal(call.options.headers.Authorization, "Bearer call-access");
});


test("legacy call signaling bridge preserves packet shape and acknowledges delivered signals", async () => {
  const calls = [];
  const api = {
    authenticated: true,
    async sendCallSignal(conversationId, targetPublicId, signal) {
      calls.push({ kind: "send", conversationId, targetPublicId, signal });
      return { ok: true };
    },
    async listCallSignals(conversationId, options) {
      calls.push({ kind: "list", conversationId, options });
      return {
        signals: [{
          signalId: "9", fromId: "nb_caller_123", ts: 1760000000000,
          cid: "call-9", k: "offer", video: false, name: "Caller",
          d: { type: "offer", sdp: "v=0" }
        }],
        nextCursor: "9"
      };
    },
    async ackCallSignal(conversationId, signalId) {
      calls.push({ kind: "ack", conversationId, signalId });
      return { ok: true };
    }
  };
  const sent = { type: "call", from: "legacy-from", ts: 123, cid: "call-9", k: "end" };
  await sendLegacyCallSignal(api, "123e4567-e89b-42d3-a456-426614174001", "nb_peer_123", sent);
  let received;
  const result = await pollLegacyCallSignals(api, "123e4567-e89b-42d3-a456-426614174001", {
    after: "8",
    onSignal: async packet => { received = packet; }
  });
  assert.deepEqual(calls[0].signal, { cid: "call-9", k: "end" });
  assert.equal(received.type, "call");
  assert.equal(received.from, "nb_caller_123");
  assert.equal(received.cid, "call-9");
  assert.equal(result.acknowledged, 1);
  assert.equal(calls[2].signalId, "9");
});
