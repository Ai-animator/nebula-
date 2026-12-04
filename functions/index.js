const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { setGlobalOptions } = require("firebase-functions/v2");
const { initializeApp } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const crypto = require("node:crypto");

initializeApp();
setGlobalOptions({ region: "us-central1", maxInstances: 10 });
const db = getFirestore();

function needAuth(request) {
  if (!request.auth || !request.auth.uid) throw new HttpsError("unauthenticated", "Войдите в NEBULA");
  return request.auth.uid;
}
function cleanText(value, max, fallback = "") {
  return String(value || fallback).trim().slice(0, max);
}
function roomCodeHash(code) {
  return crypto.createHash("sha256").update("nebula-room:" + String(code).trim().toLowerCase()).digest("hex");
}
function validRoomId(roomId, code) {
  return /^nebula_room_v31_[0-9a-f]{24}$/.test(String(roomId || "")) &&
    String(roomId) === "nebula_room_v31_" + roomCodeHash(code).slice(0, 24);
}
function memberRef(roomId, uid) {
  return db.collection("rooms").doc(roomId).collection("members").doc(uid);
}
async function requireMember(roomId, uid) {
  const snap = await memberRef(roomId, uid).get();
  if (!snap.exists) throw new HttpsError("permission-denied", "Вы не состоите в этом сообществе");
  return snap.data();
}
async function requireManager(roomId, uid, ownerOnly = false) {
  const member = await requireMember(roomId, uid);
  if (ownerOnly ? member.role !== "owner" : !["owner", "admin"].includes(member.role)) {
    throw new HttpsError("permission-denied", "Недостаточно прав");
  }
  return member;
}

exports.createNebulaRoom = onCall(async (request) => {
  const uid = needAuth(request);
  const { roomId, code } = request.data || {};
  if (!validRoomId(roomId, code)) throw new HttpsError("invalid-argument", "Некорректный код комнаты");
  const title = cleanText(request.data.title, 40);
  if (!title) throw new HttpsError("invalid-argument", "Введите название");
  const channel = !!request.data.channel;
  const name = cleanText(request.data.name, 40, "Участник");
  const roomRef = db.collection("rooms").doc(roomId);
  await db.runTransaction(async (tx) => {
    const existing = await tx.get(roomRef);
    if (existing.exists) throw new HttpsError("already-exists", "Такая комната уже существует");
    tx.create(roomRef, {
      title, channel, ownerUid: uid, codeHash: roomCodeHash(code),
      memberCount: 1, createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(), avatar: ""
    });
    tx.create(memberRef(roomId, uid), {
      uid, name, role: "owner", joinedAt: FieldValue.serverTimestamp()
    });
  });
  return { roomId, title, channel, ownerUid: uid, role: "owner", memberCount: 1, members: [{ uid, name, role: "owner" }] };
});

exports.joinNebulaRoom = onCall(async (request) => {
  const uid = needAuth(request);
  const { roomId, code } = request.data || {};
  if (!validRoomId(roomId, code)) throw new HttpsError("invalid-argument", "Ссылка-приглашение недействительна");
  const roomRef = db.collection("rooms").doc(roomId);
  const mRef = memberRef(roomId, uid);
  await db.runTransaction(async (tx) => {
    const roomSnap = await tx.get(roomRef);
    if (!roomSnap.exists || roomSnap.data().codeHash !== roomCodeHash(code)) {
      throw new HttpsError("not-found", "Сообщество не найдено или код неверный");
    }
    const memberSnap = await tx.get(mRef);
    if (!memberSnap.exists) {
      tx.create(mRef, {
        uid, name: cleanText(request.data.name, 40, "Участник"),
        role: "member", joinedAt: FieldValue.serverTimestamp()
      });
      tx.update(roomRef, { memberCount: FieldValue.increment(1), updatedAt: FieldValue.serverTimestamp() });
    } else {
      tx.update(mRef, { name: cleanText(request.data.name, 40, "Участник") });
    }
  });
  return roomDetails(roomId, uid);
});

async function roomDetails(roomId, uid) {
  const roomRef = db.collection("rooms").doc(roomId);
  const [roomSnap, ownMember] = await Promise.all([roomRef.get(), memberRef(roomId, uid).get()]);
  if (!roomSnap.exists) throw new HttpsError("not-found", "Сообщество не найдено");
  if (!ownMember.exists) throw new HttpsError("permission-denied", "Вы не состоите в сообществе");
  const membersSnap = await roomRef.collection("members").orderBy("joinedAt").limit(500).get();
  const data = roomSnap.data();
  return {
    roomId, title: data.title, channel: !!data.channel, ownerUid: data.ownerUid,
    avatar: data.avatar || "", memberCount: data.memberCount || membersSnap.size,
    role: ownMember.data().role,
    members: membersSnap.docs.map(d => ({ uid: d.id, name: d.data().name || "Участник", role: d.data().role || "member" }))
  };
}
exports.getNebulaRoom = onCall(async (request) => {
  const uid = needAuth(request);
  return roomDetails(cleanText(request.data && request.data.roomId, 80), uid);
});

exports.leaveNebulaRoom = onCall(async (request) => {
  const uid = needAuth(request);
  const roomId = cleanText(request.data && request.data.roomId, 80);
  const roomRef = db.collection("rooms").doc(roomId);
  await db.runTransaction(async (tx) => {
    const [roomSnap, memberSnap] = await Promise.all([tx.get(roomRef), tx.get(memberRef(roomId, uid))]);
    if (!roomSnap.exists || !memberSnap.exists) return;
    if (memberSnap.data().role === "owner") throw new HttpsError("failed-precondition", "Владелец должен сначала передать владение или удалить сообщество");
    tx.delete(memberRef(roomId, uid));
    tx.update(roomRef, { memberCount: FieldValue.increment(-1), updatedAt: FieldValue.serverTimestamp() });
  });
  return { ok: true };
});

exports.setNebulaRoomAdmin = onCall(async (request) => {
  const uid = needAuth(request);
  const roomId = cleanText(request.data && request.data.roomId, 80);
  const targetUid = cleanText(request.data && request.data.targetUid, 128);
  const makeAdmin = !!(request.data && request.data.makeAdmin);
  if (!targetUid || targetUid === uid) throw new HttpsError("invalid-argument", "Нельзя изменить эту роль");
  await requireManager(roomId, uid, true);
  const targetRef = memberRef(roomId, targetUid);
  const target = await targetRef.get();
  if (!target.exists || target.data().role === "owner") throw new HttpsError("not-found", "Участник не найден");
  await targetRef.update({ role: makeAdmin ? "admin" : "member" });
  return { ok: true, role: makeAdmin ? "admin" : "member" };
});

exports.updateNebulaRoom = onCall(async (request) => {
  const uid = needAuth(request);
  const roomId = cleanText(request.data && request.data.roomId, 80);
  await requireManager(roomId, uid);
  const patch = {};
  if (request.data.title !== undefined) {
    const title = cleanText(request.data.title, 40);
    if (!title) throw new HttpsError("invalid-argument", "Введите название");
    patch.title = title;
  }
  if (request.data.avatar !== undefined) {
    const avatar = String(request.data.avatar || "");
    if (avatar.length > 360000 || (avatar && !/^data:image\/(jpeg|webp|png);base64,/.test(avatar))) {
      throw new HttpsError("invalid-argument", "Изображение слишком большое или неподдерживаемое");
    }
    patch.avatar = avatar;
  }
  if (!Object.keys(patch).length) throw new HttpsError("invalid-argument", "Нет изменений");
  patch.updatedAt = FieldValue.serverTimestamp();
  await db.collection("rooms").doc(roomId).update(patch);
  return { ok: true };
});

exports.deleteNebulaRoom = onCall(async (request) => {
  const uid = needAuth(request);
  const roomId = cleanText(request.data && request.data.roomId, 80);
  await requireManager(roomId, uid, true);
  const roomRef = db.collection("rooms").doc(roomId);
  let cursor = null;
  while (true) {
    let q = roomRef.collection("members").orderBy("joinedAt").limit(400);
    if (cursor) q = q.startAfter(cursor);
    const snap = await q.get();
    if (snap.empty) break;
    const batch = db.batch();
    snap.docs.forEach(doc => batch.delete(doc.ref));
    await batch.commit();
    cursor = snap.docs[snap.docs.length - 1];
    if (snap.size < 400) break;
  }
  await roomRef.delete();
  return { ok: true };
});
