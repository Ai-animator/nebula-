import { jwtVerify, createRemoteJWKSet } from "jose";

export const FIREBASE_PROJECT_ID = String(process.env.FIREBASE_PROJECT_ID || "").trim();
export const FIREBASE_WEB_API_KEY = String(process.env.FIREBASE_WEB_API_KEY || "").trim();
const FIREBASE_ISSUER = FIREBASE_PROJECT_ID
  ? `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`
  : "";
const FIREBASE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);

function configError() {
  return Object.assign(new Error("Firebase linking is not configured"), { statusCode: 503 });
}
export async function verifyFreshFirebaseToken(idToken) {
  if (!FIREBASE_PROJECT_ID || !FIREBASE_WEB_API_KEY) throw configError();
  let payload;
  try {
    ({ payload } = await jwtVerify(idToken, FIREBASE_JWKS, {
      issuer: FIREBASE_ISSUER,
      audience: FIREBASE_PROJECT_ID,
      algorithms: ["RS256"]
    }));
  } catch {
    throw Object.assign(new Error("Не удалось подтвердить старый аккаунт Firebase"), { statusCode: 401 });
  }
  const uid = typeof payload.sub === "string" ? payload.sub : "";
  const authTime = Number(payload.auth_time);
  const now = Math.floor(Date.now() / 1000);
  if (!uid || uid.length > 128 || !Number.isFinite(authTime) ||
      authTime > now + 60 || now - authTime > 10 * 60) {
    throw Object.assign(new Error("Повторно войдите в старый аккаунт Firebase и сразу повторите перенос"), { statusCode: 401 });
  }
  if (!payload.firebase || typeof payload.firebase.sign_in_provider !== "string") {
    throw Object.assign(new Error("Токен Firebase не содержит подтверждённый способ входа"), { statusCode: 401 });
  }
  return { uid, authTime, signInProvider: payload.firebase.sign_in_provider };
}

function firestoreUrl(pathSegments) {
  if (!FIREBASE_PROJECT_ID || !FIREBASE_WEB_API_KEY) throw configError();
  const path = pathSegments.map(segment => encodeURIComponent(String(segment))).join("/");
  const url = new URL(`https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/(default)/documents/${path}`);
  url.searchParams.set("key", FIREBASE_WEB_API_KEY);
  return url;
}

async function firestoreRequest(url, idToken) {
  let response;
  try {
    response = await fetch(url, {
      headers: { Authorization: "Bearer " + idToken, Accept: "application/json" },
      signal: AbortSignal.timeout(8000)
    });
  } catch {
    throw Object.assign(new Error("Не удалось связаться с Firebase. Попробуйте позже."), { statusCode: 503 });
  }
  if (response.status === 404) return null;
  if (!response.ok) {
    throw Object.assign(new Error("Firebase не разрешил прочитать старые данные"), {
      statusCode: response.status === 401 ? 401 : response.status === 403 ? 403 : 503
    });
  }
  return response.json();
}

export async function fetchFirestoreDocument(idToken, pathSegments) {
  return firestoreRequest(firestoreUrl(pathSegments), idToken);
}

export async function listFirestoreCollection(idToken, collectionSegments, maxDocuments = 10000) {
  const url = firestoreUrl(collectionSegments);
  url.searchParams.set("pageSize", "1000");
  const documents = [];
  let pageToken = "";
  for (let page = 0; page < 10; page++) {
    if (pageToken) url.searchParams.set("pageToken", pageToken);
    else url.searchParams.delete("pageToken");
    const result = await firestoreRequest(url, idToken);
    if (!result) return documents;
    documents.push(...(result.documents || []));
    if (documents.length > maxDocuments) {
      throw Object.assign(new Error("Слишком много старых событий для одного переноса. Разбейте перенос на части."), { statusCode: 413 });
    }
    pageToken = result.nextPageToken || "";
    if (!pageToken) return documents;
  }
  if (pageToken) throw Object.assign(new Error("Превышен лимит страниц старой переписки"), { statusCode: 413 });
  return documents;
}

export async function verifyLegacyProfileOwner(idToken, uid, legacyProfileId) {
  const document = await fetchFirestoreDocument(idToken, ["profiles", legacyProfileId]);
  if (!document) throw Object.assign(new Error("Старый профиль Firebase не найден"), { statusCode: 404 });
  const fields = document.fields || {};
  if (fields.uid?.stringValue !== uid || fields.id?.stringValue !== legacyProfileId) {
    throw Object.assign(new Error("Этот профиль NEBULA не принадлежит вошедшему аккаунту Firebase"), { statusCode: 403 });
  }
  return true;
}
