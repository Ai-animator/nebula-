import { createHash, randomBytes, randomUUID } from "node:crypto";
import argon2 from "argon2";
import { SignJWT, jwtVerify } from "jose";

const accessSecret = process.env.AUTH_ACCESS_SECRET || "";
if (Buffer.byteLength(accessSecret) < 32) {
  throw new Error("AUTH_ACCESS_SECRET must contain at least 32 bytes");
}
const key = new TextEncoder().encode(accessSecret);

export const hashPassword = (password) => argon2.hash(password, {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1
});

export const verifyPassword = (hash, password) =>
  argon2.verify(hash, password).catch(() => false);

export const newOpaqueToken = () => randomBytes(48).toString("base64url");
export const hashToken = (token) =>
  createHash("sha256").update(String(token)).digest("hex");
export const newId = () => randomUUID();

export async function createAccessToken({ publicId, sessionId }) {
  const ttl = Number(process.env.ACCESS_TOKEN_TTL_SECONDS || 900);
  return new SignJWT({ sid: sessionId })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setSubject(publicId)
    .setIssuer("nebula-api")
    .setAudience("nebula-client")
    .setIssuedAt()
    .setExpirationTime(`${Math.max(60, ttl)}s`)
    .sign(key);
}

export async function readAccessToken(token) {
  const { payload } = await jwtVerify(token, key, {
    issuer: "nebula-api",
    audience: "nebula-client",
    algorithms: ["HS256"]
  });
  if (typeof payload.sub !== "string" || typeof payload.sid !== "string") {
    throw new Error("Invalid access token claims");
  }
  return { publicId: payload.sub, sessionId: payload.sid };
}
