import { createHmac, timingSafeEqual } from "node:crypto";

export function verifyLegacyNovaExport(payload, signature, secret) {
  if (typeof secret !== "string" || Buffer.byteLength(secret) < 32 ||
      typeof signature !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(signature)) return false;
  let supplied;
  try { supplied = Buffer.from(signature, "base64url"); } catch { return false; }
  const expected = createHmac("sha256", secret).update(JSON.stringify(payload)).digest();
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}
