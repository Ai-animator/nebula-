import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { verifyLegacyNovaExport } from "../src/legacy-nova-signature.js";

test("legacy NOVA export signature validates canonical JSON payload", () => {
  const secret = "test-secret-with-at-least-thirty-two-bytes";
  const payload = {
    version: 1,
    firebaseUid: "firebase-user",
    exportedAt: 1760000000000,
    wallet: { promoStars: 100, purchasedStars: 25, gifts: [] }
  };
  const signature = createHmac("sha256", secret)
    .update(JSON.stringify(payload)).digest("base64url");
  assert.equal(verifyLegacyNovaExport(payload, signature, secret), true);
  assert.equal(verifyLegacyNovaExport({ ...payload, exportedAt: 1 }, signature, secret), false);
  assert.equal(verifyLegacyNovaExport(payload, signature, "short"), false);
  assert.equal(verifyLegacyNovaExport(payload, "invalid", secret), false);
});
