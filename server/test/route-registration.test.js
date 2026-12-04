import test from "node:test";
import assert from "node:assert/strict";
import Fastify from "fastify";
import { legacyConversationRoutes } from "../src/routes/legacy-conversations.js";
import { legacyRoomRoutes } from "../src/routes/legacy-rooms.js";
import { legacyIdentityRoutes } from "../src/routes/legacy-identities.js";
import { legacyNovaRoutes } from "../src/routes/legacy-nova.js";
import { fileRoutes } from "../src/routes/files.js";
import { signalRoutes } from "../src/routes/signals.js";

test("legacy migration route modules register together without duplicate routes", async () => {
  const app = Fastify();
  app.decorate("authenticate", async () => {});
  try {
    await app.register(legacyIdentityRoutes, { prefix: "/v1" });
    await app.register(legacyConversationRoutes, { prefix: "/v1" });
    await app.register(legacyRoomRoutes, { prefix: "/v1" });
    await app.register(legacyNovaRoutes, { prefix: "/v1" });
    await app.register(fileRoutes, { prefix: "/v1" });
    await app.register(signalRoutes, { prefix: "/v1" });
    await app.ready();
    assert.ok(app.hasRoute({ method: "POST", url: "/v1/migration/import-dm" }));
    assert.ok(app.hasRoute({ method: "POST", url: "/v1/migration/import-room" }));
    assert.ok(app.hasRoute({ method: "POST", url: "/v1/migration/import-nova" }));
    assert.ok(app.hasRoute({ method: "GET", url: "/v1/migration/legacy-nova" }));
    assert.ok(app.hasRoute({ method: "POST", url: "/v1/conversations/:conversationId/signals" }));
  } finally {
    await app.close();
  }
});
