import Fastify from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import { pool } from "./db.js";
import { authenticate, authRoutes } from "./routes/auth.js";
import { profileRoutes } from "./routes/profile.js";
import { conversationRoutes } from "./routes/conversations.js";
import { userRoutes } from "./routes/users.js";
import { legacyIdentityRoutes } from "./routes/legacy-identities.js";
import { contactRoutes } from "./routes/contacts.js";
import { novaRoutes } from "./routes/nova.js";
import { legacyConversationRoutes } from "./routes/legacy-conversations.js";
import { legacyRoomRoutes } from "./routes/legacy-rooms.js";
import { fileRoutes } from "./routes/files.js";
import { legacyNovaRoutes } from "./routes/legacy-nova.js";
import { signalRoutes } from "./routes/signals.js";
import { canSendEmail } from "./mailer.js";

const isProduction = process.env.NODE_ENV === "production";
if (isProduction && process.env.DEV_SHOW_VERIFICATION_LINK === "true") {
  throw new Error("DEV_SHOW_VERIFICATION_LINK must be false in production");
}
if (isProduction && process.env.COOKIE_SECURE !== "true") {
  throw new Error("COOKIE_SECURE=true is required in production");
}
if (isProduction && Buffer.byteLength(process.env.NOVA_PROMO_PEPPER || "") < 32) {
  throw new Error("NOVA_PROMO_PEPPER must contain at least 32 bytes in production");
}
if (isProduction && !canSendEmail()) {
  throw new Error("SMTP must be configured in production");
}

const app = Fastify({
  logger: { level: process.env.LOG_LEVEL || "info" },
  bodyLimit: 1024 * 1024,
  trustProxy: process.env.TRUST_PROXY === "true"
});
app.decorate("authenticate", authenticate);

const allowedOrigins = (process.env.CORS_ORIGINS || "")
  .split(",").map(value => value.trim()).filter(Boolean);
if (isProduction && (!allowedOrigins.length || allowedOrigins.includes("*"))) {
  throw new Error("Set explicit CORS_ORIGINS in production; wildcard is forbidden");
}

await app.register(helmet, { contentSecurityPolicy: false });
await app.register(cookie);
await app.register(cors, {
  credentials: true,
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(null, false);
  }
});
await app.register(rateLimit, { max: 120, timeWindow: "1 minute" });

app.get("/health", async (_request, reply) => {
  try {
    await pool.query("SELECT 1");
    return { ok: true, service: "nebula-api", database: "connected" };
  } catch {
    return reply.code(503).send({ ok: false, service: "nebula-api", database: "unavailable" });
  }
});

await app.register(authRoutes, { prefix: "/v1/auth" });
await app.register(profileRoutes, { prefix: "/v1" });
await app.register(conversationRoutes, { prefix: "/v1" });
await app.register(userRoutes, { prefix: "/v1" });
await app.register(legacyIdentityRoutes, { prefix: "/v1" });
await app.register(contactRoutes, { prefix: "/v1" });
await app.register(novaRoutes, { prefix: "/v1" });
await app.register(legacyConversationRoutes, { prefix: "/v1" });
await app.register(legacyRoomRoutes, { prefix: "/v1" });
await app.register(fileRoutes, { prefix: "/v1" });
await app.register(legacyNovaRoutes, { prefix: "/v1" });
await app.register(signalRoutes, { prefix: "/v1" });

app.setErrorHandler((error, request, reply) => {
  request.log.error({ err: error }, "Request failed");
  if (reply.sent) return;
  return reply.code(error.statusCode && error.statusCode < 500 ? error.statusCode : 500)
    .send({ error: error.statusCode && error.statusCode < 500 ? error.message : "Внутренняя ошибка сервера" });
});

const shutdown = async () => {
  await app.close();
  await pool.end();
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

try {
  await app.listen({ host: process.env.HOST || "0.0.0.0", port: Number(process.env.PORT || 8080) });
} catch (error) {
  app.log.error(error);
  process.exit(1);
}
