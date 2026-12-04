import { z } from "zod";
import { inTransaction, pool } from "../db.js";
import {
  createAccessToken, hashPassword, hashToken, newId,
  newOpaqueToken, readAccessToken, verifyPassword
} from "../security.js";
import { canSendEmail, sendVerificationEmail } from "../mailer.js";

const registerSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(10).max(128),
  displayName: z.string().trim().min(1).max(40)
}).strict();
const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(128)
}).strict();
const verifySchema = z.object({ token: z.string().min(30).max(200) }).strict();

const refreshDays = Math.min(90, Math.max(1, Number(process.env.REFRESH_TOKEN_TTL_DAYS || 30)));
const cookieName = "nebula_refresh";
const cookieOrigins = (process.env.CORS_ORIGINS || "").split(",").map(value => value.trim()).filter(Boolean);
function cookieOriginAllowed(request) {
  const origin = request.headers.origin;
  return !origin || cookieOrigins.includes(origin);
}

function setRefreshCookie(reply, token) {
  reply.setCookie(cookieName, token, {
    path: "/v1/auth", httpOnly: true,
    secure: process.env.COOKIE_SECURE === "true" || process.env.NODE_ENV === "production",
    sameSite: process.env.COOKIE_SAME_SITE || "strict", maxAge: refreshDays * 86400
  });
}
function clearRefreshCookie(reply) {
  reply.clearCookie(cookieName, { path: "/v1/auth" });
}
async function issueSession(publicId, reply) {
  const sessionId = newId();
  const refresh = newOpaqueToken();
  const expiresAt = new Date(Date.now() + refreshDays * 86400_000);
  await pool.query(
    "INSERT INTO auth_sessions(session_id, public_id, refresh_token_hash, expires_at) VALUES($1,$2,$3,$4)",
    [sessionId, publicId, hashToken(refresh), expiresAt]
  );
  setRefreshCookie(reply, refresh);
  return {
    accessToken: await createAccessToken({ publicId, sessionId }),
    expiresIn: Number(process.env.ACCESS_TOKEN_TTL_SECONDS || 900)
  };
}

export async function authRoutes(app) {
  app.post("/register", {
    config: { rateLimit: { max: 5, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Некорректные данные регистрации" });
    if (!canSendEmail() && !(process.env.NODE_ENV !== "production" && process.env.DEV_SHOW_VERIFICATION_LINK === "true")) {
      return reply.code(503).send({ error: "Почтовый сервер не настроен. Регистрация временно недоступна." });
    }

    const email = parsed.data.email.toLowerCase();
    const publicId = `nb_${newId().replaceAll("-", "").slice(0, 20)}`;
    const authSubject = newId();
    const passwordHash = await hashPassword(parsed.data.password);
    const verificationToken = newOpaqueToken();
    const verificationHash = hashToken(verificationToken);
    const expiresAt = new Date(Date.now() + 30 * 60_000);

    try {
      await inTransaction(async client => {
        await client.query(
          "INSERT INTO app_users(public_id, auth_subject, contact) VALUES($1,$2,$3)",
          [publicId, authSubject, email]
        );
        await client.query(
          "INSERT INTO auth_credentials(public_id, email, password_hash) VALUES($1,$2,$3)",
          [publicId, email, passwordHash]
        );
        await client.query(
          "INSERT INTO profiles(public_id, auth_subject, profile) VALUES($1,$2,$3::jsonb)",
          [publicId, authSubject, JSON.stringify({ name: parsed.data.displayName })]
        );
        await client.query(
          "INSERT INTO email_verification_tokens(public_id, token_hash, expires_at) VALUES($1,$2,$3)",
          [publicId, verificationHash, expiresAt]
        );
      });
    } catch (error) {
      if (error.code === "23505") return reply.code(409).send({ error: "Этот адрес уже зарегистрирован" });
      request.log.error({ err: error }, "Registration failed");
      return reply.code(500).send({ error: "Не удалось создать аккаунт" });
    }

    if (canSendEmail()) {
      try {
        await sendVerificationEmail(email, verificationToken);
      } catch (error) {
        // Do not leave an account that cannot complete verification.
        await pool.query("DELETE FROM app_users WHERE public_id=$1", [publicId]);
        request.log.error({ err: error }, "Verification email delivery failed");
        return reply.code(503).send({ error: "Не удалось отправить письмо. Попробуйте позже." });
      }
      return reply.code(201).send({ ok: true, verificationRequired: true });
    }

    const base = (process.env.API_PUBLIC_URL || "http://localhost:8080").replace(/\/$/, "");
    return reply.code(201).send({
      ok: true,
      verificationRequired: true,
      developmentVerificationUrl: `${base}/v1/auth/verify-email#token=${encodeURIComponent(verificationToken)}`
    });
  });

  // The token is in the URL fragment, not the request URL, so it is not sent to
  // server/proxy access logs. The page posts it in the request body.
  app.get("/verify-email", async (_request, reply) => {
    return reply.type("text/html; charset=utf-8").send(`<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Подтверждение NEBULA</title><body style="font:16px system-ui;padding:32px;max-width:560px;margin:auto">
<h2 id="status">Подтверждаем почту…</h2><p id="detail">Не закрывайте страницу.</p>
<script>
(async()=>{
 const token=new URLSearchParams(location.hash.slice(1)).get("token");
 history.replaceState(null,"",location.pathname);
 const status=document.getElementById("status"), detail=document.getElementById("detail");
 if(!token){status.textContent="Ссылка неполная";detail.textContent="Откройте ссылку из письма ещё раз.";return;}
 try{
  const response=await fetch(location.pathname,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token})});
  const data=await response.json();
  status.textContent=response.ok?"Почта подтверждена ✓":"Не удалось подтвердить почту";
  detail.textContent=response.ok?"Теперь можно войти в NEBULA.":(data.error||"Ссылка недействительна или устарела.");
 }catch(_){status.textContent="Нет соединения";detail.textContent="Попробуйте открыть ссылку позже.";}
})();
</script></body></html>`);
  });

  app.post("/verify-email", async (request, reply) => {
    const parsed = verifySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Ссылка подтверждения некорректна" });
    const tokenHash = hashToken(parsed.data.token);
    const verified = await inTransaction(async client => {
      const found = await client.query(
        "SELECT id, public_id FROM email_verification_tokens WHERE token_hash=$1 AND used_at IS NULL AND expires_at > now() FOR UPDATE",
        [tokenHash]
      );
      if (!found.rowCount) return false;
      const row = found.rows[0];
      await client.query("UPDATE auth_credentials SET email_verified_at=now() WHERE public_id=$1", [row.public_id]);
      await client.query("UPDATE email_verification_tokens SET used_at=now() WHERE id=$1", [row.id]);
      return true;
    });
    if (!verified) return reply.code(400).send({ error: "Ссылка недействительна или устарела" });
    return reply.send({ ok: true });
  });

  app.post("/login", {
    config: { rateLimit: { max: 10, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const parsed = loginSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: "Проверьте почту и пароль" });
    const email = parsed.data.email.toLowerCase();
    const result = await pool.query(
      "SELECT public_id, password_hash, email_verified_at FROM auth_credentials WHERE email=$1",
      [email]
    );
    const row = result.rows[0];
    const valid = row ? await verifyPassword(row.password_hash, parsed.data.password) : false;
    if (!valid) return reply.code(401).send({ error: "Неверная почта или пароль" });
    if (!row.email_verified_at) return reply.code(403).send({ error: "Сначала подтвердите почту" });
    return reply.send({ ok: true, ...await issueSession(row.public_id, reply) });
  });

  app.post("/refresh", async (request, reply) => {
    if (!cookieOriginAllowed(request)) return reply.code(403).send({ error: "Недопустимый источник запроса" });
    const oldToken = request.cookies[cookieName];
    if (!oldToken) return reply.code(401).send({ error: "Сессия истекла" });
    const newToken = newOpaqueToken();
    const result = await pool.query(
      "UPDATE auth_sessions SET refresh_token_hash=$1, expires_at=$2 WHERE refresh_token_hash=$3 AND revoked_at IS NULL AND expires_at > now() RETURNING session_id, public_id",
      [hashToken(newToken), new Date(Date.now() + refreshDays * 86400_000), hashToken(oldToken)]
    );
    if (!result.rowCount) {
      clearRefreshCookie(reply);
      return reply.code(401).send({ error: "Сессия истекла" });
    }
    const row = result.rows[0];
    setRefreshCookie(reply, newToken);
    return reply.send({
      ok: true,
      accessToken: await createAccessToken({ publicId: row.public_id, sessionId: row.session_id }),
      expiresIn: Number(process.env.ACCESS_TOKEN_TTL_SECONDS || 900)
    });
  });

  app.post("/logout", async (request, reply) => {
    if (!cookieOriginAllowed(request)) return reply.code(403).send({ error: "Недопустимый источник запроса" });
    const token = request.cookies[cookieName];
    if (token) {
      await pool.query(
        "UPDATE auth_sessions SET revoked_at=now() WHERE refresh_token_hash=$1 AND revoked_at IS NULL",
        [hashToken(token)]
      );
    }
    clearRefreshCookie(reply);
    return reply.send({ ok: true });
  });
}

export async function authenticate(request, reply) {
  const header = request.headers.authorization || "";
  const match = /^Bearer ([A-Za-z0-9._~-]+)$/.exec(header);
  if (!match) return reply.code(401).send({ error: "Требуется вход" });
  try {
    const claims = await readAccessToken(match[1]);
    const session = await pool.query(
      `SELECT 1 FROM auth_sessions s
         JOIN app_users u ON u.public_id=s.public_id
        WHERE s.session_id=$1 AND s.public_id=$2
          AND s.revoked_at IS NULL AND s.expires_at > now()
          AND u.disabled_at IS NULL`,
      [claims.sessionId, claims.publicId]
    );
    if (!session.rowCount) return reply.code(401).send({ error: "Сессия истекла" });
    request.auth = claims;
  } catch {
    return reply.code(401).send({ error: "Требуется повторный вход" });
  }
}
