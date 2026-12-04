import nodemailer from "nodemailer";

const smtpConfigured = Boolean(
  process.env.SMTP_HOST && process.env.SMTP_USER &&
  process.env.SMTP_PASSWORD && process.env.SMTP_FROM
);
let transporter;
if (smtpConfigured) {
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: process.env.SMTP_SECURE === "true",
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD }
  });
}
export function canSendEmail() { return Boolean(transporter); }

export async function sendVerificationEmail(email, token) {
  if (!transporter) throw new Error("SMTP is not configured");
  const base = (process.env.API_PUBLIC_URL || "").replace(/\/$/, "");
  if (!base.startsWith("https://") && process.env.NODE_ENV === "production") {
    throw new Error("API_PUBLIC_URL must use HTTPS in production");
  }
  // Fragment values are not sent in HTTP requests or access logs.
  const link = `${base}/v1/auth/verify-email#token=${encodeURIComponent(token)}`;
  await transporter.sendMail({
    from: process.env.SMTP_FROM, to: email,
    subject: "Подтверждение почты NEBULA",
    text: `Чтобы подтвердить адрес электронной почты, откройте ссылку (она действует 30 минут):\n${link}\n\nЕсли вы не создавали аккаунт NEBULA, проигнорируйте это письмо.`,
    html: `<p>Подтвердите адрес электронной почты NEBULA:</p><p><a href="${link}">Подтвердить почту</a></p><p>Если вы не создавали аккаунт, проигнорируйте письмо.</p>`
  });
}
