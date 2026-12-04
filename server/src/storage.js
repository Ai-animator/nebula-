import { S3Client } from "@aws-sdk/client-s3";

const endpoint = String(process.env.S3_ENDPOINT || "").trim();
const region = String(process.env.S3_REGION || "ru-1").trim();
const bucket = String(process.env.S3_BUCKET || "").trim();
const accessKeyId = String(process.env.S3_ACCESS_KEY_ID || "").trim();
const secretAccessKey = String(process.env.S3_SECRET_ACCESS_KEY || "").trim();

export const storageEnabled = Boolean(endpoint && bucket && accessKeyId && secretAccessKey);
export const storageBucket = bucket;
export const s3 = storageEnabled ? new S3Client({
  region,
  endpoint,
  forcePathStyle: process.env.S3_FORCE_PATH_STYLE !== "false",
  credentials: { accessKeyId, secretAccessKey }
}) : null;

export function requireStorage() {
  if (!storageEnabled) {
    throw Object.assign(new Error("Загрузка файлов пока не настроена"), { statusCode: 503 });
  }
}
