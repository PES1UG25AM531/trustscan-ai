import { SignJWT, jwtVerify } from "jose";
import bcrypt from "bcryptjs";
import { cookies } from "next/headers";
import crypto from "crypto";
import { eq } from "drizzle-orm";
import { getDb, isDatabaseConfigured } from "@/db";
import { adminUsers } from "@/db/schema";

export const ADMIN_COOKIE_NAME = "trustscan_admin_session";

function getSessionSecret(): Uint8Array {
  const configured = process.env.ADMIN_SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return new TextEncoder().encode(configured);
  }
  // Ephemeral fallback derived from ADMIN_PASSWORD_HASH or random per process
  const fallback =
    process.env.ADMIN_PASSWORD_HASH?.trim() ||
    globalThis.__trustscanEphemeralSecret ||
    (globalThis.__trustscanEphemeralSecret = crypto.randomBytes(32).toString("hex"));
  return new TextEncoder().encode(crypto.createHash("sha256").update(fallback).digest("hex"));
}

declare global {
  // eslint-disable-next-line no-var
  var __trustscanEphemeralSecret: string | undefined;
}

export function isAdminAuthConfigured(): boolean {
  const envConfigured = Boolean(
    process.env.ADMIN_EMAIL?.trim() && process.env.ADMIN_PASSWORD_HASH?.trim()
  );
  return envConfigured || isDatabaseConfigured();
}

export async function verifyAdminCredentials(
  email: string,
  password: string
): Promise<{ valid: boolean; email?: string }> {
  const normalizedEmail = email.trim().toLowerCase();
  if (!normalizedEmail || !password) return { valid: false };

  // 1. Check environment variables first
  const envEmail = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  const envHash = process.env.ADMIN_PASSWORD_HASH?.trim();
  if (envEmail && envHash && normalizedEmail === envEmail) {
    const ok = await bcrypt.compare(password, envHash).catch(() => false);
    if (ok) return { valid: true, email: envEmail };
  }

  // 2. Check admin_users table if DB is configured
  if (isDatabaseConfigured()) {
    try {
      const db = getDb();
      const rows = await db
        .select()
        .from(adminUsers)
        .where(eq(adminUsers.email, normalizedEmail))
        .limit(1);
      if (rows[0]) {
        const ok = await bcrypt.compare(password, rows[0].passwordHash).catch(() => false);
        if (ok) return { valid: true, email: rows[0].email };
      }
    } catch {
      // Ignore DB lookup errors gracefully
    }
  }

  return { valid: false };
}

export async function createAdminSessionToken(email: string): Promise<string> {
  return new SignJWT({ role: "admin", email })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("8h")
    .sign(getSessionSecret());
}

export async function verifyAdminSessionToken(
  token: string | undefined
): Promise<{ email: string } | null> {
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, getSessionSecret());
    if (payload.role === "admin" && typeof payload.email === "string") {
      return { email: payload.email };
    }
    return null;
  } catch {
    return null;
  }
}

export async function getAdminSession(): Promise<{ email: string } | null> {
  const store = await cookies();
  const token = store.get(ADMIN_COOKIE_NAME)?.value;
  return verifyAdminSessionToken(token);
}
