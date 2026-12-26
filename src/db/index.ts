import { neon } from "@neondatabase/serverless";
import { drizzle } from "drizzle-orm/neon-http";
import * as schema from "./schema";

type DrizzleDb = ReturnType<typeof createDb>;

function createDb() {
  const url = process.env.DATABASE_URL?.trim();
  if (!url) {
    throw new Error("DATABASE_URL is not configured.");
  }
  const sql = neon(url);
  return drizzle(sql, { schema });
}

let cachedDb: DrizzleDb | null = null;
let cachedUrl: string | null = null;

export function isDatabaseConfigured(): boolean {
  const url = process.env.DATABASE_URL?.trim();
  return Boolean(url && (url.startsWith("postgres://") || url.startsWith("postgresql://")));
}

export function getDb(): DrizzleDb {
  const url = process.env.DATABASE_URL?.trim() ?? "";
  if (!isDatabaseConfigured()) {
    throw new Error("DATABASE_URL is not configured.");
  }
  if (!cachedDb || cachedUrl !== url) {
    cachedDb = createDb();
    cachedUrl = url;
  }
  return cachedDb;
}
