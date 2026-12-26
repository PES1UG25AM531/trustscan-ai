import { NextResponse } from "next/server";
import { z } from "zod";
import { desc, inArray } from "drizzle-orm";
import { getDb, isDatabaseConfigured } from "@/db";
import { scans } from "@/db/schema";
import { MAX_URLS_PER_SCAN, normalizeInputUrl } from "@/lib/url-validator";
import { generateReference } from "@/lib/utils";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

const createScanSchema = z.object({
  urls: z.array(z.string().min(1).max(2048)).min(1).max(MAX_URLS_PER_SCAN),
});

export async function POST(req: Request) {
  const ip = getClientIp(req);
  const rl = checkRateLimit(`create-scan:${ip}`, 20, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Rate limit exceeded. Try again in ${rl.resetInSec}s.` },
      { status: 429 }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const parsed = createScanSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: `Please submit between 1 and ${MAX_URLS_PER_SCAN} valid website URLs.` },
      { status: 400 }
    );
  }

  const uniqueUrls: string[] = [];
  const seen = new Set<string>();
  const invalid: Array<{ raw: string; reason: string }> = [];

  for (const raw of parsed.data.urls) {
    const n = normalizeInputUrl(raw);
    if (!n.url) {
      invalid.push({ raw, reason: n.reason ?? "Invalid URL" });
      continue;
    }
    const key = n.url.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      uniqueUrls.push(n.url);
    }
  }

  if (uniqueUrls.length === 0) {
    return NextResponse.json(
      { error: "No valid public website URLs were found.", invalid },
      { status: 400 }
    );
  }

  const scanReference = generateReference("TS");

  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      {
        persistedToDb: false,
        scanReference,
        totalUrls: uniqueUrls.length,
        completedUrls: 0,
        scanStatus: "queued",
        validUrls: uniqueUrls,
        invalid,
      },
      { status: 201 }
    );
  }

  try {
    const db = getDb();
    const [created] = await db
      .insert(scans)
      .values({
        scanReference,
        totalUrls: uniqueUrls.length,
        completedUrls: 0,
        scanStatus: "queued",
        pendingUrls: uniqueUrls,
      })
      .returning();

    return NextResponse.json(
      {
        persistedToDb: true,
        id: created.id,
        scanReference: created.scanReference,
        totalUrls: created.totalUrls,
        completedUrls: created.completedUrls,
        scanStatus: created.scanStatus,
        validUrls: uniqueUrls,
        invalid,
        createdAt: created.createdAt.toISOString(),
      },
      { status: 201 }
    );
  } catch (err) {
    console.error("POST /api/scans DB error:", err);
    return NextResponse.json(
      {
        persistedToDb: false,
        scanReference,
        totalUrls: uniqueUrls.length,
        completedUrls: 0,
        scanStatus: "queued",
        validUrls: uniqueUrls,
        invalid,
        warning: "Database temporarily unavailable — running in browser-cached mode.",
      },
      { status: 201 }
    );
  }
}

export async function GET(req: Request) {
  if (!isDatabaseConfigured()) {
    return NextResponse.json({ databaseConfigured: false, scans: [] });
  }

  const { searchParams } = new URL(req.url);
  const refsParam = searchParams.get("refs") ?? "";
  const refs = refsParam
    .split(",")
    .map((r) => r.trim().toUpperCase())
    .filter((r) => /^TS-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(r))
    .slice(0, 50);

  if (refs.length === 0) {
    return NextResponse.json({ databaseConfigured: true, scans: [] });
  }

  try {
    const db = getDb();
    const rows = await db
      .select()
      .from(scans)
      .where(inArray(scans.scanReference, refs))
      .orderBy(desc(scans.createdAt));

    return NextResponse.json({
      databaseConfigured: true,
      scans: rows.map((r) => ({
        id: r.id,
        scanReference: r.scanReference,
        totalUrls: r.totalUrls,
        completedUrls: r.completedUrls,
        scanStatus: r.scanStatus,
        failedCount: r.failedCount,
        createdAt: r.createdAt.toISOString(),
      })),
    });
  } catch {
    return NextResponse.json({ databaseConfigured: false, scans: [] });
  }
}
