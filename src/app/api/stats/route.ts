import { NextResponse } from "next/server";
import { sql } from "drizzle-orm";
import { getDb, isDatabaseConfigured } from "@/db";
import { scans, websites } from "@/db/schema";

export async function GET() {
  if (!isDatabaseConfigured()) {
    return NextResponse.json({
      databaseConfigured: false,
      totalScans: null,
      totalWebsites: null,
      highTrustCount: null,
      riskyCount: null,
      sourcesSupported: 12,
      maxBatchSize: 100,
    });
  }

  try {
    const db = getDb();
    const [scanStats] = await db
      .select({ totalScans: sql<number>`count(*)::int` })
      .from(scans);
    const [webStats] = await db
      .select({
        totalWebsites: sql<number>`count(*)::int`,
        highTrustCount: sql<number>`count(*) filter (where ${websites.trustScore} >= 80)::int`,
        riskyCount: sql<number>`count(*) filter (where ${websites.trustScore} < 40)::int`,
      })
      .from(websites);

    return NextResponse.json({
      databaseConfigured: true,
      totalScans: scanStats?.totalScans ?? 0,
      totalWebsites: webStats?.totalWebsites ?? 0,
      highTrustCount: webStats?.highTrustCount ?? 0,
      riskyCount: webStats?.riskyCount ?? 0,
      sourcesSupported: 12,
      maxBatchSize: 100,
    });
  } catch {
    return NextResponse.json({
      databaseConfigured: false,
      totalScans: null,
      totalWebsites: null,
      highTrustCount: null,
      riskyCount: null,
      sourcesSupported: 12,
      maxBatchSize: 100,
    });
  }
}
