import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb, isDatabaseConfigured } from "@/db";
import { scans, sourceResults, websites } from "@/db/schema";
import { mapWebsiteRowToReport } from "@/lib/db-mappers";

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  if (!UUID_REGEX.test(id)) {
    return NextResponse.json({ error: "Invalid report ID" }, { status: 400 });
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "Database not configured", databaseConfigured: false },
      { status: 503 }
    );
  }

  try {
    const db = getDb();
    const [web] = await db
      .select()
      .from(websites)
      .where(eq(websites.id, id))
      .limit(1);

    if (!web) {
      return NextResponse.json({ error: "Report not found" }, { status: 404 });
    }

    const [sources, scanRows] = await Promise.all([
      db.select().from(sourceResults).where(eq(sourceResults.websiteId, web.id)),
      db.select({ scanReference: scans.scanReference }).from(scans).where(eq(scans.id, web.scanId)).limit(1),
    ]);

    return NextResponse.json({
      scanReference: scanRows[0]?.scanReference ?? null,
      report: mapWebsiteRowToReport(web, sources),
    });
  } catch (err) {
    console.error("GET /api/websites/[id] error:", err);
    return NextResponse.json({ error: "Failed to load report" }, { status: 500 });
  }
}
