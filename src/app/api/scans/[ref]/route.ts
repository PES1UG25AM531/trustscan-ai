import { NextResponse } from "next/server";
import { desc, eq, inArray } from "drizzle-orm";
import { getDb, isDatabaseConfigured } from "@/db";
import { scans, sourceResults, websites } from "@/db/schema";
import { mapWebsiteRowToReport } from "@/lib/db-mappers";

export async function GET(
  _req: Request,
  context: { params: Promise<{ ref: string }> }
) {
  const { ref } = await context.params;
  const cleanRef = ref.trim().toUpperCase();

  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      { error: "Database not configured", databaseConfigured: false },
      { status: 503 }
    );
  }

  try {
    const db = getDb();
    const [scan] = await db
      .select()
      .from(scans)
      .where(eq(scans.scanReference, cleanRef))
      .limit(1);

    if (!scan) {
      return NextResponse.json({ error: "Scan not found" }, { status: 404 });
    }

    const websiteRows = await db
      .select()
      .from(websites)
      .where(eq(websites.scanId, scan.id))
      .orderBy(desc(websites.createdAt));

    const websiteIds = websiteRows.map((w) => w.id);
    const allSources =
      websiteIds.length > 0
        ? await db
            .select()
            .from(sourceResults)
            .where(inArray(sourceResults.websiteId, websiteIds))
        : [];

    const byWebsite = new Map<string, typeof allSources>();
    for (const s of allSources) {
      const list = byWebsite.get(s.websiteId) ?? [];
      list.push(s);
      byWebsite.set(s.websiteId, list);
    }

    return NextResponse.json({
      databaseConfigured: true,
      scan: {
        id: scan.id,
        scanReference: scan.scanReference,
        totalUrls: scan.totalUrls,
        completedUrls: scan.completedUrls,
        remainingUrls: Math.max(0, scan.totalUrls - scan.completedUrls),
        scanStatus: scan.scanStatus,
        failedCount: scan.failedCount,
        createdAt: scan.createdAt.toISOString(),
        updatedAt: scan.updatedAt.toISOString(),
      },
      reports: websiteRows.map((w) =>
        mapWebsiteRowToReport(w, byWebsite.get(w.id) ?? [])
      ),
    });
  } catch (err) {
    console.error("GET /api/scans/[ref] error:", err);
    return NextResponse.json({ error: "Failed to load scan" }, { status: 500 });
  }
}

export async function DELETE(
  _req: Request,
  context: { params: Promise<{ ref: string }> }
) {
  const { ref } = await context.params;
  const cleanRef = ref.trim().toUpperCase();

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ deleted: true, persistedToDb: false });
  }

  try {
    const db = getDb();
    await db.delete(scans).where(eq(scans.scanReference, cleanRef));
    return NextResponse.json({ deleted: true, persistedToDb: true });
  } catch (err) {
    console.error("DELETE /api/scans/[ref] error:", err);
    return NextResponse.json({ error: "Failed to delete scan" }, { status: 500 });
  }
}
