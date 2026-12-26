import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb, isDatabaseConfigured } from "@/db";
import { scans, sourceResults, websites } from "@/db/schema";
import { analyzeSingleWebsite } from "@/lib/scanners/engine";
import { mapWebsiteRowToReport } from "@/lib/db-mappers";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

export const maxDuration = 60;
const CHUNK_SIZE = 4;

export async function POST(
  req: Request,
  context: { params: Promise<{ ref: string }> }
) {
  const ip = getClientIp(req);
  const rl = checkRateLimit(`process-scan:${ip}`, 90, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Rate limit exceeded. Wait ${rl.resetInSec}s.` },
      { status: 429 }
    );
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const { ref } = await context.params;
  const cleanRef = ref.trim().toUpperCase();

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

    const pending = Array.isArray(scan.pendingUrls) ? scan.pendingUrls : [];
    if (pending.length === 0) {
      await db
        .update(scans)
        .set({ scanStatus: "completed", updatedAt: new Date() })
        .where(eq(scans.id, scan.id));
      return NextResponse.json({
        scanReference: cleanRef,
        scanStatus: "completed",
        totalUrls: scan.totalUrls,
        completedUrls: scan.completedUrls,
        remainingUrls: 0,
        processedReports: [],
      });
    }

    const chunk = pending.slice(0, CHUNK_SIZE);
    const remaining = pending.slice(CHUNK_SIZE);

    await db
      .update(scans)
      .set({ scanStatus: "processing", updatedAt: new Date() })
      .where(eq(scans.id, scan.id));

    const settled = await Promise.allSettled(
      chunk.map((url) => analyzeSingleWebsite(url))
    );

    const savedReports = [];
    let failedInChunk = 0;
    const errorNotes: string[] = [];

    for (let i = 0; i < settled.length; i++) {
      const s = settled[i];
      if (s.status === "fulfilled") {
        const r = s.value;
        const [insertedWeb] = await db
          .insert(websites)
          .values({
            scanId: scan.id,
            url: r.url,
            domain: r.domain,
            siteName: r.siteName,
            trustScore: r.trustScore,
            riskLevel: r.riskLevel,
            confidence: r.confidence,
            mainReason: r.mainReason,
            analysisSummary: r.analysisSummary,
            aiExplanation: r.aiExplanation,
            aiGenerated: r.aiGenerated ? 1 : 0,
            positiveIndicators: r.positiveIndicators,
            negativeIndicators: r.negativeIndicators,
            scoreBreakdown: r.scoreBreakdown,
            technicalData: r.technicalData as unknown as Record<string, unknown>,
            recommendations: r.recommendations,
            insufficientEvidence: r.insufficientEvidence ? 1 : 0,
          })
          .returning();

        const insertedSources =
          r.sources.length > 0
            ? await db
                .insert(sourceResults)
                .values(
                  r.sources.map((src) => ({
                    websiteId: insertedWeb.id,
                    sourceName: src.sourceName,
                    sourceCategory: src.sourceCategory,
                    sourceStatus: src.sourceStatus,
                    sourceResult: src.sourceResult,
                    sourceUrl: src.sourceUrl,
                    details: src.details,
                  }))
                )
                .returning()
            : [];

        savedReports.push(mapWebsiteRowToReport(insertedWeb, insertedSources));
      } else {
        failedInChunk += 1;
        errorNotes.push(`${chunk[i]}: ${s.reason instanceof Error ? s.reason.message : "Failed"}`);
      }
    }

    const nextCompleted = Math.min(scan.totalUrls, scan.completedUrls + chunk.length);
    const nextStatus = remaining.length === 0 ? "completed" : "processing";
    const nextErrorLog = errorNotes.length
      ? [scan.errorLog, ...errorNotes].filter(Boolean).join("\n").slice(0, 4000)
      : scan.errorLog;

    await db
      .update(scans)
      .set({
        pendingUrls: remaining,
        completedUrls: nextCompleted,
        failedCount: scan.failedCount + failedInChunk,
        errorLog: nextErrorLog,
        scanStatus: nextStatus,
        updatedAt: new Date(),
      })
      .where(eq(scans.id, scan.id));

    return NextResponse.json({
      scanReference: cleanRef,
      scanStatus: nextStatus,
      totalUrls: scan.totalUrls,
      completedUrls: nextCompleted,
      remainingUrls: remaining.length,
      failedCount: scan.failedCount + failedInChunk,
      processedReports: savedReports,
    });
  } catch (err) {
    console.error("POST /api/scans/[ref]/process error:", err);
    return NextResponse.json({ error: "Processing batch failed" }, { status: 500 });
  }
}
