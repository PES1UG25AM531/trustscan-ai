import { NextResponse } from "next/server";
import { desc, gt, sql } from "drizzle-orm";
import { getAdminSession } from "@/lib/admin-auth";
import { getDb, isDatabaseConfigured } from "@/db";
import { feedback, scans, websites } from "@/db/schema";

export async function GET() {
  const session = await getAdminSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const services = [
    { name: "Neon PostgreSQL", configured: isDatabaseConfigured(), type: "Database" },
    { name: "Summary Service", configured: Boolean(process.env.GEMINI_API_KEY?.trim()), type: "Analysis" },
    { name: "Google Safe Browsing", configured: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()), type: "Threat API" },
    { name: "VirusTotal v3", configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()), type: "Threat API" },
    { name: "URLhaus (abuse.ch)", configured: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()), type: "Threat API" },
    { name: "PhishTank", configured: Boolean(process.env.PHISHTANK_APP_KEY?.trim()), type: "Threat API" },
    { name: "OpenPhish Feed", configured: true, type: "Public Feed" },
    { name: "Trustpilot API", configured: Boolean(process.env.TRUSTPILOT_API_KEY?.trim()), type: "Reputation API" },
    { name: "RDAP / WHOIS", configured: true, type: "Technical" },
    { name: "SSL/TLS & DNS", configured: true, type: "Technical" },
  ];

  if (!isDatabaseConfigured()) {
    return NextResponse.json({
      databaseConfigured: false,
      metrics: {
        totalWebsites: 0,
        legitimateWebsites: 0,
        suspiciousWebsites: 0,
        potentialScams: 0,
        totalFeedback: 0,
        totalScans: 0,
      },
      recentScans: [],
      failedScans: [],
      recentWebsites: [],
      services,
    });
  }

  try {
    const db = getDb();
    const [webCounts] = await db
      .select({
        totalWebsites: sql<number>`count(*)::int`,
        legitimateWebsites: sql<number>`count(*) filter (where ${websites.trustScore} >= 60)::int`,
        suspiciousWebsites: sql<number>`count(*) filter (where ${websites.trustScore} >= 40 and ${websites.trustScore} < 60)::int`,
        potentialScams: sql<number>`count(*) filter (where ${websites.trustScore} < 40)::int`,
      })
      .from(websites);

    const [scanCounts] = await db
      .select({ totalScans: sql<number>`count(*)::int` })
      .from(scans);

    const [fbCounts] = await db
      .select({ totalFeedback: sql<number>`count(*)::int` })
      .from(feedback);

    const recentScans = await db
      .select()
      .from(scans)
      .orderBy(desc(scans.createdAt))
      .limit(20);

    const failedScans = await db
      .select()
      .from(scans)
      .where(gt(scans.failedCount, 0))
      .orderBy(desc(scans.updatedAt))
      .limit(20);

    const recentWebsites = await db
      .select({
        id: websites.id,
        url: websites.url,
        domain: websites.domain,
        siteName: websites.siteName,
        trustScore: websites.trustScore,
        riskLevel: websites.riskLevel,
        confidence: websites.confidence,
        mainReason: websites.mainReason,
        createdAt: websites.createdAt,
      })
      .from(websites)
      .orderBy(desc(websites.createdAt))
      .limit(30);

    return NextResponse.json({
      databaseConfigured: true,
      metrics: {
        totalWebsites: webCounts?.totalWebsites ?? 0,
        legitimateWebsites: webCounts?.legitimateWebsites ?? 0,
        suspiciousWebsites: webCounts?.suspiciousWebsites ?? 0,
        potentialScams: webCounts?.potentialScams ?? 0,
        totalFeedback: fbCounts?.totalFeedback ?? 0,
        totalScans: scanCounts?.totalScans ?? 0,
      },
      recentScans,
      failedScans,
      recentWebsites,
      services,
    });
  } catch (err) {
    console.error("GET /api/admin/overview error:", err);
    return NextResponse.json({ error: "Failed to fetch overview" }, { status: 500 });
  }
}
