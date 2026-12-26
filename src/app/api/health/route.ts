import { NextResponse } from "next/server";
import { isDatabaseConfigured } from "@/db";
import { isAdminAuthConfigured } from "@/lib/admin-auth";

export async function GET() {
  return NextResponse.json({
    status: "ok",
    timestamp: new Date().toISOString(),
    databaseConfigured: isDatabaseConfigured(),
    adminAuthConfigured: isAdminAuthConfigured(),
    services: {
      gemini: Boolean(process.env.GEMINI_API_KEY?.trim()),
      googleSafeBrowsing: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
      virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
      urlhaus: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
      phishTank: Boolean(process.env.PHISHTANK_APP_KEY?.trim()),
      trustpilot: Boolean(process.env.TRUSTPILOT_API_KEY?.trim()),
      openPhish: true,
      rdapWhois: true,
      sslInspection: true,
      dnsInspection: true,
      httpRedirectCheck: true,
      brandHeuristics: true,
    },
  });
}
