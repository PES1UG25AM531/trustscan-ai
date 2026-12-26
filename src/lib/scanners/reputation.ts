import { SourceCheckResult } from "./types";
import { extractRegistrableDomain } from "../url-validator";

async function checkTrustpilot(registrable: string, checkedAt: string): Promise<SourceCheckResult> {
  const apiKey = process.env.TRUSTPILOT_API_KEY?.trim();
  const reviewUrl = `https://www.trustpilot.com/review/${encodeURIComponent(registrable)}`;

  if (!apiKey) {
    return {
      sourceName: "Trustpilot",
      sourceCategory: "reputation",
      sourceStatus: "Data Unavailable",
      sourceResult:
        "Data Unavailable — Official Trustpilot API key not configured. No scraping performed; click the link to verify directly.",
      sourceUrl: reviewUrl,
      details: { configured: false, reason: "Authorized API key required" },
      checkedAt,
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const findRes = await fetch(
      `https://api.trustpilot.com/v1/business-units/find?name=${encodeURIComponent(registrable)}&apikey=${encodeURIComponent(apiKey)}`,
      { signal: controller.signal }
    ).finally(() => clearTimeout(timer));

    if (!findRes.ok) {
      return {
        sourceName: "Trustpilot",
        sourceCategory: "reputation",
        sourceStatus: "Data Unavailable",
        sourceResult:
          findRes.status === 404
            ? "No business profile found on Trustpilot for this domain."
            : `Trustpilot API returned HTTP ${findRes.status}`,
        sourceUrl: reviewUrl,
        details: { configured: true, httpStatus: findRes.status },
        checkedAt,
      };
    }

    const data = (await findRes.json()) as {
      score?: { trustScore?: number; stars?: number };
      numberOfReviews?: { total?: number };
      displayName?: string;
    };

    const score = data.score?.trustScore ?? null;
    const totalReviews = data.numberOfReviews?.total ?? 0;

    let status: SourceCheckResult["sourceStatus"] = "Data Unavailable";
    if (score !== null && totalReviews > 0) {
      if (score >= 3.8) status = "Safe";
      else if (score >= 2.8) status = "No Threat Found";
      else status = "Suspicious";
    }

    return {
      sourceName: "Trustpilot",
      sourceCategory: "reputation",
      sourceStatus: status,
      sourceResult:
        score !== null
          ? `Rating ${score.toFixed(1)}/5 based on ${totalReviews.toLocaleString()} review(s).`
          : "Business found, but no TrustScore rating published.",
      sourceUrl: reviewUrl,
      details: {
        configured: true,
        rating: score,
        reviewCount: totalReviews,
        displayName: data.displayName ?? null,
      },
      checkedAt,
    };
  } catch (err) {
    return {
      sourceName: "Trustpilot",
      sourceCategory: "reputation",
      sourceStatus: "Data Unavailable",
      sourceResult: err instanceof Error ? `Check failed: ${err.message}` : "Request failed",
      sourceUrl: reviewUrl,
      details: { configured: true },
      checkedAt,
    };
  }
}

export async function runReputationChecks(domain: string): Promise<SourceCheckResult[]> {
  const checkedAt = new Date().toISOString();
  const registrable = extractRegistrableDomain(domain);
  const trustpilot = await checkTrustpilot(registrable, checkedAt);

  // Platforms without open unauthenticated APIs: do NOT scrape in violation of ToS.
  // Always surface honest "Data Unavailable" plus direct verification links.
  return [
    trustpilot,
    {
      sourceName: "ScamAdviser",
      sourceCategory: "reputation",
      sourceStatus: "Data Unavailable",
      sourceResult:
        "Data Unavailable — No free public API available; open ScamAdviser link directly to review community reports.",
      sourceUrl: `https://www.scamadviser.com/check-website/${encodeURIComponent(registrable)}`,
      details: { reason: "No authorized unauthenticated API" },
      checkedAt,
    },
    {
      sourceName: "Sitejabber",
      sourceCategory: "reputation",
      sourceStatus: "Data Unavailable",
      sourceResult:
        "Data Unavailable — No authorized public API configured; open link to view customer reviews directly.",
      sourceUrl: `https://www.sitejabber.com/reviews/${encodeURIComponent(registrable)}`,
      details: { reason: "No authorized unauthenticated API" },
      checkedAt,
    },
    {
      sourceName: "Better Business Bureau",
      sourceCategory: "reputation",
      sourceStatus: "Data Unavailable",
      sourceResult:
        "Data Unavailable — No public API available; click to search accreditation and complaints on BBB.org.",
      sourceUrl: `https://www.bbb.org/search?find_text=${encodeURIComponent(registrable)}`,
      details: { reason: "No authorized unauthenticated API" },
      checkedAt,
    },
  ];
}
