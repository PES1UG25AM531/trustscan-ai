import { SourceCheckResult } from "./types";
import { extractRegistrableDomain } from "../url-validator";

let openPhishCache: { fetchedAt: number; urls: Set<string>; hosts: Set<string> } | null = null;
const OPENPHISH_TTL_MS = 15 * 60 * 1000;

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = 5500
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function checkGoogleSafeBrowsing(url: string, checkedAt: string): Promise<SourceCheckResult> {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  const reportLink = `https://transparencyreport.google.com/safe-browsing/search?url=${encodeURIComponent(url)}`;

  if (!apiKey) {
    return {
      sourceName: "Google Safe Browsing",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: "Data Unavailable — GOOGLE_SAFE_BROWSING_API_KEY is not configured.",
      sourceUrl: reportLink,
      details: { configured: false },
      checkedAt,
    };
  }

  try {
    const res = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "trustscan-ai", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: [
              "MALWARE",
              "SOCIAL_ENGINEERING",
              "UNWANTED_SOFTWARE",
              "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url }],
          },
        }),
      }
    );

    if (!res.ok) {
      return {
        sourceName: "Google Safe Browsing",
        sourceCategory: "security",
        sourceStatus: "Data Unavailable",
        sourceResult: `API error (HTTP ${res.status})`,
        sourceUrl: reportLink,
        details: { configured: true, httpStatus: res.status },
        checkedAt,
      };
    }

    const data = (await res.json()) as { matches?: Array<{ threatType?: string }> };
    if (Array.isArray(data.matches) && data.matches.length > 0) {
      const types = [...new Set(data.matches.map((m) => m.threatType ?? "THREAT"))];
      return {
        sourceName: "Google Safe Browsing",
        sourceCategory: "security",
        sourceStatus: "Malicious",
        sourceResult: `Threat detected: ${types.join(", ")}`,
        sourceUrl: reportLink,
        details: { configured: true, matches: types },
        checkedAt,
      };
    }

    return {
      sourceName: "Google Safe Browsing",
      sourceCategory: "security",
      sourceStatus: "No Threat Found",
      sourceResult: "No active malware, phishing, or unwanted software matches reported.",
      sourceUrl: reportLink,
      details: { configured: true, matches: [] },
      checkedAt,
    };
  } catch (err) {
    return {
      sourceName: "Google Safe Browsing",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: err instanceof Error ? `Check failed: ${err.message}` : "Request failed",
      sourceUrl: reportLink,
      details: { configured: true },
      checkedAt,
    };
  }
}

async function checkVirusTotal(domain: string, checkedAt: string): Promise<SourceCheckResult> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  const registrable = extractRegistrableDomain(domain);
  const reportLink = `https://www.virustotal.com/gui/domain/${encodeURIComponent(registrable)}`;

  if (!apiKey) {
    return {
      sourceName: "VirusTotal",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: "Data Unavailable — VIRUSTOTAL_API_KEY is not configured.",
      sourceUrl: reportLink,
      details: { configured: false },
      checkedAt,
    };
  }

  try {
    const res = await fetchWithTimeout(
      `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(registrable)}`,
      { headers: { "x-apikey": apiKey } }
    );

    if (!res.ok) {
      return {
        sourceName: "VirusTotal",
        sourceCategory: "security",
        sourceStatus: "Data Unavailable",
        sourceResult:
          res.status === 404
            ? "Domain not yet indexed in VirusTotal database."
            : `VirusTotal API returned HTTP ${res.status}`,
        sourceUrl: reportLink,
        details: { configured: true, httpStatus: res.status },
        checkedAt,
      };
    }

    const data = (await res.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            harmless?: number;
            undetected?: number;
          };
          reputation?: number;
        };
      };
    };

    const stats = data.data?.attributes?.last_analysis_stats;
    if (!stats) {
      return {
        sourceName: "VirusTotal",
        sourceCategory: "security",
        sourceStatus: "Data Unavailable",
        sourceResult: "No vendor analysis stats available for this domain.",
        sourceUrl: reportLink,
        details: { configured: true },
        checkedAt,
      };
    }

    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;
    const harmless = stats.harmless ?? 0;
    const undetected = stats.undetected ?? 0;
    const total = malicious + suspicious + harmless + undetected;

    let sourceStatus: SourceCheckResult["sourceStatus"] = "No Threat Found";
    if (malicious >= 2) sourceStatus = "Malicious";
    else if (malicious === 1 || suspicious >= 2) sourceStatus = "Suspicious";
    else if (harmless > 0) sourceStatus = "Safe";

    return {
      sourceName: "VirusTotal",
      sourceCategory: "security",
      sourceStatus,
      sourceResult: `${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless out of ${total} security vendors.`,
      sourceUrl: reportLink,
      details: {
        configured: true,
        malicious,
        suspicious,
        harmless,
        undetected,
        total,
        reputation: data.data?.attributes?.reputation ?? null,
      },
      checkedAt,
    };
  } catch (err) {
    return {
      sourceName: "VirusTotal",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: err instanceof Error ? `Check failed: ${err.message}` : "Request failed",
      sourceUrl: reportLink,
      details: { configured: true },
      checkedAt,
    };
  }
}

async function checkUrlhaus(url: string, domain: string, checkedAt: string): Promise<SourceCheckResult> {
  const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
  const reportLink = `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(domain)}`;

  try {
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };
    if (authKey) headers["Auth-Key"] = authKey;

    const body = new URLSearchParams({ host: extractRegistrableDomain(domain) });
    const res = await fetchWithTimeout("https://urlhaus-api.abuse.ch/v1/host/", {
      method: "POST",
      headers,
      body: body.toString(),
    });

    if (res.status === 401 || res.status === 403) {
      return {
        sourceName: "URLhaus (abuse.ch)",
        sourceCategory: "security",
        sourceStatus: "Data Unavailable",
        sourceResult: "Data Unavailable — URLhaus API requires an Auth-Key (URLHAUS_AUTH_KEY).",
        sourceUrl: reportLink,
        details: { configured: Boolean(authKey), httpStatus: res.status },
        checkedAt,
      };
    }

    if (!res.ok) {
      return {
        sourceName: "URLhaus (abuse.ch)",
        sourceCategory: "security",
        sourceStatus: "Data Unavailable",
        sourceResult: `URLhaus API returned HTTP ${res.status}`,
        sourceUrl: reportLink,
        details: { httpStatus: res.status },
        checkedAt,
      };
    }

    const data = (await res.json()) as {
      query_status?: string;
      url_count?: string | number;
      blacklists?: { spamhaus_dbl?: string; surbl?: string };
      urls?: Array<{ url?: string; threat?: string; url_status?: string }>;
    };

    if (data.query_status === "ok" && Number(data.url_count ?? 0) > 0) {
      const online = (data.urls ?? []).filter((u) => u.url_status === "online").length;
      return {
        sourceName: "URLhaus (abuse.ch)",
        sourceCategory: "security",
        sourceStatus: online > 0 ? "Malicious" : "Suspicious",
        sourceResult: `${data.url_count} malware distribution URL(s) logged on this host (${online} currently online).`,
        sourceUrl: reportLink,
        details: { urlCount: Number(data.url_count), online, queryStatus: data.query_status },
        checkedAt,
      };
    }

    if (data.query_status === "no_results") {
      return {
        sourceName: "URLhaus (abuse.ch)",
        sourceCategory: "security",
        sourceStatus: "No Threat Found",
        sourceResult: "No malware distribution URLs found for this domain in URLhaus.",
        sourceUrl: reportLink,
        details: { urlCount: 0, queryStatus: data.query_status },
        checkedAt,
      };
    }

    return {
      sourceName: "URLhaus (abuse.ch)",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: `Unexpected URLhaus status: ${data.query_status ?? "unknown"}`,
      sourceUrl: reportLink,
      details: { url },
      checkedAt,
    };
  } catch (err) {
    return {
      sourceName: "URLhaus (abuse.ch)",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: err instanceof Error ? `Check unavailable: ${err.message}` : "Request failed",
      sourceUrl: reportLink,
      details: {},
      checkedAt,
    };
  }
}

async function checkOpenPhish(url: string, domain: string, checkedAt: string): Promise<SourceCheckResult> {
  const reportLink = "https://openphish.com/phishing_feeds.html";
  try {
    if (!openPhishCache || Date.now() - openPhishCache.fetchedAt > OPENPHISH_TTL_MS) {
      const res = await fetchWithTimeout("https://openphish.com/feed.txt", {
        headers: { "User-Agent": "TrustScanAI/1.0" },
      });
      if (!res.ok) {
        return {
          sourceName: "OpenPhish",
          sourceCategory: "security",
          sourceStatus: "Data Unavailable",
          sourceResult: `Public phishing feed returned HTTP ${res.status}`,
          sourceUrl: reportLink,
          details: { httpStatus: res.status },
          checkedAt,
        };
      }
      const text = await res.text();
      const urls = new Set<string>();
      const hosts = new Set<string>();
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        urls.add(trimmed.toLowerCase());
        try {
          hosts.add(new URL(trimmed).hostname.toLowerCase());
        } catch {
          // ignore malformed line
        }
      }
      openPhishCache = { fetchedAt: Date.now(), urls, hosts };
    }

    const lowerUrl = url.toLowerCase();
    const lowerHost = domain.toLowerCase();
    if (openPhishCache.urls.has(lowerUrl) || openPhishCache.hosts.has(lowerHost)) {
      return {
        sourceName: "OpenPhish",
        sourceCategory: "security",
        sourceStatus: "Malicious",
        sourceResult: `Matched active phishing URL/host in OpenPhish live community feed (${openPhishCache.urls.size} entries checked).`,
        sourceUrl: reportLink,
        details: { feedSize: openPhishCache.urls.size, matched: true },
        checkedAt,
      };
    }

    return {
      sourceName: "OpenPhish",
      sourceCategory: "security",
      sourceStatus: "No Threat Found",
      sourceResult: `Not listed in current OpenPhish live feed (${openPhishCache.urls.size} active phishing URLs checked).`,
      sourceUrl: reportLink,
      details: { feedSize: openPhishCache.urls.size, matched: false },
      checkedAt,
    };
  } catch (err) {
    return {
      sourceName: "OpenPhish",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: err instanceof Error ? `Feed unavailable: ${err.message}` : "Feed unreachable",
      sourceUrl: reportLink,
      details: {},
      checkedAt,
    };
  }
}

async function checkPhishTank(url: string, checkedAt: string): Promise<SourceCheckResult> {
  const appKey = process.env.PHISHTANK_APP_KEY?.trim();
  const reportLink = "https://phishtank.org/";

  if (!appKey) {
    return {
      sourceName: "PhishTank",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: "Data Unavailable — PHISHTANK_APP_KEY is not configured.",
      sourceUrl: reportLink,
      details: { configured: false },
      checkedAt,
    };
  }

  try {
    const body = new URLSearchParams({
      url,
      format: "json",
      app_key: appKey,
    });
    const res = await fetchWithTimeout("https://checkurl.phishtank.com/checkurl/", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "phishtank/trustscan-ai",
      },
      body: body.toString(),
    });

    if (!res.ok) {
      return {
        sourceName: "PhishTank",
        sourceCategory: "security",
        sourceStatus: "Data Unavailable",
        sourceResult: `PhishTank API returned HTTP ${res.status}`,
        sourceUrl: reportLink,
        details: { configured: true, httpStatus: res.status },
        checkedAt,
      };
    }

    const data = (await res.json()) as {
      results?: { in_database?: boolean; verified?: boolean; valid?: boolean; phish_detail_page?: string };
    };

    if (data.results?.in_database && data.results?.valid) {
      return {
        sourceName: "PhishTank",
        sourceCategory: "security",
        sourceStatus: "Malicious",
        sourceResult: "Verified phishing site in PhishTank database.",
        sourceUrl: data.results.phish_detail_page ?? reportLink,
        details: { ...data.results },
        checkedAt,
      };
    }

    return {
      sourceName: "PhishTank",
      sourceCategory: "security",
      sourceStatus: "No Threat Found",
      sourceResult: "Not listed as a verified phishing URL in PhishTank.",
      sourceUrl: reportLink,
      details: { inDatabase: Boolean(data.results?.in_database) },
      checkedAt,
    };
  } catch (err) {
    return {
      sourceName: "PhishTank",
      sourceCategory: "security",
      sourceStatus: "Data Unavailable",
      sourceResult: err instanceof Error ? `Check failed: ${err.message}` : "Request failed",
      sourceUrl: reportLink,
      details: { configured: true },
      checkedAt,
    };
  }
}

export async function runThreatIntelChecks(
  url: string,
  domain: string
): Promise<SourceCheckResult[]> {
  const checkedAt = new Date().toISOString();
  return Promise.all([
    checkGoogleSafeBrowsing(url, checkedAt),
    checkVirusTotal(domain, checkedAt),
    checkUrlhaus(url, domain, checkedAt),
    checkOpenPhish(url, domain, checkedAt),
    checkPhishTank(url, checkedAt),
  ]);
}
