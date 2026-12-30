import { BrandCheckResult } from "./brand-detection";
import { getRiskMeta } from "./utils";
import {
  ScoreBreakdownItem,
  SourceCheckResult,
  TechnicalSnapshot,
} from "./scanners/types";

export interface ComputedScore {
  trustScore: number;
  riskLevel: "HIGH TRUST" | "MODERATE TRUST" | "CAUTION" | "HIGH RISK" | "VERY HIGH RISK";
  confidence: number;
  insufficientEvidence: boolean;
  mainReason: string;
  positiveIndicators: string[];
  negativeIndicators: string[];
  recommendations: string[];
  scoreBreakdown: ScoreBreakdownItem[];
}

export function calculateTrustScore(
  sources: SourceCheckResult[],
  tech: TechnicalSnapshot,
  brand: BrandCheckResult
): ComputedScore {
  const positiveIndicators: string[] = [];
  const negativeIndicators: string[] = [];
  const recommendations: string[] = [];

  const byName = (name: string) => sources.find((s) => s.sourceName === name);
  const html = tech.htmlSignals ?? {
    inspected: false,
    hasMetaRefresh: false,
    hasJsRedirect: false,
    hasObfuscation: false,
    hasPasswordInput: false,
    scamLureKeywords: [],
    malformedContentType: false,
    contentType: null,
    objectStorageHosted: false,
    hostingHint: null,
  };

  // 1. Threat Intelligence (weight: 28)
  // Absence from a single small community feed (e.g. OpenPhish ~300 URLs) is NOT strong evidence of safety.
  const threatSources = [
    "Google Safe Browsing",
    "VirusTotal",
    "URLhaus (abuse.ch)",
    "OpenPhish",
    "PhishTank",
  ]
    .map((n) => byName(n))
    .filter((s): s is SourceCheckResult => Boolean(s));

  const activeThreatChecks = threatSources.filter((s) => s.sourceStatus !== "Data Unavailable");
  const maliciousHits = activeThreatChecks.filter((s) => s.sourceStatus === "Malicious");
  const suspiciousHits = activeThreatChecks.filter((s) => s.sourceStatus === "Suspicious");
  const cleanThreatChecks = activeThreatChecks.filter(
    (s) => s.sourceStatus === "Safe" || s.sourceStatus === "No Threat Found"
  );

  let threatScore: number | null = null;
  let threatNote = "No threat intelligence databases returned live data.";
  if (activeThreatChecks.length > 0) {
    if (maliciousHits.length >= 2) {
      threatScore = 4;
      threatNote = `Flagged malicious by ${maliciousHits.length} sources (${maliciousHits.map((s) => s.sourceName).join(", ")}).`;
    } else if (maliciousHits.length === 1) {
      threatScore = 15;
      threatNote = `Flagged malicious by ${maliciousHits[0].sourceName}.`;
    } else if (suspiciousHits.length > 0) {
      threatScore = Math.max(28, 62 - suspiciousHits.length * 16);
      threatNote = `Flagged suspicious by ${suspiciousHits.map((s) => s.sourceName).join(", ")}.`;
    } else if (cleanThreatChecks.length >= 3) {
      threatScore = Math.min(94, 82 + (cleanThreatChecks.length - 3) * 4);
      threatNote = `No threats detected across ${cleanThreatChecks.length} checked security sources.`;
    } else if (cleanThreatChecks.length === 2) {
      threatScore = 72;
      threatNote = `No threats detected across 2 security sources (limited coverage — add VirusTotal/Safe Browsing keys for deeper checks).`;
    } else {
      threatScore = 60;
      threatNote = `Only ${cleanThreatChecks[0].sourceName} returned data (no match). Absence from a single feed does NOT prove a site is safe.`;
    }
  }

  for (const hit of maliciousHits) {
    negativeIndicators.push(`Confirmed threat alert from ${hit.sourceName}: ${hit.sourceResult}`);
  }
  for (const hit of suspiciousHits) {
    negativeIndicators.push(`Suspicious finding from ${hit.sourceName}: ${hit.sourceResult}`);
  }
  if (cleanThreatChecks.length >= 2 && maliciousHits.length === 0) {
    positiveIndicators.push(
      `No known threats found in ${cleanThreatChecks.map((s) => s.sourceName).join(", ")}.`
    );
  } else if (cleanThreatChecks.length === 1 && maliciousHits.length === 0) {
    positiveIndicators.push(
      `Not listed in ${cleanThreatChecks[0].sourceName} (note: single-feed check cannot rule out newly launched scams).`
    );
  }

  // 2. Domain Age & Registration (weight: 18)
  let domainAgeScore: number | null = null;
  let domainAgeNote = "Domain registration age unavailable via RDAP.";
  const isYoungDomain = tech.rdap.checked && tech.rdap.domainAgeDays !== null && tech.rdap.domainAgeDays < 90;
  if (tech.rdap.checked && tech.rdap.domainAgeDays !== null) {
    const days = tech.rdap.domainAgeDays;
    if (brand.brandInSubdomain) {
      domainAgeScore = 30;
      domainAgeNote = `Parent domain is ${(days / 365.25).toFixed(1)} years old, but parent age cannot vouch for a subdomain impersonating ${brand.suspectedBrand}.`;
      negativeIndicators.push(`Parent domain age (${days} days) does not validate a spoofed ${brand.suspectedBrand} subdomain.`);
    } else if (days >= 1825) {
      domainAgeScore = 96;
      domainAgeNote = `Established domain (${(days / 365.25).toFixed(1)} years old).`;
      positiveIndicators.push(`Well-established domain registered over ${(days / 365.25).toFixed(1)} years ago.`);
    } else if (days >= 730) {
      domainAgeScore = 85;
      domainAgeNote = `Mature domain (${(days / 365.25).toFixed(1)} years old).`;
      positiveIndicators.push(`Domain has been registered for ${(days / 365.25).toFixed(1)} years.`);
    } else if (days >= 365) {
      domainAgeScore = 72;
      domainAgeNote = `Domain is about ${(days / 365.25).toFixed(1)} years old.`;
      positiveIndicators.push(`Domain is over 1 year old (${days} days).`);
    } else if (days >= 90) {
      domainAgeScore = 54;
      domainAgeNote = `Relatively new domain (${days} days old) — neutral indicator alone.`;
    } else if (days >= 30) {
      domainAgeScore = 36;
      domainAgeNote = `Newly registered domain (${days} days old). New sites warrant extra care, though age alone does not prove a scam.`;
      negativeIndicators.push(`Recently registered domain (${days} days old). Verify ownership independently before trusting.`);
    } else {
      domainAgeScore = 24;
      domainAgeNote = `Very recently registered (${days} days old). High caution when combined with other anomalies.`;
      negativeIndicators.push(`Very new domain registered just ${days} days ago.`);
    }
  }

  // 3. SSL / TLS & HTTPS Security (weight: 14)
  // Valid free DV HTTPS is table stakes on both real and scam websites — reward actual security headers.
  const secHeaderCount = Object.values(tech.securityHeaders).filter(Boolean).length;
  let sslScore: number | null = null;
  let sslNote = "SSL/TLS status could not be checked.";
  if (tech.ssl.checked) {
    if (tech.ssl.valid && tech.usesHttps) {
      sslScore = 64;
      if (tech.securityHeaders.hsts) sslScore += 10;
      if (tech.securityHeaders.csp) sslScore += 10;
      if (tech.securityHeaders.xFrameOptions) sslScore += 8;
      if (tech.securityHeaders.xContentTypeOptions) sslScore += 8;
      sslScore = Math.min(100, sslScore);
      sslNote =
        secHeaderCount > 0
          ? `Valid TLS certificate (${tech.ssl.issuer}) over HTTPS with ${secHeaderCount}/4 security headers.`
          : `Valid TLS certificate (${tech.ssl.issuer}), but 0/4 HTTP security headers configured (note: scam sites also use free HTTPS certificates).`;
      if (secHeaderCount >= 2) {
        positiveIndicators.push(`Strong HTTPS posture with valid TLS (${tech.ssl.issuer}) and ${secHeaderCount}/4 security headers.`);
      } else if (secHeaderCount === 0) {
        negativeIndicators.push("Missing all standard HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options).");
      }
    } else {
      sslScore = 20;
      sslNote = `Invalid or untrusted SSL/TLS certificate (${tech.ssl.error ?? "check failed"}).`;
      negativeIndicators.push(`SSL/TLS certificate validation failed: ${tech.ssl.error ?? "untrusted"}.`);
    }
  } else if (!tech.ssrfBlocked && tech.reachable && !tech.usesHttps) {
    sslScore = 15;
    sslNote = "Website served over unencrypted HTTP without HTTPS.";
    negativeIndicators.push("Website does not enforce HTTPS encryption.");
  }

  // 4. Customer Reviews & Reputation (weight: 14)
  const repSources = ["Trustpilot", "ScamAdviser", "Sitejabber", "Better Business Bureau"]
    .map((n) => byName(n))
    .filter((s): s is SourceCheckResult => Boolean(s));
  const activeRep = repSources.filter((s) => s.sourceStatus !== "Data Unavailable");

  let repScore: number | null = null;
  let repNote = "No authorized public review platform data was retrieved. Use direct source links to check customer feedback.";
  if (activeRep.length > 0) {
    const tp = activeRep[0];
    const rating = typeof tp.details.rating === "number" ? tp.details.rating : null;
    const count = typeof tp.details.reviewCount === "number" ? tp.details.reviewCount : 0;
    if (rating !== null && count > 0) {
      repScore = Math.round(Math.min(100, Math.max(5, rating * 20)));
      repNote = `${tp.sourceName}: ${rating.toFixed(1)}/5 from ${count.toLocaleString()} reviews.`;
      if (rating >= 3.8) {
        positiveIndicators.push(`Positive customer reviews on ${tp.sourceName} (${rating.toFixed(1)}/5, ${count.toLocaleString()} reviews).`);
      } else if (rating < 2.8) {
        negativeIndicators.push(`Low customer rating on ${tp.sourceName} (${rating.toFixed(1)}/5, ${count.toLocaleString()} reviews).`);
      }
    }
  }

  // 5. Website Behavior, Content & Infrastructure (weight: 14)
  let behaviorScore: number | null = null;
  let behaviorNote = "Website behavior could not be determined.";
  const hasScamLureCluster = html.scamLureKeywords.length >= 2;
  const hasEmailAuth = tech.dns.hasSpf || tech.dns.hasDmarc || tech.dns.mxRecords.length > 0;

  if (!tech.ssrfBlocked && (tech.httpStatus !== null || tech.dns.resolved)) {
    let b = 52;
    if (tech.reachable && tech.httpStatus && tech.httpStatus < 400) b += 6;
    if (tech.pageTitle && !hasScamLureCluster) b += 5;
    if (tech.dns.hasSpf) b += 8;
    if (tech.dns.hasDmarc) b += 8;
    if (tech.dns.mxRecords.length > 0) b += 6;
    if (secHeaderCount >= 3) b += 6;
    if (tech.redirectCount <= 1 && !tech.crossDomainRedirect) b += 4;

    if (tech.suspiciousRedirect) {
      b -= 26;
      negativeIndicators.push(
        `Suspicious redirect behavior (${tech.redirectCount} redirects${tech.crossDomainRedirect ? " across domains" : ""}${html.hasMetaRefresh ? ", meta-refresh" : ""}).`
      );
    } else if (tech.crossDomainRedirect) {
      b -= 12;
      negativeIndicators.push(`Redirects to a different domain (${tech.finalUrl ?? "unknown"}).`);
    }

    if (html.malformedContentType) {
      b -= 12;
      negativeIndicators.push(`Malformed HTTP Content-Type header ("${html.contentType}"), unusual for legitimate production websites.`);
    }
    if (html.hasObfuscation) {
      b -= 24;
      negativeIndicators.push("[Heuristic] Obfuscated JavaScript pattern detected in page source.");
    }
    if (html.hasJsRedirect) {
      b -= 16;
      negativeIndicators.push("[Heuristic] Client-side JavaScript redirect detected in page source.");
    }
    if (hasScamLureCluster) {
      b -= Math.min(34, 16 + html.scamLureKeywords.length * 4);
      negativeIndicators.push(
        `[Heuristic] Multiple promotional/prize-scam lure keywords found in page content (${html.scamLureKeywords.slice(0, 6).join(", ")}).`
      );
    }
    if (html.objectStorageHosted && (isYoungDomain || !hasEmailAuth)) {
      b -= 12;
      negativeIndicators.push(
        `Served directly from ${html.hostingHint ?? "cloud object storage"} without email authentication (common for disposable campaign/scam pages).`
      );
    }
    if (!hasEmailAuth && tech.dns.resolved) {
      b -= 6;
      negativeIndicators.push("No MX, SPF, or DMARC DNS records configured for this domain.");
    }
    if (!tech.reachable && tech.httpStatus === null) {
      b -= 12;
      negativeIndicators.push("Website did not respond cleanly over HTTP/HTTPS during scan.");
    }

    behaviorScore = Math.max(5, Math.min(98, b));
    behaviorNote = `HTTP ${tech.httpStatus ?? "unreachable"} · Redirects: ${tech.redirectCount} · Headers: ${secHeaderCount}/4 · SPF/DMARC: ${tech.dns.hasSpf ? "Yes" : "No"}/${tech.dns.hasDmarc ? "Yes" : "No"}${hasScamLureCluster ? ` · Lure terms: ${html.scamLureKeywords.length}` : ""}`;
    if (tech.dns.hasSpf && tech.dns.hasDmarc) {
      positiveIndicators.push("Domain publishes both SPF and DMARC email authentication records.");
    }
  }

  // 6. Brand Impersonation, URL Structure & TDS Heuristics (weight: 12)
  let brandScore = Math.max(4, 92 - Math.round(brand.riskScorePenalty * 1.4));
  let brandNote = "No lookalike domain, impersonation, or suspicious URL tracking patterns detected.";
  if (brand.matchType === "exact_official") {
    brandScore = 98;
    brandNote = `Matches known official domain for ${brand.suspectedBrand}.`;
    positiveIndicators.push(`Recognized as an official domain belonging to ${brand.suspectedBrand}.`);
  } else if (brand.riskSignals.length > 0) {
    brandNote = brand.riskSignals[0];
    for (const sig of brand.riskSignals) {
      negativeIndicators.push(`[Heuristic] ${sig}`);
    }
  }

  const scoreBreakdown: ScoreBreakdownItem[] = [
    {
      category: "Threat Intelligence",
      weight: 28,
      score: threatScore,
      status:
        threatScore === null
          ? "Data Unavailable"
          : threatScore >= 75
          ? "Good"
          : threatScore >= 55
          ? "Limited Check"
          : threatScore >= 35
          ? "Mixed"
          : "Alert",
      note: threatNote,
    },
    {
      category: "Domain Age & RDAP",
      weight: 18,
      score: domainAgeScore,
      status:
        domainAgeScore === null
          ? "Data Unavailable"
          : domainAgeScore >= 70
          ? "Good"
          : domainAgeScore >= 45
          ? "New / Caution"
          : "Very New",
      note: domainAgeNote,
    },
    {
      category: "SSL / TLS & HTTPS",
      weight: 14,
      score: sslScore,
      status:
        sslScore === null
          ? "Data Unavailable"
          : sslScore >= 80
          ? "Strong"
          : sslScore >= 60
          ? "Basic HTTPS"
          : "Issue",
      note: sslNote,
    },
    {
      category: "Customer Reviews",
      weight: 14,
      score: repScore,
      status:
        repScore === null
          ? "Data Unavailable"
          : repScore >= 70
          ? "Positive"
          : repScore >= 50
          ? "Mixed"
          : "Negative",
      note: repNote,
    },
    {
      category: "Behavior & Content",
      weight: 14,
      score: behaviorScore,
      status:
        behaviorScore === null
          ? "Data Unavailable"
          : behaviorScore >= 72
          ? "Healthy"
          : behaviorScore >= 48
          ? "Caution"
          : "Suspicious",
      note: behaviorNote,
    },
    {
      category: "URL & Brand Heuristics",
      weight: 12,
      score: brandScore,
      status: brandScore >= 80 ? "Clean" : brandScore >= 50 ? "Caution" : "High Risk",
      note: brandNote,
    },
  ];

  // Weighted average across AVAILABLE dimensions only
  let weightedSum = 0;
  let availableWeight = 0;
  for (const item of scoreBreakdown) {
    if (item.score !== null) {
      weightedSum += item.score * item.weight;
      availableWeight += item.weight;
    }
  }

  let trustScore = availableWeight > 0 ? Math.round(weightedSum / availableWeight) : 50;

  // Corroborated multi-signal risk counter (never triggers on a clean new website alone!)
  const strongScamFlags = [
    brand.hasDomainRotationParams,
    brand.hasHeavyTrackingParams,
    brand.hasTimestampHtmlPath,
    brand.hasEmbeddedIpParam,
    hasScamLureCluster,
    html.hasObfuscation,
    html.hasMetaRefresh || html.hasJsRedirect,
    html.malformedContentType,
    html.objectStorageHosted && (isYoungDomain || !hasEmailAuth),
    isYoungDomain,
    brand.matchType === "impersonation_keyword" || brand.matchType === "typosquat",
    brand.isPunycode,
  ].filter(Boolean).length;

  const hasVerifiedCleanReputation =
    brand.matchType === "exact_official" ||
    (repScore !== null && repScore >= 75 && cleanThreatChecks.length >= 2);

  const isBrandImpersonation =
    brand.matchType === "impersonation_keyword" || brand.matchType === "typosquat";

  // Hard caps for confirmed malicious alerts, impersonation, or heavily corroborated scam-funnel signatures
  if (maliciousHits.length >= 2) {
    trustScore = Math.min(trustScore, 14);
  } else if (maliciousHits.length === 1) {
    trustScore = Math.min(trustScore, 24);
  } else if (!hasVerifiedCleanReputation) {
    if (
      isBrandImpersonation &&
      (brand.phishingKeywordHits.length >= 2 ||
        (brand.phishingKeywordHits.length >= 1 && (brand.brandInSubdomain || brand.hasSuspiciousTld || isYoungDomain)))
    ) {
      trustScore = Math.min(trustScore, 16);
    } else if (
      isBrandImpersonation &&
      (brand.phishingKeywordHits.length >= 1 || brand.brandInSubdomain || brand.hasSuspiciousTld)
    ) {
      trustScore = Math.min(trustScore, 26);
    } else if (brand.hasDomainRotationParams && (hasScamLureCluster || isYoungDomain || brand.hasHeavyTrackingParams)) {
      trustScore = Math.min(trustScore, strongScamFlags >= 5 ? 18 : 28);
    } else if (strongScamFlags >= 4) {
      trustScore = Math.min(trustScore, 24);
    } else if (strongScamFlags >= 3) {
      trustScore = Math.min(trustScore, 36);
    } else if (isBrandImpersonation) {
      trustScore = Math.min(trustScore, 38);
    } else if (brand.hasDomainRotationParams || (hasScamLureCluster && isYoungDomain)) {
      trustScore = Math.min(trustScore, 46);
    }
  }

  // Fair guard: a clean newly registered site with NO scam/TDS/lure/impersonation flags must NOT be labeled a high-risk scam
  const hasRealDanger =
    maliciousHits.length > 0 ||
    suspiciousHits.length > 0 ||
    strongScamFlags >= 2 ||
    isBrandImpersonation ||
    brand.hasDomainRotationParams ||
    hasScamLureCluster ||
    tech.suspiciousRedirect ||
    tech.ssl.valid === false;

  if (!hasRealDanger && trustScore < 50) {
    trustScore = 52;
  }

  // Confidence reflects actual evidence coverage
  const totalSources = sources.length || 1;
  const availableSources = sources.filter((s) => s.sourceStatus !== "Data Unavailable").length;
  const sourceCoverage = availableSources / totalSources;
  const confidence = Math.max(
    18,
    Math.min(96, Math.round((availableWeight / 100) * 65 + sourceCoverage * 35))
  );

  const insufficientEvidence =
    availableSources <= 2 ||
    availableWeight < 35 ||
    (repScore === null && activeThreatChecks.length <= 1 && domainAgeScore === null);

  // Neutral guard: if insufficient evidence and no danger signals, don't inflate to HIGH TRUST
  if (insufficientEvidence && !hasRealDanger && trustScore > 70) {
    trustScore = 64;
  }
  // Even if RDAP worked, if there are zero review sources AND <=1 threat feed AND site isn't an official known brand/mature domain, keep from falsely showing HIGH TRUST
  if (
    !hasVerifiedCleanReputation &&
    repScore === null &&
    activeThreatChecks.length <= 1 &&
    (tech.rdap.domainAgeDays === null || tech.rdap.domainAgeDays < 365) &&
    trustScore > 68
  ) {
    trustScore = 65;
  }

  trustScore = Math.max(0, Math.min(100, trustScore));
  const riskLevel = getRiskMeta(trustScore).level;

  let mainReason = "";
  if (maliciousHits.length > 0) {
    mainReason = `Flagged by ${maliciousHits.map((s) => s.sourceName).join(", ")}`;
  } else if (isBrandImpersonation && brand.phishingKeywordHits.length >= 1) {
    mainReason = `Phishing pattern: impersonates ${brand.suspectedBrand} with credential keywords (${brand.phishingKeywordHits.slice(0, 3).join(", ")})`;
  } else if (brand.hasDomainRotationParams && (hasScamLureCluster || brand.hasHeavyTrackingParams || isYoungDomain)) {
    mainReason = "Multiple scam-funnel indicators: domain-rotation tracking URL, young/unverified hosting, or prize-lure content";
  } else if (strongScamFlags >= 3) {
    mainReason = "Multiple corroborating high-risk URL, hosting, and content indicators detected";
  } else if (isBrandImpersonation) {
    mainReason = brand.brandInSubdomain
      ? `Spoofed ${brand.suspectedBrand} subdomain on an unrelated domain`
      : `Possible lookalike/impersonation of ${brand.suspectedBrand}`;
  } else if (suspiciousHits.length > 0) {
    mainReason = `Suspicious signal from ${suspiciousHits[0].sourceName}`;
  } else if (tech.ssrfBlocked) {
    mainReason = "Blocked internal/private network address";
  } else if (tech.ssl.valid === false) {
    mainReason = "Invalid or untrusted SSL/TLS certificate";
  } else if (insufficientEvidence) {
    mainReason = "Inconclusive — limited external security & review data available";
  } else if (trustScore >= 80) {
    mainReason = "Valid HTTPS with security headers, established domain, no threats detected";
  } else if (trustScore >= 60) {
    mainReason = "Mostly clean technical signals; limited external threat/review coverage";
  } else {
    mainReason = "Mixed or limited trust indicators — verify manually before trusting";
  }

  // Recommendations
  if (maliciousHits.length > 0 || trustScore < 40) {
    recommendations.push("Do NOT enter personal details, passwords, OTPs, or payment info on this page.");
    recommendations.push("Do NOT spin promotional wheels, claim unexpected prizes, or download files from this link.");
    recommendations.push("Close the page and verify any brand offer directly on its official website.");
  } else if (brand.matchType === "impersonation_keyword" || brand.matchType === "typosquat") {
    recommendations.push(`Navigate directly to the official ${brand.suspectedBrand} website instead of clicking links.`);
    recommendations.push("Double-check every character of the domain name before signing in.");
  } else if (trustScore >= 80) {
    recommendations.push("Technical and checked security indicators look strong, though no automated score guarantees 100% safety.");
    recommendations.push("Always verify the exact URL before completing sensitive transactions.");
  } else {
    recommendations.push("Check independent customer reviews using the direct Trustpilot, ScamAdviser, and BBB links below.");
    recommendations.push("Avoid sharing sensitive personal or financial details until the business identity is verified.");
  }
  if (insufficientEvidence) {
    recommendations.push("Limited external API data was available for this scan — treat this score cautiously.");
  }

  if (positiveIndicators.length === 0 && !hasRealDanger) {
    positiveIndicators.push("No confirmed malicious listings detected among the sources that returned data.");
  }

  return {
    trustScore,
    riskLevel,
    confidence,
    insufficientEvidence,
    mainReason,
    positiveIndicators,
    negativeIndicators,
    recommendations,
    scoreBreakdown,
  };
}
