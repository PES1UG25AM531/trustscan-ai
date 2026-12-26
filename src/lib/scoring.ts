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

  // 1. Threat Intelligence (weight: 30)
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
      threatScore = 5;
      threatNote = `Flagged malicious by ${maliciousHits.length} sources (${maliciousHits.map((s) => s.sourceName).join(", ")}).`;
    } else if (maliciousHits.length === 1) {
      threatScore = 18;
      threatNote = `Flagged malicious by ${maliciousHits[0].sourceName}.`;
    } else if (suspiciousHits.length > 0) {
      threatScore = Math.max(35, 68 - suspiciousHits.length * 16);
      threatNote = `Flagged suspicious by ${suspiciousHits.map((s) => s.sourceName).join(", ")}.`;
    } else {
      threatScore = Math.min(96, 82 + cleanThreatChecks.length * 3);
      threatNote = `No threats detected across ${cleanThreatChecks.length} checked security source(s).`;
    }
  }

  for (const hit of maliciousHits) {
    negativeIndicators.push(`Confirmed threat alert from ${hit.sourceName}: ${hit.sourceResult}`);
  }
  for (const hit of suspiciousHits) {
    negativeIndicators.push(`Suspicious finding from ${hit.sourceName}: ${hit.sourceResult}`);
  }
  if (cleanThreatChecks.length > 0 && maliciousHits.length === 0) {
    positiveIndicators.push(
      `No known threats found in ${cleanThreatChecks.map((s) => s.sourceName).join(", ")}.`
    );
  }

  // 2. Domain Age & Registration (weight: 18)
  let domainAgeScore: number | null = null;
  let domainAgeNote = "Domain registration age unavailable via RDAP.";
  if (tech.rdap.checked && tech.rdap.domainAgeDays !== null) {
    const days = tech.rdap.domainAgeDays;
    if (days >= 1825) {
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
      domainAgeScore = 58;
      domainAgeNote = `Relatively new domain (${days} days old) — neutral indicator alone.`;
    } else if (days >= 30) {
      domainAgeScore = 46;
      domainAgeNote = `Newly registered domain (${days} days old). New sites warrant extra care, though age alone does not prove a scam.`;
      negativeIndicators.push(`Recently registered domain (${days} days old). Verify ownership independently before paying.`);
    } else {
      domainAgeScore = 36;
      domainAgeNote = `Very recently registered (${days} days old). Insufficient track record — do not assume fraud without other signals.`;
      negativeIndicators.push(`Very new domain registered just ${days} days ago.`);
    }
  }

  // 3. SSL / TLS & HTTPS Security (weight: 16)
  let sslScore: number | null = null;
  let sslNote = "SSL/TLS status could not be checked.";
  if (tech.ssl.checked) {
    if (tech.ssl.valid && tech.usesHttps) {
      sslScore = 90;
      if (tech.securityHeaders.hsts) sslScore += 4;
      if (tech.securityHeaders.csp) sslScore += 3;
      if (tech.securityHeaders.xFrameOptions || tech.securityHeaders.xContentTypeOptions) sslScore += 3;
      sslScore = Math.min(100, sslScore);
      sslNote = `Valid TLS certificate (${tech.ssl.issuer}) over HTTPS.`;
      positiveIndicators.push(`Valid SSL/TLS certificate issued by ${tech.ssl.issuer}.`);
    } else {
      sslScore = 25;
      sslNote = `Invalid or untrusted SSL/TLS certificate (${tech.ssl.error ?? "check failed"}).`;
      negativeIndicators.push(`SSL/TLS certificate validation failed: ${tech.ssl.error ?? "untrusted"}.`);
    }
  } else if (!tech.ssrfBlocked && tech.reachable && !tech.usesHttps) {
    sslScore = 20;
    sslNote = "Website served over unencrypted HTTP without HTTPS.";
    negativeIndicators.push("Website does not enforce HTTPS encryption.");
  }

  // 4. Customer Reviews & Reputation (weight: 16)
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

  // 5. Website Behavior & Infrastructure (weight: 10)
  let behaviorScore: number | null = null;
  let behaviorNote = "Website behavior could not be determined.";
  if (!tech.ssrfBlocked && (tech.httpStatus !== null || tech.dns.resolved)) {
    let b = 68;
    if (tech.reachable && tech.httpStatus && tech.httpStatus < 400) b += 12;
    if (tech.dns.hasSpf) b += 5;
    if (tech.dns.hasDmarc) b += 5;
    if (tech.dns.mxRecords.length > 0) b += 4;
    if (tech.redirectCount === 0 || tech.redirectCount === 1) b += 4;
    if (tech.suspiciousRedirect) {
      b -= 30;
      negativeIndicators.push(
        `Suspicious redirect behavior (${tech.redirectCount} redirects${tech.crossDomainRedirect ? " across domains" : ""}).`
      );
    } else if (tech.crossDomainRedirect) {
      b -= 10;
      negativeIndicators.push(`Redirects to a different domain (${tech.finalUrl ?? "unknown"}).`);
    }
    if (!tech.reachable && tech.httpStatus === null) {
      b -= 15;
      negativeIndicators.push("Website did not respond cleanly over HTTP/HTTPS during scan.");
    }
    behaviorScore = Math.max(10, Math.min(98, b));
    behaviorNote = `HTTP ${tech.httpStatus ?? "unreachable"} · Redirects: ${tech.redirectCount} · SPF/DMARC: ${tech.dns.hasSpf ? "SPF" : "No SPF"}/${tech.dns.hasDmarc ? "DMARC" : "No DMARC"}.`;
    if (tech.dns.hasSpf && tech.dns.hasDmarc) {
      positiveIndicators.push("Domain publishes both SPF and DMARC email authentication records.");
    }
  }

  // 6. Brand Impersonation & Heuristics (weight: 10)
  let brandScore = Math.max(5, 92 - brand.riskScorePenalty * 2);
  let brandNote = "No lookalike domain or impersonation patterns detected.";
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
      weight: 30,
      score: threatScore,
      status: threatScore === null ? "Data Unavailable" : threatScore >= 70 ? "Good" : threatScore >= 40 ? "Mixed" : "Alert",
      note: threatNote,
    },
    {
      category: "Domain Age & RDAP",
      weight: 18,
      score: domainAgeScore,
      status: domainAgeScore === null ? "Data Unavailable" : domainAgeScore >= 70 ? "Good" : domainAgeScore >= 45 ? "New / Caution" : "Very New",
      note: domainAgeNote,
    },
    {
      category: "SSL / TLS & HTTPS",
      weight: 16,
      score: sslScore,
      status: sslScore === null ? "Data Unavailable" : sslScore >= 75 ? "Valid" : "Issue",
      note: sslNote,
    },
    {
      category: "Customer Reviews",
      weight: 16,
      score: repScore,
      status: repScore === null ? "Data Unavailable" : repScore >= 70 ? "Positive" : repScore >= 50 ? "Mixed" : "Negative",
      note: repNote,
    },
    {
      category: "Behavior & Infrastructure",
      weight: 10,
      score: behaviorScore,
      status: behaviorScore === null ? "Data Unavailable" : behaviorScore >= 70 ? "Healthy" : "Caution",
      note: behaviorNote,
    },
    {
      category: "Brand & Lookalike Check",
      weight: 10,
      score: brandScore,
      status: brandScore >= 80 ? "Clean" : brandScore >= 55 ? "Caution" : "Suspicious",
      note: brandNote,
    },
  ];

  // Weighted average across AVAILABLE dimensions only (so missing review APIs don't punish innocent/new sites!)
  let weightedSum = 0;
  let availableWeight = 0;
  for (const item of scoreBreakdown) {
    if (item.score !== null) {
      weightedSum += item.score * item.weight;
      availableWeight += item.weight;
    }
  }

  let trustScore = availableWeight > 0 ? Math.round(weightedSum / availableWeight) : 50;

  // Hard caps for confirmed malicious alerts or strong impersonation
  if (maliciousHits.length >= 2) {
    trustScore = Math.min(trustScore, 14);
  } else if (maliciousHits.length === 1) {
    trustScore = Math.min(trustScore, 24);
  } else if (
    (brand.matchType === "impersonation_keyword" || brand.matchType === "typosquat") &&
    trustScore > 48
  ) {
    trustScore = Math.min(trustScore, 48);
  }

  // Never auto-classify a clean newly registered site as a high-risk scam solely because it's new or lacks reviews
  const hasRealDanger =
    maliciousHits.length > 0 ||
    suspiciousHits.length > 0 ||
    brand.matchType === "impersonation_keyword" ||
    brand.matchType === "typosquat" ||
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
    availableSources <= 2 || availableWeight < 35 || (repScore === null && threatScore === null && domainAgeScore === null);

  // Neutral guard: if insufficient evidence and no confirmed danger, keep score in CAUTION/inconclusive band
  if (insufficientEvidence && !hasRealDanger && trustScore > 74) {
    trustScore = 66;
  }

  trustScore = Math.max(0, Math.min(100, trustScore));
  const riskLevel = getRiskMeta(trustScore).level;

  let mainReason = "";
  if (maliciousHits.length > 0) {
    mainReason = `Flagged by ${maliciousHits.map((s) => s.sourceName).join(", ")}`;
  } else if (brand.matchType === "impersonation_keyword" || brand.matchType === "typosquat") {
    mainReason = `Possible lookalike/impersonation of ${brand.suspectedBrand}`;
  } else if (suspiciousHits.length > 0) {
    mainReason = `Suspicious signal from ${suspiciousHits[0].sourceName}`;
  } else if (tech.ssrfBlocked) {
    mainReason = "Blocked internal/private network address";
  } else if (tech.ssl.valid === false) {
    mainReason = "Invalid or untrusted SSL/TLS certificate";
  } else if (insufficientEvidence) {
    mainReason = "Inconclusive — limited external security & review data available";
  } else if (trustScore >= 80) {
    mainReason = "Valid HTTPS, established signals, no threats detected";
  } else if (trustScore >= 60) {
    mainReason = "Mostly clean technical signals; review platforms unverified";
  } else {
    mainReason = "Mixed or limited trust indicators — verify manually";
  }

  // Recommendations
  if (maliciousHits.length > 0) {
    recommendations.push("Do NOT enter passwords, payment information, or download files from this website.");
    recommendations.push("Close the page immediately and run a malware scan if you interacted with it.");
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
    recommendations.push("Limited external API data was available for this scan — treat this score as inconclusive.");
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
