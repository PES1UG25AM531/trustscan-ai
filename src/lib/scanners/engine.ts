import crypto from "crypto";
import { analyzeDomainHeuristics } from "../brand-detection";
import { calculateTrustScore } from "../scoring";
import { generateGroundedGeminiAnalysis } from "../gemini";
import { formatDomainName } from "../utils";
import { normalizeInputUrl } from "../url-validator";
import { runTechnicalChecks } from "./technical";
import { runThreatIntelChecks } from "./threat-intel";
import { runReputationChecks } from "./reputation";
import { SourceCheckResult, WebsiteAnalysisReport } from "./types";

export async function analyzeSingleWebsite(rawUrl: string): Promise<WebsiteAnalysisReport> {
  const normalized = normalizeInputUrl(rawUrl);
  if (!normalized.url || !normalized.domain) {
    throw new Error(normalized.reason ?? "Invalid URL");
  }

  const url = normalized.url;
  const domain = normalized.domain;
  const checkedAt = new Date().toISOString();

  // Run independent checks concurrently
  const [techResult, threatSources, repSources] = await Promise.all([
    runTechnicalChecks(url),
    runThreatIntelChecks(url, domain),
    runReputationChecks(domain),
  ]);

  const brand = analyzeDomainHeuristics(url, domain);
  const heuristicSource: SourceCheckResult = {
    sourceName: "Lookalike & Brand Heuristics",
    sourceCategory: "heuristics",
    sourceStatus:
      brand.matchType === "exact_official"
        ? "Safe"
        : brand.matchType === "impersonation_keyword" || brand.matchType === "typosquat" || brand.matchType === "punycode"
        ? "Suspicious"
        : brand.riskSignals.length > 0
        ? "Suspicious"
        : "No Threat Found",
    sourceResult:
      brand.matchType === "exact_official"
        ? `Verified official domain match for ${brand.suspectedBrand}.`
        : brand.riskSignals.length > 0
        ? `Automated heuristic indicators: ${brand.riskSignals.join(" · ")}`
        : "No lookalike, punycode, or impersonation patterns detected (heuristic check).",
    sourceUrl: null,
    details: {
      isPunycode: brand.isPunycode,
      hasSuspiciousTld: brand.hasSuspiciousTld,
      suspectedBrand: brand.suspectedBrand,
      matchType: brand.matchType,
      automatedHeuristic: true,
    },
    checkedAt,
  };

  const allSources: SourceCheckResult[] = [
    ...threatSources,
    ...repSources,
    ...techResult.sources,
    heuristicSource,
  ];

  const computed = calculateTrustScore(allSources, techResult.snapshot, brand);
  const aiResult = await generateGroundedGeminiAnalysis({
    url,
    domain,
    score: computed,
    sources: allSources,
    tech: techResult.snapshot,
  });

  const titlePart = techResult.snapshot.pageTitle?.split(/[\|\-–—]/)[0]?.trim()?.slice(0, 60);
  const siteName =
    brand.matchType === "exact_official" && brand.suspectedBrand
      ? brand.suspectedBrand
      : titlePart || formatDomainName(domain);

  return {
    id: crypto.randomUUID(),
    url,
    domain,
    siteName: siteName || formatDomainName(domain),
    trustScore: computed.trustScore,
    riskLevel: computed.riskLevel,
    confidence: computed.confidence,
    mainReason: computed.mainReason,
    analysisSummary: aiResult.summary,
    aiExplanation: aiResult.explanation,
    aiGenerated: aiResult.generated,
    positiveIndicators: computed.positiveIndicators,
    negativeIndicators: computed.negativeIndicators,
    scoreBreakdown: computed.scoreBreakdown,
    technicalData: techResult.snapshot,
    recommendations: computed.recommendations,
    insufficientEvidence: computed.insufficientEvidence,
    sources: allSources,
    createdAt: checkedAt,
  };
}
