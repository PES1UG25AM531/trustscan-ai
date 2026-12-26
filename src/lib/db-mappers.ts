import { SourceResultRow, WebsiteRow } from "@/db/schema";
import { TechnicalSnapshot, WebsiteAnalysisReport, SourceStatus } from "./scanners/types";

export function mapWebsiteRowToReport(
  row: WebsiteRow,
  sources: SourceResultRow[]
): WebsiteAnalysisReport {
  return {
    id: row.id,
    url: row.url,
    domain: row.domain,
    siteName: row.siteName,
    trustScore: row.trustScore,
    riskLevel: row.riskLevel as WebsiteAnalysisReport["riskLevel"],
    confidence: row.confidence,
    mainReason: row.mainReason,
    analysisSummary: row.analysisSummary,
    aiExplanation: row.aiExplanation ?? null,
    aiGenerated: row.aiGenerated === 1,
    positiveIndicators: row.positiveIndicators ?? [],
    negativeIndicators: row.negativeIndicators ?? [],
    scoreBreakdown: row.scoreBreakdown ?? [],
    technicalData: row.technicalData as unknown as TechnicalSnapshot,
    recommendations: row.recommendations ?? [],
    insufficientEvidence: row.insufficientEvidence === 1,
    sources: sources.map((s) => ({
      sourceName: s.sourceName,
      sourceCategory: s.sourceCategory as "security" | "reputation" | "technical" | "heuristics",
      sourceStatus: s.sourceStatus as SourceStatus,
      sourceResult: s.sourceResult,
      sourceUrl: s.sourceUrl ?? null,
      details: s.details ?? {},
      checkedAt: s.checkedAt instanceof Date ? s.checkedAt.toISOString() : String(s.checkedAt),
    })),
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : String(row.createdAt),
  };
}
