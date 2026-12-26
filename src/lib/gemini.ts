import { GoogleGenAI } from "@google/genai";
import { ComputedScore } from "./scoring";
import { SourceCheckResult, TechnicalSnapshot } from "./scanners/types";

export interface GeminiSummaryResult {
  summary: string;
  explanation: string;
  generated: boolean;
}

export async function generateGroundedGeminiAnalysis(params: {
  url: string;
  domain: string;
  score: ComputedScore;
  sources: SourceCheckResult[];
  tech: TechnicalSnapshot;
}): Promise<GeminiSummaryResult> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  const model = process.env.GEMINI_MODEL?.trim() || "gemini-2.5-flash";

  const fallbackSummary = buildDeterministicSummary(params);
  if (!apiKey) {
    return {
      summary: fallbackSummary.summary,
      explanation: fallbackSummary.explanation,
      generated: false,
    };
  }

  const evidencePayload = {
    url: params.url,
    domain: params.domain,
    computedTrustScore: params.score.trustScore,
    riskLevel: params.score.riskLevel,
    confidencePercent: params.score.confidence,
    insufficientEvidence: params.score.insufficientEvidence,
    scoreBreakdown: params.score.scoreBreakdown,
    positiveIndicators: params.score.positiveIndicators,
    negativeIndicators: params.score.negativeIndicators,
    technicalFacts: {
      reachable: params.tech.reachable,
      httpStatus: params.tech.httpStatus,
      usesHttps: params.tech.usesHttps,
      sslValid: params.tech.ssl.valid,
      sslIssuer: params.tech.ssl.issuer,
      domainAgeDays: params.tech.rdap.domainAgeDays,
      registrar: params.tech.rdap.registrar,
      redirectCount: params.tech.redirectCount,
      crossDomainRedirect: params.tech.crossDomainRedirect,
      hasSpf: params.tech.dns.hasSpf,
      hasDmarc: params.tech.dns.hasDmarc,
    },
    sourceResults: params.sources.map((s) => ({
      source: s.sourceName,
      status: s.sourceStatus,
      result: s.sourceResult,
    })),
  };

  const prompt = `You are a cybersecurity analyst for TrustScan AI. Write a clear, concise, plain-English assessment STRICTLY grounded ONLY in the JSON evidence provided below.

CRITICAL ANTI-HALLUCINATION RULES:
1. NEVER invent customer reviews, Trustpilot ratings, ScamAdviser scores, VirusTotal vendor counts, or Google Safe Browsing results.
2. Any source with status "Data Unavailable" MUST be acknowledged as unavailable/not checked — NEVER claim it returned safe or negative results.
3. Clearly distinguish confirmed findings (from checked technical/threat APIs) from automated heuristic risk indicators (like brand lookalikes or domain age).
4. Do not classify a newly registered site or site with no reviews as a confirmed scam without concrete threat evidence.
5. Keep the response factual, calm, helpful, and easy for a non-technical user to understand.

Respond in valid JSON with exactly two string keys:
{
  "summary": "2-sentence executive summary of the evidence and trust score.",
  "explanation": "Short paragraph (4-6 sentences) explaining why the website received this trust score, which sources returned data vs were unavailable, and practical next steps."
}

EVIDENCE:
${JSON.stringify(evidencePayload)}`;

  try {
    const ai = new GoogleGenAI({ apiKey });
    const response = await Promise.race([
      ai.models.generateContent({
        model,
        contents: prompt,
        config: {
          responseMimeType: "application/json",
          temperature: 0.2,
          maxOutputTokens: 450,
        },
      }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("Gemini timeout")), 9000)
      ),
    ]);

    const text = response.text?.trim() ?? "";
    if (!text) {
      return { ...fallbackSummary, generated: false };
    }
    const parsed = JSON.parse(text) as { summary?: string; explanation?: string };
    if (typeof parsed.summary === "string" && typeof parsed.explanation === "string") {
      return {
        summary: parsed.summary.trim().slice(0, 600),
        explanation: parsed.explanation.trim().slice(0, 2000),
        generated: true,
      };
    }
    return { ...fallbackSummary, generated: false };
  } catch {
    return { ...fallbackSummary, generated: false };
  }
}

function buildDeterministicSummary(params: {
  url: string;
  domain: string;
  score: ComputedScore;
  sources: SourceCheckResult[];
  tech: TechnicalSnapshot;
}): { summary: string; explanation: string } {
  const checked = params.sources.filter((s) => s.sourceStatus !== "Data Unavailable");
  const unavailable = params.sources.filter((s) => s.sourceStatus === "Data Unavailable");

  const summary = params.score.insufficientEvidence
    ? `${params.domain} scored ${params.score.trustScore}/100 (${params.score.riskLevel}, ${params.score.confidence}% confidence), but evidence is currently insufficient for a conclusive verdict. ${params.score.mainReason}.`
    : `${params.domain} scored ${params.score.trustScore}/100 (${params.score.riskLevel}) with ${params.score.confidence}% confidence based on ${checked.length} active source(s). ${params.score.mainReason}.`;

  const parts: string[] = [];
  if (params.tech.rdap.domainAgeDays !== null) {
    parts.push(
      `RDAP records show this domain was registered approximately ${params.tech.rdap.domainAgeDays} days ago.`
    );
  }
  if (params.tech.ssl.checked) {
    parts.push(
      params.tech.ssl.valid
        ? `It uses a valid SSL/TLS certificate issued by ${params.tech.ssl.issuer} over HTTPS.`
        : `Its SSL/TLS certificate check reported an issue (${params.tech.ssl.error ?? "untrusted certificate"}).`
    );
  }
  if (checked.length > 0) {
    parts.push(
      `Live data was collected from: ${checked.map((s) => `${s.sourceName} (${s.sourceStatus})`).join(", ")}.`
    );
  }
  if (unavailable.length > 0) {
    parts.push(
      `${unavailable.length} source(s) returned Data Unavailable (${unavailable.map((s) => s.sourceName).slice(0, 5).join(", ")}${unavailable.length > 5 ? "…" : ""}) and were excluded from penalty calculations rather than treated as safe.`
    );
  }
  parts.push(
    "Note: Automated scores and heuristics summarize collected evidence and do not guarantee safety; configure GEMINI_API_KEY to enable AI-authored narrative explanations."
  );

  return {
    summary,
    explanation: parts.join(" "),
  };
}
