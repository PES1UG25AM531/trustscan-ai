export type SourceStatus =
  | "Safe"
  | "No Threat Found"
  | "Suspicious"
  | "Malicious"
  | "Data Unavailable";

export interface SourceCheckResult {
  sourceName: string;
  sourceCategory: "security" | "reputation" | "technical" | "heuristics";
  sourceStatus: SourceStatus;
  sourceResult: string;
  sourceUrl: string | null;
  details: Record<string, unknown>;
  checkedAt: string;
}

export interface TechnicalSnapshot {
  finalUrl: string | null;
  reachable: boolean;
  httpStatus: number | null;
  pageTitle: string | null;
  usesHttps: boolean;
  redirectCount: number;
  redirectChain: string[];
  crossDomainRedirect: boolean;
  suspiciousRedirect: boolean;
  securityHeaders: {
    hsts: boolean;
    csp: boolean;
    xFrameOptions: boolean;
    xContentTypeOptions: boolean;
  };
  ssl: {
    checked: boolean;
    valid: boolean | null;
    issuer: string | null;
    subject: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    protocol: string | null;
    error: string | null;
  };
  rdap: {
    checked: boolean;
    registrationDate: string | null;
    expirationDate: string | null;
    lastChangedDate: string | null;
    domainAgeDays: number | null;
    registrar: string | null;
    nameservers: string[];
    status: string[];
    sourceUrl: string | null;
    error: string | null;
  };
  dns: {
    resolved: boolean;
    aRecords: string[];
    aaaaRecords: string[];
    mxRecords: string[];
    nsRecords: string[];
    hasSpf: boolean;
    hasDmarc: boolean;
    error: string | null;
  };
  htmlSignals: {
    inspected: boolean;
    hasMetaRefresh: boolean;
    hasJsRedirect: boolean;
    hasObfuscation: boolean;
    hasPasswordInput: boolean;
    scamLureKeywords: string[];
    malformedContentType: boolean;
    contentType: string | null;
    objectStorageHosted: boolean;
    hostingHint: string | null;
  };
  ssrfBlocked: boolean;
  ssrfReason: string | null;
}

export interface ScoreBreakdownItem {
  category: string;
  weight: number;
  score: number | null;
  status: string;
  note: string;
}

export interface WebsiteAnalysisReport {
  id: string;
  url: string;
  domain: string;
  siteName: string;
  trustScore: number;
  riskLevel: "HIGH TRUST" | "MODERATE TRUST" | "CAUTION" | "HIGH RISK" | "VERY HIGH RISK";
  confidence: number;
  mainReason: string;
  analysisSummary: string;
  aiExplanation: string | null;
  aiGenerated: boolean;
  positiveIndicators: string[];
  negativeIndicators: string[];
  scoreBreakdown: ScoreBreakdownItem[];
  technicalData: TechnicalSnapshot;
  recommendations: string[];
  insufficientEvidence: boolean;
  sources: SourceCheckResult[];
  createdAt: string;
}
