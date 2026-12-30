import { extractRegistrableDomain } from "./url-validator";

interface BrandEntry {
  name: string;
  officialDomains: string[];
  keywords: string[];
}

const KNOWN_BRANDS: BrandEntry[] = [
  { name: "PayPal", officialDomains: ["paypal.com", "paypal.me"], keywords: ["paypal", "paypa1", "paypai"] },
  { name: "Google", officialDomains: ["google.com", "google.co.in", "google.co.uk", "youtube.com", "gmail.com"], keywords: ["google", "g00gle", "gmail", "googie"] },
  { name: "Apple", officialDomains: ["apple.com", "icloud.com"], keywords: ["apple", "app1e", "icloud", "appleid"] },
  { name: "Amazon", officialDomains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca", "aws.amazon.com"], keywords: ["amazon", "amaz0n", "arnazon", "primevideo"] },
  { name: "Microsoft", officialDomains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"], keywords: ["microsoft", "micros0ft", "office365", "onedrive"] },
  { name: "Meta / Facebook", officialDomains: ["facebook.com", "fb.com", "meta.com", "instagram.com", "whatsapp.com"], keywords: ["facebook", "faceb00k", "instagram", "whatsapp", "metamask"] },
  { name: "Netflix", officialDomains: ["netflix.com"], keywords: ["netflix", "netf1ix", "netflx"] },
  { name: "Stripe", officialDomains: ["stripe.com"], keywords: ["stripe", "str1pe"] },
  { name: "Shopify", officialDomains: ["shopify.com", "myshopify.com"], keywords: ["shopify", "sh0pify"] },
  { name: "Coinbase", officialDomains: ["coinbase.com"], keywords: ["coinbase", "c0inbase"] },
  { name: "Binance", officialDomains: ["binance.com", "binance.us"], keywords: ["binance", "b1nance"] },
  { name: "Chase Bank", officialDomains: ["chase.com", "jpmorganchase.com"], keywords: ["chasebank", "jpmorgan"] },
  { name: "Bank of America", officialDomains: ["bankofamerica.com", "bofa.com"], keywords: ["bankofamerica", "bofa"] },
  { name: "Wells Fargo", officialDomains: ["wellsfargo.com"], keywords: ["wellsfargo", "we11sfargo"] },
  { name: "DHL", officialDomains: ["dhl.com"], keywords: ["dhl-express", "dhl-delivery", "dhltrack"] },
  { name: "FedEx", officialDomains: ["fedex.com"], keywords: ["fedex"] },
  { name: "USPS", officialDomains: ["usps.com"], keywords: ["usps-track", "uspsdelivery", "usps"] },
  { name: "UPS", officialDomains: ["ups.com"], keywords: ["ups-delivery", "upstrack"] },
  { name: "LinkedIn", officialDomains: ["linkedin.com"], keywords: ["linkedin", "linked1n"] },
  { name: "GitHub", officialDomains: ["github.com"], keywords: ["github", "g1thub"] },
  { name: "Dropbox", officialDomains: ["dropbox.com"], keywords: ["dropbox", "dr0pbox"] },
  { name: "Adobe", officialDomains: ["adobe.com"], keywords: ["adobe", "ad0be"] },
  { name: "Steam", officialDomains: ["steampowered.com", "steamcommunity.com"], keywords: ["steamcommunity", "steampowered", "steamgift"] },
  { name: "HDFC Bank", officialDomains: ["hdfcbank.com", "hdfc.com"], keywords: ["hdfcbank", "hdfc-kyc", "hdfconline"] },
  { name: "SBI", officialDomains: ["onlinesbi.sbi", "sbi.co.in"], keywords: ["onlinesbi", "sbi-kyc", "sbionline"] },
  { name: "ICICI Bank", officialDomains: ["icicibank.com"], keywords: ["icicibank", "icicikyc"] },
  { name: "Paytm", officialDomains: ["paytm.com"], keywords: ["paytm", "paytmkyc"] },
];

const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "xyz", "top", "click", "link", "shop", "online", "support",
  "live", "icu", "vip", "win", "bid", "gq", "cf", "tk", "ml", "ga", "loan",
  "work", "buzz", "rest", "cfd", "sbs",
]);

const PHISHING_KEYWORDS = [
  "login", "signin", "verify", "verification", "validate", "secure", "security",
  "account", "update", "suspended", "wallet", "kyc", "refund", "claim", "bonus",
  "airdrop", "support", "helpdesk", "billing", "invoice", "payment", "password",
  "unlock", "confirm", "bank-alert", "alert", "auth", "sso", "otp", "recover",
  "recovery",
];

// Ad-network / Traffic Distribution System (TDS) tracking parameters frequently seen on pop-under / scam funnels
const TDS_TRACKING_PARAMS = new Set([
  "click_id", "clickid", "pixel_id", "pixelid", "campaignid", "campaign_id",
  "adsetid", "adset_id", "zonetype", "zone_id", "zoneid", "sourceid", "source_id",
  "slotid", "slot_id", "consumerid", "consumer_id", "tid", "subid", "sub_id",
  "aff_id", "affid", "activityid", "returnflag", "showmodel", "counid",
  "keyhitv2", "spid", "xjid", "xjk", "slt", "slip",
]);

// Domain-rotation parameters used by scam/ad-redirect funnels to swap blocked domains dynamically
const DOMAIN_ROTATION_PARAMS = new Set([
  "mdom", "edom", "sdom", "inedom", "inmdom", "insdom",
  "nbmdom", "nbsdom", "nbedom", "rdom", "bdom", "altdom", "pdom",
]);

const IPV4_VALUE_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_VALUE_RE = /^[0-9a-f:]{6,45}$/i;

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = i - 1;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}

export interface BrandCheckResult {
  isPunycode: boolean;
  hasSuspiciousTld: boolean;
  suspectedBrand: string | null;
  matchType: "none" | "exact_official" | "impersonation_keyword" | "typosquat" | "punycode";
  brandInSubdomain: boolean;
  phishingKeywordHits: string[];
  riskSignals: string[];
  riskScorePenalty: number; // 0 (clean) to 80 (severe heuristic suspicion)
  tld: string;
  queryParamCount: number;
  queryLength: number;
  hasDomainRotationParams: boolean;
  hasHeavyTrackingParams: boolean;
  hasEmbeddedIpParam: boolean;
  hasTimestampHtmlPath: boolean;
  matchedTrackingParams: string[];
  matchedRotationParams: string[];
  severeUrlFlags: number;
}

export function analyzeDomainHeuristics(fullUrl: string, hostname: string): BrandCheckResult {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const registrable = extractRegistrableDomain(host);
  const label = registrable.split(".")[0] ?? "";
  const tld = registrable.split(".").pop() ?? "";
  const isPunycode = host.includes("xn--");
  const hasSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const riskSignals: string[] = [];
  let penalty = 0;
  let suspectedBrand: string | null = null;
  let matchType: BrandCheckResult["matchType"] = "none";

  let parsedUrl: URL | null = null;
  try {
    parsedUrl = new URL(fullUrl);
  } catch {
    parsedUrl = null;
  }

  const pathLower = parsedUrl?.pathname.toLowerCase() ?? "";
  const queryLength = parsedUrl ? parsedUrl.search.length : 0;
  const paramKeys = parsedUrl ? [...parsedUrl.searchParams.keys()] : [];
  const queryParamCount = paramKeys.length;

  const matchedTrackingParams: string[] = [];
  const matchedRotationParams: string[] = [];
  let hasEmbeddedIpParam = false;

  if (parsedUrl) {
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      const kl = k.toLowerCase();
      if (DOMAIN_ROTATION_PARAMS.has(kl)) matchedRotationParams.push(k);
      else if (TDS_TRACKING_PARAMS.has(kl)) matchedTrackingParams.push(k);

      const trimmedV = v.trim();
      if (
        (IPV4_VALUE_RE.test(trimmedV) && !trimmedV.startsWith("0.")) ||
        (trimmedV.includes(":") && IPV6_VALUE_RE.test(trimmedV) && trimmedV.split(":").length >= 4)
      ) {
        hasEmbeddedIpParam = true;
      }
    }
  }

  const hasDomainRotationParams = matchedRotationParams.length >= 2;
  const hasHeavyTrackingParams = matchedTrackingParams.length >= 4;
  const hasTimestampHtmlPath = /\/\d{10,16}\.(?:html?|php|aspx?)$/i.test(pathLower);

  let severeUrlFlags = 0;

  if (isPunycode) {
    riskSignals.push("Uses Punycode / IDN encoding (possible homograph lookalike domain)");
    penalty += 22;
    matchType = "punycode";
    severeUrlFlags += 1;
  }

  // Check official brand ownership first
  for (const brand of KNOWN_BRANDS) {
    if (brand.officialDomains.some((d) => host === d || host.endsWith(`.${d}`))) {
      return {
        isPunycode: false,
        hasSuspiciousTld: false,
        suspectedBrand: brand.name,
        matchType: "exact_official",
        brandInSubdomain: false,
        phishingKeywordHits: [],
        riskSignals: [],
        riskScorePenalty: 0,
        tld,
        queryParamCount,
        queryLength,
        hasDomainRotationParams: false,
        hasHeavyTrackingParams: false,
        hasEmbeddedIpParam: false,
        hasTimestampHtmlPath: false,
        matchedTrackingParams: [],
        matchedRotationParams: [],
        severeUrlFlags: 0,
      };
    }
  }

  const subdomainParts = host.slice(0, Math.max(0, host.length - registrable.length));
  let brandInSubdomain = false;

  // Check impersonation keywords in domain or subdomain
  for (const brand of KNOWN_BRANDS) {
    const keywordHit = brand.keywords.find((kw) => host.includes(kw));
    if (keywordHit) {
      suspectedBrand = brand.name;
      matchType = "impersonation_keyword";
      brandInSubdomain = Boolean(
        subdomainParts && brand.keywords.some((kw) => subdomainParts.includes(kw))
      );
      if (brandInSubdomain) {
        riskSignals.push(
          `Subdomain contains "${keywordHit}" impersonating ${brand.name} on an unrelated parent domain (${registrable})`
        );
        penalty += 40;
      } else {
        riskSignals.push(
          `Domain contains "${keywordHit}" resembling ${brand.name} but is not an official ${brand.name} domain`
        );
        penalty += 34;
      }
      severeUrlFlags += 1;
      break;
    }

    const primaryLabel = brand.officialDomains[0].split(".")[0];
    if (primaryLabel.length >= 5 && label.length >= 4) {
      const dist = levenshtein(label, primaryLabel);
      if (dist === 1 || (primaryLabel.length >= 8 && dist === 2)) {
        suspectedBrand = brand.name;
        matchType = "typosquat";
        riskSignals.push(
          `Domain label "${label}" is visually similar (edit distance ${dist}) to ${brand.name} (${brand.officialDomains[0]})`
        );
        penalty += 30;
        severeUrlFlags += 1;
        break;
      }
    }
  }

  // URL structure / TDS / ad-redirect funnel indicators
  if (hasDomainRotationParams) {
    riskSignals.push(
      `Contains ${matchedRotationParams.length} domain-rotation parameters (${matchedRotationParams.slice(0, 5).join(", ")}) — common in scam/TDS redirect funnels that evade domain blocks`
    );
    penalty += 26;
    severeUrlFlags += 1;
  }

  if (hasHeavyTrackingParams) {
    riskSignals.push(
      `Heavy ad-tracking/TDS parameter footprint (${matchedTrackingParams.length} tracking keys including ${matchedTrackingParams.slice(0, 4).join(", ")})`
    );
    penalty += 14;
    severeUrlFlags += 1;
  }

  if (queryParamCount >= 14 || queryLength >= 320) {
    riskSignals.push(
      `Unusually long/stuffed query string (${queryParamCount} parameters, ${queryLength} characters)`
    );
    penalty += 12;
  } else if (queryParamCount >= 8 || queryLength >= 180) {
    riskSignals.push(
      `Long query string with ${queryParamCount} parameters (${queryLength} chars)`
    );
    penalty += 6;
  }

  if (hasEmbeddedIpParam) {
    riskSignals.push(
      "URL embeds a raw visitor/target IP address inside query parameters (common in ad-arbitrage/scam trackers)"
    );
    penalty += 10;
  }

  if (hasTimestampHtmlPath) {
    riskSignals.push(
      "Uses a timestamp/numeric disposable HTML filename (e.g. /<epoch>.html), typical of short-lived campaign or scam landing pages"
    );
    penalty += 12;
    severeUrlFlags += 1;
  }

  if (/\/(oversea|activity|promo|lottery|lucky|wheel|prize|giveaway|reward|survey-win)\//i.test(pathLower)) {
    riskSignals.push("URL path matches common promotional/prize-funnel directory patterns");
    penalty += 8;
  }

  // Phishing lures in host/subdomain
  const phishingKeywordHits = PHISHING_KEYWORDS.filter(
    (kw) => subdomainParts.includes(kw) || (label.includes("-") && label.includes(kw))
  );
  if (phishingKeywordHits.length > 0) {
    riskSignals.push(
      `Heuristic phishing-style keywords in domain: ${phishingKeywordHits.slice(0, 4).join(", ")}`
    );
    penalty += Math.min(28, phishingKeywordHits.length * 10);
    if (suspectedBrand || phishingKeywordHits.length >= 2) {
      severeUrlFlags += 1;
    }
  } else if (pathLower && /\/(verify|login|signin|kyc|wallet|reset-password)/i.test(pathLower) && hasSuspiciousTld) {
    riskSignals.push("Sensitive account path combined with a high-abuse TLD");
    penalty += 12;
  }

  // Excessive hyphens or subdomains
  const hyphenCount = (label.match(/-/g) ?? []).length;
  if (hyphenCount >= 3) {
    riskSignals.push(`Domain contains ${hyphenCount} hyphens (common in disposable/spoofed domains)`);
    penalty += 10;
  }
  const depth = host.split(".").length;
  if (depth >= 5) {
    riskSignals.push(`Unusually deep subdomain nesting (${depth} levels)`);
    penalty += 10;
  }

  if (hasSuspiciousTld) {
    riskSignals.push(`Uses .${tld} TLD, which experiences elevated abuse rates (not conclusive by itself)`);
    penalty += 8;
  }

  return {
    isPunycode,
    hasSuspiciousTld,
    suspectedBrand,
    matchType,
    brandInSubdomain,
    phishingKeywordHits,
    riskSignals,
    riskScorePenalty: Math.min(80, penalty),
    tld,
    queryParamCount,
    queryLength,
    hasDomainRotationParams,
    hasHeavyTrackingParams,
    hasEmbeddedIpParam,
    hasTimestampHtmlPath,
    matchedTrackingParams,
    matchedRotationParams,
    severeUrlFlags,
  };
}
