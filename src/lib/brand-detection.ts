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
  "login", "signin", "verify", "verification", "secure", "account", "update",
  "suspended", "wallet", "kyc", "refund", "claim", "bonus", "airdrop", "support",
  "billing", "invoice", "password", "unlock", "confirm", "bank-alert",
];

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
  riskSignals: string[];
  riskScorePenalty: number; // 0 (clean) to 45 (severe heuristic suspicion)
  tld: string;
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

  if (isPunycode) {
    riskSignals.push("Uses Punycode / IDN encoding (possible homograph lookalike domain)");
    penalty += 22;
    matchType = "punycode";
  }

  // Check official brand ownership first
  for (const brand of KNOWN_BRANDS) {
    if (
      brand.officialDomains.some(
        (d) => host === d || host.endsWith(`.${d}`)
      )
    ) {
      return {
        isPunycode: false,
        hasSuspiciousTld: false,
        suspectedBrand: brand.name,
        matchType: "exact_official",
        riskSignals: [],
        riskScorePenalty: 0,
        tld,
      };
    }
  }

  // Check impersonation keywords in domain or subdomain
  const pathLower = (() => {
    try {
      return new URL(fullUrl).pathname.toLowerCase();
    } catch {
      return "";
    }
  })();

  for (const brand of KNOWN_BRANDS) {
    const keywordHit = brand.keywords.find((kw) => host.includes(kw));
    if (keywordHit) {
      suspectedBrand = brand.name;
      matchType = "impersonation_keyword";
      riskSignals.push(
        `Domain contains "${keywordHit}" resembling ${brand.name} but is not an official ${brand.name} domain`
      );
      penalty += 32;
      break;
    }

    // Check Levenshtein typosquat against primary official domain label
    const primaryLabel = brand.officialDomains[0].split(".")[0];
    if (primaryLabel.length >= 5 && label.length >= 4) {
      const dist = levenshtein(label, primaryLabel);
      if (dist === 1 || (primaryLabel.length >= 8 && dist === 2)) {
        suspectedBrand = brand.name;
        matchType = "typosquat";
        riskSignals.push(
          `Domain label "${label}" is visually similar (edit distance ${dist}) to ${brand.name} (${brand.officialDomains[0]})`
        );
        penalty += 28;
        break;
      }
    }
  }

  // Phishing lures in host/subdomain
  const subdomainParts = host.slice(0, Math.max(0, host.length - registrable.length));
  const lureHits = PHISHING_KEYWORDS.filter(
    (kw) => subdomainParts.includes(kw) || (label.includes("-") && label.includes(kw))
  );
  if (lureHits.length > 0) {
    riskSignals.push(
      `Heuristic phishing-style keywords in domain: ${lureHits.slice(0, 3).join(", ")}`
    );
    penalty += Math.min(18, lureHits.length * 7);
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
    riskSignals,
    riskScorePenalty: Math.min(45, penalty),
    tld,
  };
}
