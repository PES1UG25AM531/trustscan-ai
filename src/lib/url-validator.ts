import { isBlockedHostname } from "./ssrf-pure";

export const MAX_URLS_PER_SCAN = 100;

export interface ParsedUrlBatch {
  validUrls: string[];
  duplicates: string[];
  invalid: Array<{ raw: string; reason: string }>;
  exceededLimit: number;
}

const DOMAIN_REGEX =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function normalizeInputUrl(raw: string): {
  url: string | null;
  domain: string | null;
  reason?: string;
} {
  let cleaned = raw.trim().replace(/^["'<(\[]+|["'>)\],;]+$/g, "");
  if (!cleaned) return { url: null, domain: null, reason: "Empty entry" };
  if (cleaned.length > 2048) {
    return { url: null, domain: null, reason: "URL exceeds maximum length (2048 chars)" };
  }

  // Disallow dangerous schemes explicitly
  if (/^(javascript|data|file|ftp|vbscript|blob|about|chrome):/i.test(cleaned)) {
    return { url: null, domain: null, reason: "Unsupported URL scheme" };
  }

  if (!/^https?:\/\//i.test(cleaned)) {
    cleaned = `https://${cleaned}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return { url: null, domain: null, reason: "Malformed URL" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { url: null, domain: null, reason: "Only HTTP and HTTPS URLs are allowed" };
  }

  if (parsed.username || parsed.password) {
    return { url: null, domain: null, reason: "URLs with embedded credentials are not allowed" };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) {
    return { url: null, domain: null, reason: "Missing hostname" };
  }

  if (isBlockedHostname(host)) {
    return { url: null, domain: null, reason: "Private/local/reserved addresses are blocked" };
  }

  // Allow punycode domains (xn--) and standard DNS domains
  const isPunycodeHost = host.includes("xn--");
  if (!DOMAIN_REGEX.test(host) && !isPunycodeHost) {
    return { url: null, domain: null, reason: "Invalid domain name" };
  }

  parsed.hash = "";
  const normalized =
    parsed.pathname === "/" && !parsed.search
      ? `${parsed.protocol}//${host}${parsed.port ? `:${parsed.port}` : ""}`
      : `${parsed.protocol}//${host}${parsed.port ? `:${parsed.port}` : ""}${parsed.pathname}${parsed.search}`;

  return { url: normalized, domain: host };
}

export function extractRegistrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const twoPartTlds = new Set([
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "co.in",
    "org.in",
    "net.in",
    "gov.in",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "co.nz",
    "com.br",
    "co.za",
    "com.sg",
    "com.mx",
    "com.tr",
    "co.kr",
    "com.cn",
    "com.hk",
    "co.id",
  ]);
  const lastTwo = parts.slice(-2).join(".");
  if (twoPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

export function parseBulkUrls(rawText: string, existingUrls: string[] = []): ParsedUrlBatch {
  const tokens = rawText
    .split(/[\r\n,;\t ]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  const seen = new Set<string>(existingUrls.map((u) => u.toLowerCase()));
  const validUrls: string[] = [];
  const duplicates: string[] = [];
  const invalid: Array<{ raw: string; reason: string }> = [];
  let exceededLimit = 0;

  for (const token of tokens) {
    // Skip common CSV header keywords
    if (/^(url|urls|website|websites|link|links|domain|domains|site)$/i.test(token)) {
      continue;
    }

    const res = normalizeInputUrl(token);
    if (!res.url) {
      invalid.push({ raw: token.slice(0, 120), reason: res.reason ?? "Invalid URL" });
      continue;
    }

    const key = res.url.toLowerCase();
    if (seen.has(key)) {
      duplicates.push(res.url);
      continue;
    }

    if (existingUrls.length + validUrls.length >= MAX_URLS_PER_SCAN) {
      exceededLimit += 1;
      continue;
    }

    seen.add(key);
    validUrls.push(res.url);
  }

  return { validUrls, duplicates, invalid, exceededLimit };
}
