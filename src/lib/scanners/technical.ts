import tls from "tls";
import dns from "dns/promises";
import { assertSafeRemoteUrl, isPrivateOrReservedIp } from "../ssrf";
import { extractRegistrableDomain } from "../url-validator";
import { SourceCheckResult, TechnicalSnapshot } from "./types";

const REQUEST_TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 6;
const USER_AGENT =
  "Mozilla/5.0 (compatible; PhishGuardX/1.0; +https://trustscan-ai-three.vercel.app)";

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function checkTlsCertificate(
  hostname: string,
  resolvedIp: string
): Promise<TechnicalSnapshot["ssl"]> {
  if (isPrivateOrReservedIp(resolvedIp)) {
    return {
      checked: false,
      valid: null,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      error: "Blocked private IP for TLS check",
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: TechnicalSnapshot["ssl"]) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect(
      {
        host: resolvedIp,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const protocol = socket.getProtocol() ?? null;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            return finish({
              checked: true,
              valid: false,
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              protocol,
              error: "No TLS certificate presented",
            });
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const validFromDate = cert.valid_from ? new Date(cert.valid_from) : null;
          const daysRemaining = validToDate
            ? Math.floor((validToDate.getTime() - Date.now()) / 86400000)
            : null;

          const issuerStr =
            cert.issuer?.O || cert.issuer?.CN || "Unknown Issuer";
          const subjectStr = cert.subject?.CN || hostname;

          const notExpired = daysRemaining === null ? true : daysRemaining >= 0;
          const isValid = Boolean(authorized && notExpired);

          finish({
            checked: true,
            valid: isValid,
            issuer: String(issuerStr),
            subject: String(subjectStr),
            validFrom: validFromDate ? validFromDate.toISOString() : null,
            validTo: validToDate ? validToDate.toISOString() : null,
            daysRemaining,
            protocol,
            error: authorized ? null : String(socket.authorizationError || "Untrusted certificate"),
          });
        } catch (err) {
          socket.destroy();
          finish({
            checked: true,
            valid: false,
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: null,
            error: err instanceof Error ? err.message : "Certificate parse error",
          });
        }
      }
    );

    socket.setTimeout(4500, () => {
      socket.destroy();
      finish({
        checked: false,
        valid: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        error: "TLS connection timed out",
      });
    });

    socket.on("error", (err) => {
      socket.destroy();
      finish({
        checked: false,
        valid: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        error: err.message || "TLS handshake failed",
      });
    });
  });
}

async function checkDnsRecords(hostname: string): Promise<TechnicalSnapshot["dns"]> {
  const registrable = extractRegistrableDomain(hostname);
  const safeCall = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await Promise.race([
        fn(),
        new Promise<T>((_, reject) => setTimeout(() => reject(new Error("timeout")), 3500)),
      ]);
    } catch {
      return fallback;
    }
  };

  const [aRecords, aaaaRecords, mxRaw, nsRecords, txtRaw, dmarcRaw] = await Promise.all([
    safeCall(() => dns.resolve4(hostname), [] as string[]),
    safeCall(() => dns.resolve6(hostname), [] as string[]),
    safeCall(() => dns.resolveMx(registrable), []),
    safeCall(() => dns.resolveNs(registrable), [] as string[]),
    safeCall(() => dns.resolveTxt(registrable), [] as string[][]),
    safeCall(() => dns.resolveTxt(`_dmarc.${registrable}`), [] as string[][]),
  ]);

  const mxRecords = mxRaw.map((m) => m.exchange).slice(0, 6);
  const flatTxt = txtRaw.map((chunks) => chunks.join(""));
  const flatDmarc = dmarcRaw.map((chunks) => chunks.join(""));

  const hasSpf = flatTxt.some((t) => t.toLowerCase().startsWith("v=spf1"));
  const hasDmarc = flatDmarc.some((t) => t.toLowerCase().startsWith("v=dmarc1"));
  const resolved = aRecords.length > 0 || aaaaRecords.length > 0;

  return {
    resolved,
    aRecords: aRecords.slice(0, 6),
    aaaaRecords: aaaaRecords.slice(0, 4),
    mxRecords,
    nsRecords: nsRecords.slice(0, 6),
    hasSpf,
    hasDmarc,
    error: resolved ? null : "No A/AAAA DNS records resolved",
  };
}

async function checkRdap(hostname: string): Promise<TechnicalSnapshot["rdap"]> {
  const registrable = extractRegistrableDomain(hostname);
  const tld = registrable.split(".").pop()?.toLowerCase() ?? "";
  const encoded = encodeURIComponent(registrable);

  const candidates: string[] = [];
  if (tld === "com" || tld === "net") {
    candidates.push(`https://rdap.verisign.com/${tld}/v1/domain/${encoded}`);
  } else if (tld === "org") {
    candidates.push(`https://rdap.publicinterestregistry.org/rdap/domain/${encoded}`);
  }
  candidates.push(`https://rdap.org/domain/${encoded}`);

  const fallbackUrl = candidates[0];
  let lastError = "RDAP lookup failed";

  for (const sourceUrl of candidates) {
    try {
      const res = await fetchWithTimeout(
        sourceUrl,
        {
          headers: {
            Accept: "application/rdap+json, application/json",
            "User-Agent": USER_AGENT,
          },
          redirect: "follow",
        },
        7500
      );

      if (!res.ok) {
        lastError = `RDAP returned HTTP ${res.status}`;
        continue;
      }

      const text = await res.text();
      if (!text.trim()) {
        lastError = "RDAP returned empty response";
        continue;
      }

      const data = JSON.parse(text) as {
        events?: Array<{ eventAction?: string; eventDate?: string }>;
        entities?: Array<{
          roles?: string[];
          vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
        }>;
        nameservers?: Array<{ ldhName?: string }>;
        status?: string[];
      };

      const events = Array.isArray(data.events) ? data.events : [];
      const findEvent = (action: string) =>
        events.find((e) => e.eventAction?.toLowerCase() === action)?.eventDate ?? null;

      const registrationDate = findEvent("registration");
      const expirationDate = findEvent("expiration");
      const lastChangedDate = findEvent("last changed") ?? findEvent("last update of rdap database");

      let domainAgeDays: number | null = null;
      if (registrationDate) {
        const regTime = new Date(registrationDate).getTime();
        if (!Number.isNaN(regTime)) {
          domainAgeDays = Math.max(0, Math.floor((Date.now() - regTime) / 86400000));
        }
      }

      let registrar: string | null = null;
      const entities = Array.isArray(data.entities) ? data.entities : [];
      const regEntity = entities.find((e) =>
        Array.isArray(e.roles) && e.roles.includes("registrar")
      );
      if (regEntity?.vcardArray && Array.isArray(regEntity.vcardArray[1])) {
        const fn = regEntity.vcardArray[1].find((item) => item[0] === "fn");
        if (fn && typeof fn[3] === "string") {
          registrar = fn[3];
        }
      }

      const nameservers = Array.isArray(data.nameservers)
        ? data.nameservers.map((n) => n.ldhName).filter((n): n is string => Boolean(n)).slice(0, 6)
        : [];
      const status = Array.isArray(data.status) ? data.status.slice(0, 8) : [];

      return {
        checked: true,
        registrationDate,
        expirationDate,
        lastChangedDate,
        domainAgeDays,
        registrar,
        nameservers,
        status,
        sourceUrl,
        error: null,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : "RDAP lookup failed";
    }
  }

  return {
    checked: false,
    registrationDate: null,
    expirationDate: null,
    lastChangedDate: null,
    domainAgeDays: null,
    registrar: null,
    nameservers: [],
    status: [],
    sourceUrl: fallbackUrl,
    error: lastError,
  };
}

const EMPTY_HTML_SIGNALS: TechnicalSnapshot["htmlSignals"] = {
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

const SCAM_LURE_TERMS = [
  "prize",
  "winner",
  "congratulations",
  "claim reward",
  "claim your",
  "spin the wheel",
  "lucky wheel",
  "wheel",
  "gift card",
  "free gift",
  "gift",
  "reward",
  "bonus",
  "lottery",
  "sweepstakes",
  "limited time",
  "urgent action",
  "account suspended",
  "verify your account",
  "confirm your identity",
  "oversea",
  "jackpot",
  "cash prize",
];

function detectHostingHint(headers: Headers): {
  objectStorageHosted: boolean;
  hostingHint: string | null;
} {
  if (headers.get("x-oss-request-id") || headers.get("x-oss-object-type")) {
    return { objectStorageHosted: true, hostingHint: "Alibaba Cloud OSS static bucket" };
  }
  if (headers.get("x-amz-request-id") && (headers.get("x-amz-id-2") || headers.get("server")?.toLowerCase().includes("amazons3"))) {
    return { objectStorageHosted: true, hostingHint: "AWS S3 static bucket" };
  }
  if (headers.get("x-goog-generation") || headers.get("x-guploader-uploadid")) {
    return { objectStorageHosted: true, hostingHint: "Google Cloud Storage bucket" };
  }
  return { objectStorageHosted: false, hostingHint: null };
}

async function inspectSmallHtml(res: Response): Promise<{
  pageTitle: string | null;
  htmlSignals: TechnicalSnapshot["htmlSignals"];
}> {
  const rawCt = res.headers.get("content-type")?.trim() ?? "";
  const ctLower = rawCt.toLowerCase();
  const hosting = detectHostingHint(res.headers);
  const malformedContentType = ctLower === "html" || ctLower === "htm" || ctLower === "text";
  const looksLikeHtml = ctLower.includes("html") || malformedContentType;

  if (!looksLikeHtml || !res.body) {
    return {
      pageTitle: null,
      htmlSignals: {
        ...EMPTY_HTML_SIGNALS,
        contentType: rawCt || null,
        malformedContentType,
        ...hosting,
      },
    };
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let text = "";
  let bytesRead = 0;
  const maxBytes = 65536;

  try {
    while (bytesRead < maxBytes) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        bytesRead += value.byteLength;
        text += decoder.decode(value, { stream: true });
      }
    }
  } catch {
    // Ignore stream errors
  } finally {
    reader.cancel().catch(() => {});
  }

  const titleMatch = text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const pageTitle = titleMatch
    ? titleMatch[1]
        .replace(/\s+/g, " ")
        .replace(/&amp;/g, "&")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .trim()
        .slice(0, 120) || null
    : null;

  const lower = text.toLowerCase();
  const hasMetaRefresh = /http-equiv\s*=\s*["']?refresh/i.test(text);
  const hasJsRedirect =
    /(?:window\.location\s*(?:\.href)?\s*=|location\.replace\s*\(|location\.assign\s*\()/i.test(text);
  const hasObfuscation =
    /\beval\s*\(\s*(?:atob|decodeURIComponent|unescape|String\.fromCharCode)/i.test(text) ||
    /(?:fromCharCode\s*\([\d,\s]{18,}|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){10,})/i.test(text);
  const hasPasswordInput = /type\s*=\s*["']?password/i.test(text);

  // Strip HTML tags lightly before scanning visible lure text (still catches inline JS title/prompts)
  const scamLureKeywords = SCAM_LURE_TERMS.filter((term) => {
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`\\b${escaped}\\b`, "i").test(lower);
  });

  return {
    pageTitle,
    htmlSignals: {
      inspected: true,
      hasMetaRefresh,
      hasJsRedirect,
      hasObfuscation,
      hasPasswordInput,
      scamLureKeywords,
      malformedContentType,
      contentType: rawCt || null,
      ...hosting,
    },
  };
}

async function checkHttpWithSafeRedirects(startUrl: string): Promise<{
  finalUrl: string | null;
  reachable: boolean;
  httpStatus: number | null;
  pageTitle: string | null;
  usesHttps: boolean;
  redirectCount: number;
  redirectChain: string[];
  crossDomainRedirect: boolean;
  suspiciousRedirect: boolean;
  securityHeaders: TechnicalSnapshot["securityHeaders"];
  htmlSignals: TechnicalSnapshot["htmlSignals"];
  ssrfBlocked: boolean;
  ssrfReason: string | null;
}> {
  const startHost = extractRegistrableDomain(new URL(startUrl).hostname);
  let currentUrl = startUrl;
  const redirectChain: string[] = [startUrl];
  let crossDomainRedirect = false;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const ssrf = await assertSafeRemoteUrl(currentUrl);
    if (!ssrf.allowed) {
      return {
        finalUrl: currentUrl,
        reachable: false,
        httpStatus: null,
        pageTitle: null,
        usesHttps: currentUrl.startsWith("https://"),
        redirectCount: hop,
        redirectChain,
        crossDomainRedirect,
        suspiciousRedirect: false,
        securityHeaders: { hsts: false, csp: false, xFrameOptions: false, xContentTypeOptions: false },
        htmlSignals: EMPTY_HTML_SIGNALS,
        ssrfBlocked: true,
        ssrfReason: ssrf.reason ?? "Blocked by SSRF protection",
      };
    }

    let res: Response;
    try {
      res = await fetchWithTimeout(
        currentUrl,
        {
          method: "GET",
          redirect: "manual",
          headers: {
            "User-Agent": USER_AGENT,
            Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
          },
        },
        REQUEST_TIMEOUT_MS
      );
    } catch {
      return {
        finalUrl: currentUrl,
        reachable: false,
        httpStatus: null,
        pageTitle: null,
        usesHttps: currentUrl.startsWith("https://"),
        redirectCount: hop,
        redirectChain,
        crossDomainRedirect,
        suspiciousRedirect: hop >= 4,
        securityHeaders: { hsts: false, csp: false, xFrameOptions: false, xContentTypeOptions: false },
        htmlSignals: EMPTY_HTML_SIGNALS,
        ssrfBlocked: false,
        ssrfReason: null,
      };
    }

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      if (!location || hop === MAX_REDIRECTS) {
        return {
          finalUrl: currentUrl,
          reachable: false,
          httpStatus: res.status,
          pageTitle: null,
          usesHttps: currentUrl.startsWith("https://"),
          redirectCount: hop,
          redirectChain,
          crossDomainRedirect,
          suspiciousRedirect: hop >= MAX_REDIRECTS,
          securityHeaders: { hsts: false, csp: false, xFrameOptions: false, xContentTypeOptions: false },
          htmlSignals: EMPTY_HTML_SIGNALS,
          ssrfBlocked: false,
          ssrfReason: null,
        };
      }

      let nextUrl: string;
      try {
        nextUrl = new URL(location, currentUrl).toString();
      } catch {
        break;
      }

      const nextHost = extractRegistrableDomain(new URL(nextUrl).hostname);
      if (nextHost !== startHost) crossDomainRedirect = true;
      redirectChain.push(nextUrl);
      currentUrl = nextUrl;
      continue;
    }

    const { pageTitle, htmlSignals } = await inspectSmallHtml(res);
    const usesHttps = currentUrl.startsWith("https://");
    const suspiciousRedirect =
      (redirectChain.length - 1 >= 3 && crossDomainRedirect) ||
      (startUrl.startsWith("https://") && !usesHttps) ||
      htmlSignals.hasMetaRefresh;

    return {
      finalUrl: currentUrl,
      reachable: res.status < 500,
      httpStatus: res.status,
      pageTitle,
      usesHttps,
      redirectCount: Math.max(0, redirectChain.length - 1),
      redirectChain,
      crossDomainRedirect,
      suspiciousRedirect,
      securityHeaders: {
        hsts: Boolean(res.headers.get("strict-transport-security")),
        csp: Boolean(res.headers.get("content-security-policy")),
        xFrameOptions: Boolean(res.headers.get("x-frame-options")),
        xContentTypeOptions: Boolean(res.headers.get("x-content-type-options")),
      },
      htmlSignals,
      ssrfBlocked: false,
      ssrfReason: null,
    };
  }

  return {
    finalUrl: currentUrl,
    reachable: false,
    httpStatus: null,
    pageTitle: null,
    usesHttps: currentUrl.startsWith("https://"),
    redirectCount: redirectChain.length - 1,
    redirectChain,
    crossDomainRedirect,
    suspiciousRedirect: true,
    securityHeaders: { hsts: false, csp: false, xFrameOptions: false, xContentTypeOptions: false },
    htmlSignals: EMPTY_HTML_SIGNALS,
    ssrfBlocked: false,
    ssrfReason: null,
  };
}

export async function runTechnicalChecks(url: string): Promise<{
  snapshot: TechnicalSnapshot;
  sources: SourceCheckResult[];
}> {
  const checkedAt = new Date().toISOString();
  const hostname = new URL(url).hostname.toLowerCase();
  const initialSsrf = await assertSafeRemoteUrl(url);

  if (!initialSsrf.allowed) {
    const blockedIsPrivate = /private|localhost|metadata|reserved|protocol|credentials/i.test(
      initialSsrf.reason ?? ""
    );

    const [rdap, dnsRes] = blockedIsPrivate
      ? [
          {
            checked: false,
            registrationDate: null,
            expirationDate: null,
            lastChangedDate: null,
            domainAgeDays: null,
            registrar: null,
            nameservers: [],
            status: [],
            sourceUrl: null,
            error: "Skipped for blocked host",
          },
          {
            resolved: false,
            aRecords: [],
            aaaaRecords: [],
            mxRecords: [],
            nsRecords: [],
            hasSpf: false,
            hasDmarc: false,
            error: "Skipped for blocked host",
          },
        ]
      : await Promise.all([checkRdap(hostname), checkDnsRecords(hostname)]);

    const snapshot: TechnicalSnapshot = {
      finalUrl: null,
      reachable: false,
      httpStatus: null,
      pageTitle: null,
      usesHttps: url.startsWith("https://"),
      redirectCount: 0,
      redirectChain: [url],
      crossDomainRedirect: false,
      suspiciousRedirect: false,
      securityHeaders: { hsts: false, csp: false, xFrameOptions: false, xContentTypeOptions: false },
      ssl: {
        checked: false,
        valid: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        error: initialSsrf.reason ?? "Host unreachable or blocked",
      },
      rdap,
      dns: dnsRes,
      htmlSignals: EMPTY_HTML_SIGNALS,
      ssrfBlocked: blockedIsPrivate,
      ssrfReason: blockedIsPrivate ? initialSsrf.reason ?? "Blocked host" : null,
    };

    return {
      snapshot,
      sources: buildTechnicalSources(url, hostname, snapshot, checkedAt),
    };
  }

  const firstIp = initialSsrf.resolvedIps[0];
  const [ssl, dnsRes, rdap, httpRes] = await Promise.all([
    checkTlsCertificate(hostname, firstIp),
    checkDnsRecords(hostname),
    checkRdap(hostname),
    checkHttpWithSafeRedirects(url),
  ]);

  const snapshot: TechnicalSnapshot = {
    finalUrl: httpRes.finalUrl,
    reachable: httpRes.reachable,
    httpStatus: httpRes.httpStatus,
    pageTitle: httpRes.pageTitle,
    usesHttps: httpRes.usesHttps,
    redirectCount: httpRes.redirectCount,
    redirectChain: httpRes.redirectChain,
    crossDomainRedirect: httpRes.crossDomainRedirect,
    suspiciousRedirect: httpRes.suspiciousRedirect,
    securityHeaders: httpRes.securityHeaders,
    ssl,
    rdap,
    dns: dnsRes,
    htmlSignals: httpRes.htmlSignals,
    ssrfBlocked: httpRes.ssrfBlocked,
    ssrfReason: httpRes.ssrfReason,
  };

  return {
    snapshot,
    sources: buildTechnicalSources(url, hostname, snapshot, checkedAt),
  };
}

function buildTechnicalSources(
  url: string,
  hostname: string,
  s: TechnicalSnapshot,
  checkedAt: string
): SourceCheckResult[] {
  const sources: SourceCheckResult[] = [];

  // 1. WHOIS / RDAP
  if (s.rdap.checked && s.rdap.domainAgeDays !== null) {
    const years = (s.rdap.domainAgeDays / 365.25).toFixed(1);
    const status =
      s.rdap.domainAgeDays >= 365
        ? "Safe"
        : s.rdap.domainAgeDays >= 90
        ? "No Threat Found"
        : "Suspicious";
    sources.push({
      sourceName: "WHOIS / RDAP",
      sourceCategory: "technical",
      sourceStatus: status,
      sourceResult: `Registered ${s.rdap.registrationDate?.slice(0, 10)} (${s.rdap.domainAgeDays} days / ~${years} yrs old)${s.rdap.registrar ? ` · Registrar: ${s.rdap.registrar}` : ""}`,
      sourceUrl: s.rdap.sourceUrl,
      details: {
        registrationDate: s.rdap.registrationDate,
        expirationDate: s.rdap.expirationDate,
        domainAgeDays: s.rdap.domainAgeDays,
        registrar: s.rdap.registrar,
        nameservers: s.rdap.nameservers,
      },
      checkedAt,
    });
  } else {
    sources.push({
      sourceName: "WHOIS / RDAP",
      sourceCategory: "technical",
      sourceStatus: "Data Unavailable",
      sourceResult: s.rdap.error ?? "RDAP registration record unavailable for this TLD.",
      sourceUrl: s.rdap.sourceUrl,
      details: {},
      checkedAt,
    });
  }

  // 2. SSL / TLS Certificate
  if (s.ssl.checked) {
    const headerCount = Object.values(s.securityHeaders).filter(Boolean).length;
    sources.push({
      sourceName: "SSL/TLS Certificate",
      sourceCategory: "technical",
      sourceStatus: s.ssl.valid ? (headerCount >= 1 ? "Safe" : "No Threat Found") : "Suspicious",
      sourceResult: s.ssl.valid
        ? `Valid ${s.ssl.protocol ?? "TLS"} cert (${s.ssl.issuer}, ${s.ssl.daysRemaining}d left) · Security headers: ${headerCount}/4`
        : `Certificate issue: ${s.ssl.error ?? "Invalid or expired"}`,
      sourceUrl: `https://crt.sh/?q=${encodeURIComponent(extractRegistrableDomain(hostname))}`,
      details: { ...s.ssl, securityHeadersCount: headerCount },
      checkedAt,
    });
  } else {
    sources.push({
      sourceName: "SSL/TLS Certificate",
      sourceCategory: "technical",
      sourceStatus: s.ssrfBlocked ? "Data Unavailable" : "Suspicious",
      sourceResult: s.ssl.error ?? "No valid TLS handshake on port 443.",
      sourceUrl: `https://crt.sh/?q=${encodeURIComponent(extractRegistrableDomain(hostname))}`,
      details: { ...s.ssl },
      checkedAt,
    });
  }

  // 3. DNS Infrastructure
  sources.push({
    sourceName: "DNS Inspection",
    sourceCategory: "technical",
    sourceStatus: s.dns.resolved ? "No Threat Found" : "Data Unavailable",
    sourceResult: s.dns.resolved
      ? `Resolved ${s.dns.aRecords.length + s.dns.aaaaRecords.length} IP(s) · MX: ${s.dns.mxRecords.length ? "Yes" : "No"} · SPF: ${s.dns.hasSpf ? "Yes" : "No"} · DMARC: ${s.dns.hasDmarc ? "Yes" : "No"}`
      : s.dns.error ?? "DNS records could not be resolved.",
    sourceUrl: `https://dns.google/resolve?name=${encodeURIComponent(hostname)}`,
    details: { ...s.dns },
    checkedAt,
  });

  // 4. HTTP Availability & Redirects
  if (s.ssrfBlocked) {
    sources.push({
      sourceName: "HTTP & Redirect Check",
      sourceCategory: "technical",
      sourceStatus: "Data Unavailable",
      sourceResult: `Blocked by SSRF protection: ${s.ssrfReason}`,
      sourceUrl: null,
      details: { ssrfBlocked: true },
      checkedAt,
    });
  } else if (s.httpStatus !== null) {
    const headerCount = Object.values(s.securityHeaders).filter(Boolean).length;
    const status =
      s.suspiciousRedirect || !s.usesHttps || s.htmlSignals.malformedContentType
        ? "Suspicious"
        : headerCount >= 1
        ? "Safe"
        : "No Threat Found";
    sources.push({
      sourceName: "HTTP & Redirect Check",
      sourceCategory: "technical",
      sourceStatus: status,
      sourceResult: `HTTP ${s.httpStatus} · HTTPS: ${s.usesHttps ? "Yes" : "No"} · Redirects: ${s.redirectCount}${s.crossDomainRedirect ? " (cross-domain)" : ""} · Headers: ${headerCount}/4${s.htmlSignals.malformedContentType ? ` · Malformed MIME: "${s.htmlSignals.contentType}"` : ""}${s.htmlSignals.hostingHint ? ` · ${s.htmlSignals.hostingHint}` : ""}`,
      sourceUrl: s.finalUrl ?? url,
      details: {
        httpStatus: s.httpStatus,
        usesHttps: s.usesHttps,
        redirectCount: s.redirectCount,
        redirectChain: s.redirectChain,
        securityHeaders: s.securityHeaders,
        pageTitle: s.pageTitle,
        contentType: s.htmlSignals.contentType,
        hostingHint: s.htmlSignals.hostingHint,
      },
      checkedAt,
    });
  } else {
    sources.push({
      sourceName: "HTTP & Redirect Check",
      sourceCategory: "technical",
      sourceStatus: "Data Unavailable",
      sourceResult: "Website did not respond to HTTP request within timeout.",
      sourceUrl: url,
      details: {},
      checkedAt,
    });
  }

  // 5. Passive HTML & Content Signals (no JS executed)
  if (s.htmlSignals.inspected) {
    const notes: string[] = [];
    let suspicious = false;
    if (s.htmlSignals.scamLureKeywords.length >= 2) {
      notes.push(`Promotional/scam lure terms detected: ${s.htmlSignals.scamLureKeywords.slice(0, 6).join(", ")}`);
      suspicious = true;
    }
    if (s.htmlSignals.hasObfuscation) {
      notes.push("Obfuscated JavaScript pattern detected");
      suspicious = true;
    }
    if (s.htmlSignals.hasMetaRefresh) {
      notes.push("HTML meta-refresh redirect detected");
      suspicious = true;
    }
    if (s.htmlSignals.hasJsRedirect) {
      notes.push("Client-side JavaScript redirect pattern detected");
      suspicious = true;
    }
    if (s.htmlSignals.malformedContentType) {
      notes.push(`Non-standard content-type header ("${s.htmlSignals.contentType}")`);
      suspicious = true;
    }

    sources.push({
      sourceName: "HTML Content Signals",
      sourceCategory: "heuristics",
      sourceStatus: suspicious ? "Suspicious" : "No Threat Found",
      sourceResult: suspicious
        ? notes.join(" · ")
        : "Passive HTML inspection found no obfuscated scripts, meta-refresh redirects, or lure keyword clusters.",
      sourceUrl: s.finalUrl ?? url,
      details: { ...s.htmlSignals, automatedHeuristic: true },
      checkedAt,
    });
  }

  return sources;
}
