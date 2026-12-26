import dns from "dns/promises";
import net from "net";
import { isBlockedHostname, isPrivateOrReservedIp } from "./ssrf-pure";

export { isBlockedHostname, isPrivateOrReservedIp };

export interface SsrfCheckResult {
  allowed: boolean;
  reason?: string;
  resolvedIps: string[];
}

export async function assertSafeRemoteUrl(rawUrl: string): Promise<SsrfCheckResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: "Invalid URL format", resolvedIps: [] };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Disallowed protocol: ${parsed.protocol}`,
      resolvedIps: [],
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      reason: "Embedded URL credentials are not allowed",
      resolvedIps: [],
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isBlockedHostname(hostname)) {
    return {
      allowed: false,
      reason: "Blocked host (localhost, private network, or cloud metadata endpoint)",
      resolvedIps: [],
    };
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return {
        allowed: false,
        reason: "Blocked private or reserved IP address",
        resolvedIps: [],
      };
    }
    return { allowed: true, resolvedIps: [hostname] };
  }

  try {
    const records = await Promise.race([
      dns.lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("DNS lookup timeout")), 4000)
      ),
    ]);

    if (!records.length) {
      return { allowed: false, reason: "Hostname did not resolve to any IP", resolvedIps: [] };
    }

    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        return {
          allowed: false,
          reason: `Resolved to blocked private/reserved IP (${ip})`,
          resolvedIps: ips,
        };
      }
    }

    return { allowed: true, resolvedIps: ips };
  } catch {
    return {
      allowed: false,
      reason: "DNS resolution failed or timed out",
      resolvedIps: [],
    };
  }
}
