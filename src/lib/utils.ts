import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import crypto from "crypto";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function generateReference(prefix: string): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(8);
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 8; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  let code = "";
  for (let i = 0; i < 8; i++) {
    code += chars[bytes[i] % chars.length];
  }
  return `${prefix}-${code.slice(0, 4)}-${code.slice(4, 8)}`;
}

export function formatDateTime(iso: string | Date): string {
  const d = typeof iso === "string" ? new Date(iso) : iso;
  if (Number.isNaN(d.getTime())) return "Unknown";
  return d.toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDomainName(domain: string): string {
  const clean = domain.replace(/^www\./i, "").split(".")[0] || domain;
  return clean
    .replace(/[-_]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function getRiskMeta(score: number): {
  level: "HIGH TRUST" | "MODERATE TRUST" | "CAUTION" | "HIGH RISK" | "VERY HIGH RISK";
  color: string;
  bgClass: string;
  textClass: string;
  borderClass: string;
  barClass: string;
} {
  if (score >= 80) {
    return {
      level: "HIGH TRUST",
      color: "#10B981",
      bgClass: "bg-emerald-500/12",
      textClass: "text-emerald-400",
      borderClass: "border-emerald-500/30",
      barClass: "bg-emerald-500",
    };
  }
  if (score >= 60) {
    return {
      level: "MODERATE TRUST",
      color: "#3B82F6",
      bgClass: "bg-blue-500/12",
      textClass: "text-blue-400",
      borderClass: "border-blue-500/30",
      barClass: "bg-blue-500",
    };
  }
  if (score >= 40) {
    return {
      level: "CAUTION",
      color: "#F59E0B",
      bgClass: "bg-amber-500/12",
      textClass: "text-amber-400",
      borderClass: "border-amber-500/30",
      barClass: "bg-amber-500",
    };
  }
  if (score >= 20) {
    return {
      level: "HIGH RISK",
      color: "#F97316",
      bgClass: "bg-orange-500/12",
      textClass: "text-orange-400",
      borderClass: "border-orange-500/30",
      barClass: "bg-orange-500",
    };
  }
  return {
    level: "VERY HIGH RISK",
    color: "#EF4444",
    bgClass: "bg-red-500/12",
    textClass: "text-red-400",
    borderClass: "border-red-500/30",
    barClass: "bg-red-500",
  };
}

export function getStatusBadgeClasses(status: string): string {
  switch (status) {
    case "Safe":
      return "bg-emerald-500/12 text-emerald-400 border-emerald-500/25";
    case "No Threat Found":
      return "bg-blue-500/12 text-blue-400 border-blue-500/25";
    case "Suspicious":
      return "bg-amber-500/12 text-amber-400 border-amber-500/25";
    case "Malicious":
      return "bg-red-500/12 text-red-400 border-red-500/25";
    default:
      return "bg-slate-500/12 text-slate-400 border-slate-500/25";
  }
}

export function sha256(input: string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function csvEscape(value: string | number | null | undefined): string {
  const str = String(value ?? "");
  // Prevent CSV formula injection
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}
