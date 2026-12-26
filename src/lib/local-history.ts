import { WebsiteAnalysisReport } from "./scanners/types";

export interface LocalScanRecord {
  scanReference: string;
  totalUrls: number;
  completedUrls: number;
  scanStatus: string;
  sampleUrls: string[];
  persistedToDb: boolean;
  createdAt: string;
  reports?: WebsiteAnalysisReport[];
}

const HISTORY_KEY = "trustscan_scan_history_v1";
const REPORT_CACHE_PREFIX = "trustscan_scan_data_v1_";
const MAX_LOCAL_HISTORY = 25;

export function getLocalScanHistory(): LocalScanRecord[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveLocalScanRecord(record: LocalScanRecord): void {
  if (typeof window === "undefined") return;
  try {
    const existing = getLocalScanHistory().filter(
      (item) => item.scanReference !== record.scanReference
    );
    const { reports, ...summaryOnly } = record;
    const updated = [summaryOnly, ...existing].slice(0, MAX_LOCAL_HISTORY);
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));

    if (reports && reports.length > 0) {
      saveLocalScanReports(record.scanReference, { ...record, reports });
    }
  } catch {
    // Storage quota exceeded — fail gracefully
  }
}

export function saveLocalScanReports(scanReference: string, data: LocalScanRecord): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(
      `${REPORT_CACHE_PREFIX}${scanReference}`,
      JSON.stringify(data)
    );
  } catch {
    // Ignore storage quota errors
  }
}

export function getLocalScanReports(scanReference: string): LocalScanRecord | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(`${REPORT_CACHE_PREFIX}${scanReference}`);
    if (!raw) return null;
    return JSON.parse(raw) as LocalScanRecord;
  } catch {
    return null;
  }
}

export function findLocalWebsiteReport(websiteId: string): {
  scanReference: string;
  report: WebsiteAnalysisReport;
} | null {
  if (typeof window === "undefined") return null;
  try {
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (!key || !key.startsWith(REPORT_CACHE_PREFIX)) continue;
      const raw = window.localStorage.getItem(key);
      if (!raw) continue;
      const record = JSON.parse(raw) as LocalScanRecord;
      const found = record.reports?.find((r) => r.id === websiteId);
      if (found) {
        return { scanReference: record.scanReference, report: found };
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function removeLocalScanRecord(scanReference: string): void {
  if (typeof window === "undefined") return;
  try {
    const next = getLocalScanHistory().filter((r) => r.scanReference !== scanReference);
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    window.localStorage.removeItem(`${REPORT_CACHE_PREFIX}${scanReference}`);
  } catch {
    // ignore
  }
}

export function clearAllLocalScanHistory(): void {
  if (typeof window === "undefined") return;
  try {
    const keysToRemove: string[] = [HISTORY_KEY];
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key && key.startsWith(REPORT_CACHE_PREFIX)) {
        keysToRemove.push(key);
      }
    }
    for (const key of keysToRemove) {
      window.localStorage.removeItem(key);
    }
  } catch {
    // ignore
  }
}
