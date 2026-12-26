"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  Clock,
  FileDown,
  History,
  Info,
  Shield,
  Trash2,
} from "lucide-react";
import {
  clearAllLocalScanHistory,
  getLocalScanHistory,
  getLocalScanReports,
  LocalScanRecord,
  removeLocalScanRecord,
} from "@/lib/local-history";
import { exportBulkPdf } from "@/lib/export";
import { formatDateTime } from "@/lib/utils";
import { Button } from "@/components/ui/button";

export default function HistoryPage() {
  const [records, setRecords] = useState<LocalScanRecord[]>([]);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    const local = getLocalScanHistory();
    setRecords(local);
    setLoaded(true);

    // Refresh metadata from Neon DB for any persisted scan references
    if (local.length > 0) {
      const refs = local.map((r) => r.scanReference).join(",");
      fetch(`/api/scans?refs=${encodeURIComponent(refs)}`)
        .then((r) => r.json())
        .then((data) => {
          if (Array.isArray(data.scans) && data.scans.length > 0) {
            const byRef = new Map<string, { scanStatus: string; completedUrls: number; totalUrls: number }>();
            for (const s of data.scans) {
              byRef.set(s.scanReference, s);
            }
            setRecords((prev) =>
              prev.map((item) => {
                const dbRow = byRef.get(item.scanReference);
                if (!dbRow) return item;
                return {
                  ...item,
                  scanStatus: dbRow.scanStatus,
                  completedUrls: dbRow.completedUrls,
                  totalUrls: dbRow.totalUrls,
                  persistedToDb: true,
                };
              })
            );
          }
        })
        .catch(() => {});
    }
  }, []);

  async function handleDelete(ref: string) {
    removeLocalScanRecord(ref);
    setRecords((prev) => prev.filter((r) => r.scanReference !== ref));
    try {
      await fetch(`/api/scans/${encodeURIComponent(ref)}`, { method: "DELETE" });
    } catch {
      // Ignore network error; local entry already removed
    }
  }

  function handleClearAll() {
    clearAllLocalScanHistory();
    setRecords([]);
  }

  async function handleDownloadPdf(ref: string) {
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(ref)}`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.reports) && data.reports.length > 0) {
          exportBulkPdf(ref, data.reports);
          return;
        }
      }
    } catch {
      // fallback below
    }
    const local = getLocalScanReports(ref);
    if (local?.reports && local.reports.length > 0) {
      exportBulkPdf(ref, local.reports);
    }
  }

  return (
    <div className="mx-auto max-w-5xl px-4 py-12 sm:px-6 lg:px-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-blue-400">
            <History className="h-4 w-4" />
            No Account Required
          </div>
          <h1 className="mt-2 text-3xl font-bold tracking-tight text-white">
            Your Scan History
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            View, download, or delete your previous bulk website scans.
          </p>
        </div>

        {records.length > 0 && (
          <Button variant="outline" size="sm" onClick={handleClearAll} className="text-red-300 border-red-500/30 hover:bg-red-500/10">
            <Trash2 className="h-3.5 w-3.5" />
            Clear All History
          </Button>
        )}
      </div>

      <div className="mt-6 flex items-start gap-2.5 rounded-xl border border-blue-500/20 bg-blue-500/8 p-4 text-xs text-blue-200 leading-relaxed">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" />
        <p>
          Scan history references are remembered in this browser&apos;s local storage so you never
          need an account. Local scan history does not automatically transfer between different
          browsers, incognito sessions, or devices.
        </p>
      </div>

      <div className="mt-8">
        {!loaded ? null : records.length === 0 ? (
          <div className="surface-card flex flex-col items-center justify-center rounded-2xl px-6 py-20 text-center">
            <Shield className="h-10 w-10 text-slate-600" />
            <h2 className="mt-4 text-lg font-semibold text-white">No Scans Yet</h2>
            <p className="mt-1.5 max-w-sm text-sm text-slate-400">
              Run your first bulk URL scan to see previous reports, dates, and downloads here.
            </p>
            <Button asChild className="mt-6">
              <Link href="/#scanner">
                Start Scanning
                <ArrowRight className="h-4 w-4" />
              </Link>
            </Button>
          </div>
        ) : (
          <div className="space-y-4">
            {records.map((rec) => (
              <div
                key={rec.scanReference}
                className="surface-card-interactive flex flex-col gap-4 rounded-2xl p-5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-sm font-bold text-white">
                      {rec.scanReference}
                    </span>
                    <span className="rounded-full border border-emerald-500/25 bg-emerald-500/12 px-2 py-0.5 text-[11px] font-medium text-emerald-300 capitalize">
                      {rec.scanStatus}
                    </span>
                    <span className="text-xs text-slate-400 font-mono">
                      {rec.completedUrls}/{rec.totalUrls} URLs
                    </span>
                    {!rec.persistedToDb && (
                      <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[10px] text-slate-300">
                        Browser Cache
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 flex items-center gap-1.5 text-xs text-slate-400">
                    <Clock className="h-3.5 w-3.5" />
                    {formatDateTime(rec.createdAt)}
                  </div>
                  {rec.sampleUrls?.length > 0 && (
                    <p className="mt-2 truncate font-mono text-xs text-slate-500">
                      {rec.sampleUrls.join("  ·  ")}
                      {rec.totalUrls > rec.sampleUrls.length ? "  …" : ""}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Button asChild size="sm">
                    <Link href={`/scan/${encodeURIComponent(rec.scanReference)}`}>
                      Open Report
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Link>
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => handleDownloadPdf(rec.scanReference)}
                  >
                    <FileDown className="h-3.5 w-3.5" />
                    PDF
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    onClick={() => handleDelete(rec.scanReference)}
                    aria-label={`Delete scan ${rec.scanReference}`}
                    className="text-slate-400 hover:text-red-400"
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
