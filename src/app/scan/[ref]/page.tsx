"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { ArrowLeft, Loader2, ShieldAlert } from "lucide-react";
import { ResultsTable } from "@/components/results-table";
import { WebsiteAnalysisReport } from "@/lib/scanners/types";
import { getLocalScanReports } from "@/lib/local-history";
import { formatDateTime } from "@/lib/utils";
import { Button } from "@/components/ui/button";

export default function ScanResultsPage() {
  const params = useParams<{ ref: string }>();
  const scanReference = decodeURIComponent(params.ref ?? "");

  const [loading, setLoading] = useState(true);
  const [reports, setReports] = useState<WebsiteAnalysisReport[]>([]);
  const [persistedToDb, setPersistedToDb] = useState(true);
  const [createdAt, setCreatedAt] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "instant" });
    let active = true;

    async function load() {
      setLoading(true);
      setError(null);

      // Prefer local cache first if this scan ran without DB persistence
      const local = getLocalScanReports(scanReference);
      if (local && local.persistedToDb === false && local.reports && local.reports.length > 0) {
        if (active) {
          setReports(local.reports);
          setPersistedToDb(false);
          setCreatedAt(local.createdAt);
          setLoading(false);
        }
        return;
      }

      try {
        const res = await fetch(`/api/scans/${encodeURIComponent(scanReference)}`);
        if (res.ok) {
          const data = await res.json();
          if (active) {
            setReports(data.reports ?? []);
            setPersistedToDb(true);
            setCreatedAt(data.scan?.createdAt ?? null);
            setLoading(false);
          }
          return;
        }
      } catch {
        // Fallback to localStorage below
      }

      if (active) {
        if (local?.reports && local.reports.length > 0) {
          setReports(local.reports);
          setPersistedToDb(false);
          setCreatedAt(local.createdAt);
        } else {
          setError("Scan record not found in database or browser history.");
        }
        setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
    };
  }, [scanReference]);

  return (
    <div className="mx-auto max-w-7xl px-4 pb-16 pt-12 sm:px-6 lg:px-8">
      <div className="mb-8 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <Link
            href="/#scanner"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Scanner
          </Link>
          <h1 className="mt-2 text-3xl font-bold tracking-tight text-white">
            Bulk Scan Results
          </h1>
          <p className="mt-1 font-mono text-xs text-slate-400">
            Scan Reference: <span className="text-blue-300">{scanReference}</span>
            {createdAt && <> · {formatDateTime(createdAt)}</>}
          </p>
        </div>
      </div>

      {loading ? (
        <div className="surface-card flex flex-col items-center justify-center rounded-2xl py-24 text-slate-400">
          <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
          <p className="mt-3 text-sm">Loading verified scan results…</p>
        </div>
      ) : error ? (
        <div className="surface-card flex flex-col items-center justify-center rounded-2xl px-6 py-20 text-center">
          <ShieldAlert className="h-10 w-10 text-amber-400" />
          <h2 className="mt-4 text-lg font-semibold text-white">{error}</h2>
          <p className="mt-2 max-w-md text-sm text-slate-400">
            If you scanned in another browser or before the database was configured, history will
            only appear on the device where the scan ran.
          </p>
          <Button asChild className="mt-6">
            <Link href="/#scanner">Start a New Scan</Link>
          </Button>
        </div>
      ) : (
        <ResultsTable
          scanReference={scanReference}
          reports={reports}
          persistedToDb={persistedToDb}
        />
      )}
    </div>
  );
}
