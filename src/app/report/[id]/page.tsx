"use client";

import { Suspense, useEffect, useState } from "react";
import { useParams, useSearchParams } from "next/navigation";
import Link from "next/link";
import { Loader2, ShieldAlert } from "lucide-react";
import { ReportView } from "@/components/report-view";
import { WebsiteAnalysisReport } from "@/lib/scanners/types";
import { findLocalWebsiteReport } from "@/lib/local-history";
import { Button } from "@/components/ui/button";

function ReportContent() {
  const params = useParams<{ id: string }>();
  const searchParams = useSearchParams();
  const id = decodeURIComponent(params.id ?? "");
  const queryScanRef = searchParams.get("scan");

  const [loading, setLoading] = useState(true);
  const [report, setReport] = useState<WebsiteAnalysisReport | null>(null);
  const [scanReference, setScanReference] = useState<string | null>(queryScanRef);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      try {
        const res = await fetch(`/api/websites/${encodeURIComponent(id)}`);
        if (res.ok) {
          const data = await res.json();
          if (active && data.report) {
            setReport(data.report);
            setScanReference(data.scanReference ?? queryScanRef);
            setLoading(false);
            return;
          }
        }
      } catch {
        // Fallback to localStorage
      }

      const local = findLocalWebsiteReport(id);
      if (active) {
        if (local) {
          setReport(local.report);
          setScanReference(local.scanReference ?? queryScanRef);
        } else {
          setError("Website report not found.");
        }
        setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, [id, queryScanRef]);

  return loading ? (
    <div className="surface-card flex flex-col items-center justify-center rounded-2xl py-24 text-slate-400">
      <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
      <p className="mt-3 text-sm">Loading detailed security report…</p>
    </div>
  ) : error || !report ? (
    <div className="surface-card flex flex-col items-center justify-center rounded-2xl px-6 py-20 text-center">
      <ShieldAlert className="h-10 w-10 text-amber-400" />
      <h1 className="mt-4 text-xl font-semibold text-white">
        {error ?? "Report unavailable"}
      </h1>
      <Button asChild className="mt-6">
        <Link href="/#scanner">Scan a Website</Link>
      </Button>
    </div>
  ) : (
    <ReportView report={report} scanReference={scanReference} />
  );
}

export default function WebsiteReportPage() {
  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:px-8">
      <Suspense
        fallback={
          <div className="surface-card flex flex-col items-center justify-center rounded-2xl py-24 text-slate-400">
            <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
            <p className="mt-3 text-sm">Loading report…</p>
          </div>
        }
      >
        <ReportContent />
      </Suspense>
    </div>
  );
}
