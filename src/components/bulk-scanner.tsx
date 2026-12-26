"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Papa from "papaparse";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileText,
  Loader2,
  Shield,
  Sparkles,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { Button } from "./ui/button";
import { MAX_URLS_PER_SCAN, parseBulkUrls } from "@/lib/url-validator";
import { saveLocalScanRecord, saveLocalScanReports } from "@/lib/local-history";
import { WebsiteAnalysisReport } from "@/lib/scanners/types";
import { getRiskMeta } from "@/lib/utils";

const SAMPLE_URLS = [
  "https://github.com",
  "https://stripe.com",
  "https://www.wikipedia.org",
  "https://paypal-security-verify.xyz",
];

interface ScanProgress {
  scanReference: string;
  total: number;
  completed: number;
  failed: number;
  statusText: string;
  persistedToDb: boolean;
  liveReports: WebsiteAnalysisReport[];
}

export function BulkScanner() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [inputText, setInputText] = useState("");
  const [urls, setUrls] = useState<string[]>([]);
  const [duplicatesCount, setDuplicatesCount] = useState(0);
  const [invalidEntries, setInvalidEntries] = useState<Array<{ raw: string; reason: string }>>([]);
  const [exceededCount, setExceededCount] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);

  function addRawText(raw: string, clearTextarea = true) {
    setErrorMsg(null);
    const parsed = parseBulkUrls(raw, urls);
    if (parsed.validUrls.length > 0) {
      setUrls((prev) => [...prev, ...parsed.validUrls]);
    }
    setDuplicatesCount((c) => c + parsed.duplicates.length);
    setInvalidEntries((prev) => [...parsed.invalid, ...prev].slice(0, 20));
    setExceededCount((c) => c + parsed.exceededLimit);
    if (clearTextarea) setInputText("");
  }

  function handleFileUpload(file: File | undefined) {
    if (!file) return;
    setErrorMsg(null);
    if (file.size > 2 * 1024 * 1024) {
      setErrorMsg("File must be smaller than 2 MB.");
      return;
    }

    const name = file.name.toLowerCase();
    if (!name.endsWith(".txt") && !name.endsWith(".csv")) {
      setErrorMsg("Please upload a .TXT or .CSV file.");
      return;
    }

    if (name.endsWith(".csv")) {
      Papa.parse<string[]>(file, {
        complete: (res) => {
          const cells: string[] = [];
          for (const row of res.data) {
            if (Array.isArray(row)) {
              for (const cell of row) {
                if (typeof cell === "string" && cell.trim()) {
                  cells.push(cell.trim());
                }
              }
            }
          }
          addRawText(cells.join("\n"), false);
        },
        error: () => {
          setErrorMsg("Could not parse CSV file.");
        },
      });
    } else {
      const reader = new FileReader();
      reader.onload = () => {
        const text = typeof reader.result === "string" ? reader.result : "";
        addRawText(text, false);
      };
      reader.onerror = () => setErrorMsg("Could not read TXT file.");
      reader.readAsText(file);
    }
  }

  function removeUrl(target: string) {
    setUrls((prev) => prev.filter((u) => u !== target));
  }

  function clearAll() {
    setUrls([]);
    setInputText("");
    setDuplicatesCount(0);
    setInvalidEntries([]);
    setExceededCount(0);
    setErrorMsg(null);
  }

  function loadSamples() {
    setDuplicatesCount(0);
    setInvalidEntries([]);
    setExceededCount(0);
    setErrorMsg(null);
    setUrls(SAMPLE_URLS);
  }

  async function handleStartScan() {
    setErrorMsg(null);

    // Automatically parse anything left in the textarea before starting
    let submission = [...urls];
    if (inputText.trim()) {
      const parsed = parseBulkUrls(inputText, submission);
      submission = [...submission, ...parsed.validUrls];
      setUrls(submission);
      setDuplicatesCount((c) => c + parsed.duplicates.length);
      setInvalidEntries((prev) => [...parsed.invalid, ...prev].slice(0, 20));
      setExceededCount((c) => c + parsed.exceededLimit);
      setInputText("");
    }

    if (submission.length === 0) {
      setErrorMsg("Enter or upload at least 1 valid website URL to scan.");
      return;
    }

    if (submission.length > MAX_URLS_PER_SCAN) {
      setErrorMsg(`Maximum ${MAX_URLS_PER_SCAN} URLs allowed per scan.`);
      return;
    }

    setScanning(true);
    try {
      const createRes = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls: submission }),
      });

      const createText = await createRes.text();
      let createData: Record<string, unknown> = {};
      try {
        createData = createText ? JSON.parse(createText) : {};
      } catch {
        createData = { error: createText.slice(0, 180) || `Server error (HTTP ${createRes.status})` };
      }
      if (!createRes.ok) {
        setErrorMsg(String(createData.error ?? `Could not start scan (HTTP ${createRes.status}).`));
        setScanning(false);
        return;
      }

      const scanReference = String(createData.scanReference ?? "");
      const persistedToDb = Boolean(createData.persistedToDb);
      const validUrls = Array.isArray(createData.validUrls)
        ? (createData.validUrls as string[])
        : submission;
      const total = validUrls.length;
      const createdAt =
        typeof createData.createdAt === "string"
          ? createData.createdAt
          : new Date().toISOString();

      let collectedReports: WebsiteAnalysisReport[] = [];
      let completed = 0;
      let failed = 0;

      setProgress({
        scanReference,
        total,
        completed: 0,
        failed: 0,
        statusText: persistedToDb
          ? "Scan queued in Neon PostgreSQL. Starting multi-source checks…"
          : "Starting live multi-source checks (browser-cached mode)…",
        persistedToDb,
        liveReports: [],
      });

      saveLocalScanRecord({
        scanReference,
        totalUrls: total,
        completedUrls: 0,
        scanStatus: "processing",
        sampleUrls: validUrls.slice(0, 3),
        persistedToDb,
        createdAt,
      });

      if (persistedToDb) {
        let remaining = total;
        while (remaining > 0) {
          setProgress((prev) =>
            prev
              ? {
                  ...prev,
                  statusText: `Analyzing batch (${completed + 1}–${Math.min(total, completed + 4)} of ${total})…`,
                }
              : null
          );

          const procRes = await fetch(`/api/scans/${encodeURIComponent(scanReference)}/process`, {
            method: "POST",
          });
          if (!procRes.ok) {
            throw new Error("Batch processing interrupted. Please check scan results.");
          }
          const procData = await procRes.json();
          const batchReports: WebsiteAnalysisReport[] = procData.processedReports ?? [];
          collectedReports = [...collectedReports, ...batchReports];
          completed = procData.completedUrls ?? completed + batchReports.length;
          remaining = procData.remainingUrls ?? Math.max(0, total - completed);
          failed = procData.failedCount ?? failed;

          setProgress({
            scanReference,
            total,
            completed,
            failed,
            statusText:
              remaining === 0
                ? "Analysis complete! Preparing report…"
                : `Checked ${completed} of ${total} websites…`,
            persistedToDb: true,
            liveReports: collectedReports,
          });
        }
      } else {
        // Chunked stateless live scan with real-time browser caching
        const chunkSize = 4;
        for (let i = 0; i < validUrls.length; i += chunkSize) {
          const chunk = validUrls.slice(i, i + chunkSize);
          setProgress((prev) =>
            prev
              ? {
                  ...prev,
                  statusText: `Checking ${chunk.map((u) => new URL(u).hostname).join(", ")}…`,
                }
              : null
          );

          const res = await fetch("/api/analyze-batch", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ urls: chunk }),
          });
          const batchText = await res.text();
          let data: Record<string, unknown> = {};
          try {
            data = batchText ? JSON.parse(batchText) : {};
          } catch {
            data = { error: batchText.slice(0, 180) || `HTTP ${res.status}` };
          }
          if (!res.ok) {
            throw new Error(String(data.error ?? "Analysis batch failed"));
          }

          const batchReports = (Array.isArray(data.reports) ? data.reports : []) as WebsiteAnalysisReport[];
          const batchFailed = (Array.isArray(data.failed) ? data.failed : []) as Array<{ url: string; error: string }>;
          collectedReports = [...collectedReports, ...batchReports];
          completed += chunk.length;
          failed += batchFailed.length;

          saveLocalScanReports(scanReference, {
            scanReference,
            totalUrls: total,
            completedUrls: completed,
            scanStatus: completed >= total ? "completed" : "processing",
            sampleUrls: validUrls.slice(0, 3),
            persistedToDb: false,
            createdAt,
            reports: collectedReports,
          });

          setProgress({
            scanReference,
            total,
            completed,
            failed,
            statusText:
              completed >= total
                ? "Analysis complete! Opening results…"
                : `Checked ${completed} of ${total} websites…`,
            persistedToDb: false,
            liveReports: collectedReports,
          });
        }
      }

      saveLocalScanRecord({
        scanReference,
        totalUrls: total,
        completedUrls: completed,
        scanStatus: "completed",
        sampleUrls: validUrls.slice(0, 3),
        persistedToDb,
        createdAt,
        reports: persistedToDb ? undefined : collectedReports,
      });

      router.push(`/scan/${encodeURIComponent(scanReference)}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Scan failed. Please try again.");
      setScanning(false);
    }
  }

  const liveInputPreviewCount = inputText.trim()
    ? parseBulkUrls(inputText, urls).validUrls.length
    : 0;
  const totalReady = Math.min(MAX_URLS_PER_SCAN, urls.length + liveInputPreviewCount);
  const progressPct = progress ? Math.round((progress.completed / Math.max(1, progress.total)) * 100) : 0;

  return (
    <div
      id="scanner"
      className="surface-card relative mx-auto w-full max-w-4xl overflow-hidden rounded-3xl p-5 sm:p-8"
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const file = e.dataTransfer.files?.[0];
        handleFileUpload(file);
      }}
    >
      {dragging && (
        <div className="pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center rounded-3xl border-2 border-dashed border-blue-400 bg-blue-950/80 backdrop-blur-sm">
          <Upload className="h-10 w-10 text-blue-300" />
          <p className="mt-2 text-sm font-semibold text-white">Drop TXT or CSV file to import URLs</p>
        </div>
      )}

      {!progress ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-800/80">
            <div>
              <h2 className="text-lg font-semibold text-white flex items-center gap-2">
                <Shield className="h-5 w-5 text-blue-400" />
                Bulk Website Scam Scanner
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Paste URLs (one per line or comma-separated), or upload a TXT/CSV file — no login required.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <span
                className={`rounded-full border px-3 py-1 font-mono text-xs font-semibold ${
                  totalReady >= MAX_URLS_PER_SCAN
                    ? "border-amber-500/40 bg-amber-500/12 text-amber-300"
                    : "border-slate-700/80 bg-slate-900/80 text-slate-200"
                }`}
              >
                {totalReady}/{MAX_URLS_PER_SCAN}
              </span>
            </div>
          </div>

          <div className="mt-4">
            <label htmlFor="bulk-url-input" className="sr-only">
              Enter up to 100 website URLs
            </label>
            <textarea
              id="bulk-url-input"
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              placeholder={"https://example.com\nhttps://github.com\nhttps://suspicious-site-example.xyz\n\nPaste up to 100 URLs here, one per line…"}
              rows={5}
              className="w-full resize-y rounded-2xl border border-slate-700/75 bg-[#050914] p-4 font-mono text-sm leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-blue-500/70 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
            />
          </div>

          {/* Action Toolbar */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => addRawText(inputText, true)}
                disabled={!inputText.trim()}
              >
                Add URLs to Queue
              </Button>
              <input
                ref={fileInputRef}
                type="file"
                accept=".txt,.csv,text/plain,text/csv"
                className="hidden"
                onChange={(e) => {
                  handleFileUpload(e.target.files?.[0]);
                  e.target.value = "";
                }}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => fileInputRef.current?.click()}
              >
                <Upload className="h-3.5 w-3.5" />
                Upload TXT / CSV
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={loadSamples}
                className="text-blue-300 hover:text-blue-200"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Try Sample URLs
              </Button>
            </div>

            {(urls.length > 0 || inputText.trim() || invalidEntries.length > 0) && (
              <Button type="button" variant="ghost" size="sm" onClick={clearAll} className="text-slate-400 hover:text-red-300">
                <Trash2 className="h-3.5 w-3.5" />
                Clear All
              </Button>
            )}
          </div>

          {/* Capacity Bar */}
          <div className="mt-4 h-1.5 w-full overflow-hidden rounded-full bg-slate-800/80">
            <div
              className="h-full rounded-full bg-gradient-to-r from-blue-500 to-violet-500 transition-all duration-300"
              style={{ width: `${Math.min(100, (totalReady / MAX_URLS_PER_SCAN) * 100)}%` }}
            />
          </div>

          {/* Validation notices */}
          {(duplicatesCount > 0 || exceededCount > 0 || invalidEntries.length > 0) && (
            <div className="mt-4 space-y-2 rounded-xl border border-amber-500/25 bg-amber-500/8 p-3.5 text-xs text-amber-200">
              <div className="flex flex-wrap items-center gap-4">
                {duplicatesCount > 0 && (
                  <span>Skipped {duplicatesCount} duplicate URL{duplicatesCount === 1 ? "" : "s"}.</span>
                )}
                {exceededCount > 0 && (
                  <span>Ignored {exceededCount} URL{exceededCount === 1 ? "" : "s"} exceeding the {MAX_URLS_PER_SCAN} limit.</span>
                )}
                {invalidEntries.length > 0 && (
                  <span className="flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    {invalidEntries.length} invalid entr{invalidEntries.length === 1 ? "y" : "ies"} rejected:
                  </span>
                )}
              </div>
              {invalidEntries.length > 0 && (
                <ul className="mt-1 space-y-0.5 pl-5 font-mono text-[11px] text-amber-300/90 list-disc">
                  {invalidEntries.slice(0, 5).map((item, i) => (
                    <li key={`${item.raw}-${i}`}>
                      {item.raw} — {item.reason}
                    </li>
                  ))}
                  {invalidEntries.length > 5 && (
                    <li>…and {invalidEntries.length - 5} more invalid entries</li>
                  )}
                </ul>
              )}
            </div>
          )}

          {errorMsg && (
            <div className="mt-4 flex items-center gap-2 rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-3 text-sm text-red-300">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{errorMsg}</span>
            </div>
          )}

          {/* Queued URL Chips */}
          {urls.length > 0 && (
            <div className="mt-5">
              <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
                <span className="flex items-center gap-1.5 font-medium text-slate-300">
                  <FileText className="h-3.5 w-3.5 text-blue-400" />
                  Submitted Queue ({urls.length} valid URL{urls.length === 1 ? "" : "s"})
                </span>
                <span>Click × to remove any URL</span>
              </div>
              <div className="max-h-40 overflow-y-auto rounded-xl border border-slate-800/80 bg-[#050914] p-2.5 flex flex-wrap gap-2">
                {urls.map((u) => (
                  <span
                    key={u}
                    className="inline-flex max-w-full items-center gap-1.5 rounded-lg border border-slate-700/70 bg-slate-900/90 px-2.5 py-1 font-mono text-xs text-slate-200"
                  >
                    <span className="truncate max-w-[260px]">{u}</span>
                    <button
                      type="button"
                      onClick={() => removeUrl(u)}
                      className="rounded p-0.5 text-slate-400 hover:bg-slate-700 hover:text-white cursor-pointer"
                      aria-label={`Remove ${u}`}
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="mt-6 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-4">
            <p className="text-xs text-slate-400">
              Checks threat databases, RDAP/WHOIS, SSL/TLS, DNS, redirects &amp; lookalike indicators.
            </p>
            <Button
              type="button"
              size="lg"
              onClick={handleStartScan}
              disabled={scanning || totalReady === 0}
              className="w-full sm:w-auto px-8 tracking-wide"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Starting Scan…
                </>
              ) : (
                <>
                  ANALYZE WEBSITES
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </Button>
          </div>
        </>
      ) : (
        /* Live Scan Progress Panel */
        <div className="py-2 animate-fade-in-up">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-blue-400 text-xs font-semibold uppercase tracking-wider">
                {progressPct >= 100 ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                ) : (
                  <Loader2 className="h-4 w-4 animate-spin" />
                )}
                {progressPct >= 100 ? "Scan Complete" : "Live Multi-Source Analysis"}
              </div>
              <h3 className="mt-1 text-xl font-bold text-white">
                {progress.statusText}
              </h3>
              <p className="mt-0.5 font-mono text-xs text-slate-400">
                Reference: {progress.scanReference}
                {!progress.persistedToDb && " · Browser-cached session"}
              </p>
            </div>
            <span className="font-mono text-3xl font-bold text-white">{progressPct}%</span>
          </div>

          <div className="mt-5 h-3 w-full overflow-hidden rounded-full bg-slate-800/90">
            <div
              className="h-full rounded-full bg-gradient-to-r from-blue-500 via-indigo-500 to-violet-500 transition-all duration-500"
              style={{ width: `${progressPct}%` }}
            />
          </div>

          <div className="mt-5 grid grid-cols-2 sm:grid-cols-4 gap-3">
            {[
              { label: "Total Submitted", value: progress.total },
              { label: "Completed", value: progress.completed },
              { label: "Remaining", value: Math.max(0, progress.total - progress.completed) },
              { label: "Failed", value: progress.failed },
            ].map((stat) => (
              <div
                key={stat.label}
                className="rounded-xl border border-slate-800/80 bg-[#050914] p-3.5 text-center"
              >
                <div className="font-mono text-xl font-bold text-white">{stat.value}</div>
                <div className="mt-0.5 text-[11px] uppercase tracking-wider text-slate-400">
                  {stat.label}
                </div>
              </div>
            ))}
          </div>

          {progress.liveReports.length > 0 && (
            <div className="mt-5 max-h-52 overflow-y-auto rounded-xl border border-slate-800/80 bg-[#050914] divide-y divide-slate-800/60">
              {progress.liveReports.slice(-6).reverse().map((r) => {
                const meta = getRiskMeta(r.trustScore);
                return (
                  <div
                    key={r.id}
                    className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-mono text-xs text-slate-200">{r.url}</p>
                      <p className="truncate text-[11px] text-slate-400">{r.mainReason}</p>
                    </div>
                    <span
                      className={`shrink-0 rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold ${meta.bgClass} ${meta.textClass} ${meta.borderClass}`}
                    >
                      {r.trustScore}/100
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          {errorMsg && (
            <div className="mt-4 rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-3 text-sm text-red-300">
              {errorMsg}
            </div>
          )}

          {progressPct >= 100 && (
            <div className="mt-5 flex justify-end">
              <Button
                type="button"
                onClick={() => router.push(`/scan/${encodeURIComponent(progress.scanReference)}`)}
              >
                View Full Results
                <ArrowRight className="h-4 w-4" />
              </Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
