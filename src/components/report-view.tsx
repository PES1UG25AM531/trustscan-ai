"use client";

import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  Calendar,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileDown,
  Globe2,
  Info,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { WebsiteAnalysisReport } from "@/lib/scanners/types";
import { exportSingleReportPdf } from "@/lib/export";
import { formatDateTime, getRiskMeta, getStatusBadgeClasses } from "@/lib/utils";
import { TrustGauge } from "./trust-gauge";
import { Button } from "./ui/button";

export function ReportView({
  report,
  scanReference,
}: {
  report: WebsiteAnalysisReport;
  scanReference: string | null;
}) {
  const meta = getRiskMeta(report.trustScore);
  const activeSources = report.sources.filter((s) => s.sourceStatus !== "Data Unavailable").length;
  const ssl = report.technicalData?.ssl;
  const rdap = report.technicalData?.rdap;
  const dns = report.technicalData?.dns;
  const tech = report.technicalData;

  return (
    <div className="space-y-6 animate-fade-in-up">
      {/* Top Navigation & Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href={scanReference ? `/scan/${encodeURIComponent(scanReference)}` : "/history"}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-400 hover:text-white transition-colors"
        >
          <ArrowLeft className="h-4 w-4" />
          {scanReference ? `Back to Scan ${scanReference}` : "Back to History"}
        </Link>

        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => exportSingleReportPdf(report)}
          >
            <FileDown className="h-4 w-4" />
            Download PDF Report
          </Button>
          <Button asChild variant="outline" size="sm">
            <Link href="/feedback">Report Inaccuracy</Link>
          </Button>
        </div>
      </div>

      {/* Hero Summary Card */}
      <div className="surface-card rounded-3xl p-6 sm:p-8">
        <div className="flex flex-col gap-8 md:flex-row md:items-center md:justify-between">
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-semibold ${meta.bgClass} ${meta.textClass} ${meta.borderClass}`}
              >
                {report.riskLevel}
              </span>
              {report.insufficientEvidence && (
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/12 px-2.5 py-0.5 text-xs font-medium text-amber-300">
                  <Info className="h-3 w-3" />
                  Inconclusive — Limited Evidence
                </span>
              )}
              <span className="inline-flex items-center gap-1 text-xs text-slate-400">
                <Clock className="h-3 w-3" />
                {formatDateTime(report.createdAt)}
              </span>
            </div>

            <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl break-words">
              {report.siteName}
            </h1>
            <p className="font-mono text-sm text-blue-300 break-all">{report.url}</p>
            <p className="max-w-2xl text-sm leading-relaxed text-slate-300">
              {report.analysisSummary}
            </p>

            <div className="pt-2 flex flex-wrap gap-4 text-xs text-slate-400">
              <span>
                Domain: <strong className="font-mono text-slate-200">{report.domain}</strong>
              </span>
              <span>
                Active Sources:{" "}
                <strong className="font-mono text-slate-200">
                  {activeSources} of {report.sources.length}
                </strong>
              </span>
              <span>
                HTTPS:{" "}
                <strong className={tech?.usesHttps ? "text-emerald-400" : "text-red-400"}>
                  {tech?.usesHttps ? "Enabled" : "Not Enforced"}
                </strong>
              </span>
            </div>
          </div>

          <div className="shrink-0 flex justify-center md:justify-end">
            <TrustGauge
              score={report.trustScore}
              size={172}
              strokeWidth={13}
              confidence={report.confidence}
            />
          </div>
        </div>
      </div>

      {/* WHY IS THIS WEBSITE SAFE OR RISKY? */}
      <section className="surface-card rounded-2xl p-6 sm:p-7">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-slate-800/80">
          <h2 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
            <Sparkles className="h-5 w-5 text-violet-400" />
            WHY IS THIS WEBSITE SAFE OR RISKY?
          </h2>
          <span className="rounded-full border border-slate-700/80 bg-slate-900 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
            {report.aiGenerated
              ? "Gemini AI Evidence Summary"
              : "Automated Evidence Summary"}
          </span>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-slate-300">
          {report.aiExplanation || report.analysisSummary}
        </p>

        <div className="mt-6 grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/6 p-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
              <ShieldCheck className="h-4 w-4" />
              Positive Indicators
            </h3>
            <ul className="mt-3 space-y-2 text-xs leading-relaxed text-slate-300">
              {report.positiveIndicators.length > 0 ? (
                report.positiveIndicators.map((item, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    <span>{item}</span>
                  </li>
                ))
              ) : (
                <li className="text-slate-400">No strong positive indicators recorded.</li>
              )}
            </ul>
          </div>

          <div className="rounded-xl border border-amber-500/20 bg-amber-500/6 p-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-amber-300">
              <ShieldAlert className="h-4 w-4" />
              Risk &amp; Caution Indicators
            </h3>
            <ul className="mt-3 space-y-2 text-xs leading-relaxed text-slate-300">
              {report.negativeIndicators.length > 0 ? (
                report.negativeIndicators.map((item, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                    <span>{item}</span>
                  </li>
                ))
              ) : (
                <li className="text-slate-400">
                  No major red flags detected among the checked sources.
                </li>
              )}
            </ul>
          </div>
        </div>

        <div className="mt-5 rounded-xl border border-slate-800/80 bg-[#050914] p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Recommended Next Steps
          </h3>
          <ul className="mt-2 space-y-1.5 text-xs text-slate-300 list-disc pl-5">
            {report.recommendations.map((rec, i) => (
              <li key={i}>{rec}</li>
            ))}
          </ul>
          <p className="mt-3 text-[11px] text-slate-500">
            Transparency note: Findings marked <code className="font-mono">[Heuristic]</code> are
            automated pattern assessments and are clearly separated from confirmed threat database
            detections.
          </p>
        </div>
      </section>

      {/* Technical Signals Snapshot */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="surface-card rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
            <Calendar className="h-3.5 w-3.5 text-blue-400" />
            Domain Age (RDAP)
          </div>
          <div className="mt-2 text-lg font-bold text-white">
            {rdap?.domainAgeDays !== null && rdap?.domainAgeDays !== undefined
              ? `${rdap.domainAgeDays.toLocaleString()} days`
              : "Data Unavailable"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {rdap?.registrationDate
              ? `Registered ${rdap.registrationDate.slice(0, 10)}`
              : "WHOIS/RDAP record unavailable"}
          </div>
        </div>

        <div className="surface-card rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            SSL/TLS Certificate
          </div>
          <div className="mt-2 text-lg font-bold text-white">
            {ssl?.checked ? (ssl.valid ? "Valid TLS" : "Invalid / Issue") : "Unavailable"}
          </div>
          <div className="mt-1 truncate text-xs text-slate-400" title={ssl?.issuer ?? ""}>
            {ssl?.issuer ? `${ssl.issuer} (${ssl.daysRemaining ?? "?"}d left)` : ssl?.error ?? "Not checked"}
          </div>
        </div>

        <div className="surface-card rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
            <Globe2 className="h-3.5 w-3.5 text-violet-400" />
            HTTP &amp; Redirects
          </div>
          <div className="mt-2 text-lg font-bold text-white">
            {tech?.httpStatus !== null && tech?.httpStatus !== undefined
              ? `HTTP ${tech.httpStatus}`
              : tech?.ssrfBlocked
              ? "Blocked"
              : "Unreachable"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {tech?.redirectCount ?? 0} redirect(s){tech?.crossDomainRedirect ? " · cross-domain" : ""}
          </div>
        </div>

        <div className="surface-card rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />
            DNS &amp; Email Auth
          </div>
          <div className="mt-2 text-lg font-bold text-white">
            {dns?.resolved ? "Resolved" : "Unresolved"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            SPF: {dns?.hasSpf ? "Yes" : "No"} · DMARC: {dns?.hasDmarc ? "Yes" : "No"} · MX:{" "}
            {dns?.mxRecords?.length ? "Yes" : "No"}
          </div>
        </div>
      </div>

      {/* Transparent Weighted Score Breakdown */}
      <section className="surface-card rounded-2xl p-6">
        <h2 className="text-lg font-bold text-white">Score Calculation Breakdown</h2>
        <p className="mt-1 text-xs text-slate-400">
          Unavailable sources are excluded from the denominator rather than penalized or assumed safe.
        </p>

        <div className="mt-5 space-y-4">
          {report.scoreBreakdown.map((item) => {
            const barColor =
              item.score === null
                ? "bg-slate-600"
                : getRiskMeta(item.score).barClass;
            return (
              <div key={item.category} className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                  <span className="font-medium text-white">
                    {item.category}{" "}
                    <span className="ml-1 font-mono text-xs text-slate-500">
                      ({item.weight}% weight)
                    </span>
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-400">{item.status}</span>
                    <span className="font-mono text-sm font-semibold text-slate-200">
                      {item.score === null ? "N/A" : `${item.score}/100`}
                    </span>
                  </div>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800/80">
                  <div
                    className={`h-full rounded-full ${barColor} transition-all duration-500`}
                    style={{ width: `${item.score === null ? 0 : item.score}%` }}
                  />
                </div>
                <p className="text-xs text-slate-400">{item.note}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Source Transparency Table */}
      <section className="surface-card overflow-hidden rounded-2xl">
        <div className="border-b border-slate-800/80 p-6">
          <h2 className="text-lg font-bold text-white">Source Transparency &amp; Verification</h2>
          <p className="mt-1 text-xs text-slate-400">
            Every source queried during this scan, its exact status, timestamp, and direct link to verify independently.
          </p>
        </div>

        <div className="divide-y divide-slate-800/70">
          {report.sources.map((src, i) => (
            <div
              key={`${src.sourceName}-${i}`}
              className="flex flex-col gap-3 px-6 py-4 sm:flex-row sm:items-center sm:justify-between hover:bg-slate-800/25 transition-colors"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-white">{src.sourceName}</span>
                  <span className="rounded bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                    {src.sourceCategory}
                  </span>
                  <span
                    className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${getStatusBadgeClasses(src.sourceStatus)}`}
                  >
                    {src.sourceStatus}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-slate-300">{src.sourceResult}</p>
                <p className="text-[11px] text-slate-500">
                  Checked: {formatDateTime(src.checkedAt)}
                </p>
              </div>

              {src.sourceUrl && (
                <a
                  href={src.sourceUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/70 px-3 py-1.5 text-xs font-medium text-blue-300 hover:border-blue-500/40 hover:text-blue-200 transition-colors"
                >
                  Open Source
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
