"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowDownUp,
  ArrowRight,
  Download,
  FileDown,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { WebsiteAnalysisReport } from "@/lib/scanners/types";
import { exportBulkPdf, exportResultsCsv } from "@/lib/export";
import { getRiskMeta } from "@/lib/utils";
import { Button } from "./ui/button";
import { Input } from "./ui/primitives";

type FilterMode = "all" | "high_trust" | "moderate" | "suspicious" | "scam";

interface ResultsTableProps {
  scanReference: string;
  reports: WebsiteAnalysisReport[];
  persistedToDb: boolean;
}

export function ResultsTable({ scanReference, reports, persistedToDb }: ResultsTableProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterMode>("all");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  const stats = useMemo(() => {
    const highTrust = reports.filter((r) => r.trustScore >= 80).length;
    const moderate = reports.filter((r) => r.trustScore >= 60 && r.trustScore < 80).length;
    const caution = reports.filter((r) => r.trustScore >= 40 && r.trustScore < 60).length;
    const highRisk = reports.filter((r) => r.trustScore >= 20 && r.trustScore < 40).length;
    const veryHighRisk = reports.filter((r) => r.trustScore < 20).length;
    const avgScore = reports.length
      ? Math.round(reports.reduce((acc, r) => acc + r.trustScore, 0) / reports.length)
      : 0;

    return {
      highTrust,
      moderate,
      caution,
      highRisk,
      veryHighRisk,
      avgScore,
      chartData: [
        { name: "High Trust", count: highTrust, color: "#10B981" },
        { name: "Moderate", count: moderate, color: "#3B82F6" },
        { name: "Caution", count: caution, color: "#F59E0B" },
        { name: "High Risk", count: highRisk, color: "#F97316" },
        { name: "Very High Risk", count: veryHighRisk, color: "#EF4444" },
      ],
    };
  }, [reports]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return reports
      .filter((r) => {
        if (filter === "high_trust" && r.trustScore < 80) return false;
        if (filter === "moderate" && (r.trustScore < 60 || r.trustScore >= 80)) return false;
        if (filter === "suspicious" && (r.trustScore < 40 || r.trustScore >= 60)) return false;
        if (filter === "scam" && r.trustScore >= 40) return false;

        if (!q) return true;
        return (
          r.url.toLowerCase().includes(q) ||
          r.domain.toLowerCase().includes(q) ||
          r.siteName.toLowerCase().includes(q) ||
          r.mainReason.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => (sortDir === "asc" ? a.trustScore - b.trustScore : b.trustScore - a.trustScore));
  }, [reports, query, filter, sortDir]);

  const filterChips: Array<{ id: FilterMode; label: string; count: number }> = [
    { id: "all", label: "All Websites", count: reports.length },
    { id: "high_trust", label: "High Trust", count: stats.highTrust },
    { id: "moderate", label: "Moderate", count: stats.moderate },
    { id: "suspicious", label: "Suspicious / Caution", count: stats.caution },
    { id: "scam", label: "Potential Scams", count: stats.highRisk + stats.veryHighRisk },
  ];

  return (
    <div className="space-y-6">
      {!persistedToDb && (
        <div className="rounded-xl border border-amber-500/25 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          This session is stored locally in your browser because <code className="font-mono">DATABASE_URL</code> (Neon PostgreSQL) is not configured yet. Export CSV/PDF or configure Neon for cloud persistence across devices.
        </div>
      )}

      {/* Summary Cards + Chart */}
      <div className="grid gap-5 lg:grid-cols-3">
        <div className="grid grid-cols-2 gap-3 lg:col-span-1">
          <div className="surface-card rounded-2xl p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Average Score</div>
            <div className="mt-1 font-mono text-3xl font-bold text-white">{stats.avgScore}</div>
            <div className="mt-1 text-xs text-slate-400">out of 100</div>
          </div>
          <div className="surface-card rounded-2xl p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">High Trust</div>
            <div className="mt-1 font-mono text-3xl font-bold text-emerald-400 flex items-center gap-2">
              {stats.highTrust}
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div className="mt-1 text-xs text-slate-400">Score 80–100</div>
          </div>
          <div className="surface-card rounded-2xl p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Caution</div>
            <div className="mt-1 font-mono text-3xl font-bold text-amber-400">{stats.caution}</div>
            <div className="mt-1 text-xs text-slate-400">Score 40–59</div>
          </div>
          <div className="surface-card rounded-2xl p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Potential Risk</div>
            <div className="mt-1 font-mono text-3xl font-bold text-red-400 flex items-center gap-2">
              {stats.highRisk + stats.veryHighRisk}
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div className="mt-1 text-xs text-slate-400">Score 0–39</div>
          </div>
        </div>

        <div className="surface-card rounded-2xl p-5 lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Risk Classification Distribution</h2>
            <span className="font-mono text-xs text-slate-400">{reports.length} URLs</span>
          </div>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.chartData} margin={{ top: 6, right: 12, left: -20, bottom: 0 }}>
                <XAxis
                  dataKey="name"
                  stroke="#94a3b8"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  stroke="#94a3b8"
                  fontSize={11}
                  allowDecimals={false}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  cursor={{ fill: "rgba(148,163,184,0.08)" }}
                  contentStyle={{
                    backgroundColor: "#0c1326",
                    borderColor: "rgba(148,163,184,0.22)",
                    borderRadius: "10px",
                    fontSize: "12px",
                    color: "#f1f5f9",
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={54}>
                  {stats.chartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Controls Bar */}
      <div className="surface-card rounded-2xl p-4 space-y-4">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by URL, website name, or reason…"
              className="pl-9"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setSortDir((d) => (d === "asc" ? "desc" : "asc"))}
            >
              <ArrowDownUp className="h-3.5 w-3.5" />
              Score: {sortDir === "asc" ? "Lowest First" : "Highest First"}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => exportResultsCsv(scanReference, filtered)}
              disabled={filtered.length === 0}
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => exportBulkPdf(scanReference, filtered)}
              disabled={filtered.length === 0}
            >
              <FileDown className="h-3.5 w-3.5" />
              Download PDF
            </Button>
            <Button asChild size="sm">
              <Link href="/#scanner">
                <RotateCcw className="h-3.5 w-3.5" />
                Scan Again
              </Link>
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {filterChips.map((chip) => {
            const active = filter === chip.id;
            return (
              <button
                key={chip.id}
                type="button"
                onClick={() => setFilter(chip.id)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? "border-blue-500/50 bg-blue-500/18 text-blue-200"
                    : "border-slate-700/70 bg-slate-900/60 text-slate-400 hover:border-slate-600 hover:text-slate-200"
                }`}
              >
                {chip.label}
                <span className="font-mono text-[11px] opacity-80">({chip.count})</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Results Table (Desktop) */}
      <div className="surface-card overflow-hidden rounded-2xl">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[920px] text-left text-sm">
            <thead className="border-b border-slate-800/80 bg-[#060b18] text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3.5">#</th>
                <th className="px-4 py-3.5">Website URL</th>
                <th className="px-4 py-3.5">Website Name</th>
                <th className="px-4 py-3.5">Trust Score</th>
                <th className="px-4 py-3.5">Risk Level</th>
                <th className="px-4 py-3.5">Confidence</th>
                <th className="px-4 py-3.5">Main Reason</th>
                <th className="px-4 py-3.5">Sources</th>
                <th className="px-4 py-3.5 text-right">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-6 py-12 text-center text-sm text-slate-400">
                    No websites match the current filter or search query.
                  </td>
                </tr>
              ) : (
                filtered.map((r, idx) => {
                  const meta = getRiskMeta(r.trustScore);
                  const activeCount = r.sources.filter(
                    (s) => s.sourceStatus !== "Data Unavailable"
                  ).length;
                  return (
                    <tr
                      key={r.id}
                      className="transition-colors hover:bg-slate-800/35"
                    >
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-500">
                        {idx + 1}
                      </td>
                      <td className="px-4 py-3.5 max-w-[220px]">
                        <div className="truncate font-mono text-xs text-slate-200" title={r.url}>
                          {r.url}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-medium text-white max-w-[150px] truncate">
                        {r.siteName}
                      </td>
                      <td className="px-4 py-3.5">
                        <div className="flex items-center gap-2">
                          <span className={`font-mono text-sm font-bold ${meta.textClass}`}>
                            {r.trustScore}
                          </span>
                          <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className={`h-full rounded-full ${meta.barClass}`}
                              style={{ width: `${r.trustScore}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="px-4 py-3.5">
                        <span
                          className={`inline-flex whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${meta.bgClass} ${meta.textClass} ${meta.borderClass}`}
                        >
                          {r.riskLevel}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-300">
                        {r.confidence}%
                      </td>
                      <td className="px-4 py-3.5 max-w-[220px] text-xs text-slate-400">
                        <span className="line-clamp-2">{r.mainReason}</span>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-300">
                        {activeCount}/{r.sources.length}
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        <Link
                          href={`/report/${encodeURIComponent(r.id)}?scan=${encodeURIComponent(scanReference)}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-blue-500/30 bg-blue-500/10 px-2.5 py-1.5 text-xs font-medium text-blue-300 transition-colors hover:bg-blue-500/20 whitespace-nowrap"
                        >
                          View Report
                          <ArrowRight className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
