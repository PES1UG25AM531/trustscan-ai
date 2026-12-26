"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  Lock,
  LogOut,
  MessageSquare,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/primitives";
import { formatDateTime, getRiskMeta } from "@/lib/utils";

interface OverviewData {
  databaseConfigured: boolean;
  metrics: {
    totalWebsites: number;
    legitimateWebsites: number;
    suspiciousWebsites: number;
    potentialScams: number;
    totalFeedback: number;
    totalScans: number;
  };
  recentScans: Array<{
    id: string;
    scanReference: string;
    totalUrls: number;
    completedUrls: number;
    scanStatus: string;
    failedCount: number;
    createdAt: string;
  }>;
  failedScans: Array<{
    id: string;
    scanReference: string;
    failedCount: number;
    errorLog: string | null;
    updatedAt: string;
  }>;
  recentWebsites: Array<{
    id: string;
    url: string;
    domain: string;
    siteName: string;
    trustScore: number;
    riskLevel: string;
    confidence: number;
    mainReason: string;
    createdAt: string;
  }>;
  services: Array<{ name: string; configured: boolean; type: string }>;
}

interface FeedbackItem {
  id: string;
  referenceId: string;
  name: string | null;
  email: string | null;
  category: string;
  websiteUrl: string | null;
  message: string;
  attachmentName: string | null;
  status: string;
  createdAt: string;
}

export default function AdminPage() {
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [authConfigured, setAuthConfigured] = useState(true);
  const [adminEmail, setAdminEmail] = useState<string | null>(null);

  const [emailInput, setEmailInput] = useState("");
  const [passwordInput, setPasswordInput] = useState("");
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState(false);

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [feedbackItems, setFeedbackItems] = useState<FeedbackItem[]>([]);
  const [loadingData, setLoadingData] = useState(false);
  const [tab, setTab] = useState<"overview" | "feedback" | "reports" | "services">("overview");

  const loadDashboard = useCallback(async () => {
    setLoadingData(true);
    try {
      const [ovRes, fbRes] = await Promise.all([
        fetch("/api/admin/overview"),
        fetch("/api/admin/feedback"),
      ]);
      if (ovRes.ok) setOverview(await ovRes.json());
      if (fbRes.ok) {
        const fbData = await fbRes.json();
        setFeedbackItems(fbData.items ?? []);
      }
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    fetch("/api/admin/me")
      .then((r) => r.json())
      .then((d) => {
        setAuthConfigured(Boolean(d.configured));
        setAuthenticated(Boolean(d.authenticated));
        setAdminEmail(d.email ?? null);
        if (d.authenticated) {
          loadDashboard();
        }
      })
      .finally(() => setCheckingAuth(false));
  }, [loadDashboard]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError(null);
    setLoggingIn(true);
    try {
      const res = await fetch("/api/admin/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: emailInput, password: passwordInput }),
      });
      const data = await res.json();
      if (!res.ok) {
        setLoginError(data.error ?? "Authentication failed.");
        return;
      }
      setAuthenticated(true);
      setAdminEmail(data.email);
      setPasswordInput("");
      await loadDashboard();
    } catch {
      setLoginError("Network error during sign-in.");
    } finally {
      setLoggingIn(false);
    }
  }

  async function handleLogout() {
    await fetch("/api/admin/logout", { method: "POST" });
    setAuthenticated(false);
    setAdminEmail(null);
    setOverview(null);
    setFeedbackItems([]);
  }

  async function updateFeedbackStatus(id: string, status: string) {
    const res = await fetch(`/api/admin/feedback/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      setFeedbackItems((prev) =>
        prev.map((item) => (item.id === id ? { ...item, status } : item))
      );
    }
  }

  if (checkingAuth) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center text-slate-400">
        <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="mx-auto max-w-md px-4 py-20">
        <div className="surface-card rounded-3xl p-8">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-blue-600/20 text-blue-300 ring-1 ring-blue-500/30">
            <Lock className="h-6 w-6" />
          </div>
          <h1 className="mt-4 text-center text-2xl font-bold text-white">
            Administrator Console
          </h1>
          <p className="mt-1.5 text-center text-xs text-slate-400">
            Restricted access for TrustScan AI administrators only. Regular visitors do not need an account.
          </p>

          {!authConfigured && (
            <div className="mt-5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200 leading-relaxed">
              Admin credentials are not configured yet. Set <code className="font-mono">ADMIN_EMAIL</code> and <code className="font-mono">ADMIN_PASSWORD_HASH</code> in environment variables (or insert into <code className="font-mono">admin_users</code>).
            </div>
          )}

          <form onSubmit={handleLogin} className="mt-6 space-y-4">
            <div>
              <label htmlFor="admin-email" className="mb-1.5 block text-xs font-medium text-slate-300">
                Admin Email
              </label>
              <Input
                id="admin-email"
                type="email"
                value={emailInput}
                onChange={(e) => setEmailInput(e.target.value)}
                required
                autoComplete="email"
              />
            </div>
            <div>
              <label htmlFor="admin-password" className="mb-1.5 block text-xs font-medium text-slate-300">
                Password
              </label>
              <Input
                id="admin-password"
                type="password"
                value={passwordInput}
                onChange={(e) => setPasswordInput(e.target.value)}
                required
                autoComplete="current-password"
              />
            </div>
            {loginError && (
              <div className="flex items-center gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                {loginError}
              </div>
            )}
            <Button type="submit" className="w-full" disabled={loggingIn}>
              {loggingIn ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
              Sign In to Admin Panel
            </Button>
          </form>
        </div>
      </div>
    );
  }

  const m = overview?.metrics;

  return (
    <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-blue-400">
            Admin Console · {adminEmail}
          </p>
          <h1 className="mt-1 text-3xl font-bold tracking-tight text-white">
            Platform Monitoring
          </h1>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={loadDashboard} disabled={loadingData}>
            <RefreshCw className={`h-3.5 w-3.5 ${loadingData ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button variant="outline" size="sm" onClick={handleLogout}>
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </Button>
        </div>
      </div>

      {!overview?.databaseConfigured && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Neon PostgreSQL (<code className="font-mono">DATABASE_URL</code>) is not configured yet. Metrics, scans, and feedback will populate automatically once connected.
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <div className="surface-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Total Websites Scanned</div>
          <div className="mt-1 font-mono text-2xl font-bold text-white">{m?.totalWebsites ?? 0}</div>
        </div>
        <div className="surface-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Legitimate (60+)</div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-400 flex items-center gap-1.5">
            {m?.legitimateWebsites ?? 0}
            <ShieldCheck className="h-4 w-4" />
          </div>
        </div>
        <div className="surface-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Suspicious (40–59)</div>
          <div className="mt-1 font-mono text-2xl font-bold text-amber-400">
            {m?.suspiciousWebsites ?? 0}
          </div>
        </div>
        <div className="surface-card rounded-2xl p-4">
          <div className="text-xs text-slate-400">Potential Scams (&lt;40)</div>
          <div className="mt-1 font-mono text-2xl font-bold text-red-400 flex items-center gap-1.5">
            {m?.potentialScams ?? 0}
            <ShieldAlert className="h-4 w-4" />
          </div>
        </div>
        <div className="surface-card rounded-2xl p-4 col-span-2 lg:col-span-1">
          <div className="text-xs text-slate-400">Feedback Reports</div>
          <div className="mt-1 font-mono text-2xl font-bold text-blue-400 flex items-center gap-1.5">
            {m?.totalFeedback ?? 0}
            <MessageSquare className="h-4 w-4" />
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800/80 pb-3">
        {[
          { id: "overview", label: "Recent & Failed Scans" },
          { id: "feedback", label: `Feedback (${feedbackItems.length})` },
          { id: "reports", label: "Website Reports" },
          { id: "services", label: "API Service Status" },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id as typeof tab)}
            className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors cursor-pointer ${
              tab === t.id
                ? "bg-blue-500/18 text-blue-300 border border-blue-500/40"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-white border border-transparent"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === "overview" && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="surface-card overflow-hidden rounded-2xl">
            <div className="border-b border-slate-800/80 px-5 py-4">
              <h2 className="text-sm font-semibold text-white">Recent Scan Activity</h2>
            </div>
            <div className="divide-y divide-slate-800/60 max-h-96 overflow-y-auto">
              {(overview?.recentScans ?? []).length === 0 ? (
                <p className="px-5 py-8 text-xs text-slate-400">No scans recorded yet.</p>
              ) : (
                overview!.recentScans.map((s) => (
                  <div key={s.id} className="flex items-center justify-between px-5 py-3 text-xs">
                    <div>
                      <div className="font-mono font-semibold text-white">{s.scanReference}</div>
                      <div className="text-slate-400">
                        {s.completedUrls}/{s.totalUrls} URLs · {formatDateTime(s.createdAt)}
                      </div>
                    </div>
                    <Link
                      href={`/scan/${encodeURIComponent(s.scanReference)}`}
                      className="inline-flex items-center gap-1 text-blue-300 hover:text-blue-200"
                    >
                      View <ArrowRight className="h-3 w-3" />
                    </Link>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="surface-card overflow-hidden rounded-2xl">
            <div className="border-b border-slate-800/80 px-5 py-4">
              <h2 className="text-sm font-semibold text-white">Failed Scan Reports</h2>
            </div>
            <div className="divide-y divide-slate-800/60 max-h-96 overflow-y-auto">
              {(overview?.failedScans ?? []).length === 0 ? (
                <p className="px-5 py-8 text-xs text-emerald-400">No failed scans reported.</p>
              ) : (
                overview!.failedScans.map((s) => (
                  <div key={s.id} className="px-5 py-3 text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-white">{s.scanReference}</span>
                      <span className="text-red-400 font-semibold">{s.failedCount} failed</span>
                    </div>
                    {s.errorLog && (
                      <pre className="whitespace-pre-wrap rounded bg-[#050914] p-2 font-mono text-[10px] text-slate-400">
                        {s.errorLog}
                      </pre>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "feedback" && (
        <div className="surface-card overflow-hidden rounded-2xl divide-y divide-slate-800/60">
          {feedbackItems.length === 0 ? (
            <p className="px-6 py-12 text-center text-sm text-slate-400">
              No feedback submissions found.
            </p>
          ) : (
            feedbackItems.map((fb) => (
              <div key={fb.id} className="p-5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-bold text-blue-300">
                      {fb.referenceId}
                    </span>
                    <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[11px] text-slate-200">
                      {fb.category}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {formatDateTime(fb.createdAt)}
                    </span>
                  </div>
                  <select
                    value={fb.status}
                    onChange={(e) => updateFeedbackStatus(fb.id, e.target.value)}
                    aria-label={`Status for ${fb.referenceId}`}
                    className="rounded-lg border border-slate-700 bg-[#060b18] px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="new">New</option>
                    <option value="reviewing">Reviewing</option>
                    <option value="resolved">Resolved</option>
                    <option value="dismissed">Dismissed</option>
                  </select>
                </div>
                {fb.websiteUrl && (
                  <p className="font-mono text-xs text-slate-400">URL: {fb.websiteUrl}</p>
                )}
                <p className="text-sm text-slate-200">{fb.message}</p>
                <div className="flex flex-wrap gap-4 text-[11px] text-slate-500">
                  <span>From: {fb.name || "Anonymous"} {fb.email ? `(${fb.email})` : ""}</span>
                  {fb.attachmentName && <span>Attachment: {fb.attachmentName}</span>}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {tab === "reports" && (
        <div className="surface-card overflow-hidden rounded-2xl">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[700px] text-left text-xs">
              <thead className="border-b border-slate-800/80 bg-[#060b18] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Website</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Risk Level</th>
                  <th className="px-4 py-3">Reason</th>
                  <th className="px-4 py-3">Scanned</th>
                  <th className="px-4 py-3 text-right">Open</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(overview?.recentWebsites ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                      No analyzed websites yet.
                    </td>
                  </tr>
                ) : (
                  overview!.recentWebsites.map((w) => {
                    const meta = getRiskMeta(w.trustScore);
                    return (
                      <tr key={w.id} className="hover:bg-slate-800/30">
                        <td className="px-4 py-3 font-mono text-slate-200 max-w-[220px] truncate">
                          {w.url}
                        </td>
                        <td className={`px-4 py-3 font-mono font-bold ${meta.textClass}`}>
                          {w.trustScore}/100
                        </td>
                        <td className="px-4 py-3 text-slate-300">{w.riskLevel}</td>
                        <td className="px-4 py-3 text-slate-400 max-w-[220px] truncate">
                          {w.mainReason}
                        </td>
                        <td className="px-4 py-3 text-slate-500">{formatDateTime(w.createdAt)}</td>
                        <td className="px-4 py-3 text-right">
                          <Link
                            href={`/report/${encodeURIComponent(w.id)}`}
                            className="text-blue-300 hover:underline"
                          >
                            Report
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
      )}

      {tab === "services" && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {(overview?.services ?? []).map((svc) => (
            <div
              key={svc.name}
              className="surface-card flex items-center justify-between rounded-xl px-4 py-3.5"
            >
              <div>
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Activity className="h-3.5 w-3.5 text-slate-400" />
                  {svc.name}
                </div>
                <div className="text-[11px] text-slate-400">{svc.type}</div>
              </div>
              {svc.configured ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
                  <CheckCircle2 className="h-3 w-3" />
                  Active
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                  <XCircle className="h-3 w-3" />
                  Key Missing
                </span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
