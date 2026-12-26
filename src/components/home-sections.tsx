"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  Database,
  FileSearch,
  Globe2,
  Layers,
  Lock,
  MessageSquare,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "./ui/accordion";
import { Button } from "./ui/button";

const STEPS = [
  {
    num: "01",
    title: "Enter Website Links",
    desc: "Paste up to 100 URLs directly, one per line, or upload a TXT or CSV file. Duplicates and invalid entries are caught automatically.",
    icon: Globe2,
  },
  {
    num: "02",
    title: "Multi-Source Analysis",
    desc: "Each URL is inspected across configured security databases, live phishing feeds, RDAP/WHOIS registration, TLS certificates, DNS, and redirect chains.",
    icon: FileSearch,
  },
  {
    num: "03",
    title: "Get Trust Scores",
    desc: "Every website receives a transparent 0–100 Trust Score alongside a separate confidence percentage based on actual evidence coverage.",
    icon: Scale,
  },
  {
    num: "04",
    title: "Verify Every Source",
    desc: "Inspect the exact sources checked, timestamps, and direct verification links. Unavailable sources are labeled honestly—never guessed.",
    icon: Layers,
  },
  {
    num: "05",
    title: "Stay Safe Online",
    desc: "Export CSV or PDF reports, review plain-English explanations powered by Gemini AI, and make informed decisions before sharing data.",
    icon: ShieldCheck,
  },
];

const FEATURES = [
  {
    title: "Up to 100 URLs per Scan",
    desc: "Process bulk domain lists in resilient background batches with live progress counters, search, sort, and filtering.",
    icon: Layers,
  },
  {
    title: "Zero Hallucination Guarantee",
    desc: "Google Gemini only explains verified evidence collected during the scan—it never invents reviews, ratings, or VirusTotal detections.",
    icon: Sparkles,
  },
  {
    title: "Deep Technical Inspection",
    desc: "Live checks for SSL/TLS certificate validity, RDAP domain age, SPF/DMARC DNS records, HTTP status, and cross-domain redirects.",
    icon: Lock,
  },
  {
    title: "Brand Impersonation Checks",
    desc: "Detects Punycode homographs, edit-distance typosquats, high-abuse TLDs, and phishing lures clearly marked as automated heuristics.",
    icon: ShieldAlert,
  },
  {
    title: "Fair to New Websites",
    desc: "Newly registered domains or businesses with few reviews are not automatically labeled scams without corroborating threat evidence.",
    icon: Scale,
  },
  {
    title: "Instant Reports & Exports",
    desc: "Download formatted bulk PDF summaries, individual website reports, or formula-safe CSV exports with zero account required.",
    icon: Database,
  },
];

const SOURCES = [
  { name: "Google Safe Browsing", role: "Malware & phishing URL list (API)" },
  { name: "VirusTotal", role: "Multi-vendor threat detection (API)" },
  { name: "URLhaus (abuse.ch)", role: "Malware distribution host tracking (API)" },
  { name: "OpenPhish", role: "Live community phishing feed" },
  { name: "PhishTank", role: "Verified phishing database (API)" },
  { name: "WHOIS / RDAP", role: "Domain age, registrar & status" },
  { name: "SSL/TLS Inspection", role: "Certificate issuer, validity & expiry" },
  { name: "DNS & Email Auth", role: "A/AAAA, MX, NS, SPF & DMARC checks" },
  { name: "Trustpilot", role: "Customer rating & review verification" },
  { name: "ScamAdviser", role: "Direct reputation lookup link" },
  { name: "Sitejabber", role: "Direct customer review link" },
  { name: "Better Business Bureau", role: "Direct accreditation search link" },
];

const FAQS = [
  {
    q: "How does TrustScan AI work?",
    a: "When you submit URLs, our SSRF-protected backend checks each domain independently across technical infrastructure (RDAP/WHOIS, SSL/TLS, DNS, HTTP/redirects), threat intelligence feeds/APIs (Google Safe Browsing, VirusTotal, URLhaus, OpenPhish, PhishTank), and brand lookalike heuristics. Scores are calculated from weighted evidence, and Google Gemini generates a plain-English summary strictly grounded in those findings.",
  },
  {
    q: "Can I check 100 websites at once?",
    a: "Yes. You can paste up to 100 URLs or upload a TXT/CSV file containing up to 100 entries in a single scan. URLs are processed in fast concurrent batches so the interface stays responsive while displaying real-time progress.",
  },
  {
    q: "How is the trust score calculated?",
    a: "Scores range from 0 to 100 using weighted categories: Threat Intelligence (30%), Domain Age & RDAP (18%), SSL/TLS & HTTPS (16%), Customer Reviews (16%), Website Behavior & Infrastructure (10%), and Brand/Lookalike Heuristics (10%). Unavailable sources are excluded from the denominator rather than penalized—and confidence percentage transparently shows how much evidence was actually available.",
  },
  {
    q: "Does a high score guarantee safety?",
    a: "No automated tool can guarantee 100% safety. A newly compromised legitimate website or a zero-day scam may not yet appear in public threat databases. Always double-check the exact domain spelling and verify customer feedback before entering sensitive information.",
  },
  {
    q: "Which sources are used?",
    a: "TrustScan AI integrates official APIs and permitted live checks including Google Safe Browsing, VirusTotal, URLhaus, OpenPhish, PhishTank, WHOIS/RDAP, SSL/TLS certificate inspection, DNS records, and Trustpilot API (when configured). For platforms without free public APIs like ScamAdviser, Sitejabber, and Better Business Bureau, we do not scrape them; instead we display Data Unavailable along with a direct verification link.",
  },
  {
    q: "Why is information sometimes unavailable?",
    a: "Some external services require commercial API keys, enforce rate limits, or restrict access for certain country-code TLDs. Rather than fabricating results or marking a site safe by default, TrustScan AI explicitly labels missing responses as Data Unavailable and reduces the confidence percentage accordingly.",
  },
  {
    q: "Is the website free?",
    a: "Yes, scanning websites, viewing detailed reports, checking local scan history, and exporting CSV/PDF reports are completely free to use.",
  },
  {
    q: "Do I need an account?",
    a: "No. TrustScan AI requires zero login, sign-up, or registration for visitors. Your scan history is remembered locally in your browser using scan reference codes backed by PostgreSQL when connected.",
  },
  {
    q: "How can I report an incorrect result?",
    a: "Visit the Send Feedback page, choose 'Incorrect Scam Detection' or 'Incorrect Safe Detection', paste the website URL, and optionally attach a screenshot. Every submission receives a unique reference ID for administrator review.",
  },
];

export function HomeSections() {
  const [stats, setStats] = useState<{
    databaseConfigured: boolean;
    totalScans: number | null;
    totalWebsites: number | null;
    highTrustCount: number | null;
    riskyCount: number | null;
  } | null>(null);

  useEffect(() => {
    fetch("/api/stats")
      .then((r) => r.json())
      .then((d) => setStats(d))
      .catch(() => setStats(null));
  }, []);

  return (
    <>
      {/* Live Statistics Band */}
      <section className="border-y border-slate-800/70 bg-[#070c1b]/65 py-12">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-2 gap-6 lg:grid-cols-4">
            <div className="text-center">
              <div className="font-mono text-3xl font-bold text-white sm:text-4xl">100</div>
              <div className="mt-1 text-xs font-medium uppercase tracking-wider text-slate-400">
                Max URLs Per Bulk Scan
              </div>
            </div>
            <div className="text-center">
              <div className="font-mono text-3xl font-bold text-blue-400 sm:text-4xl">12</div>
              <div className="mt-1 text-xs font-medium uppercase tracking-wider text-slate-400">
                Integrated Sources &amp; Checks
              </div>
            </div>
            <div className="text-center">
              <div className="font-mono text-3xl font-bold text-emerald-400 sm:text-4xl">
                {stats?.databaseConfigured && stats.totalWebsites !== null
                  ? stats.totalWebsites.toLocaleString()
                  : "0"}
              </div>
              <div className="mt-1 text-xs font-medium uppercase tracking-wider text-slate-400">
                Websites Analyzed (DB)
              </div>
            </div>
            <div className="text-center">
              <div className="font-mono text-3xl font-bold text-violet-400 sm:text-4xl">
                {stats?.databaseConfigured && stats.totalScans !== null
                  ? stats.totalScans.toLocaleString()
                  : "Free"}
              </div>
              <div className="mt-1 text-xs font-medium uppercase tracking-wider text-slate-400">
                {stats?.databaseConfigured ? "Completed Bulk Scans" : "No Login Required"}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-blue-400">
            Process
          </p>
          <h2 className="mt-2 text-3xl font-bold tracking-tight text-white sm:text-4xl">
            How TrustScan AI Works
          </h2>
          <p className="mt-3 text-base text-slate-400">
            From raw URL list to transparent, evidence-backed risk reports in five clear steps.
          </p>
        </div>

        <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-5">
          {STEPS.map((step) => {
            const Icon = step.icon;
            return (
              <div
                key={step.num}
                className="surface-card-interactive rounded-2xl p-5 flex flex-col"
              >
                <div className="flex items-center justify-between">
                  <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-500/12 text-blue-400 ring-1 ring-blue-500/20">
                    <Icon className="h-5 w-5" />
                  </span>
                  <span className="font-mono text-xs font-bold text-slate-500">{step.num}</span>
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">{step.title}</h3>
                <p className="mt-2 text-xs leading-relaxed text-slate-400">{step.desc}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Features */}
      <section className="border-t border-slate-800/70 bg-[#070c1b]/50 py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-[0.16em] text-violet-400">
              Capabilities
            </p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight text-white sm:text-4xl">
              Built for Transparency and Security
            </h2>
            <p className="mt-3 text-base text-slate-400">
              Real technical checks paired with strict anti-hallucination AI analysis and zero fake data.
            </p>
          </div>

          <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => {
              const Icon = f.icon;
              return (
                <div key={f.title} className="surface-card-interactive rounded-2xl p-6">
                  <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500/15 to-violet-500/15 text-blue-300 ring-1 ring-white/10">
                    <Icon className="h-5 w-5" />
                  </span>
                  <h3 className="mt-4 text-lg font-semibold text-white">{f.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">{f.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Trusted Sources */}
      <section id="sources" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-[0.16em] text-emerald-400">
              Source Transparency
            </p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight text-white sm:text-4xl">
              Trusted Verification Sources
            </h2>
            <p className="mt-3 text-base text-slate-400">
              Every report shows which sources returned live data, which returned no threat, and
              which were unavailable—with direct links so you can independently confirm everything.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
            <Activity className="h-3.5 w-3.5" />
            No unauthorized scraping
          </span>
        </div>

        <div className="mt-10 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {SOURCES.map((s) => (
            <div
              key={s.name}
              className="rounded-xl border border-slate-800/80 bg-[#0a1022] px-4 py-3.5"
            >
              <div className="text-sm font-semibold text-white">{s.name}</div>
              <div className="mt-0.5 text-xs text-slate-400">{s.role}</div>
            </div>
          ))}
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="border-t border-slate-800/70 bg-[#070c1b]/50 py-20">
        <div className="mx-auto max-w-3xl px-4 sm:px-6 lg:px-8">
          <div className="text-center">
            <p className="text-xs font-semibold uppercase tracking-[0.16em] text-blue-400">
              FAQ
            </p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight text-white sm:text-4xl">
              Frequently Asked Questions
            </h2>
          </div>

          <div className="surface-card mt-10 rounded-2xl px-6">
            <Accordion type="single" collapsible>
              {FAQS.map((item, idx) => (
                <AccordionItem key={item.q} value={`faq-${idx}`}>
                  <AccordionTrigger>{item.q}</AccordionTrigger>
                  <AccordionContent>{item.a}</AccordionContent>
                </AccordionItem>
              ))}
            </Accordion>
          </div>
        </div>
      </section>

      {/* Send Feedback CTA */}
      <section className="mx-auto max-w-5xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="surface-card relative overflow-hidden rounded-3xl p-8 sm:p-12 text-center">
          <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-blue-600/25 to-violet-600/25 text-blue-300 ring-1 ring-white/10">
            <MessageSquare className="h-6 w-6" />
          </span>
          <h2 className="mt-5 text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Spotted an Incorrect Result or Want to Help?
          </h2>
          <p className="mx-auto mt-3 max-w-xl text-sm leading-relaxed text-slate-400 sm:text-base">
            Help us improve detection accuracy by reporting false positives, missing data, or
            suspicious sites. No account needed—every submission gets a tracked reference ID.
          </p>
          <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
            <Button asChild size="lg">
              <Link href="/feedback">
                Send Feedback
                <ArrowRight className="h-4 w-4" />
              </Link>
            </Button>
            <Button asChild variant="outline" size="lg">
              <Link href="/history">View Scan History</Link>
            </Button>
          </div>
        </div>
      </section>
    </>
  );
}
