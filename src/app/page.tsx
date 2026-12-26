import { CheckCircle2, Lock, ShieldCheck, Zap } from "lucide-react";
import { BulkScanner } from "@/components/bulk-scanner";
import { HomeSections } from "@/components/home-sections";

export default function HomePage() {
  return (
    <div>
      {/* Hero + Prominent Bulk URL Scanner */}
      <section className="hero-glow relative px-4 pb-20 pt-14 sm:px-6 sm:pt-20 lg:px-8">
        <div className="mx-auto max-w-5xl text-center">
          <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/25 bg-blue-500/10 px-3.5 py-1 text-xs font-medium text-blue-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            AI-Powered Website Scam Detector · Free &amp; No Login
          </div>

          <h1 className="mt-6 text-4xl font-extrabold tracking-tight text-white sm:text-6xl leading-[1.08]">
            Check Before You Trust.
          </h1>

          <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
            Scan up to 100 websites at once. Discover suspicious websites, verify security
            reputation, and understand whether a website deserves your trust.
          </p>

          <div className="mt-6 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              No account or signup
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Zap className="h-3.5 w-3.5 text-blue-400" />
              Up to 100 URLs simultaneously
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-violet-400" />
              Verified source attribution
            </span>
          </div>
        </div>

        <div className="mt-10">
          <BulkScanner />
        </div>
      </section>

      <HomeSections />
    </div>
  );
}
