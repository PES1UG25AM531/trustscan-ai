import Link from "next/link";
import { Lock } from "lucide-react";
import { Logo } from "./logo";

export function Footer() {
  return (
    <footer className="border-t border-slate-800/80 bg-[#040712]">
      <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8">
        <div className="grid gap-10 md:grid-cols-4">
          <div className="md:col-span-2">
            <Logo />
            <p className="mt-4 max-w-md text-sm leading-relaxed text-slate-400">
              PHISHGUARD X helps you check websites before trusting them with your data or money.
              No account or registration required. Every score transparently lists the exact
              sources checked and distinguishes confirmed findings from automated risk indicators.
            </p>
            <p className="mt-4 text-xs text-slate-500">
              Disclaimer: Automated trust scores summarize available public and API-verified
              evidence. A high score never guarantees 100% safety, and unavailable sources are never
              treated as safe.
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-300">
              Platform
            </h3>
            <ul className="mt-4 space-y-2.5 text-sm text-slate-400">
              <li>
                <Link href="/#scanner" className="hover:text-white transition-colors">
                  Bulk URL Scanner
                </Link>
              </li>
              <li>
                <Link href="/#how-it-works" className="hover:text-white transition-colors">
                  How It Works
                </Link>
              </li>
              <li>
                <Link href="/#sources" className="hover:text-white transition-colors">
                  Trusted Sources
                </Link>
              </li>
              <li>
                <Link href="/history" className="hover:text-white transition-colors">
                  Scan History
                </Link>
              </li>
            </ul>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-300">
              Support
            </h3>
            <ul className="mt-4 space-y-2.5 text-sm text-slate-400">
              <li>
                <Link href="/feedback" className="hover:text-white transition-colors">
                  Send Feedback
                </Link>
              </li>
              <li>
                <Link href="/#faq" className="hover:text-white transition-colors">
                  FAQ
                </Link>
              </li>
              <li>
                <Link
                  href="/admin"
                  className="inline-flex items-center gap-1.5 text-slate-500 hover:text-slate-300 transition-colors"
                >
                  <Lock className="h-3 w-3" />
                  Admin Console
                </Link>
              </li>
            </ul>
          </div>
        </div>

        <div className="mt-12 flex flex-col items-start justify-between gap-3 border-t border-slate-800/70 pt-6 text-xs text-slate-500 sm:flex-row sm:items-center">
          <p>© {new Date().getFullYear()} PHISHGUARD X. Check Before You Trust.</p>
          <p>Protected with SSRF defenses, strict source attribution, and encrypted HTTPS.</p>
        </div>
      </div>
    </footer>
  );
}
