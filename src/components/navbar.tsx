"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { History, Menu, MessageSquare, Shield, X } from "lucide-react";
import { Logo } from "./logo";
import { cn } from "@/lib/utils";

const NAV_LINKS = [
  { href: "/#scanner", label: "Scanner" },
  { href: "/#how-it-works", label: "How It Works" },
  { href: "/#sources", label: "Sources" },
  { href: "/history", label: "History", icon: History },
  { href: "/feedback", label: "Feedback", icon: MessageSquare },
  { href: "/#faq", label: "FAQ" },
];

export function Navbar() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);

  return (
    <header className="sticky top-0 z-50 border-b border-slate-800/70 bg-[#040712]/80 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <Link href="/" className="transition-opacity hover:opacity-90" onClick={() => setOpen(false)}>
          <Logo />
        </Link>

        {/* Desktop navigation — intentionally NO login/signup */}
        <nav className="hidden items-center gap-1 md:flex" aria-label="Primary navigation">
          {NAV_LINKS.map((item) => {
            const active =
              item.href !== "/#scanner" &&
              !item.href.startsWith("/#") &&
              pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "rounded-lg px-3.5 py-2 text-sm font-medium transition-colors",
                  active
                    ? "bg-blue-500/12 text-blue-300"
                    : "text-slate-300 hover:bg-slate-800/60 hover:text-white"
                )}
              >
                {item.label}
              </Link>
            );
          })}
          <Link
            href="/#scanner"
            className="ml-3 inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2 text-sm font-semibold text-white shadow-md shadow-blue-950/50 transition-all hover:from-blue-500 hover:to-violet-500"
          >
            <Shield className="h-3.5 w-3.5" />
            Scan Now
          </Link>
        </nav>

        <button
          type="button"
          className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 text-slate-300 hover:bg-slate-800/70 hover:text-white md:hidden"
          onClick={() => setOpen((v) => !v)}
          aria-label="Toggle navigation menu"
          aria-expanded={open}
        >
          {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {open && (
        <div className="border-t border-slate-800/80 bg-[#070c1b] px-4 py-4 md:hidden">
          <div className="flex flex-col gap-1">
            {NAV_LINKS.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                className="rounded-lg px-3.5 py-2.5 text-sm font-medium text-slate-200 hover:bg-slate-800/70 hover:text-white"
              >
                {item.label}
              </Link>
            ))}
            <Link
              href="/#scanner"
              onClick={() => setOpen(false)}
              className="mt-2 inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-violet-600 px-4 py-2.5 text-sm font-semibold text-white"
            >
              <Shield className="h-4 w-4" />
              Scan Websites Free
            </Link>
          </div>
        </div>
      )}
    </header>
  );
}
