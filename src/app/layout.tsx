import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { Navbar } from "@/components/navbar";
import { Footer } from "@/components/footer";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "TrustScan AI — Check Before You Trust | Website Scam Detector",
  description:
    "Scan up to 100 websites at once. Discover suspicious websites, verify security reputation across trusted databases, inspect SSL and domain age, and get transparent 0–100 trust scores.",
  keywords: [
    "website scam detector",
    "bulk URL scanner",
    "trust score checker",
    "phishing URL checker",
    "VirusTotal scanner",
    "Safe Browsing",
    "TrustScan AI",
  ],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable} dark`}>
      <body className="min-h-screen flex flex-col bg-[#040712] text-slate-100 antialiased selection:bg-blue-500/30 selection:text-white">
        <Navbar />
        <main className="flex-1">{children}</main>
        <Footer />
      </body>
    </html>
  );
}
