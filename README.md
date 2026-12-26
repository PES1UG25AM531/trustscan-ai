# TrustScan AI — Check Before You Trust

AI-powered bulk website scam detection platform built with **Next.js (App Router)**, **TypeScript**, **Tailwind CSS**, **Recharts**, **Neon Serverless PostgreSQL**, **Drizzle ORM**, and **Google Gemini API**.

## Key Features
- **No User Login / Sign-Up**: Visitors immediately scan up to **100 URLs** at once via paste, one-per-line, or `.TXT`/`.CSV` upload.
- **Multi-Source Detection Engine**:
  - **Technical (Live, no API key required)**: WHOIS/RDAP domain age & registrar, TLS/SSL certificate inspection, DNS & SPF/DMARC checks, SSRF-safe HTTP status & redirect chain checks.
  - **Threat Intelligence**: OpenPhish live community feed, plus official API support for Google Safe Browsing, VirusTotal v3, URLhaus (abuse.ch), and PhishTank.
  - **Reputation & Reviews**: Official Trustpilot API integration when configured, plus transparent `Data Unavailable` statuses with direct verification links for ScamAdviser, Sitejabber, and BBB (no unauthorized scraping).
  - **Heuristics**: Punycode/IDN, edit-distance typosquatting, brand impersonation, and phishing-keyword indicators clearly marked as automated heuristics.
- **Grounded Google Gemini AI Analysis**: Explains actual collected evidence without inventing reviews, ratings, or security reports.
- **Transparent 0–100 Trust Score & Confidence %**: Weighted scoring across available dimensions only — new sites and sites with missing review data are not automatically flagged as scams.
- **Exports & History**: CSV export (formula-safe), bulk PDF & individual PDF report generation, and localStorage-backed scan history referencing Neon DB records.
- **Feedback System & Separate Admin Console (`/admin`)**: Secure bcryptjs + HS256 JWT HttpOnly admin session for monitoring metrics, scans, failed scans, API health, and feedback status updates.
- **Security Hardening**: SSRF protection (blocks RFC1918 private IPs, loopback, link-local, cloud metadata endpoints, and re-validates every redirect hop), rate limiting, Zod validation, security headers, and strict server-side secret handling.

## Database Setup (Neon PostgreSQL)
1. Copy `.env.example` to `.env.local` and set `DATABASE_URL` to your Neon Serverless PostgreSQL connection string.
2. Run the migration SQL (`drizzle/0000_init.sql`) or push with Drizzle Kit:
   ```bash
   npx drizzle-kit push
   ```

## Admin Password Hash Generation
```bash
node -e "console.log(require('bcryptjs').hashSync('YOUR_STRONG_PASSWORD', 12))"
```
Set `ADMIN_EMAIL`, `ADMIN_PASSWORD_HASH`, and a random 32+ char `ADMIN_SESSION_SECRET` in your environment.
