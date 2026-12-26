-- TrustScan AI PostgreSQL Schema Migration (Neon Serverless PostgreSQL)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS "scans" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "scan_reference" varchar(32) NOT NULL,
  "total_urls" integer NOT NULL,
  "completed_urls" integer DEFAULT 0 NOT NULL,
  "scan_status" varchar(24) DEFAULT 'queued' NOT NULL,
  "pending_urls" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "failed_count" integer DEFAULT 0 NOT NULL,
  "error_log" text,
  "created_at" timestamptz DEFAULT now() NOT NULL,
  "updated_at" timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT "scans_total_urls_check" CHECK ("total_urls" >= 1 AND "total_urls" <= 100),
  CONSTRAINT "scans_completed_urls_check" CHECK ("completed_urls" >= 0 AND "completed_urls" <= "total_urls")
);

CREATE UNIQUE INDEX IF NOT EXISTS "scans_scan_reference_uidx" ON "scans" ("scan_reference");
CREATE INDEX IF NOT EXISTS "scans_created_at_idx" ON "scans" ("created_at");
CREATE INDEX IF NOT EXISTS "scans_status_idx" ON "scans" ("scan_status");

CREATE TABLE IF NOT EXISTS "websites" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "scan_id" uuid NOT NULL REFERENCES "scans"("id") ON DELETE CASCADE,
  "url" text NOT NULL,
  "domain" varchar(255) NOT NULL,
  "site_name" varchar(255) NOT NULL,
  "trust_score" integer NOT NULL,
  "risk_level" varchar(32) NOT NULL,
  "confidence" integer NOT NULL,
  "main_reason" text NOT NULL,
  "analysis_summary" text NOT NULL,
  "ai_explanation" text,
  "ai_generated" integer DEFAULT 0 NOT NULL,
  "positive_indicators" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "negative_indicators" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "score_breakdown" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "technical_data" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "recommendations" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "insufficient_evidence" integer DEFAULT 0 NOT NULL,
  "created_at" timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT "websites_trust_score_check" CHECK ("trust_score" >= 0 AND "trust_score" <= 100),
  CONSTRAINT "websites_confidence_check" CHECK ("confidence" >= 0 AND "confidence" <= 100)
);

CREATE INDEX IF NOT EXISTS "websites_scan_id_idx" ON "websites" ("scan_id");
CREATE INDEX IF NOT EXISTS "websites_domain_idx" ON "websites" ("domain");
CREATE INDEX IF NOT EXISTS "websites_risk_level_idx" ON "websites" ("risk_level");
CREATE INDEX IF NOT EXISTS "websites_trust_score_idx" ON "websites" ("trust_score");

CREATE TABLE IF NOT EXISTS "source_results" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "website_id" uuid NOT NULL REFERENCES "websites"("id") ON DELETE CASCADE,
  "source_name" varchar(120) NOT NULL,
  "source_category" varchar(48) DEFAULT 'security' NOT NULL,
  "source_status" varchar(32) NOT NULL,
  "source_result" text NOT NULL,
  "source_url" text,
  "details" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "checked_at" timestamptz DEFAULT now() NOT NULL
);

CREATE INDEX IF NOT EXISTS "source_results_website_id_idx" ON "source_results" ("website_id");
CREATE INDEX IF NOT EXISTS "source_results_source_name_idx" ON "source_results" ("source_name");

CREATE TABLE IF NOT EXISTS "feedback" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "reference_id" varchar(32) NOT NULL,
  "name" varchar(120),
  "email" varchar(255),
  "category" varchar(80) NOT NULL,
  "website_url" text,
  "message" text NOT NULL,
  "attachment_url" text,
  "attachment_name" varchar(255),
  "status" varchar(24) DEFAULT 'new' NOT NULL,
  "submission_hash" varchar(64),
  "admin_notes" text,
  "created_at" timestamptz DEFAULT now() NOT NULL,
  "updated_at" timestamptz DEFAULT now() NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS "feedback_reference_id_uidx" ON "feedback" ("reference_id");
CREATE INDEX IF NOT EXISTS "feedback_status_idx" ON "feedback" ("status");
CREATE INDEX IF NOT EXISTS "feedback_created_at_idx" ON "feedback" ("created_at");
CREATE INDEX IF NOT EXISTS "feedback_submission_hash_idx" ON "feedback" ("submission_hash");

CREATE TABLE IF NOT EXISTS "admin_users" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "email" varchar(255) NOT NULL,
  "password_hash" text NOT NULL,
  "created_at" timestamptz DEFAULT now() NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS "admin_users_email_uidx" ON "admin_users" ("email");
