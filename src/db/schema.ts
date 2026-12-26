import {
  pgTable,
  uuid,
  varchar,
  integer,
  text,
  timestamp,
  jsonb,
  index,
  uniqueIndex,
  check,
} from "drizzle-orm/pg-core";
import { sql } from "drizzle-orm";

export const scans = pgTable(
  "scans",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    scanReference: varchar("scan_reference", { length: 32 }).notNull(),
    totalUrls: integer("total_urls").notNull(),
    completedUrls: integer("completed_urls").notNull().default(0),
    scanStatus: varchar("scan_status", { length: 24 }).notNull().default("queued"),
    pendingUrls: jsonb("pending_urls").$type<string[]>().notNull().default([]),
    failedCount: integer("failed_count").notNull().default(0),
    errorLog: text("error_log"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("scans_scan_reference_uidx").on(table.scanReference),
    index("scans_created_at_idx").on(table.createdAt),
    index("scans_status_idx").on(table.scanStatus),
    check("scans_total_urls_check", sql`${table.totalUrls} >= 1 AND ${table.totalUrls} <= 100`),
    check("scans_completed_urls_check", sql`${table.completedUrls} >= 0 AND ${table.completedUrls} <= ${table.totalUrls}`),
  ]
);

export const websites = pgTable(
  "websites",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    scanId: uuid("scan_id")
      .notNull()
      .references(() => scans.id, { onDelete: "cascade" }),
    url: text("url").notNull(),
    domain: varchar("domain", { length: 255 }).notNull(),
    siteName: varchar("site_name", { length: 255 }).notNull(),
    trustScore: integer("trust_score").notNull(),
    riskLevel: varchar("risk_level", { length: 32 }).notNull(),
    confidence: integer("confidence").notNull(),
    mainReason: text("main_reason").notNull(),
    analysisSummary: text("analysis_summary").notNull(),
    aiExplanation: text("ai_explanation"),
    aiGenerated: integer("ai_generated").notNull().default(0),
    positiveIndicators: jsonb("positive_indicators").$type<string[]>().notNull().default([]),
    negativeIndicators: jsonb("negative_indicators").$type<string[]>().notNull().default([]),
    scoreBreakdown: jsonb("score_breakdown")
      .$type<
        Array<{
          category: string;
          weight: number;
          score: number | null;
          status: string;
          note: string;
        }>
      >()
      .notNull()
      .default([]),
    technicalData: jsonb("technical_data")
      .$type<Record<string, unknown>>()
      .notNull()
      .default({}),
    recommendations: jsonb("recommendations").$type<string[]>().notNull().default([]),
    insufficientEvidence: integer("insufficient_evidence").notNull().default(0),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("websites_scan_id_idx").on(table.scanId),
    index("websites_domain_idx").on(table.domain),
    index("websites_risk_level_idx").on(table.riskLevel),
    index("websites_trust_score_idx").on(table.trustScore),
    check("websites_trust_score_check", sql`${table.trustScore} >= 0 AND ${table.trustScore} <= 100`),
    check("websites_confidence_check", sql`${table.confidence} >= 0 AND ${table.confidence} <= 100`),
  ]
);

export const sourceResults = pgTable(
  "source_results",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    websiteId: uuid("website_id")
      .notNull()
      .references(() => websites.id, { onDelete: "cascade" }),
    sourceName: varchar("source_name", { length: 120 }).notNull(),
    sourceCategory: varchar("source_category", { length: 48 }).notNull().default("security"),
    sourceStatus: varchar("source_status", { length: 32 }).notNull(),
    sourceResult: text("source_result").notNull(),
    sourceUrl: text("source_url"),
    details: jsonb("details").$type<Record<string, unknown>>().notNull().default({}),
    checkedAt: timestamp("checked_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("source_results_website_id_idx").on(table.websiteId),
    index("source_results_source_name_idx").on(table.sourceName),
  ]
);

export const feedback = pgTable(
  "feedback",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    referenceId: varchar("reference_id", { length: 32 }).notNull(),
    name: varchar("name", { length: 120 }),
    email: varchar("email", { length: 255 }),
    category: varchar("category", { length: 80 }).notNull(),
    websiteUrl: text("website_url"),
    message: text("message").notNull(),
    attachmentUrl: text("attachment_url"),
    attachmentName: varchar("attachment_name", { length: 255 }),
    status: varchar("status", { length: 24 }).notNull().default("new"),
    submissionHash: varchar("submission_hash", { length: 64 }),
    adminNotes: text("admin_notes"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("feedback_reference_id_uidx").on(table.referenceId),
    index("feedback_status_idx").on(table.status),
    index("feedback_created_at_idx").on(table.createdAt),
    index("feedback_submission_hash_idx").on(table.submissionHash),
  ]
);

export const adminUsers = pgTable(
  "admin_users",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    email: varchar("email", { length: 255 }).notNull(),
    passwordHash: text("password_hash").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("admin_users_email_uidx").on(table.email)]
);

export type ScanRow = typeof scans.$inferSelect;
export type WebsiteRow = typeof websites.$inferSelect;
export type SourceResultRow = typeof sourceResults.$inferSelect;
export type FeedbackRow = typeof feedback.$inferSelect;
export type AdminUserRow = typeof adminUsers.$inferSelect;
