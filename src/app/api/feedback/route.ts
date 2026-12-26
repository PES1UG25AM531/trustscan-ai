import { NextResponse } from "next/server";
import { and, eq, gt } from "drizzle-orm";
import { z } from "zod";
import { getDb, isDatabaseConfigured } from "@/db";
import { feedback } from "@/db/schema";
import { generateReference, sha256 } from "@/lib/utils";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

const ALLOWED_CATEGORIES = [
  "Incorrect Scam Detection",
  "Incorrect Safe Detection",
  "Website Analysis Issue",
  "Missing Website Information",
  "Feature Suggestion",
  "Bug Report",
  "General Feedback",
] as const;

const ALLOWED_MIME_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "text/plain",
  "application/pdf",
]);

const MAX_FILE_BYTES = 5 * 1024 * 1024;

const feedbackSchema = z.object({
  name: z.string().max(120).optional().nullable(),
  email: z
    .string()
    .max(255)
    .optional()
    .nullable()
    .refine((v) => !v || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v), "Invalid email address"),
  category: z.enum(ALLOWED_CATEGORIES),
  websiteUrl: z
    .string()
    .max(2048)
    .optional()
    .nullable(),
  message: z.string().min(10, "Please provide at least 10 characters.").max(4000),
});

export async function POST(req: Request) {
  const ip = getClientIp(req);
  const rl = checkRateLimit(`feedback:${ip}`, 10, 10 * 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Too many feedback submissions. Please try again in ${rl.resetInSec}s.` },
      { status: 429 }
    );
  }

  let rawData: Record<string, string | null> = {};
  let attachmentName: string | null = null;
  let attachmentUrl: string | null = null;

  const contentType = req.headers.get("content-type") ?? "";
  if (contentType.includes("multipart/form-data")) {
    const form = await req.formData();
    rawData = {
      name: String(form.get("name") ?? "").trim() || null,
      email: String(form.get("email") ?? "").trim() || null,
      category: String(form.get("category") ?? "").trim() || null,
      websiteUrl: String(form.get("websiteUrl") ?? "").trim() || null,
      message: String(form.get("message") ?? "").trim(),
    };

    const file = form.get("attachment");
    if (file && file instanceof File && file.size > 0) {
      if (file.size > MAX_FILE_BYTES) {
        return NextResponse.json(
          { error: "Attachment must be 5 MB or smaller." },
          { status: 400 }
        );
      }
      if (!ALLOWED_MIME_TYPES.has(file.type)) {
        return NextResponse.json(
          { error: "Allowed attachments: PNG, JPEG, WebP, GIF, PDF, or TXT." },
          { status: 400 }
        );
      }
      attachmentName = file.name.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120);

      // Persist small safe attachments directly as data URI only for images under 400KB if Blob isn't configured
      const buffer = Buffer.from(await file.arrayBuffer());
      const blobToken = process.env.BLOB_READ_WRITE_TOKEN?.trim();
      if (blobToken) {
        try {
          const uploadRes = await fetch(
            `https://blob.vercel-storage.com/feedback/${Date.now()}-${attachmentName}`,
            {
              method: "PUT",
              headers: {
                Authorization: `Bearer ${blobToken}`,
                "Content-Type": file.type,
              },
              body: buffer,
            }
          );
          if (uploadRes.ok) {
            const uploaded = (await uploadRes.json()) as { url?: string };
            attachmentUrl = uploaded.url ?? null;
          }
        } catch {
          // Leave attachmentUrl null and keep filename note
        }
      } else if (file.type.startsWith("image/") && buffer.byteLength <= 400_000) {
        attachmentUrl = `data:${file.type};base64,${buffer.toString("base64")}`;
      }
    }
  } else {
    try {
      const json = await req.json();
      rawData = {
        name: typeof json.name === "string" ? json.name.trim() || null : null,
        email: typeof json.email === "string" ? json.email.trim() || null : null,
        category: typeof json.category === "string" ? json.category.trim() : null,
        websiteUrl: typeof json.websiteUrl === "string" ? json.websiteUrl.trim() || null : null,
        message: typeof json.message === "string" ? json.message.trim() : "",
      };
    } catch {
      return NextResponse.json({ error: "Invalid request body." }, { status: 400 });
    }
  }

  const parsed = feedbackSchema.safeParse(rawData);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message ?? "Please complete all required fields." },
      { status: 400 }
    );
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json(
      {
        error:
          "Feedback database (DATABASE_URL / Neon PostgreSQL) is not configured yet on this deployment. Please configure DATABASE_URL to persist submissions.",
        databaseConfigured: false,
      },
      { status: 503 }
    );
  }

  const hashPayload = `${parsed.data.category}|${parsed.data.websiteUrl ?? ""}|${parsed.data.message.toLowerCase().trim()}`;
  const submissionHash = sha256(hashPayload);
  const referenceId = generateReference("FB");

  try {
    const db = getDb();
    const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000);
    const duplicate = await db
      .select({ id: feedback.id, referenceId: feedback.referenceId })
      .from(feedback)
      .where(
        and(
          eq(feedback.submissionHash, submissionHash),
          gt(feedback.createdAt, tenMinAgo)
        )
      )
      .limit(1);

    if (duplicate[0]) {
      return NextResponse.json(
        {
          error: `This feedback was already submitted recently (Reference: ${duplicate[0].referenceId}).`,
          referenceId: duplicate[0].referenceId,
        },
        { status: 409 }
      );
    }

    const [inserted] = await db
      .insert(feedback)
      .values({
        referenceId,
        name: parsed.data.name || null,
        email: parsed.data.email || null,
        category: parsed.data.category,
        websiteUrl: parsed.data.websiteUrl || null,
        message: parsed.data.message,
        attachmentName,
        attachmentUrl,
        submissionHash,
        status: "new",
      })
      .returning();

    return NextResponse.json(
      {
        success: true,
        referenceId: inserted.referenceId,
        createdAt: inserted.createdAt.toISOString(),
      },
      { status: 201 }
    );
  } catch (err) {
    console.error("POST /api/feedback error:", err);
    return NextResponse.json(
      { error: "Unable to save feedback right now." },
      { status: 500 }
    );
  }
}
