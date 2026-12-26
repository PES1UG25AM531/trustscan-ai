import { NextResponse } from "next/server";
import { z } from "zod";
import { analyzeSingleWebsite } from "@/lib/scanners/engine";
import { MAX_URLS_PER_SCAN, normalizeInputUrl } from "@/lib/url-validator";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

export const maxDuration = 60;

const batchSchema = z.object({
  urls: z.array(z.string().min(1).max(2048)).min(1).max(10),
});

export async function POST(req: Request) {
  const ip = getClientIp(req);
  const rl = checkRateLimit(`analyze-batch:${ip}`, 60, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Rate limit exceeded. Please wait ${rl.resetInSec}s.` },
      { status: 429 }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const parsed = batchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: `Provide between 1 and 10 URLs per chunk (max ${MAX_URLS_PER_SCAN} per scan).` },
      { status: 400 }
    );
  }

  const validUrls: string[] = [];
  const rejected: Array<{ url: string; reason: string }> = [];
  const seen = new Set<string>();

  for (const raw of parsed.data.urls) {
    const n = normalizeInputUrl(raw);
    if (!n.url) {
      rejected.push({ url: raw, reason: n.reason ?? "Invalid URL" });
      continue;
    }
    const key = n.url.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    validUrls.push(n.url);
  }

  const settled = await Promise.allSettled(
    validUrls.map((url) => analyzeSingleWebsite(url))
  );

  const reports = [];
  const failed: Array<{ url: string; error: string }> = [];

  for (let i = 0; i < settled.length; i++) {
    const s = settled[i];
    if (s.status === "fulfilled") {
      reports.push(s.value);
    } else {
      failed.push({
        url: validUrls[i],
        error: s.reason instanceof Error ? s.reason.message : "Analysis failed",
      });
    }
  }

  return NextResponse.json({
    reports,
    failed,
    rejected,
  });
}
