import { NextResponse } from "next/server";
import { desc } from "drizzle-orm";
import { getAdminSession } from "@/lib/admin-auth";
import { getDb, isDatabaseConfigured } from "@/db";
import { feedback } from "@/db/schema";

export async function GET() {
  const session = await getAdminSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ databaseConfigured: false, items: [] });
  }

  try {
    const db = getDb();
    const items = await db
      .select()
      .from(feedback)
      .orderBy(desc(feedback.createdAt))
      .limit(100);

    return NextResponse.json({ databaseConfigured: true, items });
  } catch (err) {
    console.error("GET /api/admin/feedback error:", err);
    return NextResponse.json({ error: "Failed to load feedback" }, { status: 500 });
  }
}
