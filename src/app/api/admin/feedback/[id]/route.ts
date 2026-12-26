import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getAdminSession } from "@/lib/admin-auth";
import { getDb, isDatabaseConfigured } from "@/db";
import { feedback } from "@/db/schema";

const patchSchema = z.object({
  status: z.enum(["new", "reviewing", "resolved", "dismissed"]),
  adminNotes: z.string().max(2000).optional(),
});

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function PATCH(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getAdminSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (!isDatabaseConfigured()) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  const { id } = await context.params;
  if (!UUID_REGEX.test(id)) {
    return NextResponse.json({ error: "Invalid feedback ID" }, { status: 400 });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const parsed = patchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid status value" }, { status: 400 });
  }

  try {
    const db = getDb();
    const [updated] = await db
      .update(feedback)
      .set({
        status: parsed.data.status,
        ...(parsed.data.adminNotes !== undefined ? { adminNotes: parsed.data.adminNotes } : {}),
        updatedAt: new Date(),
      })
      .where(eq(feedback.id, id))
      .returning();

    if (!updated) {
      return NextResponse.json({ error: "Feedback item not found" }, { status: 404 });
    }

    return NextResponse.json({ item: updated });
  } catch (err) {
    console.error("PATCH /api/admin/feedback/[id] error:", err);
    return NextResponse.json({ error: "Failed to update feedback" }, { status: 500 });
  }
}
