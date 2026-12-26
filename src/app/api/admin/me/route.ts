import { NextResponse } from "next/server";
import { getAdminSession, isAdminAuthConfigured } from "@/lib/admin-auth";

export async function GET() {
  const session = await getAdminSession();
  return NextResponse.json({
    configured: isAdminAuthConfigured(),
    authenticated: Boolean(session),
    email: session?.email ?? null,
  });
}
