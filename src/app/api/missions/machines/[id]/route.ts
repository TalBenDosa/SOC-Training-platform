import { NextResponse } from "next/server";
import { getMachine } from "@/lib/missions/machines";
import { paramOf } from "@/lib/http/params";

export const runtime = "nodejs";

/**
 * A mission's analysis-workstation image: the evidence files the in-browser
 * shell (src/lib/machine) runs over. Public like the rooms themselves (guests
 * play rooms too) and identical for everyone, so it caches. It holds evidence
 * only; the answers stay in the mission's server-only fields.
 */
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const image = getMachine(paramOf(id));
  if (!image) return NextResponse.json({ error: "Machine not found." }, { status: 404 });
  return NextResponse.json(image, { headers: { "Cache-Control": "public, max-age=3600, stale-while-revalidate=86400" } });
}
