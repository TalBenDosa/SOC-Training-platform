/**
 * GET /api/dashboard/org-companies: the college-authored live-feed companies a signed-in learner may train on,
 * as the dashboard shows them: their profile only (Stage B2, SEC-008). The browser used to read
 * content_companies itself, rows that carried the attack story with every answer field; now it reads this,
 * and from 0136 the story lives in a table no browser can read. A guest gets none.
 */
import { NextResponse } from "next/server";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { orgCompanyRows } from "@/lib/dashboard/shiftStore";

export const runtime = "nodejs";

const PROFILE_KEYS = ["id", "name", "industry", "hq", "size", "tagline", "description", "architecture"] as const;

export async function GET() {
  const user = await getAuthedUser();
  if (!user) return NextResponse.json({ companies: [] }, { headers: { "Cache-Control": "no-store" } });
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ companies: [] }, { status: 503 });
  const rows = await orgCompanyRows(admin, user);
  const companies = rows.map(r => {
    const prof = (r.content.profile ?? {}) as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const k of PROFILE_KEYS) if (prof[k] !== undefined) out[k] = prof[k];
    // Only the declared sources: never the noise, never the story.
    const arch = prof.architecture as { sources?: unknown } | undefined;
    out.architecture = { sources: Array.isArray(arch?.sources) ? arch!.sources : [] };
    return out;
  });
  return NextResponse.json({ companies }, { headers: { "Cache-Control": "no-store" } });
}
