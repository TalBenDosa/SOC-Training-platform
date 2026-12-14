/**
 * GET /api/me/progress — the signed-in learner's own Progress page (Progress v2).
 *
 * Every read is the caller's own rows AND their current organisation only (iron rule:
 * nothing from one org or environment shows in another). The user id comes from the
 * session, never from a parameter. Tables that a database may not have yet (0101) read
 * as empty instead of failing the page. Answer-free: mistakes with their answers come
 * from /api/me/mistakes under the reveal rule. The rows are loaded by
 * lib/progress/loadRaw, shared with the org-admin student view.
 */
import { NextResponse } from "next/server";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { buildProgress, type RawRows } from "@/lib/progress/selfView";
import { loadSelfScope } from "@/lib/progress/scope";
import { loadProgressRaw } from "@/lib/progress/loadRaw";

export const maxDuration = 30;

export async function GET(req: Request) {
  const days = Number(new URL(req.url).searchParams.get("days") ?? "7");
  const user = await getAuthedUser();
  if (!user) return NextResponse.json({ error: "Sign in to see your progress.", guest: true }, { status: 401 });
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ error: "Progress storage isn't configured." }, { status: 503 });

  const scope = await loadSelfScope(admin, user);
  let raw: RawRows;
  try {
    raw = await loadProgressRaw(admin, user.id, scope, "me/progress");
  } catch (e) {
    console.error("[me/progress] attempts read failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "Couldn't load your answers right now. Please try again." }, { status: 500 });
  }

  const payload = buildProgress(raw, { periodDays: Number.isFinite(days) ? days : 7 });
  return NextResponse.json(payload, { headers: { "Cache-Control": "private, no-store" } });
}
