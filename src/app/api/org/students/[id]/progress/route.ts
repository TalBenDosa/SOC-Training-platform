/**
 * GET /api/org/students/[id]/progress — every practice activity of one learner, for an
 * org-admin / instructor: rooms, quizzes, lesson checks, scenarios, solo live shifts,
 * team exercises and EDR cases, newest first, in one timeline.
 *
 * Built by the same code as the learner's own Progress page (lib/progress/loadRaw +
 * buildProgress), so the manager and the learner see the same record.
 *
 * Scoped to the caller's OWN org: orgId comes from the JWT via requireOrgAdmin, and the
 * learner is verified to be a member of THAT org before any of their rows is read. Every
 * read is then filtered to that org, so activity from another org never shows here.
 */
import { NextResponse } from "next/server";
import { requireOrgAdmin } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { buildProgress, type RawRows, type TimelineItem } from "@/lib/progress/selfView";
import { loadUserScope } from "@/lib/progress/scope";
import { loadProgressRaw } from "@/lib/progress/loadRaw";
import { buildLiveShifts, type LiveShift, type SessionWithId, type ShiftRow } from "@/lib/org/liveShifts";

export const maxDuration = 30;

type Ctx = { params: Promise<{ id: string }> };

export interface StudentProgress {
  timeline: TimelineItem[];
  /** Solo Live SOC Dashboard shifts with their score, pass and written reports (lib/org/liveShifts). */
  live: LiveShift[];
}

export async function GET(_req: Request, { params }: Ctx) {
  const gate = await requireOrgAdmin("org.student_detail");
  if ("error" in gate) return gate.error;
  const orgId = gate.user.orgId;
  if (!orgId) return NextResponse.json({ error: "No organization in session." }, { status: 400 });
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ error: "Server not configured." }, { status: 503 });
  const { id } = await params;

  // The learner MUST belong to the caller's org — verified before any read. The platform
  // super-admin is hidden here as everywhere else in the org views.
  const { data: member } = await admin.from("org_members")
    .select("user_id, profiles(is_platform_admin)")
    .eq("org_id", orgId).eq("user_id", id).maybeSingle();
  const isPlatform = (member?.profiles as unknown as { is_platform_admin?: boolean } | null)?.is_platform_admin;
  if (!member || isPlatform) return NextResponse.json({ error: "No such student in your organization." }, { status: 404 });

  const scope = await loadUserScope(admin, id, orgId);
  let raw: RawRows;
  try {
    raw = await loadProgressRaw(admin, id, scope, "student progress");
  } catch (e) {
    console.error("[student progress] attempts read failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "Could not load this student's activity right now. Please try again." }, { status: 500 });
  }

  // The learner's solo shifts in THIS org (0116). A database without the table shows none.
  const shiftsRes = await admin.from("dashboard_shifts")
    .select("id, started_at, ended_at, difficulty, company_id, stories, session_id")
    .eq("org_id", orgId).eq("user_id", id)
    .order("started_at", { ascending: false }).limit(500);
  if (shiftsRes.error) console.error("[student progress] dashboard_shifts read failed:", shiftsRes.error.message);
  const live = buildLiveShifts((shiftsRes.data ?? []) as ShiftRow[], raw.incidents, raw.sessions as SessionWithId[]);

  const body: StudentProgress = { timeline: buildProgress(raw).activity.timeline, live };
  return NextResponse.json(body, { headers: { "Cache-Control": "private, no-store" } });
}
