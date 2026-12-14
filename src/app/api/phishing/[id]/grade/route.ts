import { NextResponse } from "next/server";
import { z } from "zod";
import { getPhishKey } from "@/lib/phishing/keys";
import { getPhishCase } from "@/lib/phishing/cases";
import { gradePhish, MAX_CLEAR_REASONS_PER_SPOT, MAX_LABELS_PER_SPOT, type PhishGradeResult } from "@/lib/phishing/grade";
import { phishXp } from "@/lib/phishing/xp";
import { CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, type Level } from "@/lib/phishing/types";
import { getAuthedUser, type AuthedUser } from "@/lib/auth/apiGuard";
import { featuresForOrg } from "@/lib/brand/server";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { isMissingSchema } from "@/lib/progress/record";
import { stampResults } from "@/lib/phishing/verify";
import { isPhishTutorial } from "@/lib/phishing/tutorial";

export const runtime = "nodejs";

// The answer key lives only here (server). The browser sends its findings and gets the
// grade and the debrief back; it never holds the key before it submits. Auth and rate
// limiting come from the middleware (default-deny for /api/*). No AI.
//
// XP (W2-6, Tal 2026-12-11): credited once per learner and case, from the FIRST graded attempt,
// through record_phishing_attempt() (migration 0156, service role only). Later attempts are
// graded and counted but never change the XP. Guests and the practice case get the grade with
// xp: null. A signed-in attempt that cannot be recorded gets 503 and no debrief (review M-2).
const Spot = z.string().min(1).max(40);
const Target = z.string().trim().min(1).max(300);
const ActionId = z.enum(Object.keys(RESPONSE_ACTIONS) as [keyof typeof RESPONSE_ACTIONS, ...(keyof typeof RESPONSE_ACTIONS)[]]);
const Body = z.object({
  verdict: z.enum(["malicious", "spam", "legitimate"]),
  // One entry per label; a spot may carry up to three different labels.
  flags: z.array(z.object({
    spot: Spot,
    type: z.enum(Object.keys(INDICATOR_TYPES) as [keyof typeof INDICATOR_TYPES, ...(keyof typeof INDICATOR_TYPES)[]]),
  })).max(120).superRefine((xs, ctx) => {
    const n = new Map<string, number>();
    const seen = new Set<string>();
    for (const x of xs) {
      const k = `${x.spot}\u0000${x.type}`;
      if (seen.has(k)) { ctx.addIssue({ code: "custom", message: "same label twice on a spot" }); return; }
      seen.add(k);
      n.set(x.spot, (n.get(x.spot) ?? 0) + 1);
      if (n.get(x.spot)! > MAX_LABELS_PER_SPOT) { ctx.addIssue({ code: "custom", message: "too many labels on a spot" }); return; }
    }
  }),
  // One entry per reason; a spot may carry up to two different reasons (R2 G7).
  clears: z.array(z.object({
    spot: Spot,
    reason: z.enum(Object.keys(CLEAR_REASONS) as [keyof typeof CLEAR_REASONS, ...(keyof typeof CLEAR_REASONS)[]]),
  })).max(120).superRefine((xs, ctx) => {
    const n = new Map<string, number>();
    const seen = new Set<string>();
    for (const x of xs) {
      const k = `${x.spot}\u0000${x.reason}`;
      if (seen.has(k)) { ctx.addIssue({ code: "custom", message: "same reason twice on a spot" }); return; }
      seen.add(k);
      n.set(x.spot, (n.get(x.spot) ?? 0) + 1);
      if (n.get(x.spot)! > MAX_CLEAR_REASONS_PER_SPOT) { ctx.addIssue({ code: "custom", message: "too many reasons on a spot" }); return; }
    }
  }).optional(),
  auth: z.object({
    sendingIp: z.string().max(64), envelopeDomain: z.string().max(255), fromDomain: z.string().max(255), dkimDomain: z.string().max(255),
    spfAuthorizes: z.boolean(), dkimValid: z.boolean(), spfAligned: z.boolean(), dkimAligned: z.boolean(),
    dmarcPolicy: z.enum(["none", "quarantine", "reject", "no record"]),
    dmarcResult: z.enum(["pass", "fail", "none"]),
  }).partial().optional(),
  // Plain ids, or { action, targets } at advanced and expert (W2-4).
  actions: z.array(z.union([ActionId, z.object({ action: ActionId, targets: z.array(Target).max(12).optional() })])).max(24),
  scope: z.object({
    recipients: z.array(Target).max(60), accounts: z.array(Target).max(60), hosts: z.array(Target).max(60),
  }).partial().optional(),
  // R7: at expert, which chosen action comes first.
  first: ActionId.optional(),
});

export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const key = getPhishKey(id);
  const c = getPhishCase(id);
  if (!key || !c) return NextResponse.json({ error: "Not found." }, { status: 404 });
  let body: unknown;
  try { body = await req.json(); } catch { return NextResponse.json({ error: "Invalid JSON." }, { status: 400 }); }
  const parsed = Body.safeParse(body);
  if (!parsed.success) return NextResponse.json({ error: "Invalid submission." }, { status: 400 });
  // One entry per action: the first one wins, later repeats are dropped.
  const seen = new Set<string>();
  const actions = parsed.data.actions.filter(a => { const n = typeof a === "string" ? a : a.action; if (seen.has(n)) return false; seen.add(n); return true; });
  // Release security review M-1: the plan gate applies to the API too, not only the page layout.
  // Same rule as requireFeature: guests, members without an org and the platform super-admin pass.
  const user = await getAuthedUser();
  if (user && !user.isPlatformAdmin && user.orgId && !(await featuresForOrg(user.orgId)).phishing) {
    return NextResponse.json({ error: "Phishing Investigation is not part of your plan." }, { status: 403 });
  }
  const r: PhishGradeResult = gradePhish(key, { ...parsed.data, actions }, c.level);
  // W2-1: the debrief shows our gateway's stamp at every level, after grading.
  // R3 playtest: only the result lines (Authentication-Results, Received-SPF), not the hop or ARC lines.
  if (c.artifact.kind === "email" && c.artifact.gateway?.stamp) r.gatewayStamp = stampResults(c.artifact.gateway.stamp);
  // The practice case (tutorial.ts) is graded for its debrief but never credited or recorded.
  if (isPhishTutorial(id) || !user) { r.xp = null; return NextResponse.json(r); }
  // Release security review M-2: a signed-in learner's attempt is recorded BEFORE the debrief
  // (which carries the answers) is returned. If it cannot be recorded, no debrief: otherwise a
  // later attempt, made with the answers known, would count as the first and earn full XP.
  const credited = await creditXp(user, id, c.level, r.score);
  if (credited === "failed") return NextResponse.json({ error: "Could not save your attempt. Please try again." }, { status: 503 });
  r.xp = credited;
  return NextResponse.json(r);
}

/** First attempt only: the database keeps the first score and its XP; later calls only count. */
async function creditXp(user: AuthedUser, caseId: string, level: Level, score: number): Promise<PhishGradeResult["xp"] | "failed"> {
  const admin = getSupabaseAdminClient();
  if (!admin) { console.error("[phishing grade] no admin client: attempt not recorded"); return "failed"; }
  const { data, error } = await admin.rpc("record_phishing_attempt", {
    p_user: user.id, p_case: caseId, p_org: user.orgId ?? null, p_score: Math.round(score), p_xp: phishXp(level, score),
  });
  if (error) {
    console.error("[phishing grade] record_phishing_attempt failed:", isMissingSchema(error) ? "migration 0156 missing" : error.message);
    return "failed";
  }
  const row = (Array.isArray(data) ? data[0] : data) as { first_attempt: boolean; xp_earned: number; total_xp: number | null } | undefined;
  if (!row) return "failed";
  return { earned: row.first_attempt ? row.xp_earned : 0, firstAttempt: row.first_attempt, total: typeof row.total_xp === "number" ? row.total_xp : null };
}
