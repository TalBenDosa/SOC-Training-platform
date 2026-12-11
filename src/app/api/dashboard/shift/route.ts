/**
 * POST /api/dashboard/shift: open a solo SOC Dashboard training (Stage B1, run by the server since B2).
 *
 * The server deals the training's first attack story and from then on runs the whole feed: the browser polls
 * /api/dashboard/shift/[id]/rows for the rows that are due and never receives the story (SEC-001). A signed-in
 * learner's training is recorded in dashboard_shifts and the response carries its id. A guest (or a signed-in
 * learner whose records are unavailable) gets the same server-run training as a signed, short-lived token
 * that names no story; nothing of it is written anywhere (SEC-002: no browser-side deal any more).
 *
 * Body: { companyId, difficulty, history?: string } (history: the sealed history of the page's last guest or
 * unrecorded training, read only for a guest draw's anti-repeat when no recorded history is at hand; an older
 * page's list of earlier tokens is still read). Response:
 * { shiftId, recorded: true } or { shiftId: "guest", token, history, recorded: false } (history: the sealed
 * history to keep instead of tokens, PRO-022).
 * 404 unknown company, 429 too many trainings.
 */
import { NextResponse } from "next/server";
import { randomUUID } from "node:crypto";
import { asObject } from "@/lib/http/body";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { buildBuiltInStory, dealOrgStory, isBuiltInCompany, pickBuiltInStoryId, type SoloDifficulty } from "@/lib/dashboard/soloShift";
import { insertShift, orgCompanyFor, recentStoryIds, ShiftSchemaMissing, shiftsInLastHour, SHIFTS_PER_HOUR } from "@/lib/dashboard/shiftStore";
import { guestHistory, guestHistorySeal, shiftStoryEntry } from "@/lib/dashboard/shiftRuntime";
import { SHIFT_ENGINE } from "@/lib/dashboard/shiftTimeline";
import { decodeGuestToken, encodeGuestToken, newSeed, openIds, sealIds, type GuestShift } from "@/lib/dashboard/shiftToken";
import { GUEST_ID, NO_STORE } from "@/lib/dashboard/shiftAccess";

export const runtime = "nodejs";
export const maxDuration = 30;

const LEVELS: SoloDifficulty[] = ["easy", "medium", "hard"];
/** A guest's earlier tokens count for the anti-repeat for this long. */
const HISTORY_MS = 30 * 24 * 3600 * 1000;

/**
 * A guest training: the same server-run feed, carried by a token, recorded nowhere. `known`: a signed-in learner's
 * recorded deal history when their training could not be recorded (ENG-008: never dealt with an empty history).
 */
function guestStart(companyId: string, difficulty: SoloDifficulty, history: unknown, unrecorded: boolean, known: string[] = []) {
  if (!isBuiltInCompany(companyId)) return NextResponse.json({ error: "Unknown company." }, { status: 404, headers: NO_STORE });
  const now = Date.now();
  const past = (Array.isArray(history) ? history : []).slice(0, 6)
    .map(t => decodeGuestToken(t, now, HISTORY_MS))
    .filter((g): g is GuestShift => !!g);
  const s = newSeed();
  const sent = typeof history === "string" ? openIds(history.slice(0, 2_000)) : guestHistory(past);
  const recent = known.length ? known : sent;
  const g: GuestShift = {
    v: 1, c: companyId, d: difficulty, s, t: now, ev: SHIFT_ENGINE,
    deals: [{ at: 0 }],
    ...(recent.length ? { h: sealIds(recent) } : {}),
  };
  return NextResponse.json({ shiftId: GUEST_ID, token: encodeGuestToken(g), history: guestHistorySeal(g), recorded: false, ...(unrecorded ? { unrecorded: true } : {}) }, { headers: NO_STORE });
}

export async function POST(req: Request) {
  let body: Record<string, unknown>;
  try { body = asObject(await req.json()); } catch { return NextResponse.json({ error: "Invalid request body." }, { status: 400 }); }
  const companyId = typeof body.companyId === "string" ? body.companyId.slice(0, 120) : "";
  const difficulty = LEVELS.find(l => l === body.difficulty);
  if (!companyId || !difficulty) return NextResponse.json({ error: "companyId and difficulty are required." }, { status: 400 });

  const user = await getAuthedUser();
  if (!user) return guestStart(companyId, difficulty, body.history, false);
  const admin = getSupabaseAdminClient();
  // No records at all: the page's own sealed history (it sends it signed in too, ENG-008).
  if (!admin) return guestStart(companyId, difficulty, body.history, true);

  let known: string[] = [];
  try {
    if ((await shiftsInLastHour(admin, user.id)) >= SHIFTS_PER_HOUR) {
      return NextResponse.json({ error: "Too many trainings started in the last hour. Try again later." }, { status: 429 });
    }
    const storySeed = randomUUID();
    let story;
    if (isBuiltInCompany(companyId)) {
      known = await recentStoryIds(admin, user.id);
      story = buildBuiltInStory(companyId, pickBuiltInStoryId(companyId, difficulty, known, storySeed), storySeed);
    } else {
      const org = await orgCompanyFor(admin, user, companyId);
      if (!org) return NextResponse.json({ error: "Unknown company." }, { status: 404 });
      story = dealOrgStory(org, storySeed);
    }
    const shiftId = await insertShift(admin, {
      user_id: user.id, org_id: user.orgId, company_id: companyId, difficulty,
      stories: [shiftStoryEntry(story, storySeed, 0, Date.now())],
    });
    return NextResponse.json({ shiftId, recorded: true }, { headers: NO_STORE });
  } catch (e) {
    // Records unavailable: the learner still trains, on the same server-run feed, unrecorded (said on screen).
    if (!(e instanceof ShiftSchemaMissing)) console.error("[dashboard/shift] start failed:", e instanceof Error ? e.message : e);
    // ENG-008: the learner's recorded history still rules the draw (read once more when the failure came first).
    if (!known.length && isBuiltInCompany(companyId)) known = await recentStoryIds(admin, user.id).catch(() => []);
    return guestStart(companyId, difficulty, body.history, true, known);
  }
}
