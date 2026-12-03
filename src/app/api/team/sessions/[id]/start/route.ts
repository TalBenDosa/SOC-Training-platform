import { NextResponse } from "next/server";
import { tenantFromConfig } from "@/lib/team/tenant";
import { paceOf, applyPaceToTimeline, gapForPace, rngFrom } from "@/lib/team/pace";
import { envFromConfig } from "@/lib/team/environment";
import { planFromConfig, pinnedIds, loadWithPlan } from "@/lib/team/attackPlan";
import { requireTeamAdmin } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { buildTeamTimeline, resolveTeamStory, teamStoryFilter } from "@/lib/team/buildTimeline";
import { buildFittedTimeline } from "@/lib/team/fitTimeline";
import { teamLoad, withShiftMinutes, sanitizeShiftMinutes } from "@/lib/team/load";
import { teamTransition } from "@/lib/team/transition";
import { teamQuotaFor, quotaExhausted, quotaMessage } from "@/lib/team/quota";
import { sanitizeStack } from "@/lib/logs/native/stack";
import { contactLine } from "@/lib/brand/brand";
import { brandForOrg, featuresForOrg } from "@/lib/brand/server";
import { HISTORY_SESSIONS, historyFromConfigs, type VarietyRecord } from "@/lib/team/variety";
import { pickShiftLead } from "@/lib/team/shiftLead";

/**
 * Start a team session — staff only, own org, LOBBY only (a paused session is
 * resumed via /pause, never re-started: re-starting used to reset started_at and
 * break the pause-aware pacing).
 *
 * Order matters (audit M1): mark the session schema v2 and seed the timeline
 * WHILE STILL IN THE LOBBY, then flip to running through `team_transition`, which
 * re-checks the ready-check under the session lock and appends session.started in
 * the same transaction. A seeding failure therefore leaves a retryable lobby
 * session instead of a "running" one with no feed.
 *
 * v2 = server-side presence/lifecycle, click telemetry off the log, and the
 * answer key kept OFF the wire: each inject's public `body` is what players
 * receive; the ground truth goes to the staff-only `expected_action` column.
 *
 * Memory across exercises (2026-11-07, variety.ts): the build reads what the organization's last
 * HISTORY_SESSIONS started sessions drew (config.variety) and ranks the catalogue so it does not
 * repeat them; what this session drew is stored in config.variety, server side. config is never
 * sent to players (the session GET strips it; 0105 revokes the column from client roles).
 */
export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const gate = await requireTeamAdmin("team.session.start");
  if ("error" in gate) return gate.error;
  const { user } = gate;
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ error: "Server not configured." }, { status: 503 });

  const { data: sess } = await admin.from("team_sessions").select("id, org_id, status, company_id, difficulty, seed, scenario_id, config").eq("id", id).maybeSingle();
  if (!sess) return NextResponse.json({ error: "Session not found." }, { status: 404 });
  if (!user.isPlatformAdmin && sess.org_id !== user.orgId) {
    return NextResponse.json({ error: "Not your session." }, { status: 403 });
  }
  if (sess.status !== "lobby") {
    return NextResponse.json({ error: "This session has already started." }, { status: 409 });
  }

  // Friendly early answer; team_transition re-checks this under the lock.
  const { data: members, error: membersErr } = await admin.from("team_session_members").select("role, status").eq("session_id", id);
  // The roster sizes the whole shift (load.ts) — never start from an unread one.
  if (membersErr) return NextResponse.json({ error: "Couldn't read the team — please try again." }, { status: 503 });
  const notReady = (members ?? []).filter(m => m.role !== "instructor" && m.role !== "observer" && !["ready", "active", "left"].includes(m.status)).length;
  if (notReady > 0) return NextResponse.json({ error: `${notReady} player(s) not ready yet.` }, { status: 409 });
  // QA L7: a shift with nobody to play it would only pause itself for coverage.
  if (!(members ?? []).some(m => m.role !== "instructor" && m.role !== "observer" && m.status !== "left")) {
    return NextResponse.json({ error: "Add at least one player before starting." }, { status: 409 });
  }

  // Team Training is limited per organization (0099): starting is what uses one exercise.
  if (!user.isPlatformAdmin) {
    // The plan must include Team Training at all (tenant config features).
    if (!(await featuresForOrg(sess.org_id)).team_training) {
      return NextResponse.json({ error: `Team training isn't part of your organization's plan. ${contactLine(await brandForOrg(sess.org_id))} to add it.` }, { status: 403 });
    }
    let q;
    try { q = await teamQuotaFor(admin, sess.org_id); }
    catch (e) { console.error("[team start] quota:", e instanceof Error ? e.message : String(e)); return NextResponse.json({ error: "Couldn't check your organization's team exercises. Try again." }, { status: 503 }); }
    if (quotaExhausted(q)) return NextResponse.json({ error: quotaMessage(q, contactLine(await brandForOrg(sess.org_id))), quota: q }, { status: 403 });
  }

  // v2 + seed while still in the lobby (idempotent: only seeds once).
  const { error: verErr } = await admin.from("team_sessions").update({ schema_version: 2 }).eq("id", id).eq("status", "lobby");
  if (verErr) { console.error("[team start] set v2:", verErr.message); return NextResponse.json({ error: "Couldn't start the session." }, { status: 500 }); }

  // Seeded under the session lock (0072 team_seed_timeline): two concurrent
  // /start calls can no longer both see "0 injects" and double the feed.
  let seeded = 0;
  const { count } = await admin.from("session_injects").select("id", { count: "exact", head: true }).eq("session_id", id);
  if ((count ?? 0) === 0) {
    // Size the shift to the team in the room (load.ts): log pace from the Tier-1
    // count, attack count from the team size. The pace is stored on the session so
    // the DB refill (replenish_feed, 0081) keeps it instead of bursting.
    // The exercise admin's attack plan sets the concurrent attack count (else the team's size does).
    const plan = planFromConfig(sess.config, sess.scenario_id);
    // …over the shift length the exercise admin picked (config.shift_min; older sessions: the difficulty default).
    const shiftMin = sanitizeShiftMinutes((sess.config as { shift_min?: unknown } | null)?.shift_min);
    const plannedLoad = loadWithPlan(withShiftMinutes(teamLoad(sess.difficulty, members ?? []), shiftMin), plan);
    // scenario_id = the storyline staff picked in the builder (null → random pick).
    const stack = sanitizeStack((sess.config as { stack?: unknown } | null)?.stack);
    const env = envFromConfig(sess.config);
    // QA M7: a pinned storyline is re-checked here (content can change between create
    // and start) with the same predicate the builder used — never forced in unseen.
    if (pinnedIds(plan).length) {
      const fits = teamStoryFilter(sess.company_id, stack, env);
      for (const sid of pinnedIds(plan)) {
        const pinned = resolveTeamStory(sess.company_id, sess.difficulty, sid, env, stack);
        // The admin's choice always runs (Tal, 2026-11-12): a storyline that no longer exists never turns into a
        // random attack in silence; the lobby says so and the admin picks again.
        if (!pinned) {
          return NextResponse.json({ error: "A chosen storyline is no longer available for this session. Close this lobby and create the session again with another storyline." }, { status: 409 });
        }
        if (!fits(pinned)) {
          return NextResponse.json({ error: `The chosen storyline "${pinned.title}" can no longer run on this session's products. Close this lobby and create the session again with another storyline (or a random one).` }, { status: 409 });
        }
      }
    }
    // QA L7: a build failure is a clear, retryable error — the session stays in the lobby.
    // Built, measured and fitted to the team's real work (fitTimeline.ts): the noise is trimmed and
    // the feed spaced out until Tier-1 has time to read, triage and escalate well.
    // The organization's recent exercises, newest first: their variants wait their turn. A failed read
    // is not fatal (the exercise still varies by its own seed); it is logged.
    const { data: past, error: pastErr } = await admin.from("team_sessions").select("id, config, started_at")
      .eq("org_id", sess.org_id).not("started_at", "is", null).order("started_at", { ascending: false }).limit(HISTORY_SESSIONS + 1);
    if (pastErr) console.error("[team start] history:", pastErr.message);
    const history = historyFromConfigs((Array.isArray(past) ? past : []).filter(r => r.id !== id).map(r => r.config));
    let timeline: ReturnType<typeof buildTeamTimeline>;
    let load = plannedLoad;
    let variety: VarietyRecord | null = null;
    try { ({ timeline, load, variety } = buildFittedTimeline({ companyId: sess.company_id, difficulty: sess.difficulty, seed: sess.seed, slots: plan.slots, load: plannedLoad, stack, tenant: tenantFromConfig(sess.config), env, opts: { bonus: plan.bonus, history }, roster: members ?? [] })); }
    catch (e) {
      console.error("[team start] timeline build:", e instanceof Error ? e.message : String(e));
      return NextResponse.json({ error: "Couldn't build the exercise feed for this company and difficulty — nothing was started. Try again, or create the session with another storyline." }, { status: 500 });
    }
    if (!timeline.length) return NextResponse.json({ error: "Couldn't build the exercise feed — nothing was started. Try again." }, { status: 500 });
    // The fitted pace is stored on the session so the DB refill (replenish_feed, 0081) keeps it.
    // …with what this session drew (staff-only memory for the next exercises).
    // The log pace dial (pace.ts): the level the admin picked moves only the routine noise; level 3 is the sized pace.
    const pace = paceOf(sess.config);
    timeline = applyPaceToTimeline(timeline, pace, rngFrom(`${sess.seed}~pace`));
    const paced = gapForPace(load.baseGapMs, load.jitterMs, pace);
    const config = { ...((sess.config as Record<string, unknown> | null) ?? {}), ...(variety ? { variety } : {}), pace, pace_base: { gap: load.baseGapMs, jitter: load.jitterMs } };
    const { error: paceErr } = await admin.from("team_sessions")
      .update({ feed_gap_ms: paced.gap, feed_jitter_ms: paced.jitter, config }).eq("id", id).eq("status", "lobby");
    if (paceErr) { console.error("[team start] set pace:", paceErr.message); return NextResponse.json({ error: "Couldn't start the session." }, { status: 500 }); }
    // Stage C (Tier-3 interface spec): an open lead for the Tier-3 from the first minutes, when the team has one.
    const lead = pickShiftLead(timeline, { seed: sess.seed, difficulty: sess.difficulty, hasTier3: (members ?? []).some(m => (m as { role?: unknown }).role === "t3") });
    if (lead) timeline = [...timeline, lead];
    if (timeline.length) {
      const rows = timeline.map(t => ({ due_offset_ms: t.due_offset_ms, channel: t.channel, body: t.body, expected_action: t.answer ?? null }));
      const { data: n, error: seedErr } = await admin.rpc("team_seed_timeline", { p_session: id, p_rows: rows });
      if (seedErr) { console.error("[team start] seed:", seedErr.message); return NextResponse.json({ error: "Couldn't prepare the exercise feed." }, { status: 500 }); }
      if (n === -1) return NextResponse.json({ error: "This session has already started." }, { status: 409 });
      seeded = typeof n === "number" ? n : 0;
    }
  }

  const t = await teamTransition(id, "running", "start", user.id);
  if ("error" in t) return NextResponse.json({ error: t.error }, { status: 500 });
  if (!t.result.ok) {
    if (t.result.error === "not_ready") return NextResponse.json({ error: `${t.result.count ?? "Some"} player(s) not ready yet.` }, { status: 409 });
    return NextResponse.json({ error: "Couldn't start the session." }, { status: 409 });
  }
  if (t.result.noop) return NextResponse.json({ error: "This session has already started." }, { status: 409 });
  return NextResponse.json({ ok: true, seeded });
}
