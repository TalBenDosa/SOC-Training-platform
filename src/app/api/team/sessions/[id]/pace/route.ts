import { NextResponse } from "next/server";
import { requireTeamAdmin } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { logAudit } from "@/lib/audit/logAudit";
import { shiftElapsedMs } from "@/lib/team/schedule";
import { paceOf, sanitizePace, planPaceChange, gapForPace, logsPerMinOf, upcomingLogsPerMin, type PaceRow, type PaceLevel } from "@/lib/team/pace";

/**
 * The log pace dial of a team exercise (Tal, 2026-12-03). Exercise admin only (org admin of the
 * session's org, or the platform owner), like the attack schedule.
 * GET: the current level and the logs per minute it means.
 * POST { level: 1..5 }: every shift starts at the planned pace (3); while it runs (or is paused) the
 * routine noise still to come is re-planned at once (pace.ts). Attacks and injects never move.
 */
type Cfg = Record<string, unknown> & { pace?: unknown; pace_base?: { gap?: unknown; jitter?: unknown }; pace_log?: unknown };

async function load(id: string) {
  const gate = await requireTeamAdmin("team.session.pace");
  if ("error" in gate) return { error: gate.error } as const;
  const admin = getSupabaseAdminClient();
  if (!admin) return { error: NextResponse.json({ error: "Server not configured." }, { status: 503 }) } as const;
  const { data: sess } = await admin.from("team_sessions")
    .select("id, org_id, status, started_at, paused_ms, paused_at, feed_gap_ms, feed_jitter_ms, config").eq("id", id).maybeSingle();
  if (!sess) return { error: NextResponse.json({ error: "Session not found." }, { status: 404 }) } as const;
  if (!gate.user.isPlatformAdmin && sess.org_id !== gate.user.orgId) return { error: NextResponse.json({ error: "Not your session." }, { status: 403 }) } as const;
  return { admin, sess, user: gate.user } as const;
}

/** The room's sized refill gap (level 3): stored at /start, else the session's own (it never moved). */
function baseOf(sess: { feed_gap_ms: number | null; feed_jitter_ms: number | null; config: unknown }) {
  const b = (sess.config as Cfg | null)?.pace_base;
  const gap = Number(b?.gap), jitter = Number(b?.jitter);
  if (Number.isFinite(gap) && gap > 0 && Number.isFinite(jitter)) return { gap, jitter };
  return { gap: sess.feed_gap_ms ?? 12000, jitter: sess.feed_jitter_ms ?? 3500 };
}

function view(level: PaceLevel, base: { gap: number; jitter: number }, status: string, nextLogsPerMin: number | null = null) {
  const g = gapForPace(base.gap, base.jitter, level);
  return { level, status, baseLogsPerMin: logsPerMinOf(base.gap, base.jitter), logsPerMin: logsPerMinOf(g.gap, g.jitter), nextLogsPerMin };
}

/** What will really reach the feed in the next 5 minutes (Tal 2026-12-06: a move must be visible). */
async function nextRate(admin: NonNullable<ReturnType<typeof getSupabaseAdminClient>>, id: string, elapsedMs: number): Promise<number | null> {
  const { data, error } = await admin.from("session_injects").select("channel, status, due_offset_ms")
    .eq("session_id", id).eq("channel", "feed").eq("status", "pending").gt("due_offset_ms", elapsedMs).lte("due_offset_ms", elapsedMs + 5 * 60_000).limit(2000);
  if (error) return null;
  return upcomingLogsPerMin(data ?? [], elapsedMs);
}

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const l = await load(id);
  if ("error" in l) return l.error;
  const running = ["running", "paused"].includes(l.sess.status);
  const next = running ? await nextRate(l.admin, id, shiftElapsedMs(l.sess, Date.now())) : null;
  return NextResponse.json(view(paceOf(l.sess.config), baseOf(l.sess), l.sess.status, next));
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const l = await load(id);
  if ("error" in l) return l.error;
  const body = await req.json().catch(() => ({})) as { level?: unknown };
  const to = sanitizePace(body.level);
  if (!to) return NextResponse.json({ error: "Pick a pace from 1 to 5." }, { status: 400 });
  const { admin, sess } = l;
  const cfg = ((sess.config as Cfg | null) ?? {}) as Cfg;
  const from = paceOf(cfg);
  const base = baseOf(sess);

  // Every shift starts at the planned pace; the dial works only while it runs (or is paused).
  if (!["running", "paused"].includes(sess.status)) return NextResponse.json({ error: "The exercise isn't running." }, { status: 409 });
  if (from === to) return NextResponse.json({ ok: true, ...view(to, base, sess.status, await nextRate(admin, id, shiftElapsedMs(sess, Date.now()))) });

  // Pending feed rows + the noise an earlier slow-down held back. (No noise left to come: only the
  // refill gap below changes.)
  // Read page by page: the server returns at most 1,000 rows per request, and a shift moved up and down
  // holds more (a partial read made the plan miss rows).
  const open: PaceRow[] = [];
  for (let from_ = 0; from_ < 6000; from_ += 1000) {
    const { data, error: readErr } = await admin.from("session_injects").select("id, channel, due_offset_ms, status, skip_reason, body, expected_action")
      .eq("session_id", id).eq("channel", "feed").or("status.eq.pending,and(status.eq.skipped,skip_reason.eq.pace)")
      .order("id", { ascending: true }).range(from_, from_ + 999);
    if (readErr) return NextResponse.json({ error: "Couldn't read the feed." }, { status: 500 });
    open.push(...((data ?? []) as PaceRow[]));
    if (!data || data.length < 1000) break;
  }
  const plan = planPaceChange(open, shiftElapsedMs(sess, Date.now()), from, to);

  // Tal 2026-12-06: Fast to Slow holds back hundreds of rows; one request with every id in the URL was
  // too long and failed, so the dial stuck. Ids go in batches.
  const BATCH = 100;
  const batches = <T,>(xs: T[]) => Array.from({ length: Math.ceil(xs.length / BATCH) }, (_, i) => xs.slice(i * BATCH, (i + 1) * BATCH));
  for (const ids of batches(plan.skip)) {
    const { error } = await admin.from("session_injects").update({ status: "skipped", skip_reason: "pace" })
      .eq("session_id", id).eq("status", "pending").in("id", ids);
    if (error) { console.error("[team pace] hold:", error.message); return NextResponse.json({ error: "Couldn't change the pace." }, { status: 500 }); }
  }
  for (const ids of batches(plan.restore)) {
    const { error } = await admin.from("session_injects").update({ status: "pending", skip_reason: null })
      .eq("session_id", id).eq("status", "skipped").eq("skip_reason", "pace").in("id", ids);
    if (error) { console.error("[team pace] restore:", error.message); return NextResponse.json({ error: "Couldn't change the pace." }, { status: 500 }); }
  }
  for (const rows of batches(plan.insert)) {
    const { error } = await admin.from("session_injects").insert(rows.map(x => ({
      session_id: id, due_offset_ms: x.due_offset_ms, trigger: { kind: "at_time" }, channel: x.channel, body: x.body, expected_action: x.expected_action, status: "pending",
    })));
    if (error) { console.error("[team pace] add:", error.message); return NextResponse.json({ error: "Couldn't change the pace." }, { status: 500 }); }
  }
  // The refill (replenish_feed) keeps the new pace once the planned noise runs out.
  const g = gapForPace(base.gap, base.jitter, to);
  const log = Array.isArray(cfg.pace_log) ? cfg.pace_log : [];
  const config = { ...cfg, pace: to, pace_base: base, pace_log: [...log, { level: to, atMs: shiftElapsedMs(sess, Date.now()) }].slice(-50) };
  const { error: ue } = await admin.from("team_sessions").update({ config, feed_gap_ms: g.gap, feed_jitter_ms: g.jitter }).eq("id", id);
  if (ue) { console.error("[team pace] session:", ue.message); return NextResponse.json({ error: "Couldn't save the pace." }, { status: 500 }); }
  await logAudit({ actorId: l.user.id, action: "team.session.pace", targetTable: "team_sessions", targetId: id, metadata: { from, to, held: plan.skip.length, restored: plan.restore.length, added: plan.insert.length } });
  return NextResponse.json({ ok: true, ...view(to, base, sess.status, await nextRate(admin, id, shiftElapsedMs(sess, Date.now()))), held: plan.skip.length, restored: plan.restore.length, added: plan.insert.length });
}
