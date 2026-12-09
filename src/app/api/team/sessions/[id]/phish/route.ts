import { NextResponse } from "next/server";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { activeSeat } from "@/lib/team/membership";
import { sanitizeShiftMinutes } from "@/lib/team/load";
import { activeMs, pausedSpans } from "@/lib/team/pauses";
import type { Ev } from "@/lib/team/types";
import { FAILED_CONTROLS, WS_FIELDS, gradePhishDecision, lookupPhish, publicReport, type EvidenceRef, type FailedControl, type PhishVerdict, type ResponseAction, type StepKey, type Worksheet } from "@/lib/team/phish/library";
import { ACTIONS, PHISH_EVENT_CHECK, PHISH_EVENT_DECISION, VERDICTS, knownDomains, phishDeal, validStep, type DealtReport } from "@/lib/team/phish/shift";
import { payloadHasNonEnglish, TEAM_ENGLISH_ONLY_MESSAGE } from "@/lib/dashboard/reportLanguage";

/**
 * Tier-3 "Reported messages" in a shift (Tal, 2026-12-06).
 *  GET  -> the reports that have reached Tier-3 so far (the message as the user saw it, no answer), the
 *          checks this analyst already ran with their results, their decisions, and when the next report is due.
 *  POST { report_id, step }            -> run one check (domain look-up, Safe Links decode, sandbox, trace, clicks).
 *  POST { report_id, decision: {...} } -> submit the decision (verdict, actions, the authentication worksheet and
 *          the identifiers cited for the verdict); graded here from the checks really run. The debrief (true
 *          worksheet, real evidence, summary) is returned only now.
 * The samples, answers and results are built on the server from the session id and never sent ahead of time.
 * Only a Tier-3 seat gets them (an exercise admin playing Tier-3 too).
 */

type Ctx = { userId: string; deal: DealtReport[]; arrived: DealtReport[]; nextDueInMs: number | null; open: boolean; events: Ev[] };

async function load(id: string): Promise<{ error: NextResponse } | { ctx: Ctx; admin: NonNullable<ReturnType<typeof getSupabaseAdminClient>> }> {
  const user = await getAuthedUser();
  if (!user) return { error: NextResponse.json({ error: "Authentication required." }, { status: 401 }) };
  const admin = getSupabaseAdminClient();
  if (!admin) return { error: NextResponse.json({ error: "Server not configured." }, { status: 503 }) };
  const { data: sess } = await admin.from("team_sessions").select("id, org_id, company_id, status, started_at, config").eq("id", id).maybeSingle();
  if (!sess) return { error: NextResponse.json({ error: "Session not found." }, { status: 404 }) };
  const seat = await activeSeat(admin, id, sess.org_id, user.id);
  if (!seat || seat.role !== "t3") return { error: NextResponse.json({ error: "Reported messages go to the Tier-3 seat." }, { status: 403 }) };

  const { data: rows } = await admin.from("session_events").select("seq, type, actor_id, role, payload, occurred_at")
    .eq("session_id", id).in("type", ["session.started", "session.paused", "session.resumed", "session.ended", PHISH_EVENT_CHECK, PHISH_EVENT_DECISION])
    .order("seq", { ascending: true }).limit(2000);
  const events = (rows ?? []) as Ev[];
  const startedAt = sess.started_at ?? events.find(e => e.type === "session.started")?.occurred_at ?? null;
  if (!startedAt || sess.status === "lobby") return { ctx: { userId: user.id, deal: [], arrived: [], nextDueInMs: null, open: false, events }, admin };

  const shiftMin = sanitizeShiftMinutes((sess.config as { shift_min?: unknown } | null)?.shift_min) ?? 30;
  const deal = phishDeal(id, sess.company_id, startedAt, shiftMin);
  const endedAt = events.find(e => e.type === "session.ended")?.occurred_at;
  const until = endedAt ? Date.parse(endedAt) : Date.now();
  const run = activeMs(Date.parse(startedAt), until, pausedSpans(events, until));
  const arrived = deal.filter(d => d.dueMs <= run);
  const next = deal.find(d => d.dueMs > run);
  const open = sess.status === "running" || sess.status === "paused";
  return { ctx: { userId: user.id, deal, arrived, nextDueInMs: next && open ? next.dueMs - run : null, open, events }, admin };
}

const mine = (ctx: Ctx, type: string, reportId: string) =>
  ctx.events.filter(e => e.type === type && e.actor_id === ctx.userId && (e.payload as { report_id?: unknown }).report_id === reportId);
const stepsOf = (ctx: Ctx, reportId: string) => [...new Set(mine(ctx, PHISH_EVENT_CHECK, reportId).map(e => String((e.payload as { step?: unknown }).step)))] as StepKey[];

const str = (v: unknown, n: number) => (typeof v === "string" ? v.trim().slice(0, n) : "");
/** The worksheet as sent, reduced to known fields and values. */
function readWorksheet(raw: unknown): Worksheet {
  const w = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const opt = (k: string) => { const v = str(w[k], 20); return WS_FIELDS.find(f => f.key === k)?.options?.some(([x]) => x === v) ? v : ""; };
  return {
    sendingIp: str(w.sendingIp, 60), returnPathDomain: str(w.returnPathDomain, 120), fromDomain: str(w.fromDomain, 120), dkimDomain: str(w.dkimDomain, 120),
    spfAuthorised: opt("spfAuthorised") as Worksheet["spfAuthorised"], spfAligned: opt("spfAligned") as Worksheet["spfAligned"],
    dkimAligned: opt("dkimAligned") as Worksheet["dkimAligned"], dmarcPolicy: opt("dmarcPolicy") as Worksheet["dmarcPolicy"],
    failed: Array.isArray(w.failed) ? [...new Set(w.failed.filter((x): x is FailedControl => FAILED_CONTROLS.includes(x as FailedControl)))] : [],
    why: str(w.why, 600),
  };
}
const EVIDENCE_RE = /^(ws:(sendingIp|returnPathDomain|fromDomain|dkimDomain|spfAuthorised|spfAligned|dkimAligned|dmarcPolicy|failed)|headers|trace|clicks|(domain|link|sbx|att):.{1,190})$/;

const noStore = { headers: { "Cache-Control": "private, no-store" } };

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const r = await load(id);
  if ("error" in r) return r.error;
  const { ctx } = r;
  const reports = ctx.arrived.map(d => {
    const steps = stepsOf(ctx, d.sample.id);
    const dec = mine(ctx, PHISH_EVENT_DECISION, d.sample.id)[0];
    return {
      report: publicReport(d.sample),
      arrived_ms: d.dueMs,
      checks: steps.map(step => ({ step, result: lookupPhish(d.sample, step) })),
      decision: dec ? dec.payload : null,
    };
  });
  return NextResponse.json({ reports, total: ctx.deal.length, next_due_in_ms: ctx.nextDueInMs, open: ctx.open }, noStore);
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const r = await load(id);
  if ("error" in r) return r.error;
  const { ctx, admin } = r;
  if (!ctx.open) return NextResponse.json({ error: "The shift is not running." }, { status: 409 });

  let body: Record<string, unknown> = {};
  try { body = (await req.json()) ?? {}; } catch { /* validated below */ }
  const reportId = typeof body.report_id === "string" ? body.report_id.slice(0, 80) : "";
  const d = ctx.arrived.find(x => x.sample.id === reportId);
  if (!d) return NextResponse.json({ error: "That report isn't in your queue." }, { status: 404 });
  const steps = stepsOf(ctx, reportId);

  // ── one check ──
  if (typeof body.step === "string") {
    const step = body.step.slice(0, 200);
    if (!validStep(d.sample, step, knownDomains(d.sample, steps))) return NextResponse.json({ error: "That check isn't available for this message." }, { status: 400 });
    if (!steps.includes(step)) {
      const { data: allowed, error: rateErr } = await admin.rpc("team_ioc_lookup_allowed", { p_session: id, p_user: ctx.userId, p_n: 1 });
      if (!rateErr && allowed === false) return NextResponse.json({ error: "Too many look-ups at once. Wait a moment." }, { status: 429, headers: { "Retry-After": "15" } });
      const { error } = await admin.rpc("team_insert_event", { p_session: id, p_actor: ctx.userId, p_role: "t3", p_type: PHISH_EVENT_CHECK, p_payload: { report_id: reportId, step }, p_idem: null });
      if (error) { console.error("[team/phish] check insert failed:", error.message); return NextResponse.json({ error: "Couldn't run that check. Try again." }, { status: 500 }); }
    }
    return NextResponse.json({ step, result: lookupPhish(d.sample, step) }, noStore);
  }

  // ── the decision ──
  const dec = (body.decision ?? null) as { verdict?: unknown; actions?: unknown; reply?: unknown; note?: unknown; worksheet?: unknown; evidence?: unknown } | null;
  if (!dec) return NextResponse.json({ error: "Send a check or a decision." }, { status: 400 });
  if (mine(ctx, PHISH_EVENT_DECISION, reportId).length) return NextResponse.json({ error: "You already decided on this message." }, { status: 409 });
  const verdict = VERDICTS.includes(dec.verdict as PhishVerdict) ? (dec.verdict as PhishVerdict) : null;
  if (!verdict) return NextResponse.json({ error: "Pick what the message is." }, { status: 400 });
  const actions = Array.isArray(dec.actions) ? [...new Set(dec.actions.filter((a): a is ResponseAction => ACTIONS.includes(a as ResponseAction)))] : [];
  const reply = typeof dec.reply === "string" ? dec.reply.trim().slice(0, 1000) : "";
  const note = typeof dec.note === "string" ? dec.note.trim().slice(0, 1500) : "";
  const worksheet = readWorksheet(dec.worksheet);
  const evidence = Array.isArray(dec.evidence) ? [...new Set(dec.evidence.filter((x): x is EvidenceRef => typeof x === "string" && EVIDENCE_RE.test(x)))].slice(0, 20) : [];
  if (payloadHasNonEnglish(PHISH_EVENT_DECISION, { reply, note, why: worksheet.why })) return NextResponse.json({ error: TEAM_ENGLISH_ONLY_MESSAGE }, { status: 400 });
  const g = gradePhishDecision(d.sample, { verdict, actions, worksheet, evidence }, steps);
  const payload = {
    report_id: reportId, subject: d.sample.message.subject, reporter: d.sample.reporter, title: d.sample.title,
    verdict, actions, reply, note, worksheet, evidence, checks: steps.length,
    score: g.score, verdict_right: g.verdictRight, expected_verdict: d.sample.verdict, expected_actions: d.sample.answer.actions,
    missing: g.missing, extra: g.extra, skipped: g.skipped, summary: d.sample.answer.summary,
    evidence_status: g.status, evidence_valid: g.valid, evidence_key: d.sample.answer.evidence.refs, evidence_need: d.sample.answer.evidence.need,
    worksheet_rows: g.rows, signs: d.sample.answer.signs,
  };
  const { error } = await admin.rpc("team_insert_event", { p_session: id, p_actor: ctx.userId, p_role: "t3", p_type: PHISH_EVENT_DECISION, p_payload: payload, p_idem: null });
  if (error) { console.error("[team/phish] decision insert failed:", error.message); return NextResponse.json({ error: "Couldn't save the decision. Try again." }, { status: 500 }); }
  return NextResponse.json({ decision: payload }, noStore);
}
