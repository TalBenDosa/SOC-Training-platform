// Stage B2: the server-side answers, served only when they are allowed, against a recorded (signed-in) shift.
//  - the grader finds the incident on screen itself (no answer in the request) and returns the chain, the
//    decoys and the timing only after a credited pass; a second credited catch secures the company (GRADE-015);
//  - Verify with IT answers by opaque row id, only for a row already in the feed (TOOL-003, INT-001);
//  - the debrief is served only once due; the EDR case comes without its answer (SEC-004);
//  - /next deals nothing while the incident is open (SEC-009) and returns { ok } only; /end reports the
//    server's facts and never counts a failed report (GRADE-011, SEC-012).
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ShiftRow } from "@/lib/dashboard/shiftStore";

const user = { id: "11111111-1111-4111-8111-111111111111", orgId: "22222222-2222-4222-8222-222222222222", email: null, role: "analyst" };
vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: vi.fn(async () => user) }));
vi.mock("@/lib/ai/usage", () => ({ checkAiBudget: vi.fn(), recordAiUsage: vi.fn() }));
const progress: { cleared: string[] | null; writes: string[] } = { cleared: [], writes: [] };
const admin = {
  from(table: string) {
    const q = {
      _op: "", _row: {} as Record<string, unknown>,
      select() { return q; }, eq() { return q; }, is() { return q; },
      update(row: Record<string, unknown>) { q._op = "update"; q._row = row; progress.writes.push(`${table}:update`); if (table === "user_progress") progress.cleared = row.cleared_companies as string[]; return q; },
      insert(row: Record<string, unknown>) { q._op = "insert"; q._row = row; progress.writes.push(`${table}:insert`); return q; },
      maybeSingle: async () => ({ data: table === "user_progress" ? { cleared_companies: progress.cleared } : null, error: null }),
      single: async () => ({ data: { id: "44444444-4444-4444-8444-444444444444" }, error: null }),
      then(res: (v: unknown) => void) { res({ data: q._op === "update" ? [{ id: "x" }] : null, error: null }); },
    };
    return q;
  },
};
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => admin }));
vi.mock("@/lib/progress/record", () => ({ recordIncident: vi.fn(async () => true), isMissingSchema: () => false }));
let shift: ShiftRow;
vi.mock("@/lib/dashboard/shiftStore", async orig => ({
  ...(await orig<typeof import("@/lib/dashboard/shiftStore")>()),
  loadShift: vi.fn(async () => shift),
  saveStories: vi.fn(async (_a: unknown, _id: string, st: ShiftRow["stories"]) => { shift = { ...shift, stories: st }; return true; }),
  recentStoryIds: vi.fn(async () => []),
}));
vi.stubEnv("ANTHROPIC_API_KEY", "");

const report = (await import("@/app/api/dashboard/incident-report/route")).POST;
const itVerify = (await import("./[id]/it-verify/route")).POST;
const intel = (await import("./[id]/intel/route")).POST;
const { extractIocs } = await import("@/lib/edr/iocIntel");
const debrief = (await import("./[id]/debrief/route")).GET;
const edr = await import("./[id]/edr/route");
const next = (await import("./[id]/next/route")).POST;
const end = (await import("./[id]/end/route")).POST;
const { buildBuiltInStory } = await import("@/lib/dashboard/soloShift");
const { shiftStoryEntry, timelineOf, dbPlan, truthOf } = await import("@/lib/dashboard/shiftRuntime");
const { itVerifyApplies } = await import("@/lib/sim/itVerify");
const PHRASES = (await import("@/app/api/dashboard/incident-report/__fixtures__/grade-reports.json")).default.phrasings as Record<string, { correct: string[] }>;

const SID = "55555555-5555-4555-8555-555555555555";
const T0 = Date.parse("2026-11-30T08:00:00Z");
const p = { params: Promise.resolve({ id: SID }) };
const json = (r: Response) => r.json() as Promise<Record<string, unknown>>;
const post = (body: unknown) => new Request("https://x", { method: "POST", body: JSON.stringify(body) });

function newShift(storyId: string, company: string): ShiftRow {
  const st = buildBuiltInStory(company, storyId, "b2-seed");
  return {
    id: SID, user_id: user.id, org_id: user.orgId, company_id: company, difficulty: "medium",
    started_at: new Date(T0).toISOString(), ended_at: null, session_id: null,
    stories: [shiftStoryEntry(st, "b2-seed", 0, T0)],
  };
}
const tl = () => timelineOf(dbPlan(shift)!, null);
const at = (elapsed: number) => vi.setSystemTime(T0 + elapsed + 1_000);
const goodReport = (k = 0) => {
  const t = truthOf(tl(), k);
  const ind = t.indicators.filter(v => v.length > 4).slice(0, 2);
  return `${PHRASES[t.storyId]?.correct[0] ?? t.title} seen on ${ind.join(" and ")}. Isolate ${ind[0]}, block the address and reset the credentials. Impact: data breach and customer data at risk.`;
};

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); progress.cleared = []; progress.writes = []; });
afterEach(() => { vi.useRealTimers(); });

describe("B2 grader: the incident on screen, from the server's own timeline", () => {
  it("before the attack is on screen a report is a neutral fail; after it, a real report passes and is credited once", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const open = tl().marks[0].openAt!;
    at(open - 2_000);
    const early = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: open - 2_000, summary: goodReport() })));
    expect(early.passed).toBe(false);
    expect(Object.keys(early)).not.toContain("chain");
    const done = tl().marks[0].doneAt!;
    at(done);
    // A forged answer in the request changes nothing.
    const forged = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, attackTitle: "X", realIndicators: ["6.6.6.6"], summary: "X attack from 6.6.6.6. Block 6.6.6.6. Impact: data at risk." })));
    expect(forged.passed).toBe(false);
    expect(forged.chain).toBeUndefined();
    expect(forged.injectedAt).toBeUndefined();
    const ok = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() })));
    expect(ok.passed, String(ok.feedback)).toBe(true);
    expect(ok.credited).toBe(true);
    expect(Array.isArray(ok.chain) && (ok.chain as unknown[]).length > 0).toBe(true);
    expect(typeof ok.responseMs).toBe("number");
    expect(shift.stories[0].caughtElapsed).toBe(done);
    // The same incident again: passes, credits nothing.
    const again = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() })));
    expect(again.credited).toBe(false);
  }, 120_000);

  it("the training's second credited catch secures the company on the server (GRADE-015)", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done0 = tl().marks[0].doneAt!;
    at(done0);
    expect((await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done0, summary: goodReport() })))).credited).toBe(true);
    // /next after a catch: { ok } only.
    const nx = await json(await next(post({ elapsed: done0 }), p));
    expect(nx).toEqual({ ok: true });
    const done1 = tl().marks[1].doneAt!;
    at(done1);
    const r2 = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done1, summary: goodReport(1) })));
    if (r2.passed) {
      expect(r2.secured).toBe(true);
      expect(progress.cleared).toContain("medcore");
    }
  }, 120_000);
});

describe("B2 answers served only when allowed", () => {
  it("Verify with IT by opaque id: a row in the feed answers, a row not yet in the feed does not", async () => {
    shift = newShift("rogue-admin", "globallogis");
    const t = tl();
    const row = t.rows.find(r => r.story === 0 && itVerifyApplies(r.event)) ?? t.rows.find(r => itVerifyApplies(r.event));
    expect(row).toBeTruthy();
    at(row!.releaseAt - 5_000);
    expect((await itVerify(post({ rowId: row!.key, elapsed: row!.releaseAt + 60_000 }), p)).status).toBe(404);
    at(row!.releaseAt);
    const a = await json(await itVerify(post({ rowId: row!.key, elapsed: row!.releaseAt }), p));
    expect(["confirmed", "unverified"]).toContain(a.result);
    if (row!.story !== null && row!.attack) expect(a.result).toBe("unverified");
  }, 120_000);

  it("the debrief only once due; /next refused while the incident is open (SEC-009)", async () => {
    shift = newShift("malicious-macro", "medcore");
    const m = tl().marks[0];
    at(m.debriefAt! - 10_000);
    expect((await debrief(new Request(`https://x?elapsed=${m.debriefAt! - 10_000}`), p)).status).toBe(409);
    expect((await next(post({ elapsed: m.debriefAt! - 10_000 }), p)).status).toBe(409);
    at(m.debriefAt!);
    const d = await json(await debrief(new Request(`https://x?elapsed=${m.debriefAt}`), p));
    const db = d.debrief as { title: string; steps: unknown[] };
    expect(db.title).toBe(tl().stories[0].title);
    expect(db.steps.length).toBeGreaterThan(0);
    expect(shift.stories[0].missedAt).toBeTruthy();
    expect(await json(await next(post({ elapsed: m.debriefAt }), p))).toEqual({ ok: true });
  }, 120_000);

  it("the EDR case comes without its answer and a title made of host and detection; the decision is graded by the server", async () => {
    shift = newShift("malicious-macro", "medcore");
    const done = tl().marks[0].doneAt!;
    at(done);
    const g = await json(await edr.GET(new Request(`https://x?elapsed=${done}`), p));
    const inv = g.investigation as { title: string; answer: { pid: number; explanation: string }; processes: { verdict: string; note?: string }[]; decide?: unknown } | null;
    expect(inv).toBeTruthy();
    expect(inv!.title).not.toContain(tl().stories[0].title);
    expect(inv!.answer).toEqual({ pid: -1, explanation: "" });
    expect(inv!.processes.every(x => x.verdict === "benign" && !x.note)).toBe(true);
    expect(inv!.decide).toBeTruthy();
    const d = await json(await edr.POST(post({ choice: -2, elapsed: done }), p));
    expect(d.correct).toBe(true);
    expect((d.investigation as { answer: { pid: number } }).answer.pid).toBeGreaterThanOrEqual(0);
  }, 120_000);

  it("/end reports the server's facts: presented, caught, missed and catch time; a failed report raises nothing", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done = tl().marks[0].doneAt!;
    at(done);
    await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: "Something odd on a host. Isolate it. Impact: data at risk." }));
    expect(shift.stories[0].bestScore).toBeNull();
    const e = await json(await end(post({ elapsed: done + 60_000, eventsOpenedCount: 5, xpEarned: 99999, attacksCaughtCount: 9 }), p));
    const f = e.facts as { presented: number; caught: number; missed: unknown[]; xp: number };
    expect(f.presented).toBe(1);
    expect(f.caught).toBe(0);
    expect(f.missed).toHaveLength(1);
    expect(f.xp).toBe(0);
  }, 120_000);
});

// ── Wave 0 acceptance follow-ups (PRO-021, PRO-022, PRO-023, PRO-026) ────────────────────────────────────

const rows = (await import("./[id]/rows/route")).GET;
const hint = (await import("./[id]/hint/route")).GET;
const { encodeClock, noteClock } = await import("@/lib/dashboard/shiftClock");
const { encodeGuestToken, decodeGuestToken } = await import("@/lib/dashboard/shiftToken");
const { ledgerClear } = await import("@/lib/dashboard/guestLedger");
const { guestPlan } = await import("@/lib/dashboard/shiftRuntime");
type Clock = import("@/lib/dashboard/shiftClock").ShiftClock;
type Wire = { id: string; ts: string; it_check?: boolean };
const hhmmss = (ts: string) => new Date(Date.parse(ts)).toLocaleTimeString("en-GB", { hour12: false });

/**
 * Play a training the way the page does: poll /rows every 3 s of streamed time (with a little network
 * jitter), keep the clock the page keeps, and pause the feed for `pauseMs` of wall time once `pauseAt` is
 * passed. Returns what the feed showed (row id -> row), the clock, and the wall time of an elapsed time.
 */
async function playWithPause(until: number, pauseAt: number, pauseMs: number, onRow?: (w: Wire, el: number, clock: Clock) => Promise<void>) {
  let clock: Clock = [];
  let cursor = 0, offset = 0, paused = false;
  const shown = new Map<string, Wire>();
  for (let el = 3_000, i = 0; el <= until; el += 3_000, i++) {
    if (!paused && el > pauseAt) { paused = true; offset += pauseMs; }
    vi.setSystemTime(T0 + el + offset + 40 + [0, 35, -25][i % 3]);   // latency jitter both ways
    const held = clock[clock.length - 1]?.[1];
    const d = await json(await rows(new Request(`https://x?after=${cursor}&elapsed=${el}${held != null ? `&d=${held}` : ""}`), p));
    clock = noteClock(clock, cursor, d.delta as number);
    cursor = d.cursor as number;
    for (const w of d.rows as Wire[]) { shown.set(w.id, w); if (onRow) await onRow(w, el, clock); }
  }
  return { clock, shown, wall: (el: number) => T0 + el + offset + 40 };
}

describe("PRO-021: every after-the-fact view shows a row at the time the feed showed it, across a pause", () => {
  it("the chain returned with a pass carries the /rows times of the same ids", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const m = tl().marks[0];
    const until = m.doneAt! + 3_000;
    const { clock, shown, wall } = await playWithPause(until, m.openAt! + 1_000, 300_000);
    expect(clock.length).toBeGreaterThanOrEqual(2);       // one offset before the pause, one after
    expect(clock.length).toBeLessThanOrEqual(3);          // network jitter adds no epochs
    const E = Math.floor(until / 3_000) * 3_000;
    vi.setSystemTime(wall(E) + 90_000);                   // the report took a while to write (feed paused)
    const ok = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: E, summary: goodReport(), clock: encodeClock(clock) })));
    expect(ok.passed, String(ok.feedback)).toBe(true);
    const chain = ok.chain as Wire[];
    expect(chain.length).toBeGreaterThan(0);
    for (const c of chain) expect(c.ts, c.id).toBe(shown.get(c.id)!.ts);
  }, 180_000);

  it("the EDR case, the debrief and Verify with IT agree with /rows to the second", async () => {
    shift = newShift("malicious-macro", "medcore");
    const m = tl().marks[0];
    const it0 = new Map<string, unknown>();
    const { clock, shown, wall } = await playWithPause(m.debriefAt! + 3_000, m.openAt! + 1_000, 300_000, async (w, el, c) => {
      // IT is asked once when the row arrives (before the pause for the early rows).
      if (w.it_check && it0.size < 6) it0.set(w.id, await json(await itVerify(post({ rowId: w.id, elapsed: el, clock: encodeClock(c) }), p)));
    });
    const E = Math.floor((m.debriefAt! + 3_000) / 3_000) * 3_000;     // the last poll, past the debrief's time
    vi.setSystemTime(wall(E) + 120_000);
    const times = new Set([...shown.values()].map(w => hhmmss(w.ts)));
    const g = await json(await edr.GET(new Request(`https://x?elapsed=${E}`, { headers: { "x-shift-clock": encodeClock(clock) } }), p));
    const inv = g.investigation as { timeline: { at: string }[]; decide?: { clock?: string } };
    expect(inv.timeline.length).toBeGreaterThan(0);
    for (const t of inv.timeline) expect(times.has(t.at), t.at).toBe(true);
    expect(inv.decide?.clock).toBe(encodeClock(clock));
    // The same request without the page's clock (an old page) re-times rows by the pause: the check discriminates.
    const old = await json(await edr.GET(new Request(`https://x?elapsed=${E}`), p));
    expect((old.investigation as { timeline: { at: string }[] }).timeline.some(t => !times.has(t.at))).toBe(true);
    // The decision, graded from the /edr page with the clock the case carried: the revealed case has the same times.
    const dec = await json(await edr.POST(post({ choice: -2, elapsed: E, clock: inv.decide?.clock }), p));
    for (const t of (dec.investigation as { timeline: { at: string }[] }).timeline) expect(times.has(t.at), t.at).toBe(true);
    // The debrief's steps.
    const d = await json(await debrief(new Request(`https://x?elapsed=${E}`, { headers: { "x-shift-clock": encodeClock(clock) } }), p));
    const steps = (d.debrief as { steps: { ts: string }[] }).steps;
    const isoShown = new Set([...shown.values()].map(w => new Date(Date.parse(w.ts)).toISOString()));
    expect(steps.length).toBeGreaterThan(0);
    for (const st of steps) expect(isoShown.has(st.ts), st.ts).toBe(true);
    // Verify with IT, asked again after the pause: the same answer as when the row arrived.
    expect(it0.size).toBeGreaterThan(0);
    for (const [id, a] of it0) {
      const again = await json(await itVerify(post({ rowId: id, elapsed: E, clock: encodeClock(clock) }), p));
      expect(again, id).toEqual(a);
    }
  }, 180_000);

  it("a forged clock moves no row outside what the rows channel could have sent", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const m = tl().marks[0];
    at(m.doneAt!);
    const forged = encodeClock([[0, -9_000_000_000_000]]);
    const ok = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: m.doneAt, summary: goodReport(), clock: forged })));
    expect(ok.passed).toBe(true);
    for (const c of ok.chain as Wire[]) expect(Date.parse(c.ts)).toBeGreaterThan(T0 - 86_400_000);
  }, 120_000);
});

describe("PRO-023: the hint tiers do not depend on whether the attack is on screen", () => {
  it("before the first attack row and after it: the same tactic and category, never null", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const open = tl().marks[0].openAt!;
    at(5_000);
    const early = await json(await hint(new Request("https://x?elapsed=5000"), p));
    at(open + 5_000);
    const late = await json(await hint(new Request(`https://x?elapsed=${open + 5_000}`), p));
    expect(Object.keys(early).sort()).toEqual(["category", "tactic"]);
    expect(early.tactic).not.toBeNull();
    expect(early).toEqual(late);
  }, 120_000);
});

describe("PRO-022: a guest training's token cannot be replayed past its state", () => {
  const gp = { params: Promise.resolve({ id: "guest" }) };
  const mint = (s: string) => encodeGuestToken({ v: 1, c: "medcore", d: "medium", s, t: T0, deals: [{ at: 0 }] });
  const gReport = (token: string, elapsed: number, summary = "Something odd happened on a host. Isolate it. Impact: data at risk.") =>
    report(post({ company: "MedCore", shiftId: "guest", token, elapsed, summary }));
  const gRows = (token: string, elapsed: number) => rows(new Request(`https://x?after=0&elapsed=${elapsed}`, { headers: { "x-shift-token": token } }), gp);
  beforeEach(() => ledgerClear());

  it("an older token does not reset the report cap, and an ended training serves and grades nothing", async () => {
    const first = mint("pro022-seed-a");
    const done = timelineOf(guestPlan(decodeGuestToken(first, T0)!), null).marks[0].doneAt!;
    at(done);
    let token = first;
    for (let i = 0; i < 3; i++) {
      const r = await json(await gReport(token, done));
      expect(r.passed).toBe(false);
      token = String(r.token);
    }
    expect(String((await json(await gReport(token, done))).feedback)).toMatch(/has had its 3 reports/);
    // The token from the start: still capped (the ledger lifts it to the newest state).
    expect(String((await json(await gReport(first, done))).feedback)).toMatch(/has had its 3 reports/);
    // /end: an ended token comes back; it and every older token are refused by the other routes.
    const e = await json(await end(new Request("https://x", { method: "POST", headers: { "x-shift-token": token }, body: JSON.stringify({ elapsed: done + 1_000 }) }), gp));
    const ended = String(e.token);
    expect(decodeGuestToken(ended, Date.now())!.e).toBe(done + 1_000);
    expect(typeof e.history).toBe("string");
    for (const t of [ended, token, first]) {
      expect((await gRows(t, done)).status).toBe(410);
      expect((await gReport(t, done)).status).toBe(410);
      expect((await hint(new Request("https://x?elapsed=1", { headers: { "x-shift-token": t } }), gp)).status).toBe(410);
    }
    // /end itself repeats the facts for the ended token.
    expect((await end(new Request("https://x", { method: "POST", headers: { "x-shift-token": ended }, body: "{}" }), gp)).status).toBe(200);
    // Without the ledger (another serverless instance): the ended token is still refused by its own marker.
    ledgerClear();
    expect((await gRows(ended, done)).status).toBe(410);
  }, 180_000);

  it("a failed report never counts or marks the quoted values (PRO-026, SEC-007)", async () => {
    const token = mint("pro022-seed-b");
    const t = timelineOf(guestPlan(decodeGuestToken(token, T0)!), null);
    const truth = truthOf(t, 0);
    const done = t.marks[0].doneAt!;
    at(done);
    const ind = truth.indicators.filter(v => v.length > 4).slice(0, 3);
    expect(ind.length).toBeGreaterThan(0);
    const r = await json(await gReport(token, done, `Something odd involving ${ind.join(", ")}. Isolate it. Impact: data at risk.`));
    expect(r.passed).toBe(false);
    const text = [r.feedback, ...(r.strengths as string[]), ...(r.gaps as string[])].join(" ");
    expect(text).not.toMatch(/part of the attack|of the values you quote|approved activity/i);
    for (const v of ind) expect(text).not.toContain(v);
  }, 120_000);
});

describe("threat-intel lookup (2026-12-01): a report without a verdict, only for what is in the feed", () => {
  it("a value from a released row gets a report with a scan and relations; one not yet in the feed gets nothing", async () => {
    shift = newShift("malicious-macro", "medcore");
    const t = tl();
    const row = t.rows.find(r => r.story === 0 && r.attack && extractIocs(r.event).some(i => i.type === "ip" || i.type === "domain"));
    expect(row).toBeTruthy();
    const ioc = extractIocs(row!.event).find(i => i.type === "ip" || i.type === "domain")!;
    at(row!.releaseAt - 5_000);
    const early = await json(await intel(post({ type: ioc.type, value: ioc.value, elapsed: row!.releaseAt + 60_000 }), p));
    // The browser's claimed time is bounded by the wall clock: the row is not out yet.
    if (!t.rows.some(r => r.releaseAt <= row!.releaseAt - 5_000 && JSON.stringify(r.event).toLowerCase().includes(ioc.value))) expect(early.report).toBeNull();
    at(row!.releaseAt);
    const res = await json(await intel(post({ type: ioc.type, value: ioc.value, elapsed: row!.releaseAt }), p));
    const rep = res.report as Record<string, unknown>;
    expect(rep).toBeTruthy();
    expect(rep.relations).toBeTruthy();
    const text = JSON.stringify(res);
    // No verdict, no role, no truth table, nothing that names the story.
    expect(Object.keys(res)).toEqual(["report"]);
    expect(text).not.toMatch(/"(verdict|role|truth|entries|source|byAssociation|confidenceLabel)"/);
    expect(text).not.toContain(t.stories[0].id);
    expect(text).not.toContain(t.stories[0].title);
    for (const m of t.stories[0].mitre) expect(text).not.toContain(m);
    // A value the shift never showed: no answer.
    const none = await json(await intel(post({ type: "domain", value: "never-in-this-shift.example", elapsed: row!.releaseAt }), p));
    expect(none.report).toBeNull();
  }, 120_000);
});
