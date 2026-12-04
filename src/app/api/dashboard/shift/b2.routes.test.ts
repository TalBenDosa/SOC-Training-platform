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
const progress: { cleared: string[] | null; writes: string[]; inserts: Record<string, unknown>[]; noRow: boolean; failOn: null | "select" | "update" } =
  { cleared: [], writes: [], inserts: [], noRow: false, failOn: null };
const boom = { message: "connection reset" };
const admin = {
  from(table: string) {
    const q = {
      _op: "", _row: {} as Record<string, unknown>,
      select() { return q; }, eq() { return q; }, is() { return q; },
      update(row: Record<string, unknown>) {
        q._op = "update"; q._row = row; progress.writes.push(`${table}:update`);
        if (table === "user_progress" && progress.failOn !== "update") progress.cleared = row.cleared_companies as string[];
        return q;
      },
      insert(row: Record<string, unknown>) { q._op = "insert"; q._row = row; progress.writes.push(`${table}:insert`); if (table === "user_progress") progress.inserts.push(row); return q; },
      maybeSingle: async () => {
        if (table !== "user_progress") return { data: null, error: null };
        if (progress.failOn === "select") return { data: null, error: boom };
        return { data: progress.noRow ? null : { cleared_companies: progress.cleared }, error: null };
      },
      single: async () => ({ data: { id: "44444444-4444-4444-8444-444444444444" }, error: null }),
      then(res: (v: unknown) => void) {
        if (table === "user_progress" && q._op === "update" && progress.failOn === "update") { res({ data: null, error: boom }); return; }
        res({ data: q._op === "update" ? [{ id: "x" }] : null, error: null });
      },
    };
    return q;
  },
};
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => admin }));
vi.mock("@/lib/progress/record", () => ({ recordIncident: vi.fn(async () => true), isMissingSchema: () => false }));
let shift: ShiftRow;
/** How the shift write behaves: as the database does, throwing (CODE-003), or finding the training ended (410). */
let saveMode: "ok" | "throw" | "ended" = "ok";
vi.mock("@/lib/dashboard/shiftStore", async orig => ({
  ...(await orig<typeof import("@/lib/dashboard/shiftStore")>()),
  loadShift: vi.fn(async () => shift),
  saveStories: vi.fn(async (_a: unknown, _id: string, st: ShiftRow["stories"]) => {
    if (saveMode === "throw") throw new Error("connection reset");
    if (saveMode === "ended") return false;
    shift = { ...shift, stories: st }; return true;
  }),
  // The conditional write as the database runs it (CODE-009): only while story k's field is still unset.
  saveStoriesIfUnset: vi.fn(async (_a: unknown, _id: string, st: ShiftRow["stories"], k: number, field: "missedAt" | "caughtAt") => {
    if (saveMode === "throw") throw new Error("connection reset");
    if (saveMode === "ended" || shift.ended_at || shift.stories[k]?.[field]) return false;
    shift = { ...shift, stories: st }; return true;
  }),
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
const { getAuthedUser } = await import("@/lib/auth/apiGuard");
const { recordIncident } = await import("@/lib/progress/record");
const { loadShift } = await import("@/lib/dashboard/shiftStore");

const SID = "55555555-5555-4555-8555-555555555555";
const OTHER_ORG = "66666666-6666-4666-8666-666666666666";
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
/** A training whose first attack (malicious-macro) is caught and whose second (ntlm-relay) is on screen; returns when its rows are all in. */
function twoCatchShift(): number {
  shift = newShift("malicious-macro", "medcore");
  const d0 = tl().marks[0].doneAt!;
  const s1 = buildBuiltInStory("medcore", "ntlm-relay", "b2-seed-2");
  shift = { ...shift, stories: [
    { ...shift.stories[0], caughtAt: new Date(T0 + d0).toISOString(), caughtElapsed: d0, bestScore: 90, attempts: 1 },
    shiftStoryEntry(s1, "b2-seed-2", d0, T0 + d0),
  ] };
  // A second attack dealt this late may not finish inside the training (doneAt null): report once its last row is in.
  return Math.max(...tl().rows.filter(r => r.story === 1).map(r => r.releaseAt));
}
const goodReport = (k = 0) => {
  const t = truthOf(tl(), k);
  const ind = t.indicators.filter(v => v.length > 4).slice(0, 2);
  return `${PHRASES[t.storyId]?.correct[0] ?? t.title} seen on ${ind.join(" and ")}. Isolate ${ind[0]}, block the address and reset the credentials. Impact: data breach and customer data at risk.`;
};

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  progress.cleared = []; progress.writes = []; progress.inserts = []; progress.noRow = false; progress.failOn = null;
  saveMode = "ok";
  vi.mocked(recordIncident).mockClear();
});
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

  it("/next after a catch answers { ok } only", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done0 = tl().marks[0].doneAt!;
    at(done0);
    expect((await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done0, summary: goodReport() })))).credited).toBe(true);
    const nx = await json(await next(post({ elapsed: done0 }), p));
    expect(nx).toEqual({ ok: true });
    expect(shift.stories).toHaveLength(2);
  }, 120_000);

  it("the training's second credited catch secures the company on the server (GRADE-015, CODE-014: no if-guard)", async () => {
    const done1 = twoCatchShift();
    at(done1);
    const r2 = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done1, summary: goodReport(1) })));
    expect(r2.passed, String(r2.feedback)).toBe(true);
    expect(r2.credited).toBe(true);
    expect(r2.secured).toBe(true);
    expect(progress.cleared).toContain("medcore");
  }, 120_000);

  it("CODE-012: a company the server could not record as secured is never said to be secured", async () => {
    for (const fail of ["update", "select"] as const) {
      const done1 = twoCatchShift();
      at(done1);
      progress.cleared = []; progress.failOn = fail;
      const r2 = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done1, summary: goodReport(1) })));
      expect(r2.passed, String(r2.feedback)).toBe(true);
      expect(r2.credited).toBe(true);                    // the catch itself is kept
      expect(r2.secured, fail).toBeUndefined();
      expect(progress.cleared).not.toContain("medcore");
    }
  }, 180_000);

  it("CODE-008: a secured company with no progress row is created under the training's organization", async () => {
    const done1 = twoCatchShift();
    shift = { ...shift, org_id: OTHER_ORG };
    progress.noRow = true;
    at(done1);
    const r2 = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done1, summary: goodReport(1) })));
    expect(r2.secured).toBe(true);
    expect(progress.inserts).toHaveLength(1);
    expect(progress.inserts[0].org_id).toBe(OTHER_ORG);
    expect(vi.mocked(recordIncident).mock.calls.at(-1)![1]).toMatchObject({ orgId: OTHER_ORG });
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

  it("the EDR case comes without its answer and a title made of host and detection; the call is recorded once and reviewed at the end (CODE-301)", async () => {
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
    // Recorded, and nothing else: no right or wrong, no case, no payload before the report or the end.
    expect(d).toEqual({ recorded: true });
    expect(shift.stories[0].edr).toHaveLength(1);
    // A second call on the same host is refused.
    const again = await edr.POST(post({ choice: -1, elapsed: done }), p);
    expect(again.status).toBe(409);
    expect(Object.keys(await json(again))).not.toContain("correct");
    const g2 = await json(await edr.GET(new Request(`https://x?elapsed=${done}`), p));
    expect((g2.investigation as { decide?: { decided?: boolean } }).decide?.decided).toBe(true);
    // The end of the training reviews it: containing the attacked host was right, and the payload is named.
    const e = await json(await end(post({ elapsed: done + 1_000 }), p));
    const review = (e.facts as { edrReview: { correct: boolean; payload: { pid: number } | null; call: string }[] }).edrReview;
    expect(review).toHaveLength(1);
    expect(review[0].call).toBe("Isolated the host");
    expect(review[0].correct).toBe(true);
    expect(review[0].payload?.pid).toBeGreaterThan(0);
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
const { SHIFT_ENGINE } = await import("@/lib/dashboard/shiftTimeline");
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
    // The call, recorded from the /edr page with the clock the case carried (CODE-301: nothing is revealed now).
    const dec = await json(await edr.POST(post({ choice: -2, elapsed: E, clock: inv.decide?.clock }), p));
    expect(dec).toEqual({ recorded: true });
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
  const mint = (s: string) => encodeGuestToken({ v: 1, ev: SHIFT_ENGINE, c: "medcore", d: "medium", s, t: T0, deals: [{ at: 0 }] });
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

// ── Code review 2026-12-01 (CODE-002, 003, 005, 008, 009, 011, 013, 014; PRO-107) ─────────────────────────

describe("CODE-002: a training the server cannot read is refused, never graded against nothing", () => {
  it("a lapsed sign-in answers 401 and a database error 503, with no grade", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done = tl().marks[0].doneAt!;
    at(done);
    vi.mocked(getAuthedUser).mockResolvedValueOnce(null);
    const a = await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() }));
    expect(a.status).toBe(401);
    const ja = await json(a);
    expect(ja.passed).toBeUndefined();
    expect(String(ja.error)).toMatch(/Sign in again/);
    vi.mocked(loadShift).mockRejectedValueOnce(new Error("connection reset"));
    const b = await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() }));
    expect(b.status).toBe(503);
    expect((await json(b)).gaps).toBeUndefined();
    expect(vi.mocked(recordIncident)).not.toHaveBeenCalled();
  }, 120_000);
});

describe("CODE-003 / CODE-014: the shift write at save time", () => {
  it("a passing report whose write failed answers 503 (not 'passed, not credited'); the resubmit is credited once", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done = tl().marks[0].doneAt!;
    at(done);
    saveMode = "throw";
    const a = await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() }));
    expect(a.status).toBe(503);
    expect(String((await json(a)).error)).toMatch(/passed but could not be saved/);
    expect(shift.stories[0].attempts ?? 0).toBe(0);          // the attempt was not used
    expect(shift.stories[0].caughtAt ?? null).toBeNull();
    saveMode = "ok";
    const b = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() })));
    expect(b.passed).toBe(true);
    expect(b.credited).toBe(true);
    expect(b.alreadyCredited).toBe(false);
    const c = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() })));
    expect(c.credited).toBe(false);
    expect(c.alreadyCredited).toBe(true);                   // the only case the form says "already credited"
  }, 120_000);

  it("a training that ended between the check and the save answers 410 and records nothing", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done = tl().marks[0].doneAt!;
    at(done);
    saveMode = "ended";
    const r = await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() }));
    expect(r.status).toBe(410);
    expect(vi.mocked(recordIncident)).not.toHaveBeenCalled();
  }, 120_000);
});

describe("CODE-009 / CODE-008: the missed-attack record", () => {
  it("overlapping debrief requests record one miss, under the training's organization", async () => {
    shift = { ...newShift("malicious-macro", "medcore"), org_id: OTHER_ORG };
    const m = tl().marks[0];
    at(m.debriefAt!);
    const q = () => debrief(new Request(`https://x?elapsed=${m.debriefAt}`), p);
    const all = await Promise.all([q(), q(), q()]);
    for (const r of all) expect(r.status).toBe(200);
    const missed = vi.mocked(recordIncident).mock.calls.filter(c => (c[1] as { outcome: string }).outcome === "missed");
    expect(missed).toHaveLength(1);
    expect(missed[0][1]).toMatchObject({ orgId: OTHER_ORG });
  }, 120_000);
});

describe("CODE-011: an ended recorded training serves nothing but /end", () => {
  it("debrief, EDR, IT, hint, next and rows refuse it (410) and nothing is recorded", async () => {
    shift = newShift("malicious-macro", "medcore");
    const m = tl().marks[0];
    const row = tl().rows.find(r => itVerifyApplies(r.event) && r.releaseAt <= m.debriefAt!)!;
    shift = { ...shift, ended_at: new Date(T0 + m.debriefAt!).toISOString() };
    at(m.debriefAt!);
    const E = m.debriefAt!;
    expect((await debrief(new Request(`https://x?elapsed=${E}`), p)).status).toBe(410);
    expect((await edr.GET(new Request(`https://x?elapsed=${E}`), p)).status).toBe(410);
    expect((await edr.POST(post({ choice: -2, elapsed: E }), p)).status).toBe(410);
    expect((await itVerify(post({ rowId: row.key, elapsed: E }), p)).status).toBe(410);
    expect((await hint(new Request(`https://x?elapsed=${E}`), p)).status).toBe(410);
    expect((await next(post({ elapsed: E }), p)).status).toBe(410);
    expect((await rows(new Request(`https://x?after=0&elapsed=${E}`), p)).status).toBe(410);
    expect(vi.mocked(recordIncident)).not.toHaveBeenCalled();
    expect(shift.stories[0].missedAt ?? null).toBeNull();
    expect((await end(post({ elapsed: E }), p)).status).toBe(200);
  }, 120_000);
});

describe("CODE-005 / PRO-107: incident timing is the attack's own, across a pause", () => {
  const firstAttackRow = (k: number) => tl().rows.filter(r => r.story === k && r.attack).sort((a, b) => a.releaseAt - b.releaseAt)[0];

  it("injectedAt is the wall time the first attack row reached the feed; time to detect is never negative", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const m = tl().marks[0];
    const first = firstAttackRow(0);
    let shownWall = NaN;
    const until = m.doneAt! + 3_000;
    const { clock, wall } = await playWithPause(until, m.openAt! + 1_000, 300_000, async w => { if (w.id === first.key) shownWall = Date.now(); });
    expect(Number.isFinite(shownWall)).toBe(true);
    const E = Math.floor(until / 3_000) * 3_000;
    vi.setSystemTime(wall(E) + 240_000);                 // the report took four minutes to write (feed paused)
    const opened = { [first.key]: shownWall + 20_000 };
    const ok = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: E, summary: goodReport(), clock: encodeClock(clock), opened })));
    expect(ok.passed, String(ok.feedback)).toBe(true);
    const inj = ok.injectedAt as number;
    expect(inj).toBeLessThanOrEqual(shownWall);
    expect(inj).toBeGreaterThan(shownWall - 3_100);       // within one poll of when the row was shown
    expect((ok.firstOpenedAt as number) - inj).toBeGreaterThanOrEqual(20_000);
    // PRO-107: the response time runs from the attack's first row, not from the start of the training.
    expect(ok.responseMs).toBe(E - first.releaseAt);
    expect(first.releaseAt).toBeGreaterThan(0);
    const kept = vi.mocked(recordIncident).mock.calls.at(-1)![1] as unknown as { incident: { injectedAt: number } };
    expect(kept.incident.injectedAt).toBe(inj);
  }, 180_000);

  it("the debrief records the miss with the same wall time", async () => {
    shift = newShift("malicious-macro", "medcore");
    const m = tl().marks[0];
    const first = firstAttackRow(0);
    let shownWall = NaN;
    const { clock, wall } = await playWithPause(m.debriefAt! + 3_000, m.openAt! + 1_000, 300_000, async w => { if (w.id === first.key) shownWall = Date.now(); });
    const E = Math.floor((m.debriefAt! + 3_000) / 3_000) * 3_000;
    vi.setSystemTime(wall(E) + 60_000);
    expect((await debrief(new Request(`https://x?elapsed=${E}`, { headers: { "x-shift-clock": encodeClock(clock) } }), p)).status).toBe(200);
    const kept = vi.mocked(recordIncident).mock.calls.at(-1)![1] as unknown as { outcome: string; incident: { injectedAt: number } };
    expect(kept.outcome).toBe("missed");
    expect(kept.incident.injectedAt).toBeLessThanOrEqual(shownWall);
    expect(kept.incident.injectedAt).toBeGreaterThan(shownWall - 3_100);
  }, 180_000);
});

describe("PRO-107: evidence feedback never contradicts the score", () => {
  it("a full 30/30 never says that off-attack values cost points; a deduction names the values", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const t = tl();
    const done = t.marks[0].doneAt!;
    at(done);
    const truth = truthOf(t, 0);
    const ind = truth.indicators.filter(v => v.length > 4);
    const noiseIp = t.rows.map(r => r.event.src_ip).find((v): v is string => !!v && /^\d+\.\d+\.\d+\.\d+$/.test(v) && !truth.indicators.includes(v) && !(truth.decoys ?? []).includes(v) && !v.startsWith("10.") && !v.startsWith("192.168."));
    expect(noiseIp).toBeTruthy();
    const base = goodReport();
    // Many of the attack's own values plus one off-attack value: still the full 30.
    const full = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: `${base} Also seen: ${ind.slice(0, 4).join(", ")} and ${noiseIp}.` })));
    expect(full.passed, String(full.feedback)).toBe(true);
    const sub = full.subScores as { ioc: number };
    const text = (full.gaps as string[]).join(" ");
    if (sub.ioc === 30) expect(text).not.toMatch(/cost(s)? points/);
    else expect(text).toMatch(new RegExp(`Evidence ${sub.ioc}/30: `));
    // Fewer own values plus the off-attack one: the deduction is named, with the value.
    shift = newShift("ntlm-relay", "medcore");
    const less = await json(await report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: `${base} Also seen: ${noiseIp}.` })));
    expect(less.passed, String(less.feedback)).toBe(true);
    const lsub = less.subScores as { ioc: number };
    expect(lsub.ioc).toBeLessThan(30);
    expect((less.gaps as string[]).join(" ")).toMatch(new RegExp(`Evidence ${lsub.ioc}/30: `));
    expect((less.gaps as string[]).join(" ")).toContain(noiseIp!);
  }, 120_000);
});

describe("CODE-013: the EDR case never carries the guest token (the page stores the case)", () => {
  it("a guest's case has its decide block without any token", async () => {
    const gp = { params: Promise.resolve({ id: "guest" }) };
    ledgerClear();
    let found = false;
    for (let i = 0; i < 8 && !found; i++) {
      const token = encodeGuestToken({ v: 1, ev: SHIFT_ENGINE, c: "medcore", d: "medium", s: `code013-${i}`, t: T0, deals: [{ at: 0 }] });
      const done = timelineOf(guestPlan(decodeGuestToken(token, T0)!), null).marks[0].doneAt!;
      at(done);
      const r = await edr.GET(new Request(`https://x?elapsed=${done}`, { headers: { "x-shift-token": token } }), gp);
      const raw = await r.text();
      const inv = (JSON.parse(raw) as { investigation: { decide?: Record<string, unknown> } | null }).investigation;
      if (!inv) continue;
      found = true;
      expect(inv.decide).toBeTruthy();
      expect(Object.keys(inv.decide!)).not.toContain("token");
      expect(raw).not.toContain(token);
    }
    expect(found).toBe(true);
  }, 180_000);
});

describe("threat-intel lookup (2026-12-01): a report without a verdict, only for what is in the feed", () => {
  it("a value from a released row gets a report with a scan and relations; one not yet in the feed gets nothing", async () => {
    shift = newShift("malicious-macro", "medcore");
    const t = tl();
    // CODE-110: an attack value that NO row released before it carries, so the early ask must get nothing.
    const shownBefore = (value: string, by: number) => t.rows.some(r => r.releaseAt <= by && JSON.stringify(r.event).toLowerCase().includes(value.toLowerCase()));
    let row: (typeof t.rows)[number] | undefined;
    let ioc: { type: string; value: string } | undefined;
    for (const r of t.rows) {
      if (r.story !== 0 || !r.attack) continue;
      const hit = extractIocs(r.event).find(i => (i.type === "ip" || i.type === "domain") && !shownBefore(i.value, r.releaseAt - 5_000));
      if (hit) { row = r; ioc = hit; break; }
    }
    expect(row).toBeTruthy();
    at(row!.releaseAt - 5_000);
    const early = await json(await intel(post({ type: ioc!.type, value: ioc!.value, elapsed: row!.releaseAt + 60_000 }), p));
    // The browser's claimed time is bounded by the wall clock: the row is not out yet.
    expect(early.report).toBeNull();
    at(row!.releaseAt);
    const res = await json(await intel(post({ type: ioc!.type, value: ioc!.value, elapsed: row!.releaseAt }), p));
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
    // CODE-101: every date in the analyst's frame (the wall day of the row), never the story's authored month.
    const today = new Date(T0 + row!.releaseAt).toISOString().slice(0, 10);
    const scan = rep.reputation as { firstSeen: string; lastAnalysis: string };
    expect(scan.firstSeen <= today).toBe(true);
    expect(scan.lastAnalysis <= today && scan.lastAnalysis >= scan.firstSeen).toBe(true);
    expect((Date.parse(today) - Date.parse(scan.lastAnalysis)) / 86_400_000).toBeLessThanOrEqual(31);
    // CODE-207: a word only a released row's hidden description holds is not in the feed: no answer.
    const { toWire } = await import("@/lib/dashboard/feedWire");
    const released = t.rows.filter(r => r.releaseAt <= row!.releaseAt);
    const wireText = released.map(r => JSON.stringify(toWire(r, "medcore", 0))).join(" ").toLowerCase();
    const hidden = released.flatMap(r => (r.event.description ?? "").toLowerCase().split(/[^a-z0-9-]+/)).find(w => w.length >= 7 && !wireText.includes(w));
    expect(hidden).toBeTruthy();
    expect((await json(await intel(post({ type: "domain", value: hidden!, elapsed: row!.releaseAt }), p))).report).toBeNull();
    // A value the shift never showed: no answer.
    const none = await json(await intel(post({ type: "domain", value: "never-in-this-shift.example", elapsed: row!.releaseAt }), p));
    expect(none.report).toBeNull();
  }, 120_000);
});

// ── Code review round 2 (CODE-102, CODE-107, CODE-109) ─────────────────────────────────────────────────────

describe("CODE-109: two passing reports racing on one incident credit it once", () => {
  it("one is credited, the other is told it was already credited", async () => {
    shift = newShift("ntlm-relay", "medcore");
    const done = tl().marks[0].doneAt!;
    at(done);
    const send = () => report(post({ company: "MedCore", shiftId: SID, elapsed: done, summary: goodReport() })).then(json);
    const [a, b] = await Promise.all([send(), send()]);
    expect(a.passed && b.passed).toBe(true);
    expect([a.credited, b.credited].filter(Boolean)).toHaveLength(1);
    expect([a.alreadyCredited, b.alreadyCredited].filter(Boolean)).toHaveLength(1);
    expect(shift.stories[0].caughtAt).toBeTruthy();
  }, 120_000);
});

describe("CODE-102: threat intel stays readable after the end while the rows are on screen", () => {
  it("an ended training answers for rows released by its end, and nothing released later", async () => {
    shift = newShift("malicious-macro", "medcore");
    const t = tl();
    const E = t.marks[0].doneAt!;
    const shownBy = (value: string) => t.rows.some(o => o.releaseAt <= E && JSON.stringify(o.event).toLowerCase().includes(value.toLowerCase()));
    const netIocs = (r: (typeof t.rows)[number]) => extractIocs(r.event).filter(x => x.type === "ip" || x.type === "domain");
    const before = t.rows.filter(r => r.releaseAt <= E && r.story === 0).flatMap(netIocs)[0];
    const after = t.rows.filter(r => r.releaseAt > E).flatMap(netIocs).find(x => !shownBy(x.value));
    expect(before).toBeTruthy();
    expect(after).toBeTruthy();
    shift = { ...shift, ended_at: new Date(T0 + E).toISOString() };
    vi.setSystemTime(T0 + E + 10 * 60_000);
    // The real route path (openShift serves an ended training to the intel lookup only).
    const intelReq = (body: unknown) => new Request(`https://x/api/dashboard/shift/${SID}/intel`, { method: "POST", body: JSON.stringify(body) });
    const ok = await json(await intel(intelReq({ type: before!.type, value: before!.value, elapsed: E }), p));
    expect(ok.report).toBeTruthy();
    // A claim past the end is capped at the end: the later value is not in the feed.
    const late = await json(await intel(intelReq({ type: after!.type, value: after!.value, elapsed: E + 9 * 60_000 }), p));
    expect(late.report).toBeNull();
    // Every other route still refuses the ended training (CODE-011).
    expect((await hint(new Request(`https://x?elapsed=${E}`), p)).status).toBe(410);
  }, 120_000);
});

describe("CODE-107: a guest EDR case names its training (a fingerprint), so the right tab answers", () => {
  it("the same training always gives the same fingerprint; another training another; it reveals no seed", async () => {
    const gp = { params: Promise.resolve({ id: "guest" }) };
    ledgerClear();
    const fps: string[] = [];
    for (let i = 0; i < 10 && fps.length < 2; i++) {
      const seed = `code107-${i}`;
      const token = encodeGuestToken({ v: 1, ev: SHIFT_ENGINE, c: "medcore", d: "medium", s: seed, t: T0, deals: [{ at: 0 }] });
      const done = timelineOf(guestPlan(decodeGuestToken(token, T0)!), null).marks[0].doneAt!;
      at(done);
      const get = async (el: number) => (await json(await edr.GET(new Request(`https://x?elapsed=${el}`, { headers: { "x-shift-token": token } }), gp))).investigation as { decide?: { training?: string } } | null;
      const inv = await get(done);
      if (!inv) continue;
      const fp = inv.decide?.training;
      expect(typeof fp).toBe("string");
      expect(fp!.length).toBeGreaterThanOrEqual(16);
      expect(fp).not.toContain(seed);
      expect((await get(done - 1_000))?.decide?.training ?? fp).toBe(fp);
      fps.push(fp!);
    }
    expect(fps).toHaveLength(2);
    expect(fps[0]).not.toBe(fps[1]);
  }, 180_000);
});

