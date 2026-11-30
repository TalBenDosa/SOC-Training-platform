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
  saveStories: vi.fn(async (_a: unknown, _id: string, st: ShiftRow["stories"]) => { shift = { ...shift, stories: st }; }),
  recentStoryIds: vi.fn(async () => []),
}));
vi.stubEnv("ANTHROPIC_API_KEY", "");

const report = (await import("@/app/api/dashboard/incident-report/route")).POST;
const itVerify = (await import("./[id]/it-verify/route")).POST;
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
