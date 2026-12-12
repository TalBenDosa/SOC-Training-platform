// Stage B2 permanent gates (dashboard review 2026-11-29: SEC-001, SEC-003, INT-001, LOG-027, GRADE-019).
//
// Payload gate: for the 45-shift matrix (5 companies x easy/medium/hard x seeds 1-3), a guest training is
// started and its rows channel polled through the real route handlers for the whole 30 minutes. Every
// response must pass the leak scan: the same key set on every row (attack and noise alike), opaque ids with no
// prefix, no answer key at any depth, no story id, title or authored description built from the instantiated
// story, and a technique only on a row a product tags (a detection). The start and /next responses carry no
// story. Timing gate: a browser that claims a huge elapsed time never gets a row before its due time.
// Determinism: the same plan gives byte-identical truth and rows.
import { describe, it, expect, vi, afterEach } from "vitest";

vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: vi.fn(async () => null) }));
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => null }));
// The matrix is reproducible: each guest training's seed is named after its cell.
let nextSeed = "seed";
vi.mock("@/lib/dashboard/shiftToken", async orig => ({ ...(await orig<typeof import("./shiftToken")>()), newSeed: () => nextSeed }));

const start = (await import("@/app/api/dashboard/shift/route")).POST;
const rowsRoute = (await import("@/app/api/dashboard/shift/[id]/rows/route")).GET;
const nextRoute = (await import("@/app/api/dashboard/shift/[id]/next/route")).POST;
const { decodeGuestToken } = await import("./shiftToken");
const { guestPlan, timelineOf } = await import("./shiftRuntime");
const { storyTruth } = await import("./soloShift");
const { toWire } = await import("./feedWire");
const { WIRE_KEYS } = await import("@/app/(app)/dashboard/wireRow");
const { SESSION_LIMIT_MS } = await import("./sessionReport");
const { buildTimeline, shiftNoisePool } = await import("./shiftTimeline");
const { storyFor } = await import("./shiftRuntime");

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"] as const;
const LEVELS = ["easy", "medium", "hard"] as const;
const DEEP_TRUTH = new Set(["expected_verdict", "fp_explanation", "blend_note", "is_baseline", "it_verify_result", "it_verify_message", "it_context", "incident_id", "edr_scope", "storyId", "story_id", "attack_name"]);
const T0 = Date.parse("2026-11-30T08:00:00Z");
const params = (id: string) => ({ params: Promise.resolve({ id }) });

function deepKeys(v: unknown, out: Set<string>) {
  if (Array.isArray(v)) { for (const x of v) deepKeys(x, out); return; }
  if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { out.add(k); deepKeys(x, out); }
}

afterEach(() => { vi.useRealTimers(); });

describe("B2 payload gate: the rows channel never carries the answer", () => {
  it("45 shifts, every response clean; start and /next carry no story", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const problems: string[] = [];
    let rowsSeen = 0, storyRowsSeen = 0;
    for (const company of COMPANIES) for (const difficulty of LEVELS) for (const seed of [1, 2, 3]) {
      const tag = `${company}/${difficulty}/${seed}`;
      const t0 = T0 + seed * 3_600_000;
      vi.setSystemTime(t0);
      nextSeed = `gate-${company}-${difficulty}-${seed}`;
      const res = await start(new Request("https://x/api/dashboard/shift", { method: "POST", body: JSON.stringify({ companyId: company, difficulty }) }));
      const body = await res.json() as Record<string, unknown>;
      const token = String(body.token);
      // `history`: the guest's sealed anti-repeat history (PRO-022), checked below like the token.
      expect(Object.keys(body).sort(), tag).toEqual(["history", "recorded", "shiftId", "token"]);
      const g = decodeGuestToken(token, t0)!;
      const tl = timelineOf(guestPlan(g), null);
      const story = tl.stories[0];
      const startJson = JSON.stringify(body) + Buffer.from(token.split(".")[0], "base64url").toString("utf8") + Buffer.from(String(body.history), "base64url").toString("latin1");
      if (startJson.includes(story.id) || startJson.includes(story.title)) problems.push(`${tag}: start names the story`);

      // The authored text a row must never carry: the story's id, title and its authored descriptions.
      const needles = [...(story.title.length >= 10 ? [story.title] : []),
        ...story.events.map(e => e.description).filter((d): d is string => typeof d === "string" && d.length >= 40)];
      const byKey = new Map(tl.rows.map(r => [r.key, r]));
      let cursor = 0;
      for (let el = 30_000; el <= SESSION_LIMIT_MS; el += 30_000) {
        vi.setSystemTime(t0 + el + 500);
        const r = await rowsRoute(new Request(`https://x/api/dashboard/shift/guest/rows?after=${cursor}&elapsed=${el}`, { headers: { "x-shift-token": token } }), params("guest"));
        const d = await r.json() as { rows: Record<string, unknown>[]; cursor: number; deals: number; debrief: boolean };
        // `delta`: the frame-to-wall offset of this batch (PRO-021), a number that says nothing of the rows.
        expect(Object.keys(d).sort(), tag).toEqual(["cursor", "deals", "debrief", "delta", "elapsed", "rows"]);
        expect(typeof (d as unknown as { delta: unknown }).delta, tag).toBe("number");
        cursor = d.cursor;
        for (const w of d.rows) {
          rowsSeen++;
          const id = String(w.id);
          if (Object.keys(w).sort().join() !== [...WIRE_KEYS].sort().join()) problems.push(`${tag}: key set ${Object.keys(w).join()}`);
          if (!/^[0-9a-f]{16}$/.test(id)) problems.push(`${tag}: id ${id}`);
          const truth = byKey.get(id);
          if (!truth) { problems.push(`${tag}: unknown row`); continue; }
          if (truth.releaseAt > el) problems.push(`${tag}: row early (${truth.releaseAt} > ${el})`);
          if (truth.story !== null) storyRowsSeen++;
          const keys = new Set<string>(); deepKeys(w, keys);
          for (const k of keys) if (DEEP_TRUTH.has(k)) problems.push(`${tag}: truth key ${k}`);
          if (w.mitre_technique !== null && w.is_detection !== true) problems.push(`${tag}: technique on a raw log`);
          // An authored description may also be the product's own text in the row's raw record (an AV's detection
          // message): that is what the product shows. Anywhere else it came from the answer-bearing field.
          const json = JSON.stringify(w);
          const own = JSON.stringify(truth.event.raw ?? {});
          for (const n of needles) if (json.includes(n) && !own.includes(n)) problems.push(`${tag}: row carries "${n.slice(0, 50)}"`);
          // A short story id ("bec") is a word inside ordinary text: it may only never stand as a value of its own.
          if (story.id.length < 8 ? json.includes(`"${story.id}"`) : json.includes(story.id)) problems.push(`${tag}: row names the story id`);
        }
      }
      // /next: refused while the attack is neither caught nor past its debrief, and never a story when it deals.
      // ENG-012: dealt at the first attack's debrief (a deal whose attack would open after minute 22 is refused too).
      vi.setSystemTime(t0 + SESSION_LIMIT_MS);
      const debriefAt = tl.marks[0].debriefAt;
      const ask = (elapsed: number) => nextRoute(new Request("https://x/api/dashboard/shift/guest/next", { method: "POST", headers: { "x-shift-token": token }, body: JSON.stringify({ elapsed }) }), params("guest"));
      if (debriefAt != null) expect((await ask(debriefAt - 1_000)).status, `${tag}: before the debrief`).toBe(409);
      const nx = await ask(debriefAt ?? SESSION_LIMIT_MS - 1_000);
      const nj = await nx.json() as Record<string, unknown>;
      expect(nx.status, tag).toBe(200);
      // A deal, or no further attack this training (ENG-012): never anything else.
      expect(Object.keys(nj).sort(), tag).toEqual(nj.done ? ["done", "secured", "token"] : ["history", "ok", "token"]);
      if (JSON.stringify(nj).includes(story.id)) problems.push(`${tag}: /next names a story`);
    }
    expect(problems.slice(0, 20)).toEqual([]);
    expect(rowsSeen).toBeGreaterThan(45 * 40);
    expect(storyRowsSeen).toBeGreaterThan(45 * 3);
  }, 300_000);
});

describe("B2 timing gate", () => {
  it("a browser claiming a huge elapsed time gets only the rows due by the wall clock since the start", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(T0);
    const body = await (await start(new Request("https://x/api/dashboard/shift", { method: "POST", body: JSON.stringify({ companyId: "medcore", difficulty: "hard" }) }))).json() as { token: string };
    const tl = timelineOf(guestPlan(decodeGuestToken(body.token, T0)!), null);
    for (const wall of [5_000, 90_000, 200_000, 400_000]) {
      vi.setSystemTime(T0 + wall);
      const r = await rowsRoute(new Request(`https://x/api/dashboard/shift/guest/rows?after=0&elapsed=999999999999`, { headers: { "x-shift-token": body.token } }), params("guest"));
      const d = await r.json() as { rows: { id: string }[]; elapsed: number };
      expect(d.elapsed).toBeLessThanOrEqual(wall);
      const byKey = new Map(tl.rows.map(x => [x.key, x]));
      for (const w of d.rows) expect(byKey.get(w.id)!.releaseAt).toBeLessThanOrEqual(wall);
      expect(d.rows.length).toBe(tl.rows.filter(x => x.releaseAt <= wall).length);
    }
    // The first attack row is never handed out before its time, whatever the browser claims.
    const open = tl.marks[0].openAt!;
    vi.setSystemTime(T0 + open - 1);
    const early = await (await rowsRoute(new Request(`https://x/api/dashboard/shift/guest/rows?after=0&elapsed=${10 * open}`, { headers: { "x-shift-token": body.token } }), params("guest"))).json() as { rows: { id: string }[] };
    expect(early.rows.some(w => tl.rows.find(x => x.key === w.id)?.attack)).toBe(false);
  }, 120_000);

  it("a forged or expired guest token opens nothing", async () => {
    const r = await rowsRoute(new Request("https://x/api/dashboard/shift/guest/rows?after=0&elapsed=1000", { headers: { "x-shift-token": "eyJ2IjoxfQ.AAAA" } }), params("guest"));
    expect(r.status).toBe(404);
  });
});

describe("B2 determinism", () => {
  it("the same seed gives byte-identical truth and rows", () => {
    const g = { v: 1 as const, c: "quantumbank", d: "hard" as const, s: "determinism", t: T0, deals: [{ at: 0 }] };
    const a = timelineOf(guestPlan(g), null);
    const wireA = JSON.stringify(a.rows.map(r => toWire(r, "quantumbank", 0)));
    const truthA = JSON.stringify(storyTruth(a.stories[0]));
    // A different shift in between, then the same plan rebuilt without the cache.
    timelineOf(guestPlan({ ...g, s: "other", c: "nexacorp" }), null);
    const plan = guestPlan(g);
    const b = buildTimeline(plan, p => storyFor(plan, p, null), shiftNoisePool("quantumbank"));
    expect(JSON.stringify(b.rows.map(r => toWire(r, "quantumbank", 0)))).toBe(wireA);
    expect(JSON.stringify(storyTruth(b.stories[0]))).toBe(truthA);
  }, 120_000);
});
