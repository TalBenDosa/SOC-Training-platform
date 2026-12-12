// Engine wave A (2026-12-11): the permanent gates of the solo deal and the shift timeline. Tal: "every time a
// learner clicks Start training and picks a level, the attack is random but NEVER repeats; the mechanisms must work
// and be under constant automated QC".
//  G1  one learner, company x level: no story repeats within one pool's worth of deals; over 3x the pool none is
//      dealt more than ceil(deals/P)+1 times; the history is carried through the real deal path (the start and
//      /next routes, the recorded history query, the guest's sealed history).
//  G1b a long stay on one company, then another: never one story twice in a training, no repeat within half
//      the new pool (VAR-A01; stories are shared between companies).
//  G2  pool size per company x level: a warning below 16, a failure below 8.
//  G6  no two EDR alerts on one host and pid in a training when the engine raised one of them (ENG-006).
//  G7  no benign EDR alert on a host of an attack dealt by then (ENG-005).
//  G8  no pid of a benign EDR alert on two hosts in one training (VAR-009).
//  G9  no attack opens after minute 22 of the training (/next deals none: the training has no more attacks); every
//      dealt attack caught then = complete, the company secured with full credit; an uncaught attack that opened in
//      the last five minutes is neither presented nor missed at the end (ENG-012).
//  G10 noise across consecutive trainings: no process pid comes back, the people and desks of a recurring row
//      change, no pool row floods one training (VAR-A02).
//  G11 one address, one place: every public address has one country, one ISP, one AS org and one ASN in every row
//      and native record that states one, and in the threat-intel lookup, over every story a company deals
//      (two renders each) and its noise (addressPlaces.ts).
import { describe, it, expect, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

// ── An in-memory dashboard_shifts / dashboard_incidents, read with the same PostgREST queries as production ──

type Row = Record<string, unknown>;
const tables: Record<string, Row[]> = { dashboard_shifts: [], dashboard_incidents: [], dashboard_sessions: [], user_progress: [] };
let clockMs = Date.now() - 60 * 60_000;
let nextId = 1;
const uuid = () => `00000000-0000-4000-8000-${String(nextId++).padStart(12, "0")}`;

/** A select list item: `name`, `alias:col->k->>field` (PostgREST JSON path). */
function project(row: Row, cols: string): Row {
  const out: Row = {};
  for (const raw of cols.split(",").map(c => c.trim()).filter(Boolean)) {
    const [alias, expr] = raw.includes(":") ? raw.split(":") : [raw, raw];
    const parts = expr.split(/->>?/);
    let v: unknown = row[parts[0]];
    for (const p of parts.slice(1)) v = v == null ? null : (v as Record<string, unknown>)[/^\d+$/.test(p) ? Number(p) : p];
    out[alias.split("->")[0]] = v === undefined ? null : expr.includes("->>") && v != null ? String(v) : v;
  }
  return out;
}
const fake = {
  from(table: string) {
    const filters: ((r: Row) => boolean)[] = [];
    let cols = "*", head = false, order: { col: string; asc: boolean } | null = null, limit = Infinity;
    let op: "select" | "insert" | "update" = "select", payload: Row = {};
    const rows = () => {
      let rs = tables[table].filter(r => filters.every(f => f(r)));
      if (order) rs = [...rs].sort((a, b) => (String(a[order!.col]) < String(b[order!.col]) ? -1 : 1) * (order!.asc ? 1 : -1));
      return rs.slice(0, limit);
    };
    const run = () => {
      if (op === "insert") {
        const r = { id: uuid(), started_at: new Date(clockMs += 60_000).toISOString(), ended_at: null, session_id: null, ...payload };
        tables[table].push(r);
        return { data: project(r, cols === "*" ? "id" : cols), error: null };
      }
      if (op === "update") { const hit = rows(); for (const r of hit) Object.assign(r, payload); return { data: hit.map(r => ({ id: r.id })), error: null }; }
      if (head) return { data: null, count: 0, error: null };
      return { data: cols === "*" ? rows() : rows().map(r => project(r, cols)), error: null };
    };
    const q = {
      select(c = "*", o?: { head?: boolean }) { cols = c; head = !!o?.head; return q; },
      insert(r: Row) { op = "insert"; payload = r; return q; },
      update(r: Row) { op = "update"; payload = r; return q; },
      eq(c: string, v: unknown) { filters.push(r => r[c] === v); return q; },
      gte() { return q; },
      is(c: string, v: unknown) { if (!c.includes("->")) filters.push(r => (r[c] ?? null) === v); return q; },
      not(c: string, _op: string, v: unknown) { filters.push(r => (r[c] ?? null) !== v); return q; },
      order(c: string, o?: { ascending?: boolean }) { order = { col: c, asc: o?.ascending !== false }; return q; },
      limit(n: number) { limit = n; return q; },
      single: async () => run(),
      maybeSingle: async () => { const r = run(); return { ...r, data: Array.isArray(r.data) ? r.data[0] ?? null : r.data }; },
      then(res: (v: unknown) => void, rej?: (e: unknown) => void) { try { res(run()); } catch (e) { rej?.(e); } },
    };
    return q;
  },
};
let authed: { id: string; orgId: string | null } | null = null;
vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: vi.fn(async () => authed) }));
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => fake }));

const { ATTACK_STORIES } = await import("@/app/(app)/dashboard/attackStories");
const { pickBuiltInStoryId, soloCandidates, storyIdsOf } = await import("./soloShift");
const { recentStoryIds } = await import("./shiftStore");
const { storyTag, GUEST_HISTORY_CAP, DEAL_HISTORY_CAP } = await import("./dealHistory");
const { decodeGuestToken, encodeGuestToken, openIds, sealIds } = await import("./shiftToken");
const { dbPlan, guestHistorySeal, guestPlan, shiftStoryEntry, startAfterDeal, storyFor, timelineOf } = await import("./shiftRuntime");
const { buildTimeline, shiftNoisePool, SHIFT_ENGINE, LAST_OPEN_MS, LATE_OPEN_GRACE_MS } = await import("./shiftTimeline");
const { buildBuiltInStory, CATCH_XP, MISSION_BONUS_XP } = await import("./soloShift");
const { NoiseDeck } = await import("@/app/(app)/dashboard/noiseDeck");
const { isRehomeablePerson } = await import("@/lib/sim/nonHuman");
const { isAttackEvent } = await import("@/app/(app)/dashboard/groundTruth");
const { isEdrAlertRow } = await import("@/lib/edr/processStart");
const startRoute = (await import("@/app/api/dashboard/shift/route")).POST;
const nextRoute = (await import("@/app/api/dashboard/shift/[id]/next/route")).POST;
const endRoute = (await import("@/app/api/dashboard/shift/[id]/end/route")).POST;

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];
const LEVELS = ["easy", "medium", "hard"] as const;
type Level = typeof LEVELS[number];
const POOLS = COMPANIES.flatMap(c => LEVELS.map(d => ({ c, d })));
const admin = fake as unknown as SupabaseClient;

/**
 * The shuffle-bag property over one learner's deals in one pool: no story comes back before every story of the
 * pool was dealt as often (so the first P deals are P different stories), and none is dealt more than
 * ceil(deals/P)+1 times.
 */
function expectBag(deals: string[], pool: string[], label: string) {
  const P = pool.length;
  const n = new Map<string, number>();
  deals.forEach((id, i) => {
    expect(pool, `${label}: deal ${i + 1} ${id} is not of the pool`).toContain(id);
    const mine = n.get(id) ?? 0;
    const behind = pool.filter(s => (n.get(s) ?? 0) < mine);
    expect(behind, `${label}: deal ${i + 1} repeats ${id} while these were dealt fewer times`).toEqual([]);
    n.set(id, mine + 1);
  });
  expect(new Set(deals.slice(0, P)).size, `${label}: a repeat within the first ${P} deals`).toBe(Math.min(P, deals.length));
  expect(Math.max(...n.values()), label).toBeLessThanOrEqual(Math.ceil(deals.length / P) + 1);
}

describe("G1: a learner is never dealt a story again before the pool is used up", () => {
  it("signed in: the recorded history (start, then /next counting the 1st attack), every company x level, 3x the pool", async () => {
    for (const { c, d } of POOLS) {
      const user = `learner-${c}-${d}`;
      const pool = soloCandidates(c, d).map(s => s.id);
      const deals: string[] = [];
      while (deals.length < 3 * pool.length) {
        // POST /shift: the learner's recorded history.
        const first = pickBuiltInStoryId(c, d, await recentStoryIds(admin, user), `${user}-${deals.length}`);
        const row = { id: uuid(), user_id: user, company_id: c, difficulty: d, started_at: new Date(clockMs += 60_000).toISOString(), stories: [{ storyId: first }] };
        tables.dashboard_shifts.push(row);
        deals.push(first);
        // POST /shift/[id]/next: this training's deals, then the earlier ones (the running training excluded).
        const own = row.stories.map(s => s.storyId).reverse();
        const second = pickBuiltInStoryId(c, d, [...own, ...(await recentStoryIds(admin, user, { excludeShiftId: row.id }))], `${user}-${deals.length}`, own);
        row.stories.push({ storyId: second });
        deals.push(second);
      }
      expectBag(deals, pool, `${c}/${d}`);
    }
  }, 120_000);

  it("signed in across companies and levels: one history, a bag per pool", async () => {
    const user = "learner-mixed";
    const n = new Map<string, number>();
    for (let t = 0; t < 90; t++) {
      const { c, d } = POOLS[(t * 7) % POOLS.length];
      const pool = soloCandidates(c, d).map(s => s.id);
      const id = pickBuiltInStoryId(c, d, await recentStoryIds(admin, user), `mixed-${t}`);
      tables.dashboard_shifts.push({ id: uuid(), user_id: user, company_id: c, difficulty: d, started_at: new Date(clockMs += 60_000).toISOString(), stories: [{ storyId: id }] });
      // Stories shared by two pools (Easy's are Medium's too) count wherever they were dealt.
      const mine = n.get(id) ?? 0;
      expect(pool.filter(s => (n.get(s) ?? 0) < mine), `deal ${t + 1} ${c}/${d} repeats ${id}`).toEqual([]);
      n.set(id, mine + 1);
    }
  }, 120_000);

  it("a recorded incident without its training (before trainings were recorded) counts as a deal", async () => {
    const user = "learner-incidents";
    const pool = soloCandidates("medcore", "medium").map(s => s.id);
    for (const [i, id] of pool.slice(0, pool.length - 1).entries()) {
      tables.dashboard_incidents.push({ user_id: user, story_id: id, shift_key: null, created_at: new Date(clockMs += 60_000 + i).toISOString() });
    }
    expect(pickBuiltInStoryId("medcore", "medium", await recentStoryIds(admin, user), "inc")).toBe(pool[pool.length - 1]);
  });

  it("guest: the sealed history (start, /next, end, next training's start), every company x level, 3x the pool", () => {
    for (const { c, d } of POOLS) {
      const pool = soloCandidates(c, d).map(s => s.id);
      const deals: string[] = [];
      let sealed: string | undefined;
      for (let t = 0; deals.length < 3 * pool.length; t++) {
        const h = sealed ? openIds(sealed) : [];
        const g = { v: 1 as const, c, d, s: `guest-${c}-${d}-${t}`, t: Date.now(), ev: SHIFT_ENGINE, deals: [{ at: 0 }, { at: 600_000 }], ...(h.length ? { h: sealIds(h) } : {}) };
        deals.push(...guestPlan(g).stories.map(s => s.storyId));
        sealed = guestHistorySeal(g);
      }
      expectBag(deals.slice(0, 3 * pool.length), pool, `guest ${c}/${d}`);
    }
  }, 120_000);

  it("the guest history fits its token: GUEST_HISTORY_CAP deals, story tags unique over the whole catalog, an old history still read", () => {
    const tags = new Map<string, string>();
    for (const s of ATTACK_STORIES) {
      const t = storyTag(s.id);
      expect(tags.get(t), `${s.id} and ${tags.get(t)} share the tag ${t}`).toBeUndefined();
      tags.set(t, s.id);
    }
    const ids = Array.from({ length: GUEST_HISTORY_CAP + 20 }, (_, i) => ATTACK_STORIES[i % ATTACK_STORIES.length].id);
    const opened = openIds(sealIds(ids));
    expect(opened).toHaveLength(GUEST_HISTORY_CAP);
    expect(storyIdsOf(opened)).toEqual(ids.slice(0, GUEST_HISTORY_CAP));
    const token = encodeGuestToken({ v: 1, c: "nexacorp", d: "hard", s: "x".repeat(24), t: Date.now(), ev: SHIFT_ENGINE,
      deals: Array.from({ length: 12 }, (_, k) => ({ at: k * 100_000, ce: k * 100_000 + 5, n: 3, b: 90, x: [["WS-NEXA-0001", 2, 1] as [string, number, number]] })), h: sealIds(ids) });
    expect(decodeGuestToken(token)).not.toBeNull();
    expect(DEAL_HISTORY_CAP).toBeGreaterThanOrEqual(3 * Math.max(...POOLS.map(p => soloCandidates(p.c, p.d).length)));
    expect(GUEST_HISTORY_CAP).toBeGreaterThanOrEqual(3 * Math.max(...POOLS.map(p => soloCandidates(p.c, p.d).length)));
  });
});

// VAR-A01: stories are shared between companies, so a long stay on one company must not make a second company's
// few own stories cycle (the same attack twice in one training, and again in the next).
const SWITCHES: { a: string; b: string; d: Level }[] = [
  { a: "nexacorp", b: "globallogis", d: "easy" }, { a: "nexacorp", b: "rocketstack", d: "easy" },
  { a: "nexacorp", b: "medcore", d: "hard" }, { a: "medcore", b: "nexacorp", d: "hard" },
  { a: "globallogis", b: "quantumbank", d: "medium" }, { a: "nexacorp", b: "medcore", d: "medium" },
];
/** No story twice in one training; after the switch, no story again within floor(P_B/2) of B's deals. */
function expectSwitch(trainings: string[][], P: number, label: string) {
  trainings.forEach((t, i) => expect(new Set(t).size, `${label}: training ${i + 1} on B = ${t.join(", ")}`).toBe(t.length));
  const deals = trainings.flat();
  const last = new Map<string, number>();
  deals.forEach((id, i) => {
    if (last.has(id)) expect(i - last.get(id)!, `${label}: ${id} again after ${i - last.get(id)!} deals (P=${P})`).toBeGreaterThan(Math.floor(P / 2));
    last.set(id, i);
  });
}

describe("G1b: a long stay on one company, then another company (VAR-A01)", () => {
  it("signed in: start + /next with the training's own deals, 1.5x the first pool of trainings, then 10 on the second", async () => {
    for (const { a, b, d } of SWITCHES) {
      const user = `switch-${a}-${b}-${d}`;
      const train = async (c: string, k: number) => {
        const first = pickBuiltInStoryId(c, d, await recentStoryIds(admin, user), `${user}-${k}-a`);
        const row = { id: uuid(), user_id: user, company_id: c, difficulty: d, started_at: new Date(clockMs += 60_000).toISOString(), stories: [{ storyId: first }] };
        tables.dashboard_shifts.push(row);
        const own = row.stories.map(s => s.storyId).reverse();
        const second = pickBuiltInStoryId(c, d, [...own, ...(await recentStoryIds(admin, user, { excludeShiftId: row.id }))], `${user}-${k}-b`, own);
        row.stories.push({ storyId: second });
        return [first, second];
      };
      const PA = soloCandidates(a, d).length;
      for (let k = 0; k < Math.ceil(1.5 * PA); k++) await train(a, k);
      const onB: string[][] = [];
      for (let k = 0; k < 10; k++) onB.push(await train(b, 1000 + k));
      expectSwitch(onB, soloCandidates(b, d).length, `${a} -> ${b} ${d}`);
    }
  }, 120_000);

  it("guest: the same through the sealed history", () => {
    for (const { a, b, d } of SWITCHES) {
      let sealed: string | undefined;
      const train = (c: string, k: number) => {
        const h = sealed ? openIds(sealed) : [];
        const g = { v: 1 as const, c, d, s: `gswitch-${a}-${b}-${d}-${k}`, t: Date.now(), ev: SHIFT_ENGINE, deals: [{ at: 0 }, { at: 600_000 }], ...(h.length ? { h: sealIds(h) } : {}) };
        sealed = guestHistorySeal(g);
        return guestPlan(g).stories.map(s => s.storyId);
      };
      // The guest history holds GUEST_HISTORY_CAP deals: the stay on A fills it.
      for (let k = 0; k < Math.min(Math.ceil(1.5 * soloCandidates(a, d).length), GUEST_HISTORY_CAP / 2); k++) train(a, k);
      const onB: string[][] = [];
      for (let k = 0; k < 10; k++) onB.push(train(b, 1000 + k));
      expectSwitch(onB, soloCandidates(b, d).length, `guest ${a} -> ${b} ${d}`);
    }
  }, 120_000);
});

describe("G1 through the routes: POST /shift and /shift/[id]/next carry the history", () => {
  const post = (body: unknown, url = "https://x/api/dashboard/shift") => new Request(url, { method: "POST", body: JSON.stringify(body) });
  for (const { c, d } of [{ c: "quantumbank", d: "hard" as Level }, { c: "rocketstack", d: "easy" as Level }]) {
    it(`a signed-in learner, ${c}/${d}, 3x the pool`, async () => {
      authed = { id: `route-${c}-${d}`, orgId: null };
      const pool = soloCandidates(c, d).map(s => s.id);
      const deals: string[] = [];
      while (deals.length < 3 * pool.length) {
        const res = await startRoute(post({ companyId: c, difficulty: d }));
        const { shiftId } = await res.json() as { shiftId: string };
        const row = tables.dashboard_shifts.find(r => r.id === shiftId)!;
        expect(row, "the training is recorded").toBeTruthy();
        const st = row.stories as { storyId: string; caughtAt: string | null }[];
        st[0].caughtAt = new Date().toISOString();
        const nx = await nextRoute(post({ elapsed: 0 }, `https://x/api/dashboard/shift/${shiftId}/next`), { params: Promise.resolve({ id: shiftId }) });
        expect(nx.status).toBe(200);
        deals.push(...(row.stories as { storyId: string }[]).map(s => s.storyId));
      }
      expectBag(deals, pool, `route ${c}/${d}`);
    }, 120_000);
  }

  it("a signed-in learner whose training cannot be recorded is still dealt against their history (ENG-008)", async () => {
    authed = { id: "route-fallback", orgId: null };
    const pool = soloCandidates("quantumbank", "hard").map(s => s.id);
    const seen = pool.slice(0, pool.length - 1);
    seen.forEach((id, k) => tables.dashboard_shifts.push({ id: uuid(), user_id: "route-fallback", company_id: "quantumbank", difficulty: "hard", started_at: new Date(clockMs += 60_000 + k).toISOString(), stories: [{ storyId: id }] }));
    const insert = fake.from;
    fake.from = (t: string) => {
      const q = insert(t);
      if (t === "dashboard_shifts") q.insert = () => { throw new Error("connection reset"); };
      return q;
    };
    try {
      const body = await (await startRoute(post({ companyId: "quantumbank", difficulty: "hard" }))).json() as { token: string; unrecorded?: boolean };
      expect(body.unrecorded).toBe(true);
      const g = decodeGuestToken(body.token)!;
      expect(guestPlan(g).stories[0].storyId).toBe(pool[pool.length - 1]);
    } finally { fake.from = insert; }
  }, 60_000);
});

describe("G2: every company x level has a pool worth a no-repeat rule", () => {
  it("at least 8 stories everywhere (16 is the target)", () => {
    for (const { c, d } of POOLS) {
      const n = soloCandidates(c, d).length;
      if (n < 16) console.warn(`[G2] ${c}/${d}: ${n} single-player stories (target 16): a learner meets every one by training ${Math.ceil(n / 2)}`);
      expect(n, `${c}/${d}`).toBeGreaterThanOrEqual(8);
    }
  });
});

// ── The shift timeline: two attacks per training, as the routes deal them ──────────────────────────────────

const SEEDS = ["g-1", "g-2", "g-3"];
function training(c: string, d: Level, seed: string) {
  const first = pickBuiltInStoryId(c, d, [], `${seed}:a`);
  const second = pickBuiltInStoryId(c, d, [first], `${seed}:b`);
  const dealAt = 13 * 60_000;
  const plan = { company: c, difficulty: d, seed: `${c}-${d}-${seed}`, stories: [
    { storyId: first, seed: `${seed}:s0`, dealAt: 0, startAt: startAfterDeal(`${seed}:s0`, 0) },
    { storyId: second, seed: `${seed}:s1`, dealAt, startAt: startAfterDeal(`${seed}:s1`, dealAt) },
  ] };
  return buildTimeline(plan, q => storyFor(plan, q, null), shiftNoisePool(c));
}
const alertOf = (r: { placed?: import("@/lib/sim/types").TelemetryEvent; event: import("@/lib/sim/types").TelemetryEvent }) => r.placed ?? r.event;

describe("G6-G8: EDR alerts in a training", () => {
  const timelines = POOLS.flatMap(({ c, d }) => SEEDS.map(seed => ({ label: `${c}/${d}/${seed}`, tl: training(c, d, seed) })));

  it("G6: an engine alert is the only alert on its host and pid in the training", () => {
    let engine = 0;
    for (const { label, tl } of timelines) {
      const groups = new Map<string, string[]>();
      for (const r of tl.rows) {
        const e = alertOf(r);
        if (r.mirror || r.story === null || !isEdrAlertRow(e) || !e.hostname || typeof e.process?.pid !== "number") continue;
        const key = `${e.hostname.toLowerCase()}|${e.process.pid}`;
        groups.set(key, [...(groups.get(key) ?? []), e.id]);
      }
      for (const [key, ids] of groups) if (ids.some(id => id.endsWith("_edralert"))) { engine++; expect(ids, `${label} ${key}`).toHaveLength(1); }
    }
    // Not vacuous: the engine does raise alerts on attacks in this sample.
    expect(engine).toBeGreaterThan(10);
  });

  it("G7: no benign EDR alert on a host of an attack dealt by then", () => {
    for (const { label, tl } of timelines) {
      for (const r of tl.rows) {
        if (r.story !== null || r.mirror || !isEdrAlertRow(r.event) || !r.event.hostname) continue;
        const host = r.event.hostname.toLowerCase();
        const attacked = tl.stories.filter((_, k) => tl.plan.stories[k].dealAt <= r.releaseAt)
          .flatMap(s => s.events.filter(isAttackEvent).map(e => (e.hostname ?? "").toLowerCase()));
        expect(attacked, `${label}: ${r.event.description}`).not.toContain(host);
      }
    }
  });

  it("G8: a benign alert's pid runs on one host only", () => {
    let benign = 0;
    for (const { label, tl } of timelines) {
      const hosts = new Map<number, Set<string>>();
      for (const r of tl.rows) {
        if (r.story !== null || r.mirror || !isEdrAlertRow(r.event) || !r.event.hostname || typeof r.event.process?.pid !== "number") continue;
        hosts.set(r.event.process.pid, (hosts.get(r.event.process.pid) ?? new Set()).add(r.event.hostname.toLowerCase()));
        benign++;
      }
      for (const [pid, h] of hosts) expect([...h], `${label}: pid ${pid}`).toHaveLength(1);
    }
    expect(benign).toBeGreaterThan(20);
  });
});

// ── G9: the second attack still fits the training (ENG-012) ─────────────────────────────────────────────────────

describe("G9: no attack opens after minute 22, and a late one is not scored as missed (ENG-012)", () => {
  const post = (body: unknown, url: string, headers: Record<string, string> = {}) => new Request(url, { method: "POST", body: JSON.stringify(body), headers });
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

  it("signed in: /next at the first attack's debrief and later, every company x level: an accepted deal opens by minute 22", async () => {
    let accepted = 0, refused = 0;
    tables.user_progress.push(...POOLS.flatMap(({ c, d }) => ["a", "b"].map(seed => ({ user_id: `late-${c}-${d}-${seed}`, cleared_companies: [] }))));
    for (const { c, d } of POOLS) for (const seed of ["a", "b"]) {
      authed = { id: `late-${c}-${d}-${seed}`, orgId: null };
      for (const at of ["debrief", 17 * 60_000, 20 * 60_000, 21.5 * 60_000] as const) {
        const { shiftId } = await (await startRoute(post({ companyId: c, difficulty: d }, "https://x/api/dashboard/shift"))).json() as { shiftId: string };
        const row = tables.dashboard_shifts.find(r => r.id === shiftId)!;
        row.started_at = ago(40 * 60_000);
        const plan0 = dbPlan(row as never)!;
        const elapsed = at === "debrief" ? timelineOf(plan0, null).marks[0].debriefAt! : at;
        (row.stories as { caughtAt: string | null }[])[0].caughtAt = new Date().toISOString();
        const res = await nextRoute(post({ elapsed }, `https://x/api/dashboard/shift/${shiftId}/next`), { params: Promise.resolve({ id: shiftId }) });
        expect(res.status, `${c}/${d} at ${elapsed}`).toBe(200);
        const j = await res.json() as { ok?: boolean; done?: boolean; secured?: boolean };
        if (j.done) {
          // No second deal: every dealt attack was caught, so the training is complete and the company secured.
          refused++;
          expect((row.stories as unknown[]).length, `${c}/${d} refused deal kept`).toBe(1);
          expect(j.secured, `${c}/${d} late catch secures`).toBe(true);
          expect((row.stories as { closedOut?: boolean }[])[0].closedOut, `${c}/${d} no more attacks noted`).toBe(true);
          continue;
        }
        accepted++;
        const open = timelineOf(dbPlan(row as never)!, null).marks[1].openAt;
        expect(open, `${c}/${d}: dealt at ${Math.round(elapsed / 1000)} s opens at ${open}`).not.toBeNull();
        expect(open!, `${c}/${d}: dealt at ${Math.round(elapsed / 1000)} s`).toBeLessThanOrEqual(LAST_OPEN_MS);
      }
    }
    // Not vacuous: deals at the debrief mostly fit, deals at 21.5 minutes never do.
    expect(accepted).toBeGreaterThan(POOLS.length);
    expect(refused).toBeGreaterThanOrEqual(2 * POOLS.length);
  }, 300_000);

  it("guest: the same rule through the guest token", async () => {
    authed = null;
    const c = "nexacorp", d = "medium" as Level;
    const mk = (s: string) => ({ v: 1 as const, c, d, s, t: Date.now() - 40 * 60_000, ev: SHIFT_ENGINE, deals: [{ at: 0, ce: 60_000 }] });
    const call = (g: ReturnType<typeof mk>, elapsed: number) => nextRoute(post({ elapsed }, "https://x/api/dashboard/shift/guest/next", { "x-shift-token": encodeGuestToken(g) }), { params: Promise.resolve({ id: "guest" }) });
    const late = await call(mk("guest-late-000000000000000"), 21.5 * 60_000);
    expect(late.status).toBe(200);
    const lj = await late.json() as { done?: boolean; secured?: boolean; token?: string; ok?: boolean };
    expect(lj.done).toBe(true);
    expect(lj.secured).toBe(true);
    expect(lj.ok).toBeUndefined();
    const lg = decodeGuestToken(lj.token)!;
    expect(lg.deals.length, "no second deal").toBe(1);
    expect(lg.z).toBe(1);
    const early = await call(mk("guest-early-00000000000000"), 8 * 60_000);
    expect(early.status).toBe(200);
    const g = decodeGuestToken((await early.json() as { token: string }).token)!;
    expect(timelineOf(guestPlan(g), null).marks[1].openAt!).toBeLessThanOrEqual(LAST_OPEN_MS);
  }, 120_000);

  it("end of training: an uncaught attack that opened in the last five minutes is neither presented nor missed", async () => {
    authed = { id: "late-end", orgId: null };
    const c = "rocketstack", d = "medium" as Level;
    const { shiftId } = await (await startRoute(post({ companyId: c, difficulty: d }, "https://x/api/dashboard/shift"))).json() as { shiftId: string };
    const row = tables.dashboard_shifts.find(r => r.id === shiftId)!;
    row.started_at = ago(40 * 60_000);
    const st = row.stories as Record<string, unknown>[];
    st[0].caughtAt = new Date().toISOString();
    st[0].caughtElapsed = 9 * 60_000;
    st[0].bestScore = 90;
    const end = 30 * 60_000;
    // A second story placed so that it opens inside the last five minutes (as an old training could hold it).
    const second = pickBuiltInStoryId(c, d, [st[0].storyId as string], "late-end-b", [st[0].storyId as string]);
    let placed = false;
    for (let dealAt = 20 * 60_000; dealAt < end && !placed; dealAt += 20_000) {
      const entry = shiftStoryEntry(buildBuiltInStory(c, second, "late-end-seed"), "late-end-seed", dealAt, Date.now());
      const open = timelineOf(dbPlan({ ...(row as never as { id: string; company_id: string; difficulty: Level }), stories: [...st, entry] } as never)!, null).marks[1].openAt;
      if (open != null && open > end - LATE_OPEN_GRACE_MS && open <= end) { st.push(entry as never); placed = true; }
    }
    expect(placed, "a late-opening placement exists").toBe(true);
    const body = await (await endRoute(post({ elapsed: end }, `https://x/api/dashboard/shift/${shiftId}/end`), { params: Promise.resolve({ id: shiftId }) })).json() as { facts: { presented: number; caught: number; missed: unknown[] } };
    expect(body.facts.caught).toBe(1);
    expect(body.facts.presented).toBe(1);
    expect(body.facts.missed).toEqual([]);
  }, 120_000);
});

describe("G9b: a late catch with no further deal ends the training secured, with full credit (ENG-012)", () => {
  const post = (body: unknown, url: string, headers: Record<string, string> = {}) => new Request(url, { method: "POST", body: JSON.stringify(body), headers });
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

  it("signed in: catch at 19 minutes, /next deals nothing, the end is secured with the mission bonus", async () => {
    authed = { id: "late-catch", orgId: null };
    tables.user_progress.push({ user_id: "late-catch", cleared_companies: [] });
    const c = "medcore", d = "hard" as Level;
    const { shiftId } = await (await startRoute(post({ companyId: c, difficulty: d }, "https://x/api/dashboard/shift"))).json() as { shiftId: string };
    const row = tables.dashboard_shifts.find(r => r.id === shiftId)!;
    row.started_at = ago(40 * 60_000);
    const st = row.stories as Record<string, unknown>[];
    Object.assign(st[0], { caughtAt: new Date().toISOString(), caughtElapsed: 19 * 60_000, bestScore: 88 });
    const nx = await nextRoute(post({ elapsed: 21.5 * 60_000 }, `https://x/api/dashboard/shift/${shiftId}/next`), { params: Promise.resolve({ id: shiftId }) });
    expect(nx.status).toBe(200);
    expect(await nx.json()).toEqual({ done: true, secured: true });
    expect(st.length, "no second attack").toBe(1);
    expect(tables.user_progress.find(r => r.user_id === "late-catch")!.cleared_companies).toEqual([c]);
    const body = await (await endRoute(post({ elapsed: 30 * 60_000 }, `https://x/api/dashboard/shift/${shiftId}/end`), { params: Promise.resolve({ id: shiftId }) })).json() as { facts: { presented: number; caught: number; missed: unknown[]; xp: number; detectRate: number } };
    expect(body.facts).toMatchObject({ presented: 1, caught: 1, missed: [], detectRate: 100, xp: CATCH_XP(88) + MISSION_BONUS_XP });
  }, 120_000);

  it("guest: the same through the token", async () => {
    authed = null;
    const g0 = { v: 1 as const, c: "quantumbank", d: "easy" as Level, s: "guest-late-catch-0000000000", t: Date.now() - 40 * 60_000, ev: SHIFT_ENGINE, deals: [{ at: 0, ce: 19 * 60_000, b: 80 }] };
    const nx = await nextRoute(post({ elapsed: 21 * 60_000 }, "https://x/api/dashboard/shift/guest/next", { "x-shift-token": encodeGuestToken(g0) }), { params: Promise.resolve({ id: "guest" }) });
    const j = await nx.json() as { done: boolean; secured: boolean; token: string };
    expect([nx.status, j.done, j.secured]).toEqual([200, true, true]);
    const end = await endRoute(post({ elapsed: 30 * 60_000 }, "https://x/api/dashboard/shift/guest/end", { "x-shift-token": j.token }), { params: Promise.resolve({ id: "guest" }) });
    const body = await end.json() as { facts: { presented: number; caught: number; missed: unknown[]; xp: number } };
    expect(body.facts).toMatchObject({ presented: 1, caught: 1, missed: [], xp: CATCH_XP(80) + MISSION_BONUS_XP });
  }, 120_000);

  it("a catch after minute 22 needs no /next: the end is secured with the mission bonus; a missed attack never is", async () => {
    authed = null;
    const mk = (deals: { at: number; ce?: number; b?: number }[]) => encodeGuestToken({ v: 1, c: "nexacorp", d: "medium", s: "guest-late-catch-1111111111", t: Date.now() - 40 * 60_000, ev: SHIFT_ENGINE, deals });
    const endOf = async (token: string) => (await (await endRoute(post({ elapsed: 30 * 60_000 }, "https://x/api/dashboard/shift/guest/end", { "x-shift-token": token }), { params: Promise.resolve({ id: "guest" }) })).json() as { facts: { caught: number; xp: number } }).facts;
    expect(await endOf(mk([{ at: 0, ce: 24 * 60_000, b: 70 }]))).toMatchObject({ caught: 1, xp: CATCH_XP(70) + MISSION_BONUS_XP });
    // Caught before minute 22 and nothing asked since: a further attack was still possible, so no bonus.
    expect(await endOf(mk([{ at: 0, ce: 12 * 60_000, b: 70 }]))).toMatchObject({ caught: 1, xp: CATCH_XP(70) });
    // One caught, one dealt and missed: never complete.
    expect((await endOf(mk([{ at: 0, ce: 10 * 60_000, b: 70 }, { at: 11 * 60_000 }]))).xp).toBe(CATCH_XP(70));
  }, 120_000);
});

// ── G10: noise across consecutive trainings (VAR-A02) ───────────────────────────────────────────────────────────

/** Boot and logon-session processes keep one pid per host or logon (procKey SINGLETON / SESSION). */
const HOST_STABLE = /^(system|registry|smss|csrss|wininit|winlogon|services|lsass|lsaiso|svchost|spoolsv|msmpeng|dns|sysmon64|sysmon|wmiprvse|explorer|userinit|sihost|taskhostw|runtimebroker|dwm|ctfmon)(\.exe)?$|^(systemd|init|sshd|cron|crond|dockerd|containerd|kubelet|auditd|rsyslogd|launchd|kernel_task|finder|dock|loginwindow|gnome-shell)$/i;
/** A row from a public client address (a person's home, a hotel): R3 never moves it to another person. */
const publicClient = (e: import("@/lib/sim/types").TelemetryEvent) => [e.src_ip, e.dst_ip].some(ip => !!ip && !/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip));
describe("G10: noise does not repeat across consecutive trainings (VAR-A02)", () => {
  const BUCKETS: { c: string; d: Level }[] = [{ c: "quantumbank", d: "easy" }, { c: "medcore", d: "hard" }, { c: "nexacorp", d: "medium" }, { c: "globallogis", d: "easy" }, { c: "rocketstack", d: "hard" }];
  it("pids are per training, a recurring row's person and desk vary, no pool row floods a training", () => {
    for (const { c, d } of BUCKETS) {
      const per = Array.from({ length: 5 }, (_, t) => {
        const tl = training(c, d, `noise-${t}`);
        const noise = tl.rows.filter(r => r.story === null && !r.mirror).map(r => r.event);
        const pids = new Set<string>(), firstSeen = new Map<string, string>(), shows = new Map<string, number>();
        for (const e of noise) {
          const name = e.process?.name ?? "";
          if (typeof e.process?.pid === "number" && e.hostname && !HOST_STABLE.test(name)) pids.add(`${e.hostname.toLowerCase()}|${e.process.pid}|${name.toLowerCase()}`);
          const base = e.id.replace(/(_v\d+)?(_w\d+|_\d+_q?\d+)$/, "").replace(/_v\d+$/, "");
          shows.set(base, (shows.get(base) ?? 0) + 1);
          if (!firstSeen.has(base) && e.user_email && isRehomeablePerson(e.user_email) && !publicClient(e)) firstSeen.set(base, `${e.hostname ?? ""}|${e.user_email}`);
        }
        return { pids, firstSeen, shows, n: noise.length };
      });
      for (let t = 1; t < per.length; t++) {
        const shared = [...per[t].pids].filter(k => per[t - 1].pids.has(k));
        expect(shared.length / Math.max(1, per[t].pids.size), `${c}/${d} training ${t + 1}: pids of the previous training ${shared.slice(0, 3)}`).toBeLessThanOrEqual(0.02);
      }
      const inAll = [...per[0].pids].filter(k => per.every(p => p.pids.has(k)));
      expect(inAll, `${c}/${d}: process instances in all five trainings`).toEqual([]);
      // A row run by a person of the company (on the company network) is first shown with the same person and desk in all
      // five trainings for a minority only.
      const rows = [...per[0].firstSeen.keys()].filter(b => per.every(p => p.firstSeen.has(b)));
      const fixed = rows.filter(b => per.every(p => p.firstSeen.get(b) === per[0].firstSeen.get(b)));
      if (rows.length >= 10) expect(fixed.length / rows.length, `${c}/${d}: rows with one person/desk in all five trainings (${fixed.length}/${rows.length})`).toBeLessThanOrEqual(0.5);
      for (const [t, p] of per.entries()) {
        const top = Math.max(...p.shows.values());
        expect(top, `${c}/${d} training ${t + 1}: one pool row shown ${top} times in ${p.n}`).toBeLessThanOrEqual(Math.max(NoiseDeck.MAX_PER_ROW + 2, Math.ceil(2 * p.n / p.shows.size) + 1));
      }
    }
  }, 300_000);
});

// ── G11: one address, one place (engine wave B, intel geo) ─────────────────────────────────────────────────────

describe("G11: one place and one network per address, over the whole catalog of a company", () => {
  it("every row, native record and intel lookup agrees on an address's country, ISP, AS org and ASN", async () => {
    const { enrichEvent } = await import("@/app/(app)/dashboard/liveEventEnrich");
    const { toWire } = await import("./feedWire");
    const { extractIocs, isPublicIp } = await import("@/lib/edr/iocIntel");
    const { intelReport } = await import("@/lib/edr/intelReport");
    const { statedNetFacts } = await import("@/lib/edr/ipOwners");
    const bad: string[] = [];
    let addresses = 0, stated = 0;
    for (const c of COMPANIES) {
      const ids = [...new Set(LEVELS.flatMap(d => soloCandidates(c, d).map(s => s.id)))];
      const wireOf = (evs: import("@/lib/sim/types").TelemetryEvent[]) =>
        evs.map((e, i) => toWire({ key: `k${i}`, event: enrichEvent(e, i) } as never, c, 0) as unknown as import("@/lib/sim/types").TelemetryEvent);
      const groups: [string, import("@/lib/sim/types").TelemetryEvent[]][] = [["noise", wireOf(shiftNoisePool(c))]];
      for (const id of ids) for (const seed of ["1", "2"]) groups.push([`${id}#${seed}`, wireOf(buildBuiltInStory(c, id, seed).events)]);
      const facts = new Map<string, Map<string, Set<string>>>();
      const note = (ip: string, kind: string, v: string | undefined, tag: string) => {
        if (!v) return;
        const m = facts.get(ip) ?? facts.set(ip, new Map()).get(ip)!;
        const k = `${kind}:${v.toLowerCase()}`;
        m.set(k, (m.get(k) ?? new Set()).add(tag));
      };
      for (const [tag, wire] of groups) {
        const ips = new Set<string>();
        for (const w of wire) for (const i of extractIocs(w)) if (i.type === "ip" && isPublicIp(i.value)) ips.add(i.value);
        for (const ip of ips) {
          const rows = wire.filter(w => extractIocs(w).some(x => x.type === "ip" && x.value === ip));
          for (const r of rows) {
            const f = statedNetFacts(ip, [r]);
            if (f.country) stated++;
            note(ip, "country", f.country, tag); note(ip, "asn", f.asn, tag); note(ip, "isp", f.isp, tag); note(ip, "org", f.asOrg, tag);
          }
          const rep = intelReport("ip", ip, { truth: null, related: wire, refDay: "2026-01-05" });
          if (rep.ip?.country) note(ip, "intel-country", rep.ip.country, tag);
          if (rep.ip?.isp) note(ip, "intel-isp", rep.ip.isp, tag);
        }
      }
      for (const [ip, m] of facts) {
        addresses++;
        for (const kind of ["country", "asn", "isp", "org", "intel-country", "intel-isp"]) {
          const vals = [...m].filter(([k]) => k.startsWith(`${kind}:`));
          if (vals.length > 1) bad.push(`${c} ${ip} ${kind}: ${vals.map(([k, t]) => `${k.slice(kind.length + 1)} <${[...t].slice(0, 2).join(", ")}>`).join(" | ")}`);
        }
        const country = [...m.keys()].find(k => k.startsWith("country:"))?.slice(8);
        const intel = [...m.keys()].find(k => k.startsWith("intel-country:"))?.slice(14);
        if (country && intel && country !== intel) bad.push(`${c} ${ip}: rows ${country}, intel ${intel}`);
      }
    }
    expect(addresses).toBeGreaterThan(400);
    expect(stated).toBeGreaterThan(1000);
    expect(bad.slice(0, 25)).toEqual([]);
  }, 600_000);
});
