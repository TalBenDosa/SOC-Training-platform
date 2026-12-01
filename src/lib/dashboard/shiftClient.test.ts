// The solo dashboard's client rules for its training's routes (shiftClient.ts):
//  - CODE-003: the next attack is dealt with retries; a failure is reported, a refusal is not retried.
//  - CODE-001 / CODE-004 / PRO-104: closing a training reads it from a ref (a stale render cannot lose it), stops
//    the feed BEFORE /end, snapshots the page's counts before any await, uses /end's facts also from an error
//    answer, and builds exactly one report however many end paths run.
//  - CODE-012: a refused start and an ungraded EDR decision say what happened.
import { describe, it, expect, vi } from "vitest";
import {
  closeTrainingFlow, dealWithRetry, edrDecisionFailureMessage, INTEL_TIMEOUT_MS, lookupIntel, shiftRequest, startFailureMessage,
  type RunningTraining, type ShiftCallResult,
} from "./shiftClient";

const res = (status: number, data: unknown = null): ShiftCallResult<unknown> => ({ ok: status >= 200 && status < 300, status, data });
const noSleep = async () => {};

describe("CODE-003: dealing the next attack", () => {
  it("retries a network failure or a 5xx and deals on a later attempt", async () => {
    const answers = [res(0), res(503), res(200, { ok: true })];
    const call = vi.fn(async () => answers.shift()!);
    const r = await dealWithRetry(call, { sleep: noSleep });
    expect(r.outcome).toBe("dealt");
    expect(call).toHaveBeenCalledTimes(3);
  });
  it("reports failure after every retry failed (the page offers a Retry)", async () => {
    const call = vi.fn(async () => res(500));
    const r = await dealWithRetry(call, { sleep: noSleep, delays: [1, 1] });
    expect(r.outcome).toBe("failed");
    expect(call).toHaveBeenCalledTimes(3);
  });
  it("does not retry a refusal retrying cannot change", async () => {
    for (const s of [401, 404, 409, 410]) {
      const call = vi.fn(async () => res(s));
      expect((await dealWithRetry(call, { sleep: noSleep })).outcome).toBe("refused");
      expect(call).toHaveBeenCalledTimes(1);
    }
  });
});

type M = { title: string };
function fakeLive(conn: { id: string; token?: string } | null) {
  const order: string[] = [];
  return {
    order,
    live: {
      conn: () => conn,
      elapsed: () => 123_456.7,
      clock: () => "0:1000",
      stop: vi.fn(() => { order.push("stop"); conn = null; }),
      eventsOpenedCount: 7,
      sessionXp: 300,
    },
  };
}
const training = (): RunningTraining<string> => ({ startedAt: 1, difficulty: "medium", company: "NexaCorp", conn: { id: "guest", token: "tok" } });

describe("closing a training (CODE-001, CODE-004, PRO-104)", () => {
  it("stops the feed before /end, sends the frozen elapsed time, and uses the server's facts", async () => {
    const holder = { current: training() };
    const { live, order } = fakeLive({ id: "guest", token: "tok" });
    const request = vi.fn(async (_c: unknown, action: string, init: { body?: Record<string, unknown> }) => {
      order.push(action);
      expect(init.body).toEqual({ elapsed: 123_456, eventsOpenedCount: 7 });
      return res(200, { facts: { presented: 2, caught: 2, missed: [], xp: 500, detectRate: 100, avgCatchMs: 60_000 }, history: "h" });
    }) as unknown as typeof shiftRequest;
    const out = await closeTrainingFlow<M, unknown, string>(holder, live, { credited: new Set(), missed: [], graded: [] }, request);
    expect(order).toEqual(["stop", "end"]);
    expect(out!.numbers.caught).toBe(2);
    expect(out!.numbers.xp).toBe(500);
    expect(out!.history).toBe("h");
  });

  it("counts what the page saw even when the caller clears its refs right after the call (and /end failed)", async () => {
    const holder = { current: training() };
    const { live } = fakeLive({ id: "guest", token: "tok" });
    const credited = new Set([1, 2]);
    const missed: M[] = [{ title: "x" }];
    let release!: () => void;
    const request = (() => new Promise(r => { release = () => r(res(0)); })) as unknown as typeof shiftRequest;
    const p = closeTrainingFlow<M, unknown, string>(holder, live, { credited, missed, graded: [] }, request);
    credited.clear();                  // what finishTraining / autoAdvanceCompany do synchronously
    missed.length = 0;
    release();
    const out = await p;
    expect(out!.numbers.caught).toBe(2);
    expect(out!.numbers.missed).toEqual([{ title: "x" }]);
    expect(out!.numbers.xp).toBe(300);
  });

  it("uses the facts a 500 or 503 from /end still carries", async () => {
    const holder = { current: training() };
    const { live } = fakeLive({ id: "x" });
    const request = (async () => res(500, { saved: false, facts: { presented: 3, caught: 1, missed: [{ title: "m" }], xp: 100, detectRate: 33, avgCatchMs: null } })) as unknown as typeof shiftRequest;
    const out = await closeTrainingFlow<M, unknown, string>(holder, live, { credited: new Set([1, 2]), missed: [], graded: [] }, request);
    expect(out!.numbers).toMatchObject({ presented: 3, caught: 1, xp: 100 });
  });

  it("PRO-104: still builds the report when the feed's connection is already gone, and only once", async () => {
    const holder = { current: training() };
    const { live } = fakeLive(null);   // something stopped the feed before the end path ran
    const seen: string[] = [];
    const request = (async (c: { id: string; token?: string }) => { seen.push(`${c.id}:${c.token}`); return res(200, { facts: { presented: 2, caught: 2, missed: [], xp: 450, detectRate: 100, avgCatchMs: 1 } }); }) as unknown as typeof shiftRequest;
    const first = closeTrainingFlow<M, unknown, string>(holder, live, { credited: new Set(), missed: [], graded: [] }, request);
    const second = closeTrainingFlow<M, unknown, string>(holder, live, { credited: new Set(), missed: [], graded: [] }, request);
    const [a, b] = await Promise.all([first, second]);
    expect(a).not.toBeNull();
    expect(a!.training.company).toBe("NexaCorp");
    expect(a!.numbers.caught).toBe(2);
    expect(seen).toEqual(["guest:tok"]);    // /end asked with the training's own connection, once
    expect(b).toBeNull();
    expect(holder.current).toBeNull();
  });
});

describe("shiftRequest", () => {
  it("reads the body of an error answer and gives up on a hung request at its timeout", async () => {
    const ok = await shiftRequest({ id: "a" }, "end", { method: "POST", body: {} }, (async () => new Response(JSON.stringify({ facts: { caught: 1 } }), { status: 503 })) as typeof fetch);
    expect(ok).toEqual({ ok: false, status: 503, data: { facts: { caught: 1 } } });
    vi.useFakeTimers();
    try {
      const hung = ((_u: string, init: RequestInit) => new Promise((_r, rej) => init.signal!.addEventListener("abort", () => rej(new Error("aborted"))))) as unknown as typeof fetch;
      const p = shiftRequest({ id: "a" }, "end", { timeoutMs: 15_000 }, hung);
      await vi.advanceTimersByTimeAsync(15_001);
      expect(await p).toEqual({ ok: false, status: 0, data: null });
    } finally { vi.useRealTimers(); }
  });
});

describe("CODE-012: failures say what failed", () => {
  it("a refused start shows the server's reason, not 'check your connection'", () => {
    expect(startFailureMessage(429, { error: "Too many trainings started in the last hour. Try again later." })).toMatch(/Too many trainings/);
    expect(startFailureMessage(404, { error: "Unknown company." })).toBe("Unknown company.");
    expect(startFailureMessage(401, null)).toMatch(/Sign in again/);
    expect(startFailureMessage(0, null)).toMatch(/connection/);
    for (const s of [0, 401, 404, 429, 500]) expect(startFailureMessage(s, null)).not.toContain("—");
  });
  it("an EDR decision the server did not grade is explained", () => {
    expect(edrDecisionFailureMessage(404)).toMatch(/case is closed/);
    expect(edrDecisionFailureMessage(410)).toMatch(/ended/);
    expect(edrDecisionFailureMessage(-1)).toMatch(/Dashboard tab/);
  });
});

describe("CODE-102: a threat-intel lookup reports failure instead of hiding it", () => {
  const conn = { id: "guest", token: "t" };
  it("ok with the server's report (or none for a value not in the feed)", async () => {
    const seen: unknown[] = [];
    const request = (async (_c: unknown, action: string, init: unknown) => { seen.push([action, init]); return res(200, { report: { type: "ip", value: "1.2.3.4" } }); }) as unknown as typeof shiftRequest;
    expect(await lookupIntel(conn, { type: "ip", value: "1.2.3.4" }, 1234.9, "c", request)).toEqual({ result: "ok", report: { type: "ip", value: "1.2.3.4" } });
    expect((seen[0] as [string, { timeoutMs?: number; body: { elapsed: number } }])[1]).toMatchObject({ timeoutMs: INTEL_TIMEOUT_MS, body: { elapsed: 1234 } });
    const none = (async () => res(200, { report: null })) as unknown as typeof shiftRequest;
    expect(await lookupIntel(conn, { type: "ip", value: "9.9.9.9" }, 1, "c", none)).toEqual({ result: "ok", report: null });
  });
  it("failed for no training, an error status, a timeout or a body without a report", async () => {
    expect((await lookupIntel(null, { type: "ip", value: "1.2.3.4" }, 1, "c")).result).toBe("failed");
    for (const r of [res(410, { error: "ended" }), res(503, { error: "x" }), res(0), res(200, { error: "?" })]) {
      const request = (async () => r) as unknown as typeof shiftRequest;
      expect((await lookupIntel(conn, { type: "ip", value: "1.2.3.4" }, 1, "c", request)).result).toBe("failed");
    }
  });
});
