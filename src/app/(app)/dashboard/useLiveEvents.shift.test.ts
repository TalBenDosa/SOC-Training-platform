// Stage B2: the browser feed is a poll of the server's due rows. The REAL hook under fake timers with a stubbed
// fetch: it starts empty, asks with its streamed elapsed time (which stops while the feed is paused), keeps
// every row (no 100-row drop, EXP-002 / PACE-003), follows the server's cursor, and a new training discards
// the previous one's answers. The engine rules it used to run (clean start, the incident opening on its first
// attack row, the debrief after the grace, nothing injected while paused) are the server's now and are tested
// in src/lib/dashboard/shiftTimeline.test.ts and shiftTimeline.leak.test.ts.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import React from "react";
import { createRoot, type Root } from "react-dom/client";
import { act } from "react";
import { useLiveEvents, type LiveEventsApi } from "./useLiveEvents";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const row = (id: string, ms: number) => ({ id, ts: new Date(Date.UTC(2026, 4, 10, 9, 0) + ms).toISOString(), source: "dns", event_type: "dns_query", raw: {}, ruleLevel: 3, ruleId: "HTS-1.3", displayDescription: id, native: null, it_check: false });

let calls: { url: string; headers: Record<string, string> }[] = [];
let serve: (url: URL) => unknown = () => ({ rows: [], cursor: 0, deals: 1, debrief: false });
/** The HTTP status the rows route answers (CODE-001). */
let statusOf: (url: URL) => number = () => 200;
/** Answer after this many ms (null: never, until the poll's own timeout aborts it: CODE-010). */
let delayOf: (url: URL, headers: Record<string, string>) => number | null = () => 0;
const fetchStub = (async (input: string, init?: RequestInit) => {
  const url = new URL(input, "https://x");
  const headers = (init?.headers ?? {}) as Record<string, string>;
  calls.push({ url: input, headers });
  const status = statusOf(url);
  const answer = { ok: status >= 200 && status < 300, status, json: async () => serve(url) } as Response;
  const delay = delayOf(url, headers);
  if (delay === 0) return answer;
  return new Promise<Response>((resolve, reject) => {
    if (delay != null) setTimeout(() => resolve(answer), delay);
    init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
  });
}) as unknown as typeof fetch;

let latest: LiveEventsApi | null = null;
function Harness() { latest = useLiveEvents({ pollMs: 3_000, fetchImpl: fetchStub }); return null; }
const elapsedOf = (u: string) => Number(new URL(u, "https://x").searchParams.get("elapsed"));
const flush = async () => { await act(async () => { await Promise.resolve(); await Promise.resolve(); }); };

describe("live feed client (server-run shift)", () => {
  let container: HTMLDivElement;
  let root: Root;
  beforeEach(() => {
    vi.useFakeTimers();
    calls = [];
    serve = () => ({ rows: [], cursor: 0, deals: 1, debrief: false });
    statusOf = () => 200;
    delayOf = () => 0;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    act(() => { root.render(React.createElement(Harness)); });
  });
  afterEach(() => {
    act(() => { root.unmount(); });
    container.remove();
    vi.useRealTimers();
  });

  it("is idle until a training starts, then starts with an empty feed and polls with its token", async () => {
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(calls).toHaveLength(0);
    act(() => { latest!.start({ id: "guest", token: "tok" }); });
    await flush();
    expect(latest!.events).toHaveLength(0);
    expect(calls[0].url).toMatch(/^\/api\/dashboard\/shift\/guest\/rows\?after=0&elapsed=\d+$/);
    expect(calls[0].headers["x-shift-token"]).toBe("tok");
  });

  it("sends its streamed elapsed time: the clock stops while paused and goes on after resume", async () => {
    act(() => { latest!.start({ id: "11111111-1111-4111-8111-111111111111" }); });
    await act(async () => { await vi.advanceTimersByTimeAsync(9_000); });
    const before = elapsedOf(calls[calls.length - 1].url);
    expect(before).toBeGreaterThanOrEqual(8_900);
    act(() => { latest!.pause(); });
    const n = calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(calls.length).toBe(n);                       // no poll while paused
    expect(latest!.elapsed()).toBeLessThan(before + 1_000);
    act(() => { latest!.resume(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(3_000); });
    expect(elapsedOf(calls[calls.length - 1].url)).toBeLessThan(before + 4_500);
  });

  it("keeps every row of the training, follows the cursor and the server's deal count", async () => {
    let cursor = 0;
    serve = u => {
      const after = Number(u.searchParams.get("after"));
      const rows = Array.from({ length: 60 }, (_, i) => row(`r${after + i}`, (after + i) * 1_000));
      cursor = after + 60;
      return { rows, cursor, deals: after >= 120 ? 2 : 1, debrief: false };
    };
    act(() => { latest!.start({ id: "guest", token: "t" }); });
    for (let i = 0; i < 4; i++) await act(async () => { await vi.advanceTimersByTimeAsync(3_000); });
    expect(latest!.events.length).toBeGreaterThan(200);  // nothing dropped at 100 rows
    expect(new Set(latest!.events.map(e => e.id)).size).toBe(latest!.events.length);
    expect(calls.map(c => Number(new URL(c.url, "https://x").searchParams.get("after")))).toEqual([0, 60, 120, 180, 240].slice(0, calls.length));
    expect(latest!.deals).toBe(2);
  });

  it("a new training discards the previous one's rows and starts from cursor 0", async () => {
    serve = () => ({ rows: [row("a", 0)], cursor: 1, deals: 1, debrief: false });
    act(() => { latest!.start({ id: "guest", token: "one" }); });
    await flush();
    expect(latest!.events).toHaveLength(1);
    act(() => { latest!.start({ id: "guest", token: "two" }); });
    expect(latest!.events).toHaveLength(0);
    await flush();
    expect(calls[calls.length - 1].url).toContain("after=0");
    expect(calls[calls.length - 1].headers["x-shift-token"]).toBe("two");
  });

  it("records rows opened with their first time (time to detect), and stops polling when stopped", async () => {
    act(() => { latest!.start({ id: "guest", token: "t" }); });
    act(() => { latest!.recordEventOpened("abc"); latest!.recordEventOpened("abc"); });
    expect(latest!.eventsOpenedCount).toBe(2);
    expect(Object.keys(latest!.openedMap())).toEqual(["abc"]);
    act(() => { latest!.stop(); });
    const n = calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(calls.length).toBe(n);
  });

  // CODE-001: the server's end of the training is terminal: no poll after it, and the page is told why.
  for (const [label, status, body, why] of [
    ["an ended recorded training ({ended:true})", 200, { rows: [], cursor: 0, ended: true }, "ended"],
    ["an ended guest training (410)", 410, { error: "This training has ended." }, "ended"],
    ["a training that no longer opens (404)", 404, { error: "This training is not running." }, "ended"],
    ["a lapsed sign-in (401)", 401, { error: "Sign in to record your training.", guest: true }, "signed-out"],
    // CODE-108: a training started by an older version is its own case, not "closed in another tab".
    ["a training started by an older version (409)", 409, { error: "This training was started by an older version." }, "outdated"],
  ] as const) {
    it(`stops polling on ${label} and reports it`, async () => {
      act(() => { latest!.start({ id: "11111111-1111-4111-8111-111111111111" }); });
      await act(async () => { await vi.advanceTimersByTimeAsync(6_000); });
      const n = calls.length;
      expect(n).toBeGreaterThan(0);
      statusOf = () => status;
      serve = () => body;
      await act(async () => { await vi.advanceTimersByTimeAsync(3_000); });
      expect(latest!.serverEnd).toBe(why);
      expect(latest!.isStreaming).toBe(false);
      const frozen = latest!.elapsed();
      const m = calls.length;
      await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
      expect(calls.length).toBe(m);                       // nothing more is asked
      expect(latest!.elapsed()).toBe(frozen);             // the training's clock stopped with it
      act(() => { latest!.resume(); latest!.pollNow(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(6_000); });
      expect(calls.length).toBe(m);                       // a resume cannot restart an ended training
      expect(latest!.conn()).not.toBeNull();              // the page can still ask /end for its facts
      // A new training starts clean.
      statusOf = () => 200;
      serve = () => ({ rows: [], cursor: 0, deals: 1, debrief: false });
      act(() => { latest!.start({ id: "guest", token: "next" }); });
      await flush();
      expect(latest!.serverEnd).toBeNull();
      expect(calls.length).toBeGreaterThan(m);
    });
  }

  it("CODE-010: a poll that hangs is abandoned after its timeout, and the feed goes on", async () => {
    let first = true;
    delayOf = () => { if (first) { first = false; return null; } return 0; };
    serve = () => ({ rows: [row("late", 0)], cursor: 1, deals: 1, debrief: false });
    act(() => { latest!.start({ id: "guest", token: "t" }); });
    await act(async () => { await vi.advanceTimersByTimeAsync(9_000); });
    expect(calls).toHaveLength(1);                        // one hung request, nothing else yet
    await act(async () => { await vi.advanceTimersByTimeAsync(4_000); });
    expect(calls.length).toBeGreaterThan(1);              // abandoned at 10 s, polled again
    expect(latest!.events.map(e => e.id)).toEqual(["late"]);
  });

  it("CODE-010: an older training's late answer does not unlock a second poll of the new one", async () => {
    // Training "one" answers after 1 s; training "two"'s first poll takes 7 s.
    delayOf = (_u, h) => (h["x-shift-token"] === "one" ? 1_000 : 7_000);
    serve = () => ({ rows: [row("x", 0)], cursor: 1, deals: 1, debrief: false });
    act(() => { latest!.start({ id: "guest", token: "one" }); });
    act(() => { latest!.start({ id: "guest", token: "two" }); });
    await act(async () => { await vi.advanceTimersByTimeAsync(6_500); });
    const two = calls.filter(c => c.headers["x-shift-token"] === "two");
    expect(two).toHaveLength(1);                          // still the one poll in flight
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(latest!.events.map(e => e.id)).toEqual(["x"]); // and never a duplicated row
  });

  it("PRO-111: the feed can be emptied once no training runs, never under a running one", async () => {
    serve = () => ({ rows: [row("a", 0)], cursor: 1, deals: 1, debrief: false });
    act(() => { latest!.start({ id: "guest", token: "t" }); });
    await flush();
    expect(latest!.events).toHaveLength(1);
    act(() => { latest!.clearFeed(); });
    expect(latest!.events).toHaveLength(1);
    act(() => { latest!.stop(); latest!.clearFeed(); });
    expect(latest!.events).toHaveLength(0);
  });
});
