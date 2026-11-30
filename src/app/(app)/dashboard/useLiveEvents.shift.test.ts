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
const fetchStub = (async (input: string, init?: RequestInit) => {
  const url = new URL(input, "https://x");
  calls.push({ url: input, headers: (init?.headers ?? {}) as Record<string, string> });
  return { ok: true, json: async () => serve(url) } as Response;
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
});
