// CODE-006: the 30-minute countdown reads the feed's own clock. The old page clock credited a pause by moving the
// start forward 1000 ms per interval tick; a background tab throttles intervals (about once a minute), so a long
// pause was credited as a few seconds and the training ended early while the feed stood still.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { useTrainingCountdown } from "./useTrainingCountdown";
import { useLiveEvents, type LiveEventsApi } from "./useLiveEvents";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const LIMIT = 30 * 60_000;
let feedMs = 0;
let sec = 0;
const timeUp = vi.fn();
function Harness({ running }: { running: boolean }) { sec = useTrainingCountdown(running, () => feedMs, LIMIT, timeUp); return null; }
const quietFetch = (async () => ({ ok: true, status: 200, json: async () => ({ rows: [], cursor: 0, deals: 1, debrief: false }) })) as unknown as typeof fetch;
let live: LiveEventsApi | null = null;
function LiveHarness() {
  live = useLiveEvents({ pollMs: 3_000, fetchImpl: quietFetch });
  sec = useTrainingCountdown(live.conn() !== null, live.elapsed, LIMIT, timeUp);
  return null;
}

describe("training countdown (CODE-006)", () => {
  let container: HTMLDivElement; let root: Root;
  beforeEach(() => { vi.useFakeTimers(); feedMs = 0; sec = 0; timeUp.mockReset(); container = document.createElement("div"); root = createRoot(container); });
  afterEach(() => { act(() => root.unmount()); vi.useRealTimers(); });

  // CODE-110: driven by the REAL feed clock (useLiveEvents' elapsed with its own pause/resume), not an injected one.
  it("with the real feed clock: stands still while paused in a throttled tab, and counts the full time while streaming", async () => {
    act(() => root.render(React.createElement(LiveHarness)));
    act(() => { live!.start({ id: "guest", token: "t" }); });
    await act(async () => { await vi.advanceTimersByTimeAsync(5 * 60_000); });
    expect(sec).toBe(300);
    act(() => { live!.pause(); });
    // Hidden tab: one timer tick a minute for 15 minutes while the wall clock runs on.
    for (let i = 0; i < 15; i++) {
      vi.setSystemTime(Date.now() + 59_000);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    }
    expect(sec).toBe(300);
    act(() => { live!.resume(); });
    // Streaming in a throttled tab: one tick after a minute still shows the whole minute (no tick counting).
    vi.setSystemTime(Date.now() + 59_000);
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(sec).toBeGreaterThanOrEqual(360);
    expect(sec).toBeLessThanOrEqual(361);
    expect(timeUp).not.toHaveBeenCalled();
  });

  it("fires time-up once when the feed's clock reaches 30 minutes", async () => {
    act(() => root.render(React.createElement(Harness, { running: true })));
    feedMs = LIMIT - 500;
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(timeUp).not.toHaveBeenCalled();
    feedMs = LIMIT + 2_000;
    await act(async () => { await vi.advanceTimersByTimeAsync(3_000); });
    expect(timeUp).toHaveBeenCalledTimes(1);
    expect(sec).toBe(LIMIT / 1000);
  });
});
