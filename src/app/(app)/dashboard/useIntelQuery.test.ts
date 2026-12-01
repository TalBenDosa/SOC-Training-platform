// PRO-106: a threat-intel lookup shows its loading state at once, and only the latest click opens the drawer: a
// slow older lookup that answers late never replaces it.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { useIntelQuery } from "./useIntelQuery";
import type { IntelLookup } from "./intelLookupContext";
import type { ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const delays: Record<string, number> = {};
/** Values whose lookup fails (CODE-102): "failed" answers, or a rejected promise. */
const fails: Record<string, "failed" | "throw" | undefined> = {};
const lookup: IntelLookup = q => new Promise((resolve, reject) => setTimeout(() => {
  if (fails[q.value] === "throw") reject(new Error("offline"));
  else resolve(fails[q.value] === "failed" ? "failed" : "ok");
}, delays[q.value] ?? 0));
let api: ReturnType<typeof useIntelQuery> | null = null;
function Harness() { api = useIntelQuery(lookup); return null; }
const ip = (value: string) => ({ type: "ip", value } as unknown as ThreatQuery);

describe("intel drawer query (PRO-106)", () => {
  let root: Root;
  beforeEach(() => { vi.useFakeTimers(); root = createRoot(document.createElement("div")); act(() => root.render(React.createElement(Harness))); });
  afterEach(() => { act(() => root.unmount()); vi.useRealTimers(); });

  it("shows the value being looked up at once, then opens it", async () => {
    delays["198.51.100.220"] = 2_000;
    act(() => api!.set(ip("198.51.100.220")));
    expect(api!.pending?.value).toBe("198.51.100.220");
    expect(api!.query).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(api!.pending).toBeNull();
    expect(api!.query?.value).toBe("198.51.100.220");
  });

  it("an older lookup that answers after a newer click is dropped", async () => {
    delays["198.51.100.112"] = 60_000;      // a cold start
    delays["198.51.100.220"] = 500;
    act(() => api!.set(ip("198.51.100.112")));
    act(() => api!.set(ip("198.51.100.220")));
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(api!.query?.value).toBe("198.51.100.220");
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(api!.query?.value).toBe("198.51.100.220");
  });

  it("closing cancels a lookup still in flight", async () => {
    delays["10.0.0.1"] = 5_000;
    act(() => api!.set(ip("10.0.0.1")));
    act(() => api!.set(null));
    await act(async () => { await vi.advanceTimersByTimeAsync(6_000); });
    expect(api!.query).toBeNull();
    expect(api!.pending).toBeNull();
  });

  it("CODE-102: a failed lookup never opens the drawer; the panel says so and Retry asks again", async () => {
    for (const how of ["failed", "throw"] as const) {
      const v = `203.0.113.${how === "failed" ? 7 : 8}`;
      fails[v] = how;
      act(() => api!.set(ip(v)));
      await act(async () => { await vi.advanceTimersByTimeAsync(10); });
      expect(api!.query).toBeNull();
      expect(api!.pending?.value).toBe(v);
      expect(api!.failed).toBe(true);
      fails[v] = undefined;                       // the service is back
      act(() => api!.retry());
      expect(api!.failed).toBe(false);
      await act(async () => { await vi.advanceTimersByTimeAsync(10); });
      expect(api!.query?.value).toBe(v);
      act(() => api!.set(null));
    }
  });
});
