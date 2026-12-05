// Tier-3 "Your cases" (Tal, 2026-12-05, t3-cases-overview-spec.md): the table, the tags and the waiting list.
import { describe, it, expect, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { T3CasesOverview, type CaseRow } from "./T3CasesOverview";
import type { T3WaitingItem } from "@/lib/team/t3Cases";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
let root: Root | null = null; let el: HTMLDivElement | null = null;
afterEach(() => { act(() => root?.unmount()); el?.remove(); root = null; el = null; });
async function mount(node: React.ReactElement) {
  el = document.createElement("div"); document.body.appendChild(el); root = createRoot(el);
  await act(async () => root!.render(node));
  return el;
}
const nameOf = (u: string | null) => ({ dana: "Dana", avi: "Avi", noa: "Noa" } as Record<string, string>)[u ?? ""] ?? "someone";
const T = (min: number) => new Date(Date.UTC(2026, 11, 5, 21, min)).toISOString();
const row = (o: Partial<CaseRow> & { seq: number }): CaseRow => ({
  label: `Case ${o.seq} · WS-${o.seq}`, host: `WS-${o.seq}`, kind: "handoff", by: "me", source: "dana", from: "Tier-2 hand-off from Dana", at: T(o.seq),
  status: "Collecting evidence", closed: false, closedAt: null, hosts: { confirmed: 1, suspected: 2, cleared: 0, cannot: 0 }, next: "Capture memory on WS-1", ...o,
});
const waiting: T3WaitingItem[] = [{ kind: "tier1", eventId: "a1", seq: 40, by: "avi", at: T(20), host: "SRV-9", text: "web shell on SRV-9", joins: null }];

describe("T3CasesOverview", () => {
  it("counts open, closed and waiting, marks the active case, dims closed ones, and tags who opened each", async () => {
    const rows = [
      row({ seq: 1 }),
      row({ seq: 2, kind: "self", from: "Opened from the live feed", source: null }),
      row({ seq: 3, kind: "self", by: "noa", from: "Opened from an IOC search", source: null, closed: true, status: "Closed", closedAt: T(30) }),
    ];
    const picked: number[] = [];
    await mount(React.createElement(T3CasesOverview, { rows, waiting, activeSeq: 1, meId: "me", nameOf, onPick: (s: number) => picked.push(s), onTake: async () => {}, now: Date.parse(T(28)) }));
    const t = el!.textContent ?? "";
    expect(t).toContain("2 open · 1 closed · 1 waiting for you");
    expect(t).toContain("Tier-2 hand-off from Dana");
    expect(t).toContain("You, from the live feed");
    expect(t).toContain("Opened by Noa");
    expect(t).toContain("1 compromised · 2 suspected · 0 clean");
    expect(el!.querySelector('[data-case="1"]')!.textContent).toContain("Active");
    expect(el!.querySelector('[data-case="3"]')!.className).toContain("opacity-60");
    expect(t).toContain("Tier-1 escalation from Avi");
    expect(t).toContain("Waiting 8 min");
    expect(t).not.toContain("—");
    const open2 = [...el!.querySelectorAll('[data-case="2"] button')].find(b => b.textContent === "Open") as HTMLButtonElement;
    await act(async () => open2.click());
    expect(picked).toEqual([2]);
  });

  it("Take sends the item, and an item on an open case's host says it joins that case", async () => {
    const taken: string[] = [];
    await mount(React.createElement(T3CasesOverview, { rows: [row({ seq: 1 })], waiting: [...waiting, { ...waiting[0], eventId: "a2", seq: 41, joins: 1 }], activeSeq: 1, meId: "me", nameOf, onPick: () => {}, onTake: async (it: T3WaitingItem) => { taken.push(it.eventId); } }));
    const btns = [...el!.querySelectorAll("button")];
    expect(btns.some(b => b.textContent === "Add to Case 1")).toBe(true);
    await act(async () => (btns.find(b => b.textContent === "Take") as HTMLButtonElement).click());
    expect(taken).toEqual(["a1"]);
  });

  it("with no cases and nothing waiting, says how a case opens", async () => {
    await mount(React.createElement(T3CasesOverview, { rows: [], waiting: [], activeSeq: null, meId: "me", nameOf, onPick: () => {}, onTake: async () => {} }));
    const t = el!.textContent ?? "";
    expect(t).toContain("No case yet.");
    expect(t).toContain("Nothing is waiting for you. Watch the live feed, or search an IOC.");
  });

  it("one open case and nothing else folds to one line", async () => {
    await mount(React.createElement(T3CasesOverview, { rows: [row({ seq: 1 })], waiting: [], activeSeq: 1, meId: "me", nameOf, onPick: () => {}, onTake: async () => {} }));
    expect(el!.textContent).toContain("1 case open: Case 1 · WS-1 · Collecting evidence");
    expect(el!.querySelector("table")).toBeNull();
  });
});
