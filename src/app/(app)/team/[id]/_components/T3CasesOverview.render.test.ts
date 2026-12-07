// Tier-3 "Your cases" (Tal, 2026-12-05; cards 2026-12-07): severity first, where each case came from, what the sender left, the waiting list.
import { describe, it, expect, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { T3CasesOverview, type CaseRow } from "./T3CasesOverview";
import type { T3WaitingItem } from "@/lib/team/t3Cases";
import type { Ev } from "@/lib/team/types";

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
const waiting: T3WaitingItem[] = [{ kind: "tier1", eventId: "a1", seq: 40, by: "avi", at: T(20), host: "SRV-9", text: "web shell on SRV-9", joins: null, severity: "high" }];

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

  it("Take the case sends the item, and an item on an open case's host says it joins that case", async () => {
    const taken: string[] = [];
    await mount(React.createElement(T3CasesOverview, { rows: [row({ seq: 1 })], waiting: [...waiting, { ...waiting[0], eventId: "a2", seq: 41, joins: 1 }], activeSeq: 1, meId: "me", nameOf, onPick: () => {}, onTake: async (it: T3WaitingItem) => { taken.push(it.eventId); } }));
    const btns = [...el!.querySelectorAll("button")];
    expect(btns.some(b => b.textContent === "Add to Case 1")).toBe(true);
    expect(btns.some(b => b.textContent === "Take")).toBe(false);
    await act(async () => (btns.find(b => b.textContent === "Take the case") as HTMLButtonElement).click());
    expect(taken).toEqual(["a1"]);
  });

  it("Read the full hand-off opens it under its card, for a Tier-1 escalation and a Tier-2 hand-off", async () => {
    const events: Ev[] = [
      { seq: 40, type: "escalation.requested", actor_id: "avi", role: "t1", occurred_at: T(20), payload: { event_id: "a1", summary: "web shell on SRV-9", hostname: "SRV-9", verdict: "true_positive" } },
      { seq: 42, type: "elevation.requested", actor_id: "dana", role: "t2", occurred_at: T(22), payload: { event_id: "b1", summary: "beacon on WS-7", hunt_ask: "how far did it go?", hostname: "WS-7" } },
    ];
    const items: T3WaitingItem[] = [waiting[0], { kind: "tier2", eventId: "b1", seq: 42, by: "dana", at: T(22), host: "WS-7", text: "beacon on WS-7 · how far did it go?", joins: null, severity: "medium" }];
    await mount(React.createElement(T3CasesOverview, { rows: [], waiting: items, activeSeq: null, meId: "me", nameOf, onPick: () => {}, onTake: async () => {}, events, sessionId: "s1" }));
    const see = () => [...el!.querySelectorAll("button")].filter(b => b.textContent === "Read the full hand-off") as HTMLButtonElement[];
    expect(see()).toHaveLength(2);
    expect([...el!.querySelectorAll("button")].filter(b => b.textContent === "Take the case")).toHaveLength(2);
    await act(async () => see()[1].click());
    const li = el!.querySelectorAll("li")[1];
    expect(li.textContent).toContain("Hide the hand-off");
    expect(li.textContent).toContain("how far did it go?");
    await act(async () => see()[0].click());
    expect(el!.querySelectorAll("li")[0].textContent).toContain("web shell on SRV-9");
    expect(el!.textContent).not.toContain("—");
  });

  it("Open picks the case; the active case has no button", async () => {
    const picked: number[] = [];
    await mount(React.createElement(T3CasesOverview, { rows: [row({ seq: 1 }), row({ seq: 2, closed: true, status: "Closed" })], waiting, activeSeq: 1, meId: "me", nameOf, onPick: (s: number) => picked.push(s), onTake: async () => {} }));
    const r2 = el!.querySelector('[data-case="2"]') as HTMLElement;
    expect([...r2.querySelectorAll("button")].map(b => b.textContent)).toEqual(["Open"]);
    await act(async () => (r2.querySelector("button") as HTMLButtonElement).click());
    expect(picked).toEqual([2]);
    expect(el!.querySelector('[data-case="1"] button')).toBeNull();
  });

  it("each case shows its severity, the sender's words, the evidence left and opens the full hand-off; most severe first", async () => {
    const events: Ev[] = [
      { seq: 40, type: "escalation.requested", actor_id: "avi", role: "t1", occurred_at: T(20), payload: { event_id: "a1", summary: "web shell on SRV-9", hostname: "SRV-9", severity: "critical", iocs: [{ type: "ip", value: "203.0.113.7" }, { type: "hash", value: "abc" }] } },
    ];
    const rows = [
      row({ seq: 5, severity: "low", summary: "odd login", handoff: null }),
      row({ seq: 44, severity: "critical", summary: "web shell on SRV-9", source: "avi", from: "Tier-1 escalation", handoff: { kind: "tier1", req: events[0] } }),
    ];
    await mount(React.createElement(T3CasesOverview, { rows, waiting: [], activeSeq: 5, meId: "me", nameOf, onPick: () => {}, onTake: async () => {}, events, sessionId: "s1" }));
    const cards = [...el!.querySelectorAll("[data-case]")];
    expect(cards.map(c => c.getAttribute("data-case"))).toEqual(["44", "5"]);
    const c = cards[0].textContent ?? "";
    expect(c).toContain("critical");
    expect(c).toContain("Tier-1 escalation from Avi");
    expect(c).toContain("web shell on SRV-9");
    expect(c).toContain("2 IOCs");
    expect(c).toContain("Next");
    const read = [...cards[0].querySelectorAll("button")].find(b => b.textContent === "Read the full hand-off") as HTMLButtonElement;
    await act(async () => read.click());
    expect(el!.querySelector('[data-case="44"]')!.textContent).toContain("203.0.113.7");
    expect(cards[1].textContent).not.toContain("Read the full hand-off");
  });

  it("with no cases and nothing waiting, one short line says how a case opens", async () => {
    await mount(React.createElement(T3CasesOverview, { rows: [], waiting: [], activeSeq: null, meId: "me", nameOf, onPick: () => {}, onTake: async () => {} }));
    const t = el!.textContent ?? "";
    expect(t).toContain("No case yet.");
    expect(t).not.toContain("Waiting for you");
  });

  it("one open case still shows its full card (where it came from, severity), and no filler about an empty waiting list", async () => {
    await mount(React.createElement(T3CasesOverview, { rows: [row({ seq: 1, severity: "high", summary: "beacon on WS-1" })], waiting: [], activeSeq: 1, meId: "me", nameOf, onPick: () => {}, onTake: async () => {} }));
    const t = el!.textContent ?? "";
    expect(t).toContain("Tier-2 hand-off from Dana");
    expect(t).toContain("high");
    expect(t).toContain("beacon on WS-1");
    expect(t).not.toContain("Nothing else is waiting");
    expect(el!.querySelector("table")).toBeNull();
  });
});
