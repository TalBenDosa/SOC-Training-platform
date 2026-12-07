// What the SOC Manager reads from Tier-3 (Tier-3 role spec, 2026-12-04): the affected hosts and
// accounts, worst first, and the last close-out. Rendered from the same events the Tier-3 seat writes.
import { describe, it, expect, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { T3AffectedHostsCard, T3CloseoutCard } from "./T3ManagerCards";
import type { Ev } from "@/lib/team/types";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root | null = null; let el: HTMLDivElement | null = null;
afterEach(() => { act(() => root?.unmount()); el?.remove(); root = null; el = null; });
async function mount(node: React.ReactElement) {
  el = document.createElement("div"); document.body.appendChild(el); root = createRoot(el);
  await act(async () => root!.render(node));
  return el.textContent ?? "";
}

let seq = 0;
const ev = (type: string, payload: Record<string, unknown>, min: number, actor = "t3a"): Ev =>
  ({ seq: ++seq, type, actor_id: actor, role: "t3", payload, occurred_at: new Date(Date.UTC(2026, 11, 4, 9, min)).toISOString() });
const nameOf = (u: string | null) => (u === "t3a" ? "Noa" : "someone");

describe("Tier-3 cards on the manager board", () => {
  it("lists affected hosts worst first, with each status as Tier-3 recorded it", async () => {
    const events = [
      ev("t3.scope.entity", { entity: "WS-SALES-1876", entity_kind: "host", state: "suspected" }, 1),
      ev("t3.scope.entity", { entity: "WS-FIN-2901", entity_kind: "host", state: "suspected" }, 2),
      ev("t3.scope.entity", { entity: "WS-HR-0400", entity_kind: "host", state: "suspected" }, 3),
      ev("forensic.finding", { kind: "host_status", host: "WS-FIN-2901", status: "compromised", confidence: "high", summary: "beacon in memory" }, 4),
      ev("forensic.finding", { kind: "host_status", host: "WS-SALES-1876", status: "not_compromised", confidence: "moderate", summary: "admin change" }, 5),
      // a late "suspected" write must not demote a host that already has a finding
      ev("t3.scope.entity", { entity: "WS-FIN-2901", entity_kind: "host", state: "suspected" }, 6),
    ];
    const t = await mount(React.createElement(T3AffectedHostsCard, { events, nameOf }));
    expect(t).toMatch(/1 compromised · 1 still suspected · 1 clean/);
    const order = ["WS-FIN-2901", "Compromised", "WS-HR-0400", "WS-SALES-1876", "Clean"].map(s => t.indexOf(s));
    expect(order.every(i => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(t).toContain("Noa");
    expect(t.toLowerCase()).not.toContain("malicious");
  });

  it("shows nothing until Tier-3 has a host or account in the case", async () => {
    expect(await mount(React.createElement(T3AffectedHostsCard, { events: [], nameOf }))).toBe("");
  });

  it("shows the last close-out with what to remove, reset and block", async () => {
    const pers = ev("forensic.finding", { kind: "persistence", host: "WS-FIN-2901", summary: "Run key SystemBackupSvc" }, 1);
    const events = [
      pers,
      ev("t3.closeout", { vector: "email", first_host: "OLD", remove: [], reset: [], block: [], detection: "old" }, 2),
      ev("t3.closeout", { vector: "download", first_host: "WS-FIN-2901", remove: [pers.seq], reset: ["j.cohen"], block: ["193.106.191.42"], detection: "process.name:rundll32.exe AND dll:*\\Temp\\*" }, 3),
    ];
    const t = await mount(React.createElement(T3CloseoutCard, { events, nameOf }));
    for (const s of ["Tier-3 handed you the case", "Noa", "WS-FIN-2901", "Run key SystemBackupSvc", "j.cohen", "193.106.191.42", "rundll32.exe"]) expect(t, s).toContain(s);
    expect(t).not.toContain("OLD");
  });
});
