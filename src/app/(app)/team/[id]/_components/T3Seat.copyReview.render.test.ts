// Tier-3 seat, fewer buttons (Tal, 2026-12-05, research/team-reports/copy-review/tier3-2026-12-05.md):
// hand-offs are taken in "Your cases" only, step 3 holds the update form itself, and the Case tab reads
// host or account from what was typed.
import { describe, it, expect, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { ActionInbox } from "./ActionInbox";
import { T3UpdateView } from "./T3StatusBar";
import { T3CaseTab } from "./T3CaseTab";
import { ForensicWorkbench } from "./ForensicWorkbench";
import type { Ev, RosterMember } from "@/lib/team/types";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
let root: Root | null = null; let el: HTMLDivElement | null = null;
afterEach(() => { act(() => root?.unmount()); el?.remove(); root = null; el = null; });
async function mount(node: React.ReactElement) {
  el = document.createElement("div"); document.body.appendChild(el); root = createRoot(el);
  await act(async () => root!.render(node));
  return el;
}
const nameOf = (u: string | null) => ({ dana: "Dana", t3a: "Noa" } as Record<string, string>)[u ?? ""] ?? "someone";
const at = (min: number) => new Date(Date.UTC(2026, 11, 5, 21, min)).toISOString();
const roster: RosterMember[] = [
  { user_id: "t3a", role: "t3", status: "active", name: "Noa", handle: null },
  { user_id: "dana", role: "t2", status: "active", name: "Dana", handle: null },
];
const btnTexts = () => [...el!.querySelectorAll("button")].map(b => (b.textContent ?? "").trim());

describe("Tier-3 seat after the copy review", () => {
  it("Action required no longer carries Tier-2 hand-offs for a Tier-3 (they are in Your cases)", async () => {
    const events: Ev[] = [
      { seq: 1, type: "escalation.requested", actor_id: "avi", role: "t1", occurred_at: at(1), payload: { event_id: "e1", summary: "beacon", hostname: "WS-7" } },
      { seq: 2, type: "elevation.requested", actor_id: "dana", role: "t2", occurred_at: at(2), payload: { event_id: "e1", summary: "beacon on WS-7", hostname: "WS-7" } },
    ];
    await mount(React.createElement(ActionInbox, { events, me: { id: "t3a", is_staff: false, role: "t3" }, roster, act: async () => true, sessionId: "s1", nameOf }));
    expect(el!.textContent).not.toContain("Take the case");
    expect(el!.textContent).not.toContain("See the hand-off");
    expect(el!.textContent).not.toContain("Elevation");
    expect(el!.querySelector('[aria-label="Action required"]')).toBeNull();
  });

  it("step 3 shows the update form in place: no window, no update kind, no host status chips, 10 / 15 / 30 min", async () => {
    const sent: { type: string; payload: Record<string, unknown> }[] = [];
    const events: Ev[] = [
      { seq: 1, type: "t3.scope.entity", actor_id: "t3a", role: "t3", occurred_at: at(1), payload: { entity: "WS-7", entity_kind: "host", state: "suspected", case_open: true, case_from: "Tier-2 hand-off from Dana" } },
      { seq: 2, type: "forensic.finding", actor_id: "t3a", role: "t3", occurred_at: at(3), payload: { kind: "host_status", host: "WS-7", status: "compromised", confidence: "high", summary: "beacon in memory" } },
    ];
    const notes: string[] = [];
    await mount(React.createElement(T3UpdateView, { events, feed: [], meId: "t3a", nameOf, caseLabel: "Case 1 · WS-7", onSent: (m: string) => notes.push(m),
      act: async (type: string, payload: Record<string, unknown>) => { sent.push({ type, payload }); return true; } }));
    const t = el!.textContent ?? "";
    expect(el!.querySelector('[role="dialog"]')).toBeNull();
    expect(t).not.toContain("What kind of update");
    expect(t).not.toContain("Host status (from your findings)");
    expect(t).not.toContain("Write the update");
    expect(t).toContain("Real attack: hand the case to the SOC Manager (Case 1 · WS-7)");
    expect(t).toContain("What you know");
    const radios = [...el!.querySelectorAll('input[type="radio"]')] as HTMLInputElement[];
    expect(radios.map(r => r.value)).toEqual(expect.arrayContaining(["10", "15", "30"]));
    expect(radios.some(r => r.value === "60")).toBe(false);
    expect(btnTexts()).toContain("Hand the case to the SOC Manager");
    // Answer and send: the update goes out as a status update, then the verdict.
    const summary = el!.querySelector("textarea") as HTMLTextAreaElement;
    await act(async () => { const set = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!; set.call(summary, "Beacon on WS-7, one host so far."); summary.dispatchEvent(new Event("input", { bubbles: true })); });
    await act(async () => { radios.find(r => r.value === "not_ready")!.click(); });
    await act(async () => { radios.find(r => r.value === "10")!.click(); });
    // How the attacker got in, and the first host (WS-7 is the one compromised host).
    const setSelect = (sel: HTMLSelectElement, v: string) => { Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")!.set!.call(sel, v); sel.dispatchEvent(new Event("change", { bubbles: true })); };
    const [vectorSel] = [...el!.querySelectorAll("select")] as HTMLSelectElement[];
    await act(async () => { setSelect(vectorSel, vectorSel.options[1].value); });
    const firstSel = ([...el!.querySelectorAll("select")] as HTMLSelectElement[]).find(sl => [...sl.options].some(o => o.value === "WS-7"));
    if (firstSel) await act(async () => { setSelect(firstSel, "WS-7"); });
    await act(async () => { ([...el!.querySelectorAll("button")].find(b => b.textContent?.includes("Hand the case to the SOC Manager")) as HTMLButtonElement).click(); });
    expect(sent.map(s => s.type)).toEqual(["forensic.report", "t3.readiness", "t3.closeout"]);
    expect(sent[2].payload).toMatchObject({ outcome: "attack", vector: vectorSel.options[1].value });
    expect(sent[0].payload).toMatchObject({ kind: "status", readiness: "not_ready", next_update_min: 10 });
    expect(notes[0]).toMatch(/^The case is with the SOC Manager now\./);
  });

  it("with no SOC Manager, step 3 says who decides and where to isolate", async () => {
    await mount(React.createElement(T3UpdateView, { events: [], feed: [], meId: "t3a", nameOf, noManager: true, act: async () => true, onSent: () => {} }));
    const t = el!.textContent ?? "";
    expect(t).toContain("you approve your teammates' isolation requests");
    expect(t).toContain("To isolate, open the host in EDR from step 2.");
    expect(t).not.toContain("Tier-1's isolation requests");
    expect(btnTexts()).toContain("Record the decision and close the case");
    expect(t).not.toContain("—");
  });

  it("adding a host or account by hand has no type picker: an account is read from what was typed", async () => {
    const sent: Record<string, unknown>[] = [];
    await mount(React.createElement(T3CaseTab, { events: [], feed: [], nameOf, onOpenEvidence: () => {}, act: async (_t: string, p: Record<string, unknown>) => { sent.push(p); return true; } }));
    expect(el!.querySelector('select[aria-label="Entity type"]')).toBeNull();
    const input = el!.querySelector("#t3-add-entity") as HTMLInputElement;
    const type = async (v: string) => act(async () => { const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!; set.call(input, v); input.dispatchEvent(new Event("input", { bubbles: true })); });
    const submit = async () => act(async () => { (input.form as HTMLFormElement).requestSubmit(); });
    await type("CORP\\j.doe"); await submit();
    await type("WS-FIN-2847"); await submit();
    expect(sent.map(p => [p.entity, p.entity_kind])).toEqual([["CORP\\j.doe", "account"], ["WS-FIN-2847", "host"]]);
    expect(el!.textContent).toContain("No host in this case yet. Search an indicator from the hand-off under Find more hosts.");
  });

  it("a host with no EDR offers no memory capture button, only the triage package", async () => {
    const events: Ev[] = [{ seq: 1, type: "t3.scope.entity", actor_id: "t3a", role: "t3", occurred_at: at(1), payload: { entity: "SRV-9", entity_kind: "host", state: "suspected" } }];
    const feed: Ev[] = [{ seq: 2, type: "feed.event", actor_id: null, role: null, occurred_at: at(2), payload: { id: "f1", hostname: "SRV-9", source: "windows", event_type: "logon", description: "logon" } }];
    await mount(React.createElement(ForensicWorkbench, { sessionId: "s1", feed, events, meId: "t3a", nameOf, act: async () => true, hosts: ["SRV-9"] }));
    expect(btnTexts().some(b => b.startsWith("Capture memory"))).toBe(false);
    expect(btnTexts().some(b => b.startsWith("Collect triage package"))).toBe(true);
    expect(el!.textContent).toContain("No EDR on this host: collect a triage package (files and event logs).");
  });
});

describe("Tier-3 guide and tour after the copy review", () => {
  it("the tour points at Your cases, not Action required, and says who decides with no SOC Manager", async () => {
    const { tourFor } = await import("./teamTours");
    const full = tourFor("t3", () => {})!.steps;
    const solo = tourFor("t3", () => {}, { noManager: true, noTier2: true })!.steps;
    for (const steps of [full, solo]) {
      expect(steps.some(s => s.target === "t3-cases" && s.title === "Your cases")).toBe(true);
      expect(steps.some(s => s.target === "action-inbox")).toBe(false);
      expect(JSON.stringify(steps)).not.toContain("the queue counts");
      expect(JSON.stringify(steps)).not.toContain("—");
    }
    expect(full[0].body).toContain("from Tier-2");
    expect(solo[0].body).toContain("from Tier-1");
    expect(solo.find(s => s.target === "t3-readiness")!.title).toBe("Step 3: Decide containment");
    expect(JSON.stringify(solo)).not.toContain("The SOC Manager sees this list");
    expect(solo.some(s => s.target === "containment-advice")).toBe(false);
  });

  it("the guide no longer names the open lead or Action required, and covers the no-manager shift", async () => {
    const { RoleGuideModal } = await import("./RoleGuideModal");
    await mount(React.createElement(RoleGuideModal, { role: "t3", onClose: () => {} }));
    let t = el!.textContent ?? "";
    expect(t).toContain("Your role: Tier-3 Investigator");
    expect(t).not.toContain("The open lead");
    expect(t).not.toContain("Action required");
    expect(t).not.toContain("hunts deeper");
    expect(t).toContain("or from Tier-1 when there is no Tier-2");
    act(() => root?.unmount()); el?.remove();
    await mount(React.createElement(RoleGuideModal, { role: "t3", onClose: () => {}, noManager: true }));
    t = el!.textContent ?? "";
    expect(t).toContain("Step 3, Decide containment");
    expect(t).not.toContain("Step 3, Update the manager");
  });
});
