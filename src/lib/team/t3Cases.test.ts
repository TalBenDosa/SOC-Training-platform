// Tier-3 cases (2026-12-04): one case per hand-off, every step reads the active case only.
import { describe, it, expect } from "vitest";
import type { Ev } from "./types";
import { buildRegister, nextStep } from "./t3Case";
import { closeoutOpen, closeoutsOf } from "./t3Closeout";
import { caseHostKeys, caseOpenFields, eventsForCase, t3CasesOf, tagT3Payload } from "./t3Cases";

let seq = 0;
const at = (min: number) => new Date(Date.UTC(2026, 11, 4, 21, min)).toISOString();
const ev = (type: string, payload: Record<string, unknown>, min = 0, role = "t3"): Ev => ({ seq: ++seq, type, actor_id: "t3a", role, payload, occurred_at: at(min) });

/** Two hand-offs: WS-A (Tier-2) then WS-B (Tier-1), each with its own work. */
function shift() {
  seq = 0;
  const open1 = ev("t3.scope.entity", { entity: "WS-A", entity_kind: "host", state: "suspected", ...caseOpenFields("Tier-2 hand-off", "beacon on WS-A") }, 1);
  const scan1 = ev("t3.scan", { indicator: "1.2.3.4", kind: "ip", hosts: [{ host: "WS-A", count: 2 }, { host: "WS-C", count: 1 }], rows: 3, case_seq: open1.seq }, 2);
  const add1 = ev("t3.scope.entity", { entity: "WS-C", entity_kind: "host", state: "suspected", cites: [scan1.seq], case_seq: open1.seq }, 3);
  const open2 = ev("t3.scope.entity", { entity: "WS-B", entity_kind: "host", state: "suspected", ...caseOpenFields("Tier-1 escalation from Dana") }, 4);
  const acct2 = ev("t3.scope.entity", { entity: "j.cohen", entity_kind: "account", state: "suspected", case_seq: open2.seq }, 5);
  const findA = ev("forensic.finding", { kind: "host_status", host: "WS-A", status: "compromised", confidence: "high", summary: "beacon in memory" }, 6);
  const iso = ev("edr.host_isolated", { host: "WS-A" }, 7, "t2");
  const feed = ev("feed.event", { id: "f1", hostname: "WS-B" }, 7, "");
  return { events: [open1, scan1, add1, open2, acct2, findA, iso, feed], open1, open2, findA, iso };
}

describe("Tier-3 cases", () => {
  it("opens one numbered case per hand-off", () => {
    const { events, open1, open2 } = shift();
    expect(t3CasesOf(events).map(c => [c.seq, c.n, c.label, c.from])).toEqual([
      [open1.seq, 1, "Case 1 · WS-A", "Tier-2 hand-off"],
      [open2.seq, 2, "Case 2 · WS-B", "Tier-1 escalation from Dana"],
    ]);
  });

  it("each case sees only its own hosts, accounts, searches and host events", () => {
    const { events, open1, open2 } = shift();
    const c1 = eventsForCase(events, open1.seq), c2 = eventsForCase(events, open2.seq);
    expect(buildRegister(c1).map(r => [r.entity, r.state])).toEqual([["WS-A", "confirmed"], ["WS-C", "suspected"]]);
    expect(buildRegister(c2).map(r => [r.entity, r.kind])).toEqual([["WS-B", "host"], ["j.cohen", "account"]]);
    expect(c2.some(e => e.type === "t3.scan")).toBe(false);
    // WS-A was isolated: that opens case 1's close-out, not case 2's.
    expect(closeoutOpen(c1)).toBe(true);
    expect(closeoutOpen(c2)).toBe(false);
    // The feed passes through to every case.
    expect(c2.some(e => e.type === "feed.event")).toBe(true);
    expect([...caseHostKeys(events, open1.seq)].sort()).toEqual(["ws-a", "ws-c"]);
  });

  it("the next step is about the active case", () => {
    const { events, open1, open2 } = shift();
    expect(["WS-A", "WS-C"]).toContain(nextStep(eventsForCase(events, open1.seq)).host);
    expect(nextStep(eventsForCase(events, open2.seq)).host).toBe("WS-B");
  });

  it("a shift from before cases stays one implicit case", () => {
    seq = 0;
    const old = [ev("t3.scope.entity", { entity: "WS-A", state: "suspected" }, 1), ev("t3.closeout", { vector: "email", first_host: "WS-A", detection: "x y z" }, 2)];
    expect(t3CasesOf(old)).toEqual([]);
    expect(eventsForCase(old, null)).toBe(old);
    expect(closeoutsOf(eventsForCase(old, 5))).toHaveLength(1);
  });

  it("tags writes with the active case, rejoins an open case for the same host, and opens the first case itself", () => {
    const { events, open1, open2 } = shift();
    expect(tagT3Payload("t3.readiness", { verdict: "not_ready" }, events, open1.seq).payload.case_seq).toBe(open1.seq);
    expect(tagT3Payload("message.sent", { text: "hi" }, events, open1.seq).payload).toEqual({ text: "hi" });
    const again = tagT3Payload("t3.scope.entity", { entity: "ws-b.corp.local", state: "suspected", ...caseOpenFields("Tier-2 hand-off") }, events, open1.seq);
    expect(again.switchTo).toBe(open2.seq);
    expect(again.payload).toMatchObject({ case_seq: open2.seq });
    expect(again.payload.case_open).toBeUndefined();
    // A host whose case is closed opens a new case.
    const closed = [...events, ev("t3.closeout", { vector: "email", first_host: "WS-B", detection: "abc", case_seq: open2.seq }, 9)];
    expect(tagT3Payload("t3.scope.entity", { entity: "WS-B", state: "suspected", ...caseOpenFields("again") }, closed, open1.seq).payload.case_open).toBe(true);
    // No case yet: the first host added opens one.
    expect(tagT3Payload("t3.scope.entity", { entity: "WS-Z", entity_kind: "host", state: "suspected" }, [], null).payload).toMatchObject({ case_open: true, case_from: "Opened from an IOC search" });
  });
});
