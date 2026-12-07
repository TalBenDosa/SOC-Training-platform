// Tier-3 cases (2026-12-04): one case per hand-off, every step reads the active case only.
import { describe, it, expect } from "vitest";
import type { Ev, RosterMember } from "./types";
import { buildRegister, nextStep } from "./t3Case";
import { closeoutOpen, closeoutsOf } from "./t3Closeout";
import { caseHandoffRequest, caseHostKeys, caseKindOf, caseOpenFields, eventsForCase, showsT2Console, t3CasesOf, t3EvidenceHosts, tagT3Payload, takeWrites, tier1EscalationsOfCase, waitingForT3 } from "./t3Cases";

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

// "Your cases" (Tal, 2026-12-05, t3-cases-overview-spec.md): what waits for Tier-3, and who opened each case.
describe("Tier-3 cases overview", () => {
  const member = (user_id: string, role: string): RosterMember => ({ user_id, role, status: "ready", name: user_id, handle: null });
  const me = { id: "t3a", role: "t3" };
  const req = (type: string, actor: string, role: string, eid: string, host: string, min: number): Ev =>
    ({ seq: ++seq, type, actor_id: actor, role, payload: { event_id: eid, hostname: host, summary: `beacon on ${host}` }, occurred_at: at(min) });
  const nameOf = (u: string | null) => (u === "dana" ? "Dana" : u === "avi" ? "Avi" : String(u));

  it("lists a Tier-2 hand-off until it is taken, and taking it opens a hand-off case from that sender", () => {
    seq = 0;
    const roster = [member("dana", "t2"), member("t3a", "t3")];
    const el = req("elevation.requested", "dana", "t2", "e1", "WS-A", 1);
    const w = waitingForT3([el], me, roster);
    expect(w).toMatchObject([{ kind: "tier2", eventId: "e1", by: "dana", host: "WS-A", joins: null }]);
    const writes = takeWrites(w[0], nameOf);
    expect(writes.map(x => x.type)).toEqual(["elevation.acknowledged", "t3.scope.entity"]);
    expect(writes[1].payload).toMatchObject({ entity: "WS-A", case_open: true, case_kind: "handoff", case_source: "dana", case_from: "Tier-2 hand-off from Dana" });
    const taken = [el, ev("elevation.acknowledged", { event_id: "e1" }, 2), ev("t3.scope.entity", writes[1].payload, 2)];
    expect(waitingForT3(taken, me, roster)).toEqual([]);
    expect(t3CasesOf(taken)[0]).toMatchObject({ kind: "handoff", source: "dana" });
  });

  it("lists Tier-1 escalations only when the team has no Tier-2", () => {
    seq = 0;
    const esc = req("escalation.requested", "avi", "t1", "a1", "WS-B", 1);
    expect(waitingForT3([esc], me, [member("avi", "t1"), member("t3a", "t3")])).toMatchObject([{ kind: "tier1", eventId: "a1", by: "avi" }]);
    expect(waitingForT3([esc], me, [member("avi", "t1"), member("dana", "t2"), member("t3a", "t3")])).toEqual([]);
    expect(waitingForT3([esc, ev("escalation.acknowledged", { event_id: "a1" }, 2)], me, [member("avi", "t1"), member("t3a", "t3")])).toEqual([]);
    expect(waitingForT3([esc], { id: "x", role: "t2" }, [member("avi", "t1")])).toEqual([]);
  });

  it("shows each hand-off's severity and lists the most severe first, oldest first within a severity", () => {
    seq = 0;
    const withSev = (e: Ev, severity?: string): Ev => ({ ...e, payload: { ...(e.payload as object), ...(severity ? { severity } : {}) } });
    const roster = [member("avi", "t1"), member("t3a", "t3")];
    const low = withSev(req("escalation.requested", "avi", "t1", "s1", "WS-1", 1), "low");
    const med = withSev(req("escalation.requested", "avi", "t1", "s2", "WS-2", 2));
    const crit = withSev(req("escalation.requested", "avi", "t1", "s3", "WS-3", 3), "Critical");
    const high1 = withSev(req("escalation.requested", "avi", "t1", "s4", "WS-4", 4), "high");
    const high2 = withSev(req("escalation.requested", "avi", "t1", "s5", "WS-5", 5), "high");
    const w = waitingForT3([low, med, crit, high1, high2], me, roster);
    expect(w.map(x => [x.eventId, x.severity])).toEqual([["s3", "critical"], ["s4", "high"], ["s5", "high"], ["s2", "medium"], ["s1", "low"]]);
    const el = withSev(req("elevation.requested", "dana", "t2", "e7", "WS-7", 6), "high");
    expect(waitingForT3([el], me, [member("dana", "t2"), member("t3a", "t3")])[0].severity).toBe("high");
  });

  it("an item on a host already in an open case joins that case", () => {
    const { events, open2 } = shift();
    const el = req("elevation.requested", "dana", "t2", "e9", "ws-c.corp.local", 9);
    // WS-B is the root of case 2. WS-C sits in case 1 but is no case root, so its item opens a new case.
    const elB = req("elevation.requested", "dana", "t2", "e8", "WS-B", 9);
    const w = waitingForT3([...events, el, elB], me, [member("dana", "t2"), member("t3a", "t3")]);
    expect(w.find(x => x.eventId === "e8")?.joins).toBe(open2.seq);
    expect(w.find(x => x.eventId === "e9")?.joins).toBeNull();
  });

  it("reads who opened older cases from case_from", () => {
    expect(caseKindOf(undefined, "Opened from the live feed")).toBe("self");
    expect(caseKindOf(undefined, "Opened from an IOC search")).toBe("self");
    expect(caseKindOf(undefined, "Tier-2 hand-off")).toBe("handoff");
    expect(caseKindOf(undefined, "Lead from the previous shift")).toBe("handoff");
    expect(caseKindOf("self", "Tier-2 hand-off")).toBe("self");
    expect(tagT3Payload("t3.scope.entity", { entity: "WS-Z", entity_kind: "host", state: "suspected" }, [], null).payload).toMatchObject({ case_kind: "self" });
  });

  it("no lead from the previous shift: the next step never points at one", () => {
    seq = 0;
    const lead = ev("staff.inject", { kind: "t3_lead", host: "WS-1", text: "Open lead from the previous shift" }, 1, "");
    expect(nextStep([lead]).text).not.toMatch(/lead/i);
    expect(nextStep([lead], { pendingHandoffs: 2 }).text).toBe("Take the hand-off waiting for you (2)");
  });
});

describe("Tier-1 escalations taken into a case (close-out resolves them, no Tier-2)", () => {
  const e = (s: number, type: string, payload: Record<string, unknown>, role: string, actor: string): Ev => ({ seq: s, type, actor_id: actor, role, payload, occurred_at: at(s) });
  it("names the open Tier-1 escalations whose host a Tier-3 took into this case, and nothing else", () => {
    const events: Ev[] = [
      e(1, "escalation.requested", { event_id: "a", summary: "beacon", hostname: "WS-A.corp" }, "t1", "avi"),
      e(2, "escalation.requested", { event_id: "b", summary: "web shell", hostname: "SRV-9" }, "t1", "avi"),
      e(3, "escalation.requested", { event_id: "c", summary: "not taken", hostname: "WS-A" }, "t1", "noa"),
      e(4, "escalation.requested", { event_id: "d", summary: "own case", hostname: "WS-A" }, "t3", "t3a"),
      e(5, "escalation.acknowledged", { event_id: "a" }, "t3", "t3a"),
      e(6, "t3.scope.entity", { entity: "WS-A", entity_kind: "host", state: "suspected", ...caseOpenFields("Tier-1 escalation from Avi", "beacon", { kind: "handoff", source: "avi" }) }, "t3", "t3a"),
      e(7, "escalation.acknowledged", { event_id: "b" }, "t3", "t3a"),
      e(8, "t3.scope.entity", { entity: "SRV-9", entity_kind: "host", state: "suspected", ...caseOpenFields("Tier-1 escalation from Avi", "web shell", { kind: "handoff", source: "avi" }) }, "t3", "t3a"),
      e(9, "escalation.acknowledged", { event_id: "d" }, "t3", "t3a"),
    ];
    expect(tier1EscalationsOfCase(events, 6)).toEqual(["a"]);
    expect(tier1EscalationsOfCase(events, 8)).toEqual(["b"]);
    // Already resolved: nothing left to resolve.
    expect(tier1EscalationsOfCase([...events, e(10, "escalation.resolved", { event_id: "a" }, "t3", "t3a")], 6)).toEqual([]);
    // Not a case on this shift.
    expect(tier1EscalationsOfCase(events, 99)).toEqual([]);
  });

  it("Tier-2's case console is Tier-2's only: a Tier-3 never gets it, with or without a Tier-2", () => {
    expect(showsT2Console("t2")).toBe(true);
    expect(showsT2Console("t3")).toBe(false);
    expect(showsT2Console("t1")).toBe(false);
  });
});

describe("Tier-3 Evidence hosts with no active case (Tal, 2026-12-06)", () => {
  const member = (user_id: string, role: string): RosterMember => ({ user_id, role, status: "ready", name: user_id, handle: null });
  const me = { id: "t3a", role: "t3" };
  const e = (type: string, actor: string, role: string, payload: Record<string, unknown>): Ev => ({ seq: ++seq, type, actor_id: actor, role, payload, occurred_at: at(seq) });
  it("lists only hosts handed to Tier-3 or added by a Tier-3, never every host in the shift", () => {
    seq = 0;
    const noT2 = [member("avi", "t1"), member("t3a", "t3")];
    const events = [
      e("escalation.requested", "avi", "t1", { event_id: "a1", hostname: "LT-ENG-4400" }),
      e("escalation.acknowledged", "t3a", "t3", { event_id: "a1" }),
      e("containment.requested", "avi", "t1", { target: "WS-OTHER" }),
      e("scope.set", "avi", "t1", { hosts: ["WS-SCOPE"] }),
      e("t3.scope.entity", "t3a", "t3", { entity: "WS-MINE", entity_kind: "host", state: "suspected" }),
      e("forensic.collected", "avi", "t1", { host: "WS-T1-COLLECT" }),
    ];
    expect(t3EvidenceHosts(events, me, noT2).sort()).toEqual(["LT-ENG-4400", "WS-MINE"]);
  });
  it("with a Tier-2 on the team, a Tier-1 escalation is not Tier-3's, a Tier-2 hand-off is", () => {
    seq = 0;
    const roster = [member("avi", "t1"), member("dana", "t2"), member("t3a", "t3")];
    const feed = [e("feed.event", "sys", "system", { id: "f1", hostname: "WS-HANDOFF" })];
    const events = [e("escalation.requested", "avi", "t1", { event_id: "a1", hostname: "WS-T1" }), e("elevation.requested", "dana", "t2", { event_id: "f1" })];
    expect(t3EvidenceHosts(events, me, roster, feed)).toEqual(["WS-HANDOFF"]);
  });
});

describe("Take the case always opens a case (Tal, 2026-12-06)", () => {
  const nameOf = (u: string | null) => String(u);
  it("a Tier-1 escalation on a log with no host opens a case on the log's account", () => {
    seq = 0;
    const roster: RosterMember[] = [{ user_id: "avi", role: "t1", status: "ready", name: "avi", handle: null }, { user_id: "t3a", role: "t3", status: "ready", name: "t3a", handle: null }];
    const esc: Ev = { seq: ++seq, type: "escalation.requested", actor_id: "avi", role: "t1", occurred_at: at(1), payload: { event_id: "a1", summary: "blob read", snapshot: { event_type: "cloud_storage_access", user_email: "dana@corp.com", src_ip: "10.10.20.143" } } };
    const w = waitingForT3([esc], { id: "t3a", role: "t3" }, roster);
    expect(w[0]).toMatchObject({ host: "", account: "dana@corp.com" });
    const writes = takeWrites(w[0], nameOf);
    expect(writes.map(x => x.type)).toEqual(["escalation.acknowledged", "t3.scope.entity"]);
    expect(writes[1].payload).toMatchObject({ entity: "dana@corp.com", entity_kind: "account", case_open: true });
    const taken = [esc, ...writes.map(x => ({ seq: ++seq, type: x.type, actor_id: "t3a", role: "t3", payload: x.payload, occurred_at: at(2) }) as Ev)];
    expect(t3CasesOf(taken)).toHaveLength(1);
  });
  it("with no host and no account it still opens a case", () => {
    const writes = takeWrites({ kind: "tier1", eventId: "a2", seq: 1, by: "avi", at: null, host: "", text: "odd", joins: null, severity: "medium" }, nameOf);
    expect(writes[1].payload).toMatchObject({ entity: "", case_open: true });
  });
});

describe("a taken case remembers where it came from and its severity (Tal, 2026-12-07)", () => {
  const nameOf = (u: string | null) => (u === "avi" ? "Avi" : "someone");
  const req: Ev = { seq: 10, type: "escalation.requested", actor_id: "avi", role: "t1", occurred_at: "2026-12-07T10:00:00Z", payload: { event_id: "a1", summary: "web shell on SRV-9", hostname: "SRV-9", severity: "high" } };
  const asEvents = (writes: { type: string; payload: Record<string, unknown> }[], from: number): Ev[] =>
    writes.map((w, i) => ({ seq: from + i, type: w.type, actor_id: "me", role: "t3", occurred_at: "2026-12-07T10:05:00Z", payload: w.payload }) as Ev);

  it("Take writes the hand-off id and severity into the case, and the case finds the request again", () => {
    const writes = takeWrites({ kind: "tier1", eventId: "a1", seq: 10, by: "avi", at: "2026-12-07T10:00:00Z", host: "SRV-9", text: "web shell on SRV-9", joins: null, severity: "high" }, nameOf);
    const events = [req, ...asEvents(writes, 11)];
    const [c] = t3CasesOf(events);
    expect(c.severity).toBe("high");
    expect(c.handoff).toEqual({ eventId: "a1", kind: "tier1" });
    expect(caseHandoffRequest(events, c)?.seq).toBe(10);
  });

  it("a case opened before this change finds its hand-off from the acknowledgement just before it", () => {
    const events: Ev[] = [req,
      { seq: 11, type: "escalation.acknowledged", actor_id: "me", role: "t3", occurred_at: "2026-12-07T10:05:00Z", payload: { event_id: "a1" } } as Ev,
      { seq: 12, type: "t3.scope.entity", actor_id: "me", role: "t3", occurred_at: "2026-12-07T10:05:00Z", payload: { entity: "SRV-9", entity_kind: "host", state: "suspected", case_open: true, case_kind: "handoff", case_source: "avi", case_from: "Tier-1 escalation from Avi" } } as Ev,
    ];
    const [c] = t3CasesOf(events);
    expect(c.handoff).toEqual({ eventId: "a1", kind: "tier1" });
    expect(caseHandoffRequest(events, c)?.seq).toBe(10);
  });
});

// Tal, 2026-12-07: a case shows the hand-off it came from, and the hand-off's account joins the case on its own.
describe("case origin and no double work", () => {
  const T = (m: number) => new Date(Date.UTC(2026, 11, 7, 10, m)).toISOString();
  const nm = (u: string | null) => (u === "avi" ? "Avi" : "someone");
  it("takeWrites adds the log's account next to the host", () => {
    const w = takeWrites({ kind: "tier1", eventId: "e1", seq: 40, by: "avi", at: T(1), host: "WS-1", account: "a.jensen@popo.com", text: "odd login", joins: null, severity: "high" }, nm);
    expect(w.map(x => x.type)).toEqual(["escalation.acknowledged", "t3.scope.entity", "t3.scope.entity"]);
    expect(w[1].payload.case_handoff).toBe("e1");
    expect([w[2].payload.entity, w[2].payload.entity_kind, w[2].payload.state]).toEqual(["a.jensen@popo.com", "account", "suspected"]);
  });
  it("a case with no host yet asks to find the host, not to take a case", () => {
    expect(nextStep([], { caseOpen: true }).text).toBe("Find the host: search an IOC from the hand-off");
  });
});
