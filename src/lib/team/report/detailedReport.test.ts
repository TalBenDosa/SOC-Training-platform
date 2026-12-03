import { describe, it, expect } from "vitest";
import type { Ev, RosterMember } from "@/lib/team/types";
import { buildDetailedReport, fmtClock, scenarioOverview } from "./detailedReport";
import endedSession from "./__fixtures__/ended-session.json";

const { events, roster } = endedSession as unknown as { events: Ev[]; roster: RosterMember[] };

let seq = 1000;
const ev = (type: string, actor: string | null, payload: Record<string, unknown>, at: string): Ev =>
  ({ seq: seq++, type, actor_id: actor, role: null, payload, occurred_at: at } as unknown as Ev);

describe("buildDetailedReport", () => {
  it("builds attacks, players and conclusions from a real ended session", () => {
    const r = buildDetailedReport(events, roster);
    expect(r.ranS).toBeGreaterThan(0);
    expect(r.attacks.length).toBeGreaterThan(0);
    for (const a of r.attacks) {
      expect(a.logs).toBeGreaterThan(0);
      expect(a.logsActedOn).toBeLessThanOrEqual(a.logs);
      expect(a.steps).toHaveLength(a.logs);
    }
    expect(r.players.map(p => p.userId).sort()).toEqual(roster.filter(m => m.role !== "instructor" && m.role !== "observer").map(m => m.user_id).sort());
    for (const p of r.players) {
      expect(p.counts.right + p.counts.wrong).toBe(p.counts.decisions);
      const ts = p.actions.map(a => a.tS ?? Infinity);
      expect([...ts].sort((x, y) => x - y)).toEqual(ts);
    }
    expect(r.conclusions.good.length + r.conclusions.improve.length).toBeGreaterThan(0);
  });

  it("judges verdicts, folds repeated takes into one row, and names attack context", () => {
    seq = 1000;
    const t = (s: number) => new Date(Date.UTC(2026, 0, 1, 10, 0, s)).toISOString();
    const A = "u-a", B = "u-b";
    const r = buildDetailedReport([
      ev("session.started", null, {}, t(0)),
      ev("feed.event", null, { id: "f1", description: "Encoded PowerShell on WS-1", hostname: "WS-1", expected_verdict: "tp", incident_id: "inc1", attack_name: "Loader on WS-1", mitre_technique: "T1059.001", mitre_tactic: "TA0002" }, t(10)),
      ev("feed.event", null, { id: "f2", description: "Backup job finished", hostname: "SRV-9", expected_verdict: "benign" }, t(12)),
      ev("feed.event", null, { id: "f3", description: "Beacon from WS-1", hostname: "WS-1", expected_verdict: "tp", incident_id: "inc1", mitre_technique: "T1071", mitre_tactic: "TA0011" }, t(20)),
      ev("alert.claimed", A, { event_id: "f3" }, t(25)),
      ev("alert.released", A, { event_id: "f3" }, t(26)),
      ev("alert.claimed", A, { event_id: "f3" }, t(27)),
      ev("disposition.set", A, { event_id: "f1", verdict: "true_positive" }, t(30)),
      ev("disposition.set", A, { event_id: "f2", verdict: "true_positive" }, t(31)),
      ev("escalation.requested", A, { event_id: "f1" }, t(40)),
      ev("isolation.requested", B, { host: "WS-1", reason: "beacon" }, t(60)),
      ev("isolation.approved", B, { host: "WS-1" }, t(70)),
      ev("edr.host_isolated", B, { host: "WS-1" }, t(80)),
      ev("session.ended", null, {}, t(300)),
    ], [{ user_id: A, name: "Avi", role: "t1" }, { user_id: B, name: "Bea", role: "mgr" }] as RosterMember[]);

    expect(r.attacks).toHaveLength(1);
    const a = r.attacks[0];
    expect(a.name).toBe("Loader on WS-1");
    expect(a.outcome).toBe("contained");
    expect(a.firstCatchS).toBe(30);
    expect(a.caughtBy).toBe("Avi");
    expect(a.techniques.map(x => x.id)).toEqual(["T1059.001", "T1071"]);
    expect(a.stages.length).toBe(2);
    expect(a.steps.map(s => s.acted)).toEqual([true, false]);

    const avi = r.players.find(p => p.name === "Avi")!;
    expect(avi.counts).toMatchObject({ decisions: 2, right: 1, wrong: 1, undecided: 1, cases: 1 });
    const take = avi.actions.filter(x => x.what.startsWith("Took a log"));
    expect(take).toHaveLength(1);
    expect(take[0].what).toBe("Took a log 2 times");
    expect(take[0].outcome).toBe("wrong");
    expect(r.players[0].name).toBe("Bea");   // manager first
    expect(r.conclusions.good.some(g => g.includes("WS-1 was isolated"))).toBe(true);
    expect(r.conclusions.improve.some(g => g.includes("SRV-9") || g.includes("judged"))).toBe(false);
  });

  it("a player's copy shows only their own actions and never names a teammate", () => {
    const fullRoster = roster;
    const players = fullRoster.filter(m => m.role !== "instructor" && m.role !== "observer");
    for (const me of players) {
      const others = players.filter(m => m.user_id !== me.user_id);
      // The player also flags a teammate as overloaded: the target must not be named either.
      const last = events[events.length - 1];
      const nudge = ev("coordination.nudge", me.user_id, { target: others[0].user_id }, String(last.occurred_at));
      const r = buildDetailedReport([...events.slice(0, -1), nudge, last], fullRoster, { viewer: me.user_id });
      expect(r.players.map(p => p.userId)).toEqual([me.user_id]);
      expect(r.players[0].actions.some(x => x.what === "Flagged a teammate as overloaded" && x.target === "a teammate")).toBe(true);
      // Whole copy, own action list included.
      const teamParts = JSON.stringify(r);
      for (const o of others) {
        expect(teamParts).not.toContain(o.name);
        expect(teamParts).not.toContain(o.user_id);
      }
    }
    // The admin copy still names people and lists everyone.
    const full = buildDetailedReport(events, fullRoster);
    expect(full.players).toHaveLength(players.length);
  });

  it("gives a short scenario overview that names no player", () => {
    const r = buildDetailedReport(events, roster, { viewer: roster[0].user_id });
    const o = scenarioOverview(r, { org: "Contoso", industry: "Healthcare", difficulty: "hard", console: "sentinel" }, 4);
    expect(o.lead).toContain("4 players ran a hard shift as the SOC of Contoso (Healthcare), investigating in the Sentinel console.");
    expect(o.lead).toContain(`${r.logsInFeed} logs in all`);
    expect(o.attacks).toHaveLength(r.attacks.length);
    for (const m of roster) expect(JSON.stringify(o)).not.toContain(m.name);
    // An older session with no setup still reads.
    expect(scenarioOverview(r, {}, 1).lead.startsWith("1 player ran a shift.")).toBe(true);
  });

  it("formats running time as m:ss", () => {
    expect(fmtClock(null)).toBe("-");
    expect(fmtClock(65)).toBe("1:05");
  });
});
