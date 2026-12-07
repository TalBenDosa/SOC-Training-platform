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

  it("measures MTTD and MTTR per attack against the admin's SLA, pauses cut out", () => {
    seq = 1000;
    const t = (s: number) => new Date(Date.UTC(2026, 0, 1, 10, 0, 0) + s * 1000).toISOString();
    const A = "u-a", B = "u-b";
    const roster = [{ user_id: A, name: "Avi", role: "t1" }, { user_id: B, name: "Bea", role: "t2" }] as RosterMember[];
    const evs = [
      ev("session.started", null, {}, t(0)),
      // Attack 1 on WS-1: first log at 1:00, detected at 3:00, host isolated at 4:00 → met / met.
      ev("feed.event", null, { id: "a1", hostname: "WS-1", expected_verdict: "tp", incident_id: "i1", attack_name: "Loader" }, t(60)),
      ev("escalation.requested", A, { event_id: "a1" }, t(180)),
      ev("edr.host_isolated", B, { host: "WS-1" }, t(240)),
      // Attack 2: first log at 2:00, detected at 14:00 (12 min, over 10), resolved at 30:00 (28 min, over 20).
      ev("feed.event", null, { id: "b1", hostname: "SRV-2", expected_verdict: "tp", incident_id: "i2", attack_name: "Exfil" }, t(120)),
      ev("session.paused", null, {}, t(300)),
      ev("session.resumed", null, {}, t(900)),          // a 10-minute pause never counts
      ev("disposition.set", A, { event_id: "b1", verdict: "suspicious" }, t(1440)),
      ev("escalation.resolved", B, { event_id: "b1" }, t(2400)),
      // Attack 3: never touched.
      ev("feed.event", null, { id: "c1", hostname: "WS-9", expected_verdict: "tp", incident_id: "i3", attack_name: "Spray" }, t(200)),
      ev("session.ended", null, {}, t(2500)),
    ];
    const r = buildDetailedReport(evs, roster, { sla: { detectMin: 10, respondMin: 20 } });
    const by = (n: string) => r.attacks.find(x => x.name === n)!;
    expect(by("Loader")).toMatchObject({ detectS: 120, respondS: 180, detectSla: "met", respondSla: "met" });
    expect(by("Exfil")).toMatchObject({ detectS: 720, respondS: 1680, detectSla: "breached", respondSla: "breached" });
    expect(by("Spray")).toMatchObject({ detectS: null, respondS: null, detectSla: "breached", respondSla: "breached" });
    expect(r.sla).toEqual({ targets: { detectMin: 10, respondMin: 20 }, mttdS: 420, mttrS: 930, detectMet: 1, respondMet: 1, total: 3 });
    expect(r.conclusions.improve.some(x => x.startsWith("Exfil was detected 12:00 after its first log, over the 10-minute detection SLA"))).toBe(true);
    expect(r.conclusions.improve.some(x => x.startsWith("Exfil got its first response 28:00"))).toBe(true);
    // A looser SLA turns the same shift green.
    const loose = buildDetailedReport(evs, roster, { sla: { detectMin: 15, respondMin: 30 } });
    expect(loose.sla.detectMet).toBe(2);
    expect(loose.sla.respondMet).toBe(2);
    // No SLA set: the default (10 / 20).
    expect(buildDetailedReport(evs, roster).sla.targets).toEqual({ detectMin: 10, respondMin: 20 });
  });

  it("formats running time as m:ss", () => {
    expect(fmtClock(null)).toBe("-");
    expect(fmtClock(65)).toBe("1:05");
  });
});

describe("bonus attack in the report", () => {
  const events = endedSession.events as unknown as Ev[];
  const roster = endedSession.roster as unknown as RosterMember[];
  it("knows when a bonus attack never reached the feed", () => {
    expect(buildDetailedReport(events, roster).bonusReleased).toBe(false);
  });
  it("knows when a released bonus row is in the feed", () => {
    const f = events.find(e => e.type === "feed.event")!;
    const bonusRow = { ...f, seq: 999999, payload: { ...(f.payload as object), id: "bonus-row-1", bonus: true } } as Ev;
    expect(buildDetailedReport([...events, bonusRow], roster).bonusReleased).toBe(true);
  });
});

describe("the attack, step by step", () => {
  const events = endedSession.events as unknown as Ev[];
  const roster = endedSession.roster as unknown as RosterMember[];
  it("every attack log is covered by a step, runs of identical logs are one step, found matches what the team acted on", () => {
    for (const a of buildDetailedReport(events, roster).attacks) {
      expect(a.findings.length).toBeGreaterThan(0);
      expect(a.findings.length).toBeLessThanOrEqual(a.logs);
      for (let i = 1; i < a.findings.length; i++) expect(a.findings[i].label).not.toBe(a.findings[i - 1].label);
      for (const f of a.findings) if (f.found) expect(f.foundS).not.toBeNull(); else expect(f.foundS).toBeNull();
      expect(a.findings.filter(f => f.found).length).toBeLessThanOrEqual(a.logsActedOn);
      // A step is missed unless one of its logs was acted on: a team that acted on nothing found nothing.
      if (a.logsActedOn === 0) expect(a.findings.every(f => !f.found)).toBe(true);
    }
  });
});

describe("a brute force reads as one step", () => {
  it("a run of the same kind of log is one step with its count; different steps stay apart", () => {
    seq = 5000;
    const t = (s: number) => new Date(Date.UTC(2026, 0, 1, 10, 0, s)).toISOString();
    const spray = Array.from({ length: 12 }, (_, i) => ev("feed.event", null, { id: `bf${i}`, description: `Failed sign-in for user${i}@corp.com from 185.220.101.${i}`, event_type: "auth_failure", hostname: "DC-01", mitre_technique: "T1110.003", expected_verdict: "tp", incident_id: "incBF", attack_name: "Password spray" }, t(10 + i)));
    const r = buildDetailedReport([
      ev("session.started", null, {}, t(0)),
      ...spray,
      ev("feed.event", null, { id: "ok1", description: "Successful sign-in for user7@corp.com from 185.220.101.7", event_type: "auth_success", hostname: "DC-01", mitre_technique: "T1078", expected_verdict: "tp", incident_id: "incBF" }, t(40)),
      ev("feed.event", null, { id: "p1", description: "cmd.exe started on WS-2", event_type: "process_create", hostname: "WS-2", expected_verdict: "tp", incident_id: "incBF" }, t(50)),
      ev("feed.event", null, { id: "p2", description: "powershell.exe started on WS-2", event_type: "process_create", hostname: "WS-2", expected_verdict: "tp", incident_id: "incBF" }, t(51)),
      ev("disposition.set", "u-a", { event_id: "bf4", verdict: "true_positive" }, t(60)),
      ev("session.ended", null, {}, t(120)),
    ], [{ user_id: "u-a", role: "t1", name: "A" } as unknown as RosterMember]);
    const a = r.attacks[0];
    expect(a.findings.map(f => f.n)).toEqual([12, 1, 1, 1]);
    expect(a.findings[0]).toMatchObject({ found: true, actedN: 1 });
    expect(a.findings.slice(1).every(f => !f.found)).toBe(true);
  });
});
