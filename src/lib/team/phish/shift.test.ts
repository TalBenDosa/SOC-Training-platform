import { describe, it, expect } from "vitest";
import { phishDeal, phishDueMs, phishPicks, validStep } from "./shift";
import { publicReport, senderDomains } from "./library";

const START = "2026-12-08T07:00:00.000Z";

describe("reported messages in a shift", () => {
  it("deals two reports in a 30-minute shift and three in a 60-minute one, spread out", () => {
    for (const [min, n] of [[30, 2], [60, 3]] as const) {
      const d = phishDueMs(min, "sess-a");
      expect(d).toHaveLength(n);
      for (let i = 1; i < d.length; i++) expect(d[i] - d[i - 1]).toBeGreaterThan(5 * 60_000);
      expect(Math.max(...d)).toBeLessThan(min * 60_000);
    }
  });

  it("first report is always an attack, samples never repeat in a shift, sessions differ", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 40; i++) {
      const deal = phishDeal(`sess-${i}`, "nexacorp", START, 60);
      expect(deal[0].sample.verdict).toBe("malicious");
      expect(new Set(deal.map(d => d.sample.id)).size).toBe(deal.length);
      seen.add(deal.map(d => d.sample.id).join(","));
    }
    expect(seen.size).toBeGreaterThan(5);
    expect(phishPicks("x", "medcore", 3)).toEqual(phishPicks("x", "medcore", 3));
  });

  it("nothing in a report is later than the minute it reaches Tier-3", () => {
    for (const c of ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"]) for (let i = 0; i < 10; i++) {
      for (const { sample: s, dueMs } of phishDeal(`s${i}`, c, START, 60)) {
        const arrive = Date.parse(START) + dueMs;
        const times = [s.reportedAt, s.message.date, ...s.investigation.clicks.flatMap(k => [k.at, k.signIn?.at ?? k.at])].map(Date.parse);
        expect(Math.max(...times), `${c} ${s.id}`).toBeLessThanOrEqual(arrive + 1000);
        expect(Math.max(...times), `${c} ${s.id}`).toBeGreaterThan(arrive - 1000);
        expect(Date.parse(s.reportedAt)).toBeLessThanOrEqual(arrive);
      }
    }
  });

  it("only real steps are accepted", () => {
    const { sample: s } = phishDeal("v", "nexacorp", START, 30)[0];
    const doms = senderDomains(publicReport(s));
    expect(validStep(s, "headers", doms)).toBe(true);
    expect(validStep(s, "domain:evil.example", doms)).toBe(false);
    expect(validStep(s, "link:zz", doms)).toBe(false);
    for (const st of s.investigation.required) if (!st.startsWith("domain:")) expect(validStep(s, st, doms), st).toBe(true);
  });
});

import { buildDetailedReport } from "@/lib/team/report/detailedReport";
describe("reported messages in the shift report", () => {
  it("a decision shows as a graded Tier-3 action", () => {
    const at = (m: number) => new Date(Date.parse(START) + m * 60_000).toISOString();
    const events = [
      { seq: 1, type: "session.started", actor_id: "a", role: "instructor", payload: {}, occurred_at: at(0) },
      { seq: 2, type: "phish.decision", actor_id: "u3", role: "t3", occurred_at: at(12),
        payload: { report_id: "p01-it-lure", subject: "Unusual sign-in", verdict: "legitimate", expected_verdict: "malicious", verdict_right: false, score: 30, missing: ["purge"], skipped: ["trace"] } },
    ];
    const r = buildDetailedReport(events as never, [{ user_id: "u3", role: "t3", display_name: "Dana", status: "joined" }] as never);
    const p = r.players.find(x => x.userId === "u3");
    const a = p?.actions.find(x => x.what.startsWith("Reported message"));
    expect(a?.outcome).toBe("wrong");
    expect(a?.note).toContain("it was phishing");
  });
});
