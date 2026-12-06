import { describe, expect, it } from "vitest";
import { checkSitrep, namedHosts, pendingSitrep, sitrepQid, type SitrepFacts } from "./sitrep";
import { checkReply } from "./questions";
import type { Ev } from "@/lib/team/types";

const empty: SitrepFacts = { caseHosts: [], feedHosts: [], cases: 0, actionsOnRecord: 0, contained: false };
const ok = (r: ReturnType<typeof checkSitrep>, id: string) => r.checks.find(c => c.id === id)?.ok;

describe("SITREP checked against the shift", () => {
  it("names hosts, not ATT&CK or CVE ids", () => {
    expect(namedHosts("Malware in LAP-23 and WS-FIN-2901, see CVE-2024-3400, T1059, Sev-2")).toEqual(["LAP-23", "WS-FIN-2901"]);
  });

  it("an invented report (Tal's test: 'Malware in LAP-23', no case) scores low and the CISO pushes back", () => {
    const r = checkSitrep({ situation: "Malware in LAP-23", actions: "Isolated the host", status: "STILL INVESTIGATION", next: "keep checking" }, empty);
    expect(ok(r, "grounded")).toBe(false);
    expect(ok(r, "backed")).toBe(false);
    expect(ok(r, "actions_real")).toBe(false);
    expect(r.score).toBeLessThanOrEqual(3);
    expect(r.checks.find(c => c.id === "grounded")?.note).toMatch(/LAP-23: not in this shift/);
    expect(r.followUp.text).toMatch(/can't find LAP-23/);
  });

  it("a host that is only in the logs is not backed by a case", () => {
    const r = checkSitrep({ situation: "Suspicious PowerShell on LAP-23 reported by the EDR", actions: "Watching it", status: "Under investigation", next: "Update in 15 minutes" }, { ...empty, feedHosts: ["LAP-23"], cases: 1, caseHosts: ["WS-01"] });
    expect(r.checks.find(c => c.id === "grounded")?.note).toMatch(/nobody on the team has a case/);
    expect(r.followUp.text).toMatch(/Who on the team is working LAP-23/);
  });

  it("a SITREP the team's work backs scores high", () => {
    const r = checkSitrep({
      situation: "Tier-2 confirmed credential theft on WS-FIN-2901 from a phishing email",
      actions: "Isolation of WS-FIN-2901 approved and done; the user's sessions revoked",
      status: "Not yet contained: scope not confirmed, checking two more hosts",
      next: "Next update in 15 minutes",
    }, { caseHosts: ["WS-FIN-2901"], feedHosts: [], cases: 1, actionsOnRecord: 1, contained: false });
    expect(r.score).toBeGreaterThanOrEqual(9);
    expect(r.followUp.text).toMatch(/Do you need anything/);
  });

  it("does not let it say contained before it is", () => {
    const r = checkSitrep({ situation: "Phishing on WS-01 handled by Tier-2 today", actions: "Monitoring", status: "Fully contained", next: "in 30 minutes" }, { ...empty, cases: 1, caseHosts: ["WS-01"] });
    expect(ok(r, "no_overclaim")).toBe(false);
  });

  it("the follow-up is graded like any stakeholder question: retracting scores, repeating the claim does not", () => {
    const r = checkSitrep({ situation: "Malware in LAP-23", actions: "x", status: "x", next: "x" }, empty);
    const key = { checks: r.followUp.checks, facts: { contained: false, suspectsData: false, severity: null, target: "" } };
    const good = checkReply("That report was not confirmed. The team has no case yet; Tier-1 is still triaging the queue. Next update in 10 minutes.", key);
    const bad = checkReply("It is contained.", key);
    expect(good.score).toBeGreaterThan(bad.score);
  });

  it("the CISO answers the newest SITREP once, after she has read it", () => {
    const at = Date.parse("2026-12-06T10:00:00Z");
    const ev: Ev[] = [{ seq: 7, type: "sitrep.sent", actor_id: "m", role: "mgr", payload: { situation: "s", actions: "a", status: "t", next: "n" }, occurred_at: new Date(at).toISOString() }];
    expect(pendingSitrep(ev, { questions: [], nowMs: at + 10_000 })).toBeNull();
    expect(pendingSitrep(ev, { questions: [], nowMs: at + 60_000 })?.seq).toBe(7);
    expect(pendingSitrep(ev, { questions: [{ qid: sitrepQid(7), injectId: "i", seq: 8, atMs: at, deadlineS: 240, replied: null, expired: false }], nowMs: at + 60_000 })).toBeNull();
  });
});
