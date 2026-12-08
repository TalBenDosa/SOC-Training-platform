// Detection Forge "forge-spray-morning": the budget and the hidden day do their job. The use case
// passes both steps; the every-failure draft passes the write step (one carrier address per day,
// inside the budget) and fails the tune step; the shortcuts (50126 only, zero successes, no success
// half, hard-coded addresses) fail.
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { gradeMissionStep } = await import("../grade");
const { FORGE_SPRAY_STUDY, FORGE_SPRAY_WRITE, FORGE_SPRAY_TUNE, FORGE_SPRAY_SIGNOFF, SPRAY_ANY_FAILURE } = await import("./forgeSprayMorning");
const { FORGE_SPRAY_FACTS } = await import("../datasets/forgeSprayMorning");
const { getDataset } = await import("../datasets");
const { runMissionQuery } = await import("../kqlCompare");

const pass = (t: typeof FORGE_SPRAY_WRITE, query: string) => { const g = gradeMissionStep(t, 0, { query }, 1, 0); if (!g.ok) throw new Error(g.error); return g.correct; };

const USE_CASE = (codes: string, success: string) => `SigninLogs
| summarize Targeted = dcountif(UserPrincipalName, ${codes}), GotIn = dcountif(UserPrincipalName, ResultType == "0") by IPAddress
| where Targeted >= 10 ${success}`;

describe("forge-spray-morning", () => {
  it("the use case passes the write and the tune step", () => {
    const q = USE_CASE(`ResultType in ("50126", "50053")`, "and GotIn * 5 < Targeted");
    expect(pass(FORGE_SPRAY_WRITE, q)).toBe(true);
    expect(pass(FORGE_SPRAY_TUNE, q)).toBe(true);
  });

  it("the every-failure draft is inside the write budget and over the tune budget", () => {
    expect(pass(FORGE_SPRAY_WRITE, SPRAY_ANY_FAILURE)).toBe(true);
    expect(pass(FORGE_SPRAY_TUNE, SPRAY_ANY_FAILURE)).toBe(false);
    const ds = getDataset("forge-spray-morning")!;
    for (const [d, carrier] of [[ds.visible, FORGE_SPRAY_FACTS.busyCarrier], [ds.shadow, FORGE_SPRAY_FACTS.shadowBusyCarrier]] as const) {
      const r = runMissionQuery(d, SPRAY_ANY_FAILURE);
      if (!r.ok) throw new Error(r.error.message);
      expect(r.rows.map(x => x.IPAddress)).toContain(carrier);
    }
  });

  it("counting only 50126 misses the hidden spray Microsoft answered with 50053", () => {
    expect(pass(FORGE_SPRAY_TUNE, USE_CASE(`ResultType == "50126"`, "and GotIn * 5 < Targeted"))).toBe(false);
  });

  it("demanding zero successes misses the replay", () => {
    expect(pass(FORGE_SPRAY_WRITE, USE_CASE(`ResultType in ("50126", "50053")`, "and GotIn == 0"))).toBe(false);
  });

  it("breadth alone flags the offices", () => {
    expect(pass(FORGE_SPRAY_WRITE, USE_CASE(`ResultType in ("50126", "50053")`, ""))).toBe(false);
  });

  it("a threshold fitted to the visible sprays fails the hidden day", () => {
    expect(pass(FORGE_SPRAY_WRITE, USE_CASE(`ResultType in ("50126", "50053")`, "and Targeted >= 14 and GotIn * 5 < Targeted"))).toBe(false);
  });

  it("the study and sign-off steps carry checkable answers", () => {
    for (const t of [FORGE_SPRAY_STUDY, FORGE_SPRAY_SIGNOFF]) {
      const s = t.steps[0];
      const answer = s.solution ?? (s.kind === "fields" ? { values: Object.fromEntries(s.fields.map(f => [f.id, f.accept[0]])) } : null);
      const g = gradeMissionStep(t, 0, answer, 1, 0);
      expect(g.ok && g.correct).toBe(true);
    }
  });

  it("the study answers come out of the evidence", () => {
    const ds = getDataset("forge-spray-morning")!.visible;
    const q = (k: string) => { const r = runMissionQuery(ds, k); if (!r.ok) throw new Error(r.error.message); return r.rows; };
    expect(q(`SigninLogs | where IPAddress == "${FORGE_SPRAY_FACTS.replayIp}" | summarize n = dcount(UserPrincipalName)`)[0].n).toBe(FORGE_SPRAY_FACTS.replayAccounts);
    expect(q(`SigninLogs | where IPAddress == "${FORGE_SPRAY_FACTS.replayIp}" and ResultType == "50126" | summarize n = dcount(UserPrincipalName)`)[0].n).toBe(FORGE_SPRAY_FACTS.replayWrongPassword);
    expect(FORGE_SPRAY_FACTS.replayWrongPassword).not.toBe(FORGE_SPRAY_FACTS.replayAccounts);
    expect(q(`SigninLogs | where IPAddress == "${FORGE_SPRAY_FACTS.replayIp}" and ResultType == "0" | project UserPrincipalName`).map(r => r.UserPrincipalName)).toEqual([FORGE_SPRAY_FACTS.weak]);
    expect(q(`SigninLogs | where IPAddress == "${FORGE_SPRAY_FACTS.replayIp}" | distinct ResultType`).map(r => r.ResultType).sort()).toEqual(["0", "50053", "50126"]);
    expect(q(`AuditLogs | where OperationName == "Reset user password" | count`)[0].Count).toBe(FORGE_SPRAY_FACTS.resets);
    expect(q(`AADNonInteractiveUserSignInLogs | where ResultType != "0" | distinct ResultType`).map(r => r.ResultType)).toEqual(["50173"]);
  });
});
