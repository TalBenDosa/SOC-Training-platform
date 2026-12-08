// Wave 2 (g4) production tasks: the near misses and the unsafe rule must be graded wrong, and no
// server-only key may reach the client.
import { describe, it, expect } from "vitest";
import { gradeMissionStep } from "../grade";
import { sanitizeMission } from "../sanitize";
import type { MissionTask } from "../types";
import { UCD_SHIP } from "./useCaseDevelopment";
import { IRLC_CHANGE_CHECK, IRLC_COUNT } from "./irLifecycle";
import { IRDECL_CHANGE_CHECK, IRDECL_DECLARE } from "./incidentDeclaration";
import { IRDOC_ACTION_CHECK, IRDOC_REBUILD } from "./irCaseNotes";
import { IRCMD_DECISION_CHECK, IRCMD_SITREP } from "./incidentCommand";
import { IRINTAKE_TRAVEL_CHECK, IRINTAKE_NOTICE } from "./incidentIntake";
import { IRREADY_DRILL_CHECK, IRREADY_SCORECARD } from "./irReadiness";
import { IRTTX_INJECT, IRTTX_CHANGE_CHECK } from "./irTabletop";
import { IRCOL_PLAN, IRCOL_TRAVEL_CHECK } from "./irCollectionPlan";
import { IRFP_CLOSURE } from "./falsePositiveValidation";
import { IRRACI_ROW44 } from "./irPlanRaci";
import { REP_FIX_TICKET } from "./reportingDocumentation";
import { CC_P1_NOTICE } from "./customerCommunication";
import { ESC_PAGE } from "./escalationProcedures";

const ALL: MissionTask[] = [UCD_SHIP, IRLC_CHANGE_CHECK, IRLC_COUNT, IRDECL_CHANGE_CHECK, IRDECL_DECLARE,
  IRDOC_ACTION_CHECK, IRDOC_REBUILD, IRCMD_DECISION_CHECK, IRCMD_SITREP, IRINTAKE_TRAVEL_CHECK, IRINTAKE_NOTICE,
  IRREADY_DRILL_CHECK, IRREADY_SCORECARD, IRTTX_INJECT, IRTTX_CHANGE_CHECK, IRCOL_PLAN, IRCOL_TRAVEL_CHECK,
  IRFP_CLOSURE, IRRACI_ROW44, REP_FIX_TICKET, CC_P1_NOTICE, ESC_PAGE];

describe("g4 wave 2 missions", () => {
  it("sanitized payloads carry no answers, traps or checks", () => {
    for (const t of ALL) {
      const s = JSON.stringify(sanitizeMission(t));
      for (const k of ['"accept"', '"traps"', '"checks"', '"forbidden"', '"solution"']) expect(s, `${t.id} ${k}`).not.toContain(k);
    }
  });

  it("every report step shows the task's artifacts", () => {
    for (const t of ALL) for (const st of t.steps) if (st.kind === "report" && (t.artifacts ?? []).length)
      expect((st as unknown as { artifactIds?: string[] }).artifactIds?.length, t.id).toBeGreaterThan(0);
  });

  it("change-calendar near misses are graded wrong with their own feedback", () => {
    const step = IRLC_CHANGE_CHECK.steps[0] as { fields: { id: string }[] };
    const right: Record<string, string> = {};
    for (const f of step.fields as unknown as { id: string; accept: string[] }[]) right[f.id] = f.accept[0];
    expect(gradeMissionStep(IRLC_CHANGE_CHECK, 0, { values: right }, 1, 0)).toMatchObject({ ok: true, correct: true });
    for (const miss of ["CHG0031190", "CHG0031212"]) {
      const g = gradeMissionStep(IRLC_CHANGE_CHECK, 0, { values: { ...right, chg: miss } }, 1, 0);
      if (!g.ok) throw new Error(g.error);
      expect(g.correct).toBe(false);
      const per = (g.reveal.fields as { id: string; say?: string }[]).find(p => p.id === "chg")!;
      expect(per.say).toContain(miss);
    }
  });

  it("the use-case rule: the model rule passes, a user-based exclusion misses the SYSTEM attack", () => {
    const solution = (UCD_SHIP.steps[0] as unknown as { solution: { source: string } }).solution.source;
    const good = gradeMissionStep(UCD_SHIP, 0, { source: solution }, 1, 0);
    expect(good).toMatchObject({ ok: true, correct: true });
    const userFilter = solution.replace(
      /filter_nexpatch:\r?\n(.*\r?\n){2}/,
      "filter_nexpatch:\n    User: 'NT AUTHORITY\SYSTEM'\n",
    );
    expect(userFilter).not.toBe(solution);
    const bad = gradeMissionStep(UCD_SHIP, 0, { source: userFilter }, 1, 0);
    expect(bad).toMatchObject({ ok: true, correct: false });
  });
});
