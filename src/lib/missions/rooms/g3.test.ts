// Room review wave 2, group g3: the change-record checks (verdict fix) and the signature missions.
// Every solution passes; every near miss is graded wrong with its own message; every mission is
// placed in its room with station order intact.
import { describe, it, expect } from "vitest";
import { gradeMissionStep } from "../grade";
import { solutionFor } from "../solution";
import { sanitizeMission } from "../sanitize";
import { ROOMS } from "@/data/rooms";
import type { MissionTask } from "../types";

import { SECPROD_CC1, SECPROD_MX1 } from "./g3SecurityProducts";
import { PROTO_MX1 } from "./g3Protocols";
import { AISOC_MX1 } from "./g3AiSocDetection";
import { AISOC_MX2 } from "./g3AiSocSocial";
import { AISOC_MX3 } from "./g3AiSocLlmRisks";
import { ESXF_CC1, ESXF_MX1 } from "./g3Esxi";
import { OT_CC1, OT_MX1 } from "./g3OtIcs";
import { HJA_CC1 } from "./g3HostileJs";
import { TUNNEL_CC1, TUNNEL_MX1 } from "./g3Tunneling";
import { AWS_MX1 } from "./g3Aws";
import { MFAST_MX1 } from "./g3Mfa";
import { IRIDC_CC1, IRIDC_MX1 } from "./g3IdentityContainment";
import { IRKRB_CC1, IRKRB_MX1 } from "./g3Krbtgt";
import { IRRCA_CC1, IRRCA_MX1 } from "./g3RootCause";
import { IRCS_CC1, IRCS_MX1 } from "./g3ContainStrategy";
import { IRRPT_MX1 } from "./g3FinalReport";
import { IRECON_CC1, IRECON_MX1 } from "./g3EndpointContain";
import { IRNCON_CC1, IRNCON_MX1 } from "./g3NetworkContain";
import { IRPIR_CC1, IRPIR_MX1 } from "./g3PostIncident";
import { IRDEC_CC1, IRDEC_MX1 } from "./g3Decisions";
import { IRERAD_CC1, IRERAD_MX1 } from "./g3Eradication";
import { IRREC_CC1, IRREC_MX1 } from "./g3RecoveryPlan";
import { IRVAL_CC1, IRVAL_MX1 } from "./g3RecoveryValidation";

const CHECKS: [string, MissionTask][] = [
  ["security-products-behaviour", SECPROD_CC1], ["esxi-virtualization-security", ESXF_CC1], ["ot-ics-security", OT_CC1],
  ["hostile-javascript-analysis", HJA_CC1], ["tunneling-c2-channels", TUNNEL_CC1], ["identity-containment", IRIDC_CC1],
  ["credential-reset-krbtgt", IRKRB_CC1], ["root-cause-analysis", IRRCA_CC1], ["containment-strategy-timing", IRCS_CC1],
  ["endpoint-containment", IRECON_CC1], ["network-containment", IRNCON_CC1], ["post-incident-review-closure", IRPIR_CC1],
  ["containment-decisions-business", IRDEC_CC1], ["eradication-persistence-removal", IRERAD_CC1],
  ["recovery-planning-clean-restore", IRREC_CC1], ["recovery-validation-reinfection-watch", IRVAL_CC1],
];

const SIGNATURES: [string, MissionTask][] = [
  ["security-products-behaviour", SECPROD_MX1], ["protocols-masterclass", PROTO_MX1], ["ai-attacks-soc-detection", AISOC_MX1],
  ["ai-attacks-soc-social", AISOC_MX2], ["ai-attacks-soc-llm-risks", AISOC_MX3], ["esxi-virtualization-security", ESXF_MX1],
  ["ot-ics-security", OT_MX1], ["tunneling-c2-channels", TUNNEL_MX1], ["aws-security", AWS_MX1],
  ["mfa-session-token-attacks", MFAST_MX1], ["identity-containment", IRIDC_MX1], ["credential-reset-krbtgt", IRKRB_MX1],
  ["root-cause-analysis", IRRCA_MX1], ["containment-strategy-timing", IRCS_MX1], ["ir-final-report-and-briefing", IRRPT_MX1],
  ["endpoint-containment", IRECON_MX1], ["network-containment", IRNCON_MX1], ["post-incident-review-closure", IRPIR_MX1],
  ["containment-decisions-business", IRDEC_MX1], ["eradication-persistence-removal", IRERAD_MX1],
  ["recovery-planning-clean-restore", IRREC_MX1], ["recovery-validation-reinfection-watch", IRVAL_MX1],
];

type Field = { id: string; format: string; accept: string[]; options?: string[]; traps?: { value: string; say: string; item?: boolean }[] };
function fieldsOf(t: MissionTask, i: number): Field[] {
  return ((t.steps[i] as unknown as { fields?: Field[] }).fields) ?? [];
}

function grade(t: MissionTask, i: number, values: Record<string, unknown>) {
  const g = gradeMissionStep(t, i, { values }, 1, 0);
  if (!g.ok) throw new Error(g.error);
  return g;
}

describe("g3: every mission is in its room", () => {
  for (const [roomId, t] of [...CHECKS, ...SIGNATURES]) {
    it(`${t.id} sits in ${roomId}`, () => {
      const room = ROOMS.find(r => r.id === roomId);
      expect(room, roomId).toBeTruthy();
      expect(room!.tasks.some(x => x.id === t.id)).toBe(true);
    });
  }
});

describe("g3: every worked solution passes", () => {
  for (const [, t] of [...CHECKS, ...SIGNATURES]) {
    it(t.id, () => {
      t.steps.forEach((_, i) => {
        const sol = solutionFor(t, i);
        expect(sol, `${t.id} step ${i}`).toBeTruthy();
        const g = gradeMissionStep(t, i, sol, 1, 0);
        expect(g.ok && g.correct, `${t.id} step ${i}`).toBe(true);
      });
    });
  }
});

describe("g3 change checks: the record comes before the verdict", () => {
  for (const [roomId, t] of CHECKS) {
    it(`${t.id}: the near miss is graded wrong with its own message`, () => {
      const [record, miss] = fieldsOf(t, 0);
      const nearMiss = record.traps![0];
      const g = grade(t, 0, { record: nearMiss.value, miss: miss.accept[0] });
      expect(g.correct).toBe(false);
      const per = (g.reveal.fields as { id: string; ok: boolean; say?: string }[]).find(p => p.id === "record")!;
      expect(per.ok).toBe(false);
      expect(per.say).toBe(nearMiss.say);
    });

    it(`${t.id}: the analyst_choice verdict follows it in ${roomId}`, () => {
      const room = ROOMS.find(r => r.id === roomId)!;
      const i = room.tasks.findIndex(x => x.id === t.id);
      expect(room.tasks[i + 1]?.type).toBe("analyst_choice");
    });

    it(`${t.id}: every trap value is a wrong answer`, () => {
      for (const f of fieldsOf(t, 0)) for (const tr of f.traps ?? []) {
        expect(f.accept.map(a => a.toLowerCase())).not.toContain(tr.value.toLowerCase());
      }
    });
  }
});

describe("g3 signatures: traps fire, answers stay server-side", () => {
  for (const [, t] of SIGNATURES) {
    it(`${t.id}: no accepted answer, trap or coach reaches the client`, () => {
      const json = JSON.stringify(sanitizeMission(t));
      for (const k of ['"accept"', '"traps"', '"coach"', '"forbidden"', '"checks"']) expect(json).not.toContain(k);
    });

    it(`${t.id}: each whole-field trap is graded wrong`, () => {
      t.steps.forEach((s, i) => {
        if (s.kind !== "fields") return;
        const sol = solutionFor(t, i) as { values: Record<string, unknown> };
        for (const f of fieldsOf(t, i)) for (const tr of f.traps ?? []) {
          const values = { ...sol.values, [f.id]: tr.item ? `${String(sol.values[f.id])}, ${tr.value}` : tr.value };
          const g = grade(t, i, values);
          const per = (g.reveal.fields as { id: string; ok: boolean; say?: string }[]).find(p => p.id === f.id)!;
          expect(per.ok, `${t.id} ${f.id} ${tr.value}`).toBe(false);
          expect(per.say, `${t.id} ${f.id} ${tr.value}`).toBe(tr.say);
        }
      });
    });
  }
});
