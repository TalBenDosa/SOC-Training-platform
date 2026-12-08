import { describe, it, expect } from "vitest";
import { ROOMS } from "@/data/rooms";
import { CHECK_AGAINST } from "./checkAgainst";
import type { MissionTask } from "./types";

const missions = new Map<string, MissionTask>();
for (const r of ROOMS) for (const t of r.tasks) if (t.type === "mission") missions.set(t.id, t as unknown as MissionTask);

describe("check-against bar (alert facts above change-check evidence)", () => {
  for (const [key, facts] of Object.entries(CHECK_AGAINST)) {
    const [taskId, stepId] = key.split("/");
    it(`${key}: real step, facts the learner already sees, never an answer`, () => {
      const t = missions.get(taskId);
      expect(t, `mission ${taskId}`).toBeDefined();
      const step = t!.steps.find(s => s.id === stepId);
      expect(step?.kind, `${key} is a fields step`).toBe("fields");
      const visible = [t!.story, ...(t!.artifacts ?? []).map(a => `${a.title}\n${a.body}`)].join("\n");
      const answers = step!.kind === "fields"
        ? step!.fields.flatMap(f => ((f as { accept?: unknown }).accept as string[] | undefined) ?? []).map(a => String(a).toLowerCase())
        : [];
      for (const f of facts) {
        const v = f.value.replace(/ UTC$/, "");
        expect(visible.includes(v), `${key} ${f.label}=${f.value} is in the evidence`).toBe(true);
        expect(answers.includes(f.value.toLowerCase()), `${key} ${f.label} is not an answer`).toBe(false);
      }
      expect(facts.length).toBeGreaterThan(0);
      expect(facts.length).toBeLessThanOrEqual(4);
    });
  }
});
