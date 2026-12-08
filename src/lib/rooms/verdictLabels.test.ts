import { describe, it, expect, vi } from "vitest";
import { applyVerdictLabels, type VerdictKey } from "./verdictLabels";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { sanitizeRoom } = await import("./sanitize");

const BASE = [
  { key: "true_positive", label: "True Positive", desc: "Real threat" },
  { key: "escalate", label: "Escalate to T2", desc: "Needs senior analyst review" },
] as const;

describe("analyst_choice verdict labels", () => {
  it("keeps the defaults when a task sets no labels", () => {
    expect(applyVerdictLabels(BASE)).toEqual(BASE.map(v => ({ ...v })));
  });

  it("renames a label and its description per key, and keeps the key", () => {
    const out = applyVerdictLabels(BASE, { escalate: { label: "Escalate to the incident commander" }, true_positive: { desc: "Contain it yourself now" } });
    expect(out[1]).toEqual({ key: "escalate", label: "Escalate to the incident commander", desc: "Needs senior analyst review" });
    expect(out[0]).toEqual({ key: "true_positive", label: "True Positive", desc: "Contain it yourself now" });
  });

  it("ignores blank overrides", () => {
    expect(applyVerdictLabels(BASE, { escalate: { label: "  ", desc: "" } })[1].label).toBe("Escalate to T2");
  });

  it("labels reach the browser (they are wording, not answers)", () => {
    const room = { ...ROOMS[0], tasks: [{ type: "analyst_choice", id: "ac", heading: "h", scenario: "s", event: { id: "e", ts: "t", source: "edr", event_type: "process_create", raw: {} }, correct_verdict: "escalate", explanation: "x", xp: 1, labels: { escalate: { label: "Escalate to IC" }, true_positive: { label: "Contain now" } } }] } as unknown as Parameters<typeof sanitizeRoom>[0];
    const t = sanitizeRoom(room).tasks[0] as unknown as { labels?: unknown; correct_verdict?: unknown };
    expect(t.labels).toEqual({ escalate: { label: "Escalate to IC" }, true_positive: { label: "Contain now" } });
    expect(t.correct_verdict).toBeUndefined();
  });

  it("no room renames the correct verdict alone (a lone custom button points at the answer)", () => {
    const bad: string[] = [];
    for (const r of ROOMS) for (const t of r.tasks) {
      if (t.type !== "analyst_choice" || !t.labels) continue;
      const renamed = (Object.keys(t.labels) as VerdictKey[]).filter(k => t.labels![k]?.label?.trim() || t.labels![k]?.desc?.trim());
      if (renamed.length === 1 && renamed[0] === t.correct_verdict) bad.push(`${r.id}/${t.id}`);
    }
    expect(bad).toEqual([]);
  });
});
