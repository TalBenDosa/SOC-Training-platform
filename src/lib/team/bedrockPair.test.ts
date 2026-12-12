// Browser check and integrity review 2026-12-12: the records one request leaves at several hops (a CloudTrail
// InvokeModel event and its Bedrock invocation log; Front Door, API Management or App Service, then Azure OpenAI)
// were shown 20 to 115 seconds apart, and the hop logs read "System made a cloud API call" or "browsed to a website".
import { describe, expect, it } from "vitest";
import { buildTeamTimeline, type TimelineEntry } from "./buildTimeline";
import { teamLoad } from "./load";
import { AI_WAVE4_B_STORIES } from "@/app/(app)/dashboard/ai-stories/wave4-b";
import { AI_R5_PEOPLE_STORIES } from "@/app/(app)/dashboard/ai-stories/round5-people";
import { AI_WAVE2_STORIES } from "@/app/(app)/dashboard/ai-stories/wave2";
import { describeEvent } from "@/lib/sim/describeEvent";

const ROSTER = [{ role: "t1" }, { role: "t1" }, { role: "t2" }, { role: "mgr" }];
type Raw = Record<string, unknown>;
const raw = (e: TimelineEntry) => (e.body.raw ?? {}) as Raw;
const orig = (e: TimelineEntry) => String((e.answer as { original_id?: string } | undefined)?.original_id ?? "").replace(/__\d+$/, "");
const tlFor = (co: string, d: "medium" | "hard", seed: string, story: string) => buildTeamTimeline(co, d, seed, story, teamLoad(d, ROSTER), {}, null, null);
/** Shown distance between two authored rows (by id). */
function shownGap(tl: TimelineEntry[], a: string, b: string): number {
  const x = tl.find(e => orig(e) === a), y = tl.find(e => orig(e) === b);
  expect(x && y, `${a} and ${b} rendered`).toBeTruthy();
  return y!.due_offset_ms - x!.due_offset_ms;
}

describe("Bedrock call and its invocation log", () => {
  for (const co of ["rocketstack", "globallogis", "quantumbank"]) for (const seed of ["bp-1", "bp-2", "bp-3"]) {
    it(`${co} ${seed}: one call, one moment, an invocation-log line`, () => {
      const tl = tlFor(co, "medium", seed, "ai-model-extraction-aws");
      const logs = tl.filter(e => raw(e).schemaType === "ModelInvocationLog");
      expect(logs.length).toBe(3);
      for (const log of logs) expect(String(log.body.description)).toMatch(/^Bedrock invocation log: InvokeModel by svc-partner-meridian, [\d,]+ input tokens, [\d,]+ output tokens$/);
      for (const [a, b, max] of [["ai4my01b", "ai4my01c", 1_000], ["ai4my07", "ai4my07b", 1_000], ["ai4my07b", "ai4my07c", 5_000]] as const) {
        const g = shownGap(tl, a, b);
        expect(g, `${a} -> ${b}`).toBeGreaterThan(0);
        expect(g, `${a} -> ${b}`).toBeLessThanOrEqual(max);
      }
      const call = tl.find(e => orig(e) === "ai4my07")!, log = tl.find(e => orig(e) === "ai4my07b")!;
      expect(raw(call)["aws.cloudtrail.requestID"]).toBe(raw(log).requestId);
    });
  }
});

describe("one Azure request seen at several hops keeps its seconds", () => {
  const CHAINS: [string, string[], [string, string][]][] = [
    ["ai-portal-assistant-injection-azure", ["nexacorp", "medcore"], [["ai4pa08", "ai4pa08b"], ["ai4pa08b", "ai4pa09"]]],
    ["ai-model-extraction-azure", ["nexacorp", "medcore"], [["ai4mx04", "ai4mx04b"], ["ai4mx05", "ai4mx06"]]],
  ];
  for (const [story, cos, pairs] of CHAINS) for (const co of cos) for (const seed of ["hop-1", "hop-2"]) {
    it(`${story} ${co} ${seed}`, () => {
      const tl = tlFor(co, "medium", seed, story);
      for (const [a, b] of pairs) {
        const g = shownGap(tl, a, b);
        expect(g, `${a} -> ${b}`).toBeGreaterThan(0);
        expect(g, `${a} -> ${b}`).toBeLessThanOrEqual(6_000);
      }
    });
  }
});

describe("edge and site access logs read as the request they served", () => {
  const events = [...AI_WAVE4_B_STORIES, ...AI_R5_PEOPLE_STORIES, ...AI_WAVE2_STORIES].flatMap(s => s.events);
  const line = (e: (typeof events)[number]) => describeEvent(e, { preferFields: true, fieldsOnly: true });
  it("Front Door", () => {
    const fd = events.filter(e => (e.raw as Raw | undefined)?.category === "FrontDoorAccessLog");
    expect(fd.length).toBeGreaterThan(5);
    for (const e of fd) expect(line(e), e.id).toMatch(/^Front Door: (GET|POST) \/\S* on \S+ from [\d.]+ answered \d{3}, [\d,]+ bytes out$/);
  });
  it("App Service", () => {
    const as = events.filter(e => (e.raw as Raw | undefined)?.Type === "AppServiceHTTPLogs");
    expect(as.length).toBeGreaterThan(1);
    for (const e of as) expect(line(e), e.id).toMatch(/^(GET|POST) \/\S* on \S+\.azurewebsites\.net from [\d.]+ answered \d{3}, [\d,]+ bytes out$/);
  });
});
