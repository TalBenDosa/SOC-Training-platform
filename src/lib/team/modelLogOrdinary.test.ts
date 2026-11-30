/**
 * An Azure OpenAI account's request log is ordinary traffic only of a shift in which a model account is in play
 * (buildTimeline: isModelRequestLog). Cognitive Services accounts write to AzureDiagnostics alone, in columns no
 * other resource type fills (learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-logs),
 * and the workspace gives a deployment it sees a week of history: drawn into a shift whose incident is on a vault,
 * those rows outnumbered the vault's and left the table's attack rows the ones without the columns.
 */
import { describe, expect, it } from "vitest";
import type { TelemetryEvent } from "@/lib/sim/types";
import { buildTeamTimeline } from "./buildTimeline";
import { teamLoad } from "./load";

const ROSTER = [{ role: "t1" }, { role: "t1" }, { role: "t2" }, { role: "t3" }, { role: "mgr" }];
const modelLog = (e: TelemetryEvent) => (e.raw as Record<string, unknown> | undefined)?.["azure.open_ai.category"] !== undefined;
const vaultLog = (e: TelemetryEvent) => /key vault/i.test(e.vendor ?? "") && (e.raw as Record<string, unknown> | undefined)?.category === "AuditEvent";

function feed(company: string, seed: string, pin: (string | null)[] | null = null) {
  const rows = buildTeamTimeline(company, "medium", seed, pin, teamLoad("medium", ROSTER)).filter(t => t.channel === "feed")
    .map(t => ({ ev: t.body as unknown as TelemetryEvent, origin: String((t.answer as Record<string, unknown> | null)?.origin ?? (t.answer as Record<string, unknown> | null)?.feed_origin ?? "") }));
  return { story: rows.filter(r => r.origin === "story").map(r => r.ev), ordinary: rows.filter(r => r.origin !== "story" && r.origin !== "pool_attack").map(r => r.ev) };
}

describe("ordinary model request logs follow the stories", () => {
  for (const company of ["nexacorp", "medcore"]) {
    it(`${company}: no ordinary Azure OpenAI row in a shift with no model account in play`, () => {
      let without = 0;
      for (let i = 0; i < 12; i++) {
        const f = feed(company, `model-log-${i}`);
        if (f.story.some(modelLog)) continue;
        without++;
        expect(f.ordinary.filter(modelLog).map(e => e.id), `seed model-log-${i}`).toEqual([]);
      }
      expect(without).toBeGreaterThan(0);
    }, 240_000);

    it(`${company}: a shift on a model account keeps ordinary Azure OpenAI rows, a shift on a vault keeps ordinary vault rows`, () => {
      const ai = feed(company, "model-log-pin", ["ai-aoai-pilot-key-night-use", null]);
      expect(ai.story.some(modelLog)).toBe(true);
      expect(ai.ordinary.filter(modelLog).length).toBeGreaterThanOrEqual(2);
      const kv = feed(company, "model-log-pin", ["cloud-az-keyvault-policy-sweep", null]);
      expect(kv.story.some(vaultLog)).toBe(true);
      expect(kv.ordinary.filter(vaultLog).length).toBeGreaterThanOrEqual(2);
    }, 240_000);
  }
});
