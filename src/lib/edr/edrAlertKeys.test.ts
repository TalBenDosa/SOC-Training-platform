/**
 * TSA-057 (story-authored alerts): an EDR alert written as Defender and shown on CrowdStrike, SentinelOne or Sophos
 * (applyStack) carries that product's alert keys, never Defender's; mde.AlertTitle stays as the title carrier; on a
 * Defender session the authored block, incident id included, is untouched; a second applyStack changes nothing.
 */
import { describe, it, expect, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { applyStack } from "@/lib/logs/native";
import { mdeAlert } from "@/lib/sim/emitters/mde";
import { MDE_ALERT_KEYS } from "./edrAlertKeys";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";

const isMdeKey = (k: string) => (MDE_ALERT_KEYS as readonly string[]).includes(k);
const alert = () => mdeAlert({
  id: "a1", ts: "2026-10-12T10:00:00.000Z", companyId: "nexacorp", host: "WS-FIN-0412", user: "a.user@nexacorp.com",
  alertTitle: "Suspicious PowerShell command line", category: "Execution", detectionSource: "EDR", evidenceRole: "Impacted",
  mdeIncidentId: "39714", severity: "high", sha256: "b".repeat(64), mitre: "T1059.001",
  extra: { "process.name": "powershell.exe", "process.hash.sha256": "a".repeat(64) },
} as never);

describe("applyStack: a Defender-authored alert on another EDR", () => {
  const own: Record<string, [string, RegExp]> = { crowdstrike: ["rocketstack", /^crowdstrike\./], sentinelone: ["medcore", /^s1\./], sophos: ["globallogis", /^sophos\./] };
  for (const [edr, [co, re]] of Object.entries(own)) {
    it(`${edr}: no Defender alert key, the product's own keys, the title carrier kept, idempotent`, () => {
      const shown = applyStack(alert(), co, { edr } as never);
      const keys = Object.keys(shown.raw ?? {});
      expect(keys.filter(isMdeKey)).toEqual([]);
      expect(keys.some(k => re.test(k))).toBe(true);
      expect(shown.raw?.["mde.AlertTitle"]).toBe("Suspicious PowerShell command line");
      // The process hash, never the authored alert's file hash.
      expect(Object.values(shown.raw ?? {})).not.toContain("b".repeat(64));
      expect(applyStack(shown, co, { edr } as never).raw).toEqual(shown.raw);
    });
  }
  it("Defender session: the authored block and its incident id are untouched", () => {
    const shown = applyStack(alert(), "nexacorp", { edr: "mde" } as never);
    expect(shown.raw).toEqual(alert().raw);
    expect(shown.raw?.["mde.IncidentId"]).toBe("39714");
  });
});

describe("team stories: no Defender alert key on a non-Defender EDR session", () => {
  it("every alert row of every team story on CrowdStrike, SentinelOne and Sophos companies", () => {
    const team = (ATTACK_STORIES as unknown as { id: string; teamOnly?: boolean; companies?: string[] }[]).filter(s => s.teamOnly);
    const bad: string[] = [];
    let alerts = 0;
    for (const co of ["rocketstack", "medcore", "globallogis"]) for (const s of team) {
      if (s.companies?.length && !s.companies.includes(co)) continue;
      const tl = buildTeamTimeline(co, "medium", "1", String(s.id), undefined, {}, null, { platforms: ["azure", "aws", "gcp", "k8s", "linux", "vmware", "github", "cyberark"] } as never);
      for (const e of tl) {
        const b = e.body as { event_type?: string; source?: string; raw?: Record<string, unknown> };
        if (b.source !== "edr" || !["edr_alert", "av_detection", "av_quarantine", "av_blocked"].includes(b.event_type ?? "")) continue;
        alerts++;
        const k = Object.keys(b.raw ?? {}).filter(isMdeKey);
        if (k.length) bad.push(`${co}/${s.id}: ${k.join(",")}`);
      }
    }
    expect(alerts).toBeGreaterThan(50);
    expect(bad.slice(0, 10)).toEqual([]);
  }, 170_000);
});
