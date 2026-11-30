// The directory's ordinary week holds a company laptop joining Microsoft Entra ID: Register device, then
// Add registered owner to device. Without them the only device registration in AuditLogs is an attack's.
import { describe, expect, it } from "vitest";
import { withoutDetectionFeed, type Stack } from "@/lib/logs/native";
import { egressIp } from "@/lib/logs/native/sources/firewall-shared";
import { makeCtx } from "@/lib/logs/native/ctx";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { stackForConsole } from "@/lib/team/investigationConsole";
import { teamLoad } from "@/lib/team/load";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KqlRow } from "@/lib/kql/types";
import { buildWorkspace } from "./workspace";

const COMPANIES = ["nexacorp", "medcore", "rocketstack", "globallogis", "quantumbank"];
const roster = [{ role: "t1" }, { role: "t1" }, { role: "t2" }, { role: "t3" }, { role: "mgr" }];
const SESSION_STACK: Stack = stackForConsole({}, "sentinel");
const STACK: Stack = withoutDetectionFeed(SESSION_STACK);

function joins(company: string, seed: string, upTo?: number): KqlRow[] {
  const all = buildTeamTimeline(company, "medium", `join-${seed}-${company}`, null, teamLoad("medium", roster), SESSION_STACK).filter(t => t.channel === "feed").map(t => t.body as unknown as TelemetryEvent);
  const events = upTo ? all.slice(0, upTo) : all;
  const ws = buildWorkspace(events, { companyId: company, stack: STACK });
  const feed = new Set(Object.values(ws.eventRows).flat().map(m => m.row));
  return ws.tables.AuditLogs.rows.filter(r => !feed.has(r) && r.Category === "Device");
}

describe("background device registrations", () => {
  for (const company of COMPANIES) {
    it(`${company}: a laptop of the inventory joined the directory during the week, as the directory audits it`, () => {
      const rows = joins(company, "a");
      expect(rows.length).toBeGreaterThanOrEqual(2);
      expect(rows.length % 2).toBe(0);
      const assets = COMPANY_ASSETS[company];
      const egress = egressIp(makeCtx(company));
      const byCorrelation = new Map<string, KqlRow[]>();
      for (const r of rows) byCorrelation.set(String(r.CorrelationId), [...(byCorrelation.get(String(r.CorrelationId)) ?? []), r]);
      for (const pair of byCorrelation.values()) {
        expect(pair.map(r => r.OperationName).sort()).toEqual(["Add registered owner to device", "Register device"]);
        const reg = pair.find(r => r.OperationName === "Register device")!, own = pair.find(r => r.OperationName === "Add registered owner to device")!;
        expect(reg.LoggedByService).toBe("Device Registration Service");
        expect(own.LoggedByService).toBe("Core Directory");
        expect(Date.parse(String(own.TimeGenerated)) - Date.parse(String(reg.TimeGenerated))).toBe(2_000);
        expect(reg.Id).not.toBe(own.Id);
        for (const r of pair) {
          expect(r.Result).toBe("success");
          const target = (r.TargetResources as { type: string; displayName: string }[])[0];
          expect(target.type).toBe("Device");
          expect(assets.hosts.map(h => h.split(".")[0].toLowerCase()), `${target.displayName} is a host of the inventory`).toContain(target.displayName.toLowerCase());
          const by = (r.InitiatedBy as { user: { userPrincipalName: string; ipAddress: string } }).user;
          expect(by.userPrincipalName.endsWith(`@${assets.domain}`)).toBe(true);
          expect(assets.roster.map(p => `${p.name}@${assets.domain}`.toLowerCase())).toContain(by.userPrincipalName);
          expect(by.ipAddress, "made from the office").toBe(egress);
        }
        const details = Object.fromEntries((reg.AdditionalDetails as { key: string; value: string }[]).map(d => [d.key, d.value]));
        expect(Object.keys(details).sort()).toEqual(["Device Id", "Device OS", "Device Trust Type", "User-Agent"]);
        expect(details["Device Trust Type"]).toBe("Azure AD join");
        expect(details["User-Agent"]).toMatch(/^Dsreg\/10\.0 \(Windows 10\.0\.\d+\.\d+\)$/);
        // Before the shift, inside the week of history.
        const first = Date.parse(String(reg.TimeGenerated));
        expect(first).toBeLessThan(Date.parse("2026-01-01T08:00:00.000Z"));
        expect(first).toBeGreaterThan(Date.parse("2026-01-01T08:00:00.000Z") - 7 * 86_400_000);
      }
    }, 120_000);
  }

  it("does not depend on what the feed has shown: the same rows early in the shift and at its end, and on another draw", () => {
    const key = (rows: KqlRow[]) => rows.map(r => [r.TimeGenerated, r.OperationName, r.Identity, r.CorrelationId, JSON.stringify(r.TargetResources)].join("|")).sort();
    const whole = key(joins("medcore", "a"));
    expect(key(joins("medcore", "a", 30))).toEqual(whole);
    expect(key(joins("medcore", "b")).map(k => k.split("|").slice(1).join("|"))).toEqual(whole.map(k => k.split("|").slice(1).join("|")));
  }, 120_000);
});
