/**
 * Room review wave 2, group g5: the near misses and traps the new exercises teach with
 * actually fire, and the shortcuts they are built to reject are rejected.
 */
import { describe, it, expect } from "vitest";
import { gradeMissionStep } from "./grade";
import type { MissionField, MissionTask } from "./types";
import {
  WEB_CHANGE_CHECK, CRED_CHANGE_CHECK, LAT_CHANGE_CHECK, WLS_CHANGE_CHECK, ADW_CHANGE_CHECK, AZURE_CHANGE_CHECK, UC_CHANGE_CHECK,
} from "./rooms/changeCalendarChecks";
import { DET_RULES_TUNE } from "./rooms/detectionRulesTune";
import { DNS_RESOLVER_HUNT } from "./rooms/dnsResolverHunt";
import { AZURE_ROLE_SCOPE } from "./rooms/azureRoleScope";
import { UC_SHARE_SWEEP } from "./rooms/ucShareSweep";
import { PS_LIVE_RESPONSE } from "./rooms/psLiveResponse";
import { WEBAPP_IDOR_HUNT } from "./rooms/webappIdorHunt";
import { LOUD_NEIGHBOUR_M4 } from "./rooms/loudNeighbour";
import { MITRE_COVERAGE_GAP } from "./rooms/mitreCoverageGap";

type Reveal = { fields?: { id: string; ok: boolean; say?: string }[] };

function fieldsOf(task: MissionTask, step: number): MissionField[] {
  return (task.steps[step] as unknown as { fields: MissionField[] }).fields;
}

/** The solution values of a fields step, with one field swapped for `value`. */
function withValue(task: MissionTask, step: number, id: string, value: string) {
  const values = Object.fromEntries(fieldsOf(task, step).map(f => [f.id, f.format === "set" ? f.accept.join(", ") : f.accept[0]]));
  const sol = (task.steps[step] as { solution?: { values?: Record<string, string> } }).solution?.values;
  return { values: { ...values, ...(sol ?? {}), [id]: value } };
}

function sayFor(task: MissionTask, step: number, id: string, value: string): string | undefined {
  const g = gradeMissionStep(task, step, withValue(task, step, id, value), 1, 0);
  expect(g.ok).toBe(true);
  if (!g.ok) return undefined;
  expect(g.correct).toBe(false);
  return ((g.reveal as Reveal).fields ?? []).find(f => f.id === id)?.say;
}

describe("g5: change-calendar near misses", () => {
  const checks = [WEB_CHANGE_CHECK, CRED_CHANGE_CHECK, LAT_CHANGE_CHECK, WLS_CHANGE_CHECK, ADW_CHANGE_CHECK, AZURE_CHANGE_CHECK, UC_CHANGE_CHECK];
  it.each(checks.map(c => [c.id, c] as const))("%s: the near-miss record is rejected with its own coaching", (_id, task) => {
    const record = fieldsOf(task, 0).find(f => f.id !== "why")!;
    expect(record.traps?.length).toBeGreaterThan(0);
    for (const t of record.traps ?? []) expect(sayFor(task, 0, record.id, t.value)).toBe(t.say);
  });
});

describe("g5: traps fire", () => {
  it("dns-hunt: the CDN host and the antivirus vendor are not the DGA or the tunnel", () => {
    expect(sayFor(DNS_RESOLVER_HUNT, 0, "dgaHost", "10.30.2.20")).toMatch(/CDN/);
    expect(sayFor(DNS_RESOLVER_HUNT, 0, "tunnelHost", "10.30.1.5")).toMatch(/antivirus/);
  });
  it("azure-scope: the vault role and the change-covered assignment are not the answer", () => {
    expect(sayFor(AZURE_ROLE_SCOPE, 0, "role", "Key Vault Secrets User")).toMatch(/data-plane/);
    expect(sayFor(AZURE_ROLE_SCOPE, 0, "caller", "priya.raman@nexacorp.example")).toMatch(/CHG0041802/);
    expect(sayFor(AZURE_ROLE_SCOPE, 1, "writer", "svc-deploy-sp")).toMatch(/Automation/);
  });
  it("azure-scope: removing the app's own vault role is flagged", () => {
    const g = gradeMissionStep(AZURE_ROLE_SCOPE, 2, { slots: { remove: "Remove Key Vault Secrets User from the web app.", persistence: "", identity: "", rotate: "" } }, 1, 0);
    expect(g.ok && !g.correct).toBe(true);
    expect(JSON.stringify(g.ok ? g.reveal : {})).toMatch(/production site down/);
  });
  it("uc-sweep: a rotated or placeholder account in the list gets item coaching", () => {
    const base = fieldsOf(UC_SHARE_SWEEP, 0)[0].accept.join(", ");
    expect(sayFor(UC_SHARE_SWEEP, 0, "accounts", `${base}, rpt_reader`)).toMatch(/rotated on 10 July/);
    expect(sayFor(UC_SHARE_SWEEP, 0, "accounts", `${base}, your_db_user`)).toMatch(/template/);
  });
  it("ps-soc-live: the approved exception and the parent PID are not the answer", () => {
    expect(sayFor(PS_LIVE_RESPONSE, 0, "admin", "d.marsh")).toMatch(/RITM-20931/);
    expect(sayFor(PS_LIVE_RESPONSE, 0, "pid", "1188")).toMatch(/parent/);
  });
  it("webapp-idor: the support desk and the load balancer are not the answer; 404s are not exposure", () => {
    expect(sayFor(WEBAPP_IDOR_HUNT, 0, "account", "support.l.cho")).toMatch(/support desk/);
    expect(sayFor(WEBAPP_IDOR_HUNT, 0, "client", "10.0.2.15")).toMatch(/load balancer/);
    expect(sayFor(WEBAPP_IDOR_HUNT, 0, "count", "14")).toMatch(/404/);
  });
  it("loud-neighbour M4: signing 'if client agrees' does not stop a relay", () => {
    expect(sayFor(LOUD_NEIGHBOUR_M4, 0, "signing", "Microsoft network server: Digitally sign communications (if client agrees): Enabled")).toMatch(/not agree/);
  });
  it("mitre-coverage: an enabled rule with collected data is not a gap", () => {
    const base = fieldsOf(MITRE_COVERAGE_GAP, 0)[0].accept.join(", ");
    expect(sayFor(MITRE_COVERAGE_GAP, 0, "gaps", `${base}, T1021.001`)).toMatch(/RDP/);
  });
});

describe("g5: det-rules-tune rejects an exception that is too wide", () => {
  const solution = (DET_RULES_TUNE.steps[0] as unknown as { solution: { source: string } }).solution.source;
  it("the model rule passes", () => {
    const g = gradeMissionStep(DET_RULES_TUNE, 0, { source: solution }, 1, 0);
    expect(g.ok && g.correct).toBe(true);
  });
  it("filtering the account alone lets the held-back attacks through", () => {
    const accountOnly = solution
      .replace(/\n\s+Computer: .*\n/, "\n")
      .replace(/\n\s+CommandLine\|contains: '-Uri https:\/\/download\.microsoft\.com\/download\/'\n/, "\n");
    expect(accountOnly).not.toBe(solution);
    const g = gradeMissionStep(DET_RULES_TUNE, 0, { source: accountOnly }, 1, 0);
    expect(g.ok && !g.correct).toBe(true);
  });
});
