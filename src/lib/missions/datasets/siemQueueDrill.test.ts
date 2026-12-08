// The Monday SIEM queue field drill, checked against its own workspace:
//  - the tables use Log Analytics' own names and shapes (SecurityIncident as a change log with one
//    row per update, SecurityAlert one row per alert, SigninLogs ResultType as a string);
//  - the queries the steps teach produce exactly the answers the fields accept, on the visible copy;
//  - the KQL steps' answers differ on the shadow copy, and the usual slips land on the traps.
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { getDataset } = await import("./index");
const { runMissionQuery } = await import("../kqlCompare");
const { gradeMissionStep } = await import("../grade");
const { SIEM_QUEUE_DRILL_FACTS } = await import("./siemQueueDrill");
const R = await import("../rooms/siemQueueDrill");
import type { MissionField, MissionTask } from "../types";

const ds = getDataset("siem-queue-drill")!;
const q = (query: string, which: "visible" | "shadow" = "visible") => {
  const r = runMissionQuery(ds[which], query);
  if (!r.ok) throw new Error(r.error.message);
  return r.rows;
};
const one = (query: string) => Object.values(q(query)[0])[0];
const field = (task: MissionTask, step: string, id: string): MissionField =>
  (task.steps.find(x => x.id === step) as { fields: MissionField[] }).fields.find(f => f.id === id)!;
const LATEST = "SecurityIncident | summarize arg_max(TimeGenerated, *) by IncidentNumber";

describe("siem-queue-drill workspace: native shapes", () => {
  it("SecurityIncident is a change log: several rows per incident, each incident created New", () => {
    expect(Number(one("SecurityIncident | count"))).toBeGreaterThan(Number(one("SecurityIncident | summarize dcount(IncidentNumber)")) * 2);
    expect(q("SecurityIncident | summarize arg_min(TimeGenerated, Status) by IncidentNumber | where Status != \"New\"")).toEqual([]);
    expect(q(`${LATEST} | where Status == "Closed" and isempty(Classification)`)).toEqual([]);
    expect(q(`${LATEST} | where Status != "Closed" and isnotempty(Classification)`)).toEqual([]);
  });

  it("each incident's latest alert count matches its AlertIds, and every alert id exists in SecurityAlert", () => {
    const rows = q(`${LATEST} | project IncidentNumber, n = toint(AdditionalData.alertsCount), m = array_length(AlertIds)`);
    for (const r of rows) expect(r.n).toBe(r.m);
    const total = rows.reduce((s, r) => s + Number(r.n), 0);
    expect(Number(one("SecurityAlert | count"))).toBe(total);
  });

  it("values stay in the documented vocabularies", () => {
    const set = (query: string) => q(query).map(r => String(Object.values(r)[0])).sort();
    expect(set("SecurityIncident | distinct Status")).toEqual(["Active", "Closed", "New"]);
    expect(set("SecurityIncident | where isnotempty(Classification) | distinct Classification")).toEqual(["BenignPositive", "FalsePositive", "TruePositive"]);
    expect(set("SecurityIncident | where isnotempty(ClassificationReason) | distinct ClassificationReason")).toEqual(["InaccurateData", "IncorrectAlertLogic", "SuspiciousActivity", "SuspiciousButExpected"]);
    expect(set("SigninLogs | distinct ResultType")).toEqual(["0", "50034", "50053", "50126"]);
  });

  it("no em dashes, documentation addresses only", () => {
    const blob = JSON.stringify(ds.visible) + JSON.stringify(ds.shadow);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    const ips = [...new Set([...blob.matchAll(/(?<![\d./])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    expect(ips.filter(ip => !/^(198\.51\.100\.|203\.0\.113\.|192\.0\.2\.)/.test(ip))).toEqual([]);
  });
});

describe("siem-queue-drill: the steps' own queries give the accepted answers", () => {
  it("m1: 32 incidents in 113 rows; six still New", () => {
    expect(String(one("SecurityIncident | summarize dcount(IncidentNumber)"))).toBe(field(R.SIEM_QUEUE_DRILL_M1, "incident-count", "n").accept[0]);
    expect(String(one("SecurityIncident | count"))).toBe("113");
    expect(q(`${LATEST} | where Status == "New" | distinct IncidentNumber`).map(r => r.IncidentNumber).sort()).toEqual([4829, 4831, 4835, 4838, 4840, 4841]);
    expect(q("SecurityIncident | where Status == \"New\" | distinct IncidentNumber").length).toBe(32);
  });

  it("m2: the High New incident and its three alerts; the other High one is owned", () => {
    const high = q(`${LATEST} | where Severity == "High" | project IncidentNumber, Status, Owner = tostring(Owner.assignedTo)`);
    expect(high).toEqual([{ IncidentNumber: 4826, Status: "Active", Owner: "Tomas Brandvold" }, { IncidentNumber: 4835, Status: "New", Owner: "" }]);
    expect(field(R.SIEM_QUEUE_DRILL_M2, "high-new", "num").accept).toEqual(["4835"]);
    expect(String(one("SecurityIncident | where IncidentNumber == 4835 | summarize arg_max(TimeGenerated, *) | project toint(AdditionalData.alertsCount)"))).toBe(field(R.SIEM_QUEUE_DRILL_M2, "alert-count", "n").accept[0]);
    expect(String(one("SecurityIncident | where IncidentNumber == 4835 | summarize arg_min(TimeGenerated, *) | project toint(AdditionalData.alertsCount)"))).toBe("1");
  });

  it("m3: the spraying address, and the one account it got into", () => {
    expect(q("SigninLogs | where ResultType != \"0\" | summarize Accounts = dcount(UserPrincipalName) by IPAddress | top 2 by Accounts"))
      .toEqual([{ IPAddress: SIEM_QUEUE_DRILL_FACTS.spray.ip, Accounts: 23 }, { IPAddress: "198.51.100.10", Accounts: 11 }]);
    expect(q("SigninLogs | summarize Accounts = dcount(UserPrincipalName) by IPAddress | top 1 by Accounts")[0].IPAddress).toBe("198.51.100.10");
    const ok = q(`SigninLogs | where IPAddress == "${SIEM_QUEUE_DRILL_FACTS.spray.ip}" and ResultType == "0" | project UserPrincipalName, AuthenticationRequirement`);
    expect(ok).toEqual([{ UserPrincipalName: "r.lindqvist@nexacorp.example", AuthenticationRequirement: "singleFactorAuthentication" }]);
    expect(field(R.SIEM_QUEUE_DRILL_M3, "spray-victim", "acct").accept[0]).toBe("r.lindqvist@nexacorp.example");
  });

  it("m4: 50126 dominates; 24 accounts tried", () => {
    const codes = q(`SigninLogs | where IPAddress == "${SIEM_QUEUE_DRILL_FACTS.spray.ip}" | summarize n = count() by ResultType | sort by n desc`);
    expect(codes.map(r => `${r.ResultType}:${r.n}`)).toEqual(["50126:17", "50053:3", "50034:3", "0:1"]);
    expect(field(R.SIEM_QUEUE_DRILL_M4, "result-code", "code").accept).toEqual(["50126"]);
    expect(String(one(`SigninLogs | where IPAddress == "${SIEM_QUEUE_DRILL_FACTS.spray.ip}" | summarize dcount(UserPrincipalName)`))).toBe(field(R.SIEM_QUEUE_DRILL_M4, "accounts-tried", "n").accept[0]);
  });

  it("m5: the loudest rule and the false-positive closures (13 by state, 14 by rows)", () => {
    expect(q("SecurityAlert | summarize Alerts = count() by AlertName | top 1 by Alerts")[0]).toEqual({ AlertName: "Multiple failed sign-ins for one account", Alerts: 39 });
    expect(String(one(`${LATEST} | where Status == "Closed" and Classification == "FalsePositive" | count`))).toBe(field(R.SIEM_QUEUE_DRILL_M5, "fp-closed", "n").accept[0]);
    expect(String(one("SecurityIncident | where Classification == \"FalsePositive\" | count"))).toBe("14");
  });

  it("the KQL steps' answers move on the shadow copy", () => {
    expect(q(`${LATEST} | where Status == "New" | distinct IncidentNumber`, "shadow").map(r => r.IncidentNumber).sort()).not.toEqual([4829, 4831, 4835, 4838, 4840, 4841]);
    expect(q("SigninLogs | where ResultType != \"0\" | summarize Accounts = dcount(UserPrincipalName) by IPAddress | top 1 by Accounts", "shadow")[0].IPAddress).toBe(SIEM_QUEUE_DRILL_FACTS.shadowSpray.ip);
    expect(q("SecurityAlert | summarize Alerts = count() by AlertName | top 1 by Alerts", "shadow")[0].AlertName).toBe("Impossible travel between two sign-ins");
  });

  it("grading: a query without arg_max is coached; a typed-in answer fails the shadow", () => {
    const noLatest = gradeMissionStep(R.SIEM_QUEUE_DRILL_M1, 1, { query: "SecurityIncident | where Status == \"New\" | distinct IncidentNumber" }, 1, 0);
    expect(noLatest.ok && !noLatest.correct).toBe(true);
    const typed = gradeMissionStep(R.SIEM_QUEUE_DRILL_M3, 0, { query: `SigninLogs | where IPAddress == "${SIEM_QUEUE_DRILL_FACTS.spray.ip}" | distinct IPAddress` }, 1, 0);
    expect(typed.ok && !typed.correct).toBe(true);
    const good = gradeMissionStep(R.SIEM_QUEUE_DRILL_M5, 0, { query: "SecurityAlert\n| summarize count() by AlertName\n| top 1 by count_\n| project AlertName" }, 1, 0);
    expect(good.ok && good.correct).toBe(true);
  });
});
