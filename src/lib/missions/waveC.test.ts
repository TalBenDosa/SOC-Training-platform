// Regression tests for the missions QA fixes of 2026-12-02 (wave C): a reasonable answer in another
// column passes, the content teaches what the missions ask before they ask it, partial and empty
// checks cost nothing, and the hidden sets punish an answer copied from the screen.
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { gradeMissionStep } = await import("./grade");
import type { MissionTask } from "./types";

const all = ROOMS.flatMap(r => r.tasks.filter((t): t is MissionTask => t.type === "mission"));
const task = (id: string) => all.find(t => t.id === id)!;
function grade(taskId: string, stepId: string, answer: unknown) {
  const t = task(taskId);
  const i = t.steps.findIndex(s => s.id === stepId);
  expect(i, `${taskId}/${stepId}`).toBeGreaterThanOrEqual(0);
  return gradeMissionStep(t, i, answer, 1, 0);
}
const passes = (g: ReturnType<typeof grade>) => g.ok && g.correct;
const feedback = (g: ReturnType<typeof grade>) => (g.ok ? ((g.reveal.feedback ?? []) as string[]).join(" ") : g.error);

describe("wave C: another reasonable column passes", () => {
  it("hop 1: the delivery folder for the delivery verdict", () => {
    expect(passes(grade("inv-method-m2a", "hop1", { query: "EmailEvents | where SenderFromDomain == \"probate-registry-uk.example\" | project RecipientEmailAddress, DeliveryLocation" }))).toBe(true);
  });
  it("hop 3: the process path for the process name", () => {
    expect(passes(grade("inv-method-m2a", "hop3", { query: "DeviceProcessEvents | where DeviceName == \"SAH-BRS-LT14\" and Timestamp between (datetime(2026-04-14T08:52:31Z) .. 2m) | project FolderPath, InitiatingProcessFileName" }))).toBe(true);
  });
  it("hop 6: the client's IP for the client's host name", () => {
    expect(passes(grade("inv-method-m2b", "hop6", { query: "CrmAudit_CL | where Operation == \"ExportRecords\" and EntityName == \"LegacyRegister\" and TimeGenerated > datetime(2026-04-14T08:52:31Z) | project UserName, RecordCount, ClientIP" }))).toBe(true);
  });
  it("hop 5: the device names as one make_set list", () => {
    expect(passes(grade("inv-method-m2b", "hop5", { query: "DeviceNetworkEvents | where RemoteIP == \"203.0.113.164\" | summarize Devices = make_set(DeviceName)" }))).toBe(true);
  });
  it("a column that does not answer the question still fails", () => {
    expect(passes(grade("inv-method-m2b", "hop6", { query: "CrmAudit_CL | where Operation == \"ExportRecords\" and EntityName == \"LegacyRegister\" and TimeGenerated > datetime(2026-04-14T08:52:31Z) | project UserName, RecordCount, Result" }))).toBe(false);
  });
});

describe("wave C: the second-copy message agrees with the hints", () => {
  it("filtering on the answer gets this step's own trap first, and is told to keep the case's values", () => {
    const g = grade("inv-method-m2b", "hop5", { query: "DeviceNetworkEvents | where RemoteIP == \"203.0.113.164\" and DeviceName == \"SAH-BRS-LT14\" | distinct DeviceName" });
    expect(passes(g)).toBe(false);
    const fb = feedback(g);
    expect(fb).toMatch(/Keep the values the case hands you/);
    expect(fb).not.toMatch(/not on a value you read on the screen/);
  });
});

describe("wave C: checks that cost nothing", () => {
  it("a console step checked before the console was touched is an error, not a check", () => {
    const t = task("sentinel-m3");
    const i = t.steps.findIndex(s => s.kind === "console" && s.expect?.length);
    const s = t.steps[i];
    if (s.kind !== "console") throw new Error("no console step");
    const snap = Object.fromEntries((s.expect ?? []).map(e => [e.incidentId, { status: "New", owner: null, ownerIsMe: false, severity: "High", comments: [], bookmarks: [] }]));
    const g = gradeMissionStep(t, i, { values: {}, console: snap }, 1, 0);
    expect(g.ok).toBe(false);
    if (!g.ok) expect(g.error).toMatch(/not counted/);
  });
});

describe("wave C: the finding accepts correct phrasings", () => {
  const t = task("inv-method-m4");
  const s = t.steps.find(x => x.id === "finding")!;
  const base = (s.solution as { slots: Record<string, string> }).slots;
  const slotOk = (over: Record<string, string>, id: string) => {
    const g = grade("inv-method-m4", "finding", { slots: { ...base, ...over } });
    return g.ok && (g.reveal.slots as { id: string; ok: boolean }[]).find(x => x.id === id)!.ok;
  };
  it("1.41 GB, 1.40 GB, 1.3 GiB and 2 140 records", () => {
    for (const v of ["1.41 GB", "1.40 GB", "1.3 GiB"]) {
      expect(slotOk({ impact: `2,140 Legacy Register records exported; ${v} uploaded to filedrop-share.example.` }, "impact"), v).toBe(true);
    }
    expect(slotOk({ impact: "2 140 Legacy Register records exported; about 1.4 GB uploaded to filedrop-share.example." }, "impact")).toBe(true);
  });
  it("TP and confirmed malicious state the verdict", () => {
    for (const v of ["TP: data theft", "Confirmed malicious: data theft"]) {
      expect(slotOk({ what: `${v}. An outsider exported the Legacy Register and uploaded it out of St Aldric's.` }, "what"), v).toBe(true);
    }
  });
});

describe("wave C: a Sigma rule made of addresses fails on the hidden set", () => {
  it("listing the two server IPs misses the next night's job", () => {
    const src = "title: t\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    CommandLine|contains:\n      - '198.51.100.58'\n      - '203.0.113.58'\n  condition: selection\nlevel: high\n";
    const g = grade("sigyara-mx1", "sigma", { source: src });
    expect(passes(g)).toBe(false);
    if (g.ok) expect((g.reveal.rule as { hiddenMissed: { note?: string }[] }).hiddenMissed.map(h => h.note).join(" ")).toMatch(/not seen before/);
  });
  it("every hidden file and event explains itself", () => {
    for (const t of all) for (const s of t.steps) {
      if (s.kind !== "rule") continue;
      for (const x of s.hidden.samples ?? []) expect(x.note, `${t.id}/${s.id}/${x.name}`).toBeTruthy();
      for (const x of s.hidden.events ?? []) expect(x.note, `${t.id}/${s.id}/${x.id}`).toBeTruthy();
    }
  });
});

describe("wave C: the content comes before the mission that needs it", () => {
  const order = (roomTaskId: string) => {
    const room = ROOMS.find(r => r.tasks.some(t => t.id === roomTaskId))!;
    return room.tasks.map(t => t.id);
  };
  it("room 36: the KQL reading comes before the first query mission", () => {
    const ids = order("sentinel-m1");
    expect(ids.indexOf("sentinel-r2")).toBeLessThan(ids.indexOf("sentinel-m1"));
  });
  it("room 61: the KQL reading with the matrix comes before the hops", () => {
    const ids = order("inv-method-m2a");
    expect(ids.indexOf("inv-method-rk")).toBeGreaterThan(-1);
    expect(ids.indexOf("inv-method-rk")).toBeLessThan(ids.indexOf("inv-method-m2a"));
  });
  it("room 107: windash and OriginalFileName are taught before the Sigma mission", () => {
    const room = ROOMS.find(r => r.tasks.some(t => t.id === "sigyara-mx1"))!;
    const ids = room.tasks.map(t => t.id);
    const before = room.tasks.slice(0, ids.indexOf("sigyara-mx1")).map(t => JSON.stringify(t)).join(" ");
    expect(before).toMatch(/windash/);
    expect(before).toMatch(/OriginalFileName/);
  });
});
