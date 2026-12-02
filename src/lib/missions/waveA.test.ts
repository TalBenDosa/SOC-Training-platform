// Regression tests for the missions QA fixes of 2026-12-02 (wave A): a right answer is never
// coached as wrong, a readable value in another format is accepted, a value the grader cannot
// read is not a check, and the spray hunt really needs its 30-minute window.
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { gradeMissionStep } = await import("./grade");
import type { MissionTask } from "./types";

const all = ROOMS.flatMap(r => r.tasks.filter((t): t is MissionTask => t.type === "mission"));
function step(taskId: string, stepId: string) {
  const task = all.find(t => t.id === taskId)!;
  const i = task.steps.findIndex(s => s.id === stepId);
  expect(i, `${taskId}/${stepId}`).toBeGreaterThanOrEqual(0);
  return { task, i, s: task.steps[i] };
}
const grade = (taskId: string, stepId: string, answer: unknown) => { const { task, i } = step(taskId, stepId); return gradeMissionStep(task, i, answer, 1, 0); };

/** The scope form of room 61 with every field right, then one field overridden. */
function scope(over: Record<string, string>) {
  return {
    values: {
      users: "m.oduya@staldrics.example", hosts: "SAH-BRS-LT14", data: "Legacy Register", records: "2140",
      bytes: "1405353984", start: "08:52", end: "09:44", ...over,
    },
  };
}
const fieldOf = (g: ReturnType<typeof grade>, id: string) => (g.ok ? (g.reveal.fields as { id: string; ok: boolean; say?: string }[]).find(f => f.id === id)! : null);

describe("wave A: typed fields", () => {
  it("accepts the right answer in the grid's format, ISO with milliseconds and 12-hour time", () => {
    for (const v of ["4/14/2026, 8:52:31.000 AM", "2026-04-14T08:52:31.123Z", "8:52 AM", "14 Apr 2026 08:52"]) {
      const g = grade("inv-method-m4", "scope", scope({ start: v }));
      expect(fieldOf(g, "start")?.ok, v).toBe(true);
    }
  });
  it("accepts a number with a word after it", () => {
    expect(fieldOf(grade("inv-method-m4", "scope", scope({ records: "2,140 records" })), "records")?.ok).toBe(true);
    expect(fieldOf(grade("inv-method-m4", "scope", scope({ bytes: "about 1.4 GB" })), "bytes")?.ok).toBe(true);
  });
  it("a time in the same hour as a trap no longer gets that trap's text", () => {
    const f = fieldOf(grade("inv-method-m4", "scope", scope({ start: "08:57" })), "start")!;
    expect(f.ok).toBe(false);
    expect(f.say ?? "").not.toMatch(/08:41/);
    const t = fieldOf(grade("inv-method-m4", "scope", scope({ start: "08:41" })), "start")!;
    expect(t.say).toMatch(/08:41/);
  });
  it("an unreadable value or an empty field is an error, not a check", () => {
    const g = grade("inv-method-m4", "scope", scope({ start: "the morning" }));
    expect(g.ok).toBe(false);
    if (!g.ok) expect(g.error).toMatch(/not counted/);
    const e = grade("inv-method-m4", "scope", scope({ data: "" }));
    expect(e.ok).toBe(false);
    if (!e.ok) expect(e.error).toMatch(/Still empty: Data set taken/);
  });
  it("a short account name for a UPN is accepted", () => {
    const { s } = step("sentinel-m2", "judge");
    if (s.kind !== "fields") throw new Error("not a fields step");
    const values = Object.fromEntries(s.fields.map(f => [f.id, f.accept[0]]));
    const upn = values.account;
    expect(upn).toContain("@");
    const g = grade("sentinel-m2", "judge", { values: { ...values, account: upn.split("@")[0] } });
    expect(fieldOf(g, "account")?.ok).toBe(true);
  });
});

describe("wave A: KQL steps", () => {
  it("the spray hunt needs the 30-minute window (no bin or a 2-hour bin fails)", () => {
    const base = "SigninLogs | summarize Failed = dcountif(UserPrincipalName, ResultType == \"50126\"), Succeeded = countif(ResultType == \"0\") by IPAddress";
    const tail = " | where Failed >= 10 and Succeeded < 3 | distinct IPAddress";
    const ok = grade("sentinel-m5", "hunt", { query: `${base}, bin(TimeGenerated, 30m)${tail}` });
    expect(ok.ok && ok.correct).toBe(true);
    for (const q of [`${base}${tail}`, `${base}, bin(TimeGenerated, 2h)${tail}`, `${base}, bin(TimeGenerated, 1d)${tail}`]) {
      const g = grade("sentinel-m5", "hunt", { query: q });
      expect(g.ok && g.correct, q).toBe(false);
    }
  });
  it("hop 3 with the click time rounded to the minute passes", () => {
    const g = grade("inv-method-m2a", "hop3", { query: "DeviceProcessEvents | where AccountName =~ \"m.oduya\" and Timestamp between (datetime(2026-04-14 08:52) .. 2m) | project FileName, InitiatingProcessFileName" });
    expect(g.ok && g.correct).toBe(true);
  });
  it("the right Conditional Access filter on the wrong column is not told to change the operation", () => {
    const g = grade("sentinel-m1", "t1", { query: "AuditLogs | where OperationName == \"Update conditional access policy\" | project OperationName" });
    expect(g.ok && g.correct).toBe(false);
    const fb = (g.ok ? g.reveal.feedback : []) as string[];
    expect(fb.join(" ")).not.toMatch(/Two different operations/);
  });
  it("a missing column is named as a missing column, not as a filter problem", () => {
    const g = grade("inv-method-m2a", "hop3", { query: "DeviceProcessEvents | where AccountName =~ \"m.oduya\" and Timestamp between (datetime(2026-04-14T08:52:31Z) .. 2m) | project FileName, DeviceName" });
    const fb = ((g.ok ? g.reveal.feedback : []) as string[]).join(" ");
    expect(fb).toMatch(/not a column of its own/);
    expect(fb).not.toMatch(/Check the filter/);
  });
});

describe("wave A: console bookmark", () => {
  it("a bookmark of the taught pivot passes on the IP in its query", () => {
    const { task, i, s } = step("sentinel-m3", "record");
    if (s.kind !== "console") throw new Error("not a console step");
    const snap = {
      "inc-4412": {
        status: "Active", owner: "me", ownerIsMe: true, severity: "High",
        comments: ["d.okafor was taken with a single factor sign-in; the inbox rule forwards to rx.archive; the IP tried 4 accounts."],
        bookmarks: [{
          name: "pivot", notes: "", columns: ["UserPrincipalName", "ResultType", "count_"],
          rows: [{ UserPrincipalName: "d.okafor@ashgrove.example", ResultType: "0", count_: "1" }],
          query: "SigninLogs | where IPAddress == \"198.51.100.23\" | summarize count() by UserPrincipalName, ResultType",
        }],
      },
    };
    const g = gradeMissionStep(task, i, { values: {}, console: snap }, 1, 0);
    const problems = g.ok ? (g.reveal.console as { problems: string[] }[]).flatMap(c => c.problems) : [g.error];
    expect(problems.filter(p => /bookmark/i.test(p))).toEqual([]);
  });
});
