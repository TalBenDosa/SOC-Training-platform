import { describe, expect, it } from "vitest";
import type { SanitizedMissionTask } from "@/lib/missions/sanitize";
import type { ConsoleSnapshot } from "@/lib/missions/types";
import { assembleCaseFile, captureMission, caseFileMarkdown, type CaseMissionRecord, type StepInput } from "./caseFile";

const common = { xp: 10, hint: "h", where: "w" };

// Sanitized tasks: what the browser receives (no accept values, no checks, no worked answers).
const m1 = {
  type: "mission", id: "ircap-m1", heading: "Open the incident", story: "s", objective: "Own the incident and classify it.",
  steps: [
    { ...common, kind: "console", id: "s1", prompt: "p", todo: [], checksIncidents: ["7298"], fields: [{ id: "owner", label: "Who owns it", format: "text" }] },
    { ...common, kind: "fields", id: "s2", prompt: "p", fields: [{ id: "sev", label: "Severity", format: "choice", options: ["Low", "High"] }, { id: "cls", label: "Classification", format: "text" }] },
  ],
} as unknown as SanitizedMissionTask;

const m2 = {
  type: "mission", id: "ircap-m2", heading: "Triage and plan", story: "s", objective: "Write the questions.",
  steps: [
    { ...common, kind: "kql", id: "q", prompt: "p", focusTables: [] },
    { ...common, kind: "report", id: "r", prompt: "p", slots: [{ id: "qs", label: "Investigation questions", maxWords: 80 }, { id: "plan", label: "Plan", maxWords: 80 }] },
  ],
} as unknown as SanitizedMissionTask;

const snap = (over: Partial<ConsoleSnapshot> = {}): ConsoleSnapshot => ({
  status: "Active", owner: "Analyst", ownerIsMe: true, severity: "High", comments: ["Took it, starting triage"], bookmarks: [], ...over,
});

// A step state as MissionPlayer keeps it, INCLUDING the server's reveal (worked answer, debrief, verdicts).
// The case file must never use the reveal.
const withReveal = (s: StepInput) => ({
  ...s,
  reveal: { worked: "SECRET-WORKED-ANSWER", debrief: "SECRET-DEBRIEF", accept: ["SECRET-ACCEPT"], fields: [{ id: "sev", ok: true }] },
}) as StepInput;

describe("case file assembly", () => {
  it("empty state: no missions, no pins, no indicators", () => {
    const doc = assembleCaseFile({ missions: {} });
    expect(doc.isEmpty).toBe(true);
    expect(doc.sections).toEqual([]);
    expect(doc.passed).toBe(0);
    expect(caseFileMarkdown(doc)).toContain("Nothing passed yet");
  });

  it("a visited mission with nothing passed stays empty but counts its steps", () => {
    const rec = captureMission(m1, [{ status: "open", draft: { values: { owner: "me" } } }, { status: "open", draft: {} }]);
    expect(rec.steps.every(s => s.entries.length === 0)).toBe(true);
    const doc = assembleCaseFile({ missions: [rec] });
    expect(doc.isEmpty).toBe(true);
    expect(doc.total).toBe(2);
    expect(doc.sections[0]).toMatchObject({ kind: "mission", passed: 0, total: 2, steps: [] });
  });

  it("partial progress: only passed steps carry facts; worked, skipped and open ones do not", () => {
    const rec1 = captureMission(m1, [
      { status: "passed", draft: { values: { owner: "analyst" } } },
      { status: "worked", draft: { values: { sev: "High", cls: "True positive" } } },
    ], { "7298": snap() });
    const rec2 = captureMission(m2, [
      { status: "skipped", draft: { query: "SigninLogs | take 10" } },
      { status: "passed", draft: { slots: { qs: "Who logged on to KC-FS01 at 02:14?", plan: "" } } },
    ]);
    const doc = assembleCaseFile({ missions: { [rec2.taskId]: rec2, [rec1.taskId]: rec1 } });
    expect(doc.isEmpty).toBe(false);
    expect(doc.passed).toBe(2);
    expect(doc.total).toBe(4);
    const [a, b] = doc.sections;
    // Missions in room order (m1 before m2) whatever the store's key order.
    expect(a).toMatchObject({ kind: "mission", id: "ircap-m1", passed: 1, total: 2 });
    expect(b).toMatchObject({ kind: "mission", id: "ircap-m2", passed: 1, total: 2 });
    if (a.kind !== "mission" || b.kind !== "mission") throw new Error("mission sections expected");
    expect(a.steps.map(s => s.title)).toEqual(["Step 1: Console"]);
    expect(a.steps[0].entries).toEqual([
      { label: "Incident 7298", value: "Status: Active, Owner: you, Severity: High" },
      { label: "Incident 7298: your comment", value: "Took it, starting triage" },
      { label: "Who owns it", value: "analyst" },
    ]);
    // The worked step's typed values are not in the file.
    expect(JSON.stringify(doc)).not.toContain("True positive");
    // The skipped query is not in the file; the empty slot is dropped.
    expect(JSON.stringify(doc)).not.toContain("SigninLogs");
    expect(b.steps).toEqual([{ title: "Step 2: Finding", entries: [{ label: "Investigation questions", value: "Who logged on to KC-FS01 at 02:14?" }] }]);
    const md = caseFileMarkdown(doc, { caseId: "INC-7298" });
    expect(md).toContain("2 of 4 steps passed");
    expect(md).toContain("_1 of 2 steps not passed yet._");
  });

  it("uses no server-only data: the reveal never reaches the record, the document or the text", () => {
    const states = [
      withReveal({ status: "passed", draft: { values: { owner: "analyst" } } }),
      withReveal({ status: "passed", draft: { values: { sev: "High", cls: "Ransomware precursor" } } }),
    ];
    const rec = captureMission(m1, states, { "7298": snap() });
    // Extra keys stored beside a record (a tampered or older store) are not copied either.
    const tampered = { ...rec, worked: "SECRET-WORKED-ANSWER", steps: rec.steps.map(s => ({ ...s, debrief: "SECRET-DEBRIEF", entries: s.entries.map(e => ({ ...e, accept: "SECRET-ACCEPT" })) })) } as CaseMissionRecord;
    const doc = assembleCaseFile({ missions: [tampered] });
    const all = JSON.stringify(rec) + JSON.stringify(doc) + caseFileMarkdown(doc);
    expect(all).not.toMatch(/SECRET-|worked|debrief|accept/i);
    expect(all).toContain("Ransomware precursor");
  });

  it("a passed step keeps its first capture (console facts as they were when it passed)", () => {
    const first = captureMission(m1, [{ status: "passed", draft: { values: { owner: "analyst" } } }, { status: "open", draft: {} }], { "7298": snap() });
    // Later the learner closes the incident, and on reload the states are briefly fresh (all open).
    const again = captureMission(m1, [{ status: "open", draft: {} }, { status: "open", draft: {} }], { "7298": snap({ status: "Closed" }) }, first);
    expect(again.steps[0]).toEqual(first.steps[0]);
    expect(JSON.stringify(again)).not.toContain("Closed");
  });

  it("adds the pinned timeline (sorted by time) and the indicators after the missions; exports defanged", () => {
    const rec = captureMission(m2, [{ status: "passed", draft: { query: "DeviceLogonEvents\n| where DeviceName == 'KC-FS01'" } }, { status: "open", draft: {} }]);
    const doc = assembleCaseFile({
      missions: [rec],
      pins: [{ text: "02:31 vssadmin delete shadows", time: "2026-11-20 02:31" }, { text: "02:14 logon", time: "2026-11-20 02:14" }],
      iocs: [{ type: "ip", value: "203.0.113.45", source: "typed" }],
    });
    expect(doc.sections.map(s => s.kind)).toEqual(["mission", "timeline", "indicators"]);
    const tl = doc.sections[1];
    if (tl.kind !== "timeline") throw new Error("timeline expected");
    expect(tl.rows.map(r => r.time)).toEqual(["2026-11-20 02:14", "2026-11-20 02:31"]);
    const md = caseFileMarkdown(doc);
    expect(md).toContain("```\nDeviceLogonEvents\n| where DeviceName == 'KC-FS01'\n```");
    expect(md).toContain("203.0.113[.]45");
    expect(md).not.toContain("203.0.113.45");
    expect(md).not.toContain(String.fromCharCode(0x2014));
  });

  it("follows an explicit room order when given, and sorts ids naturally otherwise", () => {
    const mk = (id: string) => ({ taskId: id, heading: id, objective: "", steps: [] });
    const natural = assembleCaseFile({ missions: [mk("x-m10"), mk("x-m2b"), mk("x-m1"), mk("x-m2a")] });
    expect(natural.sections.map(s => s.id)).toEqual(["x-m1", "x-m2a", "x-m2b", "x-m10"]);
    const ordered = assembleCaseFile({ missions: [mk("b"), mk("a"), mk("c")], order: ["c", "a"] });
    expect(ordered.sections.map(s => s.id)).toEqual(["c", "a", "b"]);
  });
});
