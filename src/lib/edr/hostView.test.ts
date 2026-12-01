import { describe, expect, it } from "vitest";
import type { TelemetryEvent } from "@/lib/sim/types";
import { readEdrFocus, hostCaseIdOf } from "./liveFocus";
import { endpointHosts, focusHost, newEndpointDetections, seenEndpointDetections } from "./hostView";
import { benignAlertOf, edrAlertFor, isEdrTrigger, isProcessStartRow, needsProcessStart, processStartOf } from "./processStart";
import { validClockZone, withClockZone, caseClock } from "./fromLiveStory";

const row = (id: string, o: Partial<TelemetryEvent> & { is_detection?: boolean }) =>
  ({ id, ts: "2026-01-05T09:00:00.000Z", source: "edr", event_type: "process_create", hostname: "WS-1", is_detection: false, ...o }) as never;

describe("the EDR tab's handoff marker", () => {
  it("reads a well-formed marker and refuses anything else", () => {
    expect(readEdrFocus(JSON.stringify({ host: "WS-1", nonce: "a", pending: true }))).toEqual({ host: "WS-1", nonce: "a", pending: true });
    expect(readEdrFocus(JSON.stringify({ host: null, nonce: "b", pending: false, failed: true }))).toEqual({ host: null, nonce: "b", pending: false, failed: true });
    expect(readEdrFocus("{nope")).toBeNull();
    expect(readEdrFocus(JSON.stringify({ host: "x" }))).toBeNull();
    expect(hostCaseIdOf(" WS-01 ")).toBe("host:ws-01");
  });
});

describe("fleet and count, by arrival", () => {
  const feed = [
    row("a", { hostname: "WS-1" }),
    row("b", { hostname: "WS-2", is_detection: true }),
    row("c", { hostname: "SRV-1", source: "firewall" }),
    row("d", { hostname: "WS-1", source: "sysmon", ts: "2026-01-05T08:59:00.000Z" }),
  ];
  it("lists endpoint hosts newest arrival first and focuses the newest detection", () => {
    expect(endpointHosts(feed).map(h => h.name)).toEqual(["WS-1", "WS-2"]);
    expect(focusHost(feed)).toBe("WS-2");
    expect(focusHost(feed.filter(r => (r as { id: string }).id !== "b"))).toBe("WS-1");
  });
  it("counts a detection that arrives later even when its time is earlier than the opening", () => {
    const seen = seenEndpointDetections(feed);
    expect(newEndpointDetections(feed, seen)).toBe(0);
    const late = row("e", { hostname: "WS-3", is_detection: true, ts: "2026-01-05T08:00:00.000Z" });
    expect(newEndpointDetections([late, ...feed], seen)).toBe(1);
  });
});

describe("backing rows a sensor writes", () => {
  const det: TelemetryEvent = {
    id: "x1", ts: "2026-01-05T09:10:00.000Z", source: "edr", vendor: "CrowdStrike Falcon", event_type: "process_access", severity: "high",
    hostname: "WS-1", process: { name: "rundll32.exe", pid: 1812, parent_name: "cmd.exe", parent_pid: 1700, cmdline: "rundll32.exe x", user: "CORP\\a", target: { name: "lsass.exe", pid: 700 } },
    mitre_technique: "T1003.001", raw: {}, expected_verdict: "tp" as never,
  };
  it("derives the process start from the detection's own facts, before it", () => {
    expect(needsProcessStart(det)).toBe(true);
    const s = processStartOf(det);
    expect(isProcessStartRow(s)).toBe(true);
    expect(s.process).toEqual({ name: "rundll32.exe", pid: 1812, parent_name: "cmd.exe", parent_pid: 1700, cmdline: "rundll32.exe x", user: "CORP\\a" });
    expect(Date.parse(s.ts)).toBeLessThan(Date.parse(det.ts));
    expect(s.mitre_technique).toBeUndefined();
    expect(s.vendor).toBe("CrowdStrike Falcon");
  });
  it("a Sysmon scheduled_task row is itself a process start (event 1)", () => {
    expect(isProcessStartRow({ source: "sysmon", event_type: "scheduled_task", raw: {} })).toBe(true);
    expect(isProcessStartRow({ source: "windows_security", event_type: "scheduled_task", raw: {} })).toBe(false);
  });
  it("the EDR alert on a malicious start states only the start's facts, a few seconds later", () => {
    const start: TelemetryEvent = { ...det, id: "s1", event_type: "process_create", process: { name: "update.exe", pid: 4410, cmdline: "update.exe", parent_pid: 1 }, mitre_technique: "T1204.002", severity: "high" };
    expect(isEdrTrigger(start)).toBe(true);
    expect(isEdrTrigger({ ...start, process: { name: "msedge.exe", pid: 9 } })).toBe(false);
    const a = edrAlertFor(start, "CrowdStrike Falcon", Date.parse(start.ts) + 60_000);
    expect(a.event_type).toBe("edr_alert");
    expect(a.is_detection).toBe(true);
    expect(a.process?.pid).toBe(4410);
    expect(a.mitre_technique).toBe("T1204.002");
    expect(Date.parse(a.ts)).toBeGreaterThan(Date.parse(start.ts));
    expect(Date.parse(edrAlertFor(start, "X", Date.parse(start.ts) + 500).ts)).toBeLessThanOrEqual(Date.parse(start.ts) + 500);
  });
  it("benign alerts only on dual-use tools", () => {
    expect(benignAlertOf({ ...det, event_type: "process_create", process: { name: "PsExec.exe", pid: 5 } })?.technique).toBe("T1569.002");
    expect(benignAlertOf({ ...det, event_type: "process_create", process: { name: "powershell.exe", pid: 5, cmdline: "powershell.exe -File a.ps1" } })).toBeNull();
    expect(benignAlertOf({ ...det, event_type: "process_create", process: { name: "powershell.exe", pid: 5, cmdline: "powershell.exe -ExecutionPolicy Bypass -File a.ps1" } })?.technique).toBe("T1059.001");
    expect(benignAlertOf({ ...det, event_type: "process_create", process: { name: "notepad.exe", pid: 5 } })).toBeNull();
  });
});

describe("the case clock is the trainee's", () => {
  it("prints the time in the zone the browser sent", () => {
    const ts = "2026-01-05T09:00:00.000Z";
    expect(withClockZone("Asia/Jerusalem", () => caseClock(ts))).toBe("11:00:00");
    expect(withClockZone("UTC", () => caseClock(ts))).toBe("09:00:00");
    expect(validClockZone("Not/AZone")).toBeUndefined();
    expect(validClockZone("../../etc")).toBeUndefined();
  });
});
