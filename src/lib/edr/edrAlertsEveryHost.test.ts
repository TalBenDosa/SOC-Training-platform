import { describe, it, expect, vi } from "vitest";
vi.mock("server-only", () => ({}));

import type { TelemetryEvent } from "@/lib/sim/types";
import { isDetectableStep, MAX_PER_HOST, sensorAlertsForStory, sensorSilenced } from "./edrAlertsEveryHost";
import { edrFacts } from "@/lib/logs/native/sources/edr-normalize";
import { nativize } from "@/lib/logs/native";
import { buildTeamTimeline, teamStoryFilter } from "@/lib/team/buildTimeline";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { buildTeamEdrCases } from "./teamCases";
import { edrPopOf } from "./edrPop";
import { nativeAlertTitle, titleOfNativeLog, withNativeAlertTitle } from "./nativeAlertTitle";
import { toWire } from "@/lib/dashboard/feedWire";
import type { NativeLog } from "@/lib/logs/native/types";
import { edrAlertFor } from "./processStart";
import { buildInvestigationFromStory } from "./fromLiveStory";

/**
 * Every endpoint runs the session's EDR (Tal, 2026-12-11, T3V-011 kept): a detectable attack step a host logged
 * only in its own logs (or in the product's plain telemetry) gets the product's own alert, once per host and
 * step, on the same host, process, pid, user and hash, just after the row, detect-only, never Critical, and never
 * once the sensor fell silent.
 */
const HOST = "WS-FIN-0412";
const attack = () => true;
let n = 0;
function row(over: Partial<TelemetryEvent>): TelemetryEvent {
  n++;
  return {
    id: `t${n}`, ts: `2026-10-12T10:00:${String(n).padStart(2, "0")}.000Z`, source: "sysmon", vendor: "Microsoft Sysmon",
    event_type: "process_create", severity: "high", hostname: HOST, user_email: "a.user@nexacorp.com",
    process: { pid: 4000 + n, name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", cmdline: "powershell.exe -nop -w hidden -c [redacted]", parent_name: "cmd.exe", parent_pid: 3990, user: "NEXACORP\\a.user", hash: { sha256: "a".repeat(64) } },
    mitre_technique: "T1059.001", mitre_tactic: "Execution", expected_verdict: "tp", raw: {},
    description: "Sysmon 1", ...over,
  } as TelemetryEvent;
}

describe("edrAlertsEveryHost: the engine pass", () => {
  it("raises one alert on a Sysmon-only step, on the same host, process, pid, user and hash, just after it", () => {
    const s = row({});
    const next = row({ ts: "2026-10-12T10:01:00.000Z", event_type: "net_connection", mitre_technique: "T1071.001" });
    const out = sensorAlertsForStory([s, next], "CrowdStrike Falcon", attack);
    expect(out).toHaveLength(1);
    const a = out[0];
    expect(a.source).toBe("edr");
    expect(a.vendor).toBe("CrowdStrike Falcon");
    expect(a.event_type).toBe("edr_alert");
    expect(a.is_detection).toBe(true);
    expect(a.hostname).toBe(HOST);
    expect(a.process?.pid).toBe(s.process!.pid);
    expect(a.process?.cmdline).toBe(s.process!.cmdline);
    expect(a.process?.user).toBe(s.process!.user);
    expect(a.process?.hash?.sha256).toBe(s.process!.hash!.sha256);
    expect(a.user_email).toBe(s.user_email);
    expect(a.incident_id).toBe(s.incident_id);
    const dt = Date.parse(a.ts) - Date.parse(s.ts);
    expect(dt).toBeGreaterThan(0);
    expect(Date.parse(a.ts)).toBeLessThan(Date.parse(next.ts));
    expect(a.severity).not.toBe("critical");
    expect(edrFacts(a).detection?.action).toBe("detected");
    // The shape of the shift's other EDR alerts (decoyShape.test): a thin raw block would mark it as the attack.
    expect(Object.keys(a.raw ?? {}).length).toBeGreaterThanOrEqual(15);
    // No title of its own: each product names the alert from the technique (no answer beyond a product title).
    expect(Object.keys(a.raw ?? {}).some(k => /AlertTitle|DetectName|threat\.name|detection_name/.test(k))).toBe(false);
  });

  it("never duplicates a step the product already alerted on (same pid or same technique)", () => {
    const s = row({});
    const own = row({ source: "edr", vendor: "CrowdStrike Falcon", event_type: "edr_alert", is_detection: true, process: { ...s.process! } });
    expect(sensorAlertsForStory([s, own], "CrowdStrike Falcon", attack)).toEqual([]);
    const s2 = row({ process: { ...s.process!, pid: 9100 } });
    const ownTech = row({ source: "edr", vendor: "CrowdStrike Falcon", event_type: "edr_alert", is_detection: true, mitre_technique: "T1059.003", process: { ...s.process!, pid: 9200 } });
    expect(sensorAlertsForStory([s2, ownTech], "CrowdStrike Falcon", attack)).toEqual([]);
  });

  it("does not alert on discovery, sign-ins, plain network rows, look-alikes, or a user app", () => {
    expect(isDetectableStep(row({ mitre_technique: "T1087.002" }))).toBe(false);
    expect(isDetectableStep(row({ event_type: "net_connection", mitre_technique: "T1071.001" }))).toBe(false);
    expect(isDetectableStep(row({ event_type: "auth_success", source: "windows_security", mitre_technique: "T1078" }))).toBe(false);
    expect(isDetectableStep(row({ process: { pid: 7, name: "WINWORD.EXE" }, mitre_technique: "T1204.002" }))).toBe(false);
    expect(isDetectableStep(row({ mitre_technique: "T1552.005" }))).toBe(false);
    expect(isDetectableStep(row({ mitre_technique: "T1552.001" }))).toBe(false);
    expect(isDetectableStep(row({ mitre_technique: "T1485" }))).toBe(false);
    expect(isDetectableStep(row({ source: "linux_audit", event_type: "linux_execve", mitre_technique: "T1021.004", process: { pid: 9, name: "sshd-session" } }))).toBe(false);
    expect(isDetectableStep(row({ mitre_technique: "T1059.006", process: { pid: 9, name: "python.exe", parent_name: "agent.exe" } }))).toBe(false);
    // A shell a person opened from Explorer with a plain command line is interactive work; the same shell spawned
    // by a remote-support tool, or with a scored command line, is a detection.
    const shell = { pid: 9, name: "cmd.exe", cmdline: "cmd.exe", parent_name: "explorer.exe" };
    expect(isDetectableStep(row({ mitre_technique: "T1059.003", process: shell }))).toBe(false);
    expect(isDetectableStep(row({ mitre_technique: "T1059.003", process: { ...shell, parent_name: "ScreenConnect.WindowsClient.exe" } }))).toBe(true);
    expect(isDetectableStep(row({ mitre_technique: "T1490", process: { ...shell, cmdline: "cmd.exe /c vssadmin [redacted]" } }))).toBe(true);
    expect(sensorAlertsForStory([row({ expected_verdict: "fp" })], "CrowdStrike Falcon", e => e.expected_verdict === "tp")).toEqual([]);
    // A Security-log row with no process (a 7045 / 4698 names none): no process is invented for it.
    expect(isDetectableStep(row({ source: "windows_security", event_type: "service_install", mitre_technique: "T1543.003", process: undefined }))).toBe(false);
  });

  it("detects credential access, injection, persistence and side-loading rows", () => {
    expect(isDetectableStep(row({ event_type: "process_access", mitre_technique: "T1003.001" }))).toBe(true);
    expect(isDetectableStep(row({ event_type: "create_remote_thread", mitre_technique: "T1055.001" }))).toBe(true);
    expect(isDetectableStep(row({ event_type: "registry_set", mitre_technique: "T1547.001" }))).toBe(true);
    expect(isDetectableStep(row({ event_type: "image_load", mitre_technique: "T1574.002" }))).toBe(true);
    expect(isDetectableStep(row({ source: "edr", event_type: "process_create", mitre_technique: "T1490" }))).toBe(true);
  });

  it("raises nothing once the host's sensor fell silent (EDR killer)", () => {
    const silent = row({ source: "siem", event_type: "siem_alert", raw: { "ExtendedProperties.SensorStatus": "offline" }, mitre_technique: "T1685" });
    expect(sensorSilenced(silent)).toBe(true);
    const after = row({ mitre_technique: "T1490", process: { pid: 6188, name: "cmd.exe", cmdline: "cmd.exe /c [redacted]" } });
    expect(sensorAlertsForStory([silent, after], "CrowdStrike Falcon", attack)).toEqual([]);
  });

  it("caps the engine's alerts per host and adds one per technique", () => {
    const techs = ["T1059.001", "T1059.001", "T1218.011", "T1053.005", "T1547.001", "T1003.001"];
    const rows = techs.map((t, i) => row({ mitre_technique: t, process: { pid: 5000 + i, name: "rundll32.exe", cmdline: "rundll32.exe [redacted]" } }));
    const out = sensorAlertsForStory(rows, "SentinelOne", attack);
    expect(out.length).toBe(MAX_PER_HOST);
    expect(new Set(out.map(a => a.mitre_technique!.split(".")[0])).size).toBe(out.length);
  });

  it("is printed in each product's own alert shape", () => {
    const a = sensorAlertsForStory([row({})], "x", attack)[0];
    const cs = nativize({ ...a, vendor: "CrowdStrike Falcon" }, "nexacorp", { edr: "crowdstrike" })!;
    expect(cs.sourceId).toBe("crowdstrike");
    const csRec = cs.record as Record<string, unknown>;
    expect(csRec.pattern_disposition).toBe(0);
    expect(csRec.severity_name).not.toBe("Critical");
    const mde = nativize({ ...a, vendor: "Microsoft Defender for Endpoint" }, "nexacorp", { edr: "mde" })!;
    expect(mde.sourceId).toBe("mde");
    expect(JSON.stringify(mde.record)).toMatch(/"Title":"/);
    const s1 = nativize({ ...a, vendor: "SentinelOne" }, "nexacorp", { edr: "sentinelone" })!;
    expect(s1.sourceId).toBe("sentinelone");
    expect(JSON.stringify(s1.record)).toMatch(/not_mitigated/);
    const so = nativize({ ...a, vendor: "Sophos Intercept X" }, "nexacorp", { edr: "sophos" })!;
    expect(so.sourceId).toBe("sophos");
  });

  it("carries the product's native title to the EDR console, for engine alerts and solo edrAlertFor alerts alike", () => {
    const trig = row({ mitre_technique: "T1003.001", event_type: "process_access", mitre_tactic: "Credential Access" });
    const engine = sensorAlertsForStory([trig], "x", attack)[0];
    const solo = edrAlertFor(row({}), "x", Date.parse("2026-10-12T11:00:00.000Z"));
    const cases: [string, string, (r: Record<string, unknown>) => string | undefined][] = [
      ["crowdstrike", "CrowdStrike Falcon", r => r.display_name as string],
      ["mde", "Microsoft Defender for Endpoint", r => (r.Title ?? (r as { properties?: { Title?: string } }).properties?.Title) as string],
      ["sentinelone", "SentinelOne", r => { const t = JSON.stringify(r); return `${/"threatName":"([^"]+)"/.exec(t)?.[1]} (${/"classification":"([^"]+)"/.exec(t)?.[1]})`; }],
      ["sophos", "Sophos Intercept X", r => /"detection_name":"([^"]+)"/.exec(JSON.stringify(r))?.[1]],
    ];
    for (const base of [engine, solo]) {
      for (const [edr, label, pick] of cases) {
        const ev = { ...base, vendor: label };
        const native = nativize(ev, "nexacorp", { edr } as never)!;
        const title = nativeAlertTitle(ev, "nexacorp", { edr } as never)!;
        expect(title, edr).toBe(pick(native.record as Record<string, unknown>));
        const stamped = withNativeAlertTitle(ev, title);
        expect(stamped.raw?.["alert.name"], edr).toBe(title);
        // Stamping changes nothing in the product's own record.
        expect(JSON.stringify(nativize(stamped, "nexacorp", { edr } as never)!.record), edr).toBe(JSON.stringify(native.record));
        // The console's detection carries that title.
        const start = { ...stamped, id: "p", ts: new Date(Date.parse(stamped.ts) - 2_000).toISOString(), event_type: "process_create", is_detection: false, severity: "informational", raw: {}, mitre_technique: undefined } as TelemetryEvent;
        const inv = buildInvestigationFromStory({ id: "x", title: "x", events: [start, stamped], iocTruth: null });
        expect(inv?.detections.find(d => d.pid === ev.process?.pid)?.name, edr).toBe(title);
        // A product title names a behaviour, never the verdict of the exercise.
        expect(title, edr).not.toMatch(/malicious|attacker|true positive|incident|story/i);
      }
    }
  });

  it("the solo wire stamps an edrAlertFor alert with the title of the very record it sends", () => {
    for (const co of ["nexacorp", "rocketstack", "medcore", "globallogis"]) {
      const vendor = { nexacorp: "Microsoft Defender for Endpoint", rocketstack: "CrowdStrike Falcon", medcore: "SentinelOne", globallogis: "Sophos Intercept X" }[co]!;
      const alert = edrAlertFor(row({}), vendor, Date.parse("2026-10-12T11:00:00.000Z"));
      const w = toWire({ key: "k1", event: alert } as never, co, 0) as unknown as { raw: Record<string, unknown>; native: { log: NativeLog } | null };
      expect(w.native, co).toBeTruthy();
      expect(w.raw["alert.name"], co).toBe(titleOfNativeLog(w.native!.log));
      expect(String(w.raw["alert.name"]), co).not.toMatch(/^Endpoint detection on /);
    }
  });
});

describe("edrAlertsEveryHost: in the team timeline", () => {
  const feedOf = (co: string, storyId: string, edr: string) => {
    const tl = buildTeamTimeline(co, "hard", `pin-${storyId}`, storyId, undefined, { edr } as never);
    const title = ATTACK_STORIES.find(s => s.id === storyId)!.title;
    return tl.filter(e => e.channel === "feed").map(e => ({ ev: e.body as unknown as TelemetryEvent, ans: (e.answer ?? {}) as Record<string, unknown>, due: e.due_offset_ms }))
      .filter(r => r.ans.origin === "story" && r.ans.attack_name === title);
  };

  it("a Sysmon-only credential step now carries the session EDR's alert on every product, and the EDR console shows it", () => {
    for (const edr of ["crowdstrike", "mde", "sentinelone", "sophos"]) {
      const story = ATTACK_STORIES.find(s => s.id === "core-shadow-credentials")!;
      if (!teamStoryFilter("nexacorp", { edr } as never, null)(story)) continue;
      const rows = feedOf("nexacorp", "core-shadow-credentials", edr);
      const alerts = rows.filter(r => r.ev.source === "edr" && r.ev.event_type === "edr_alert");
      expect(alerts.length, edr).toBeGreaterThan(0);
      for (const a of alerts) {
        expect(a.ev.severity, edr).not.toBe("critical");
        // The alert is the product's own: a public body carries no verdict and no story id.
        expect(Object.keys(a.ev)).not.toContain("expected_verdict");
        expect(Object.keys(a.ev)).not.toContain("incident_id");
        // It follows a row of the same host and pid that came first.
        const step = rows.filter(r => r !== a && r.ev.hostname === a.ev.hostname && r.ev.process?.pid === a.ev.process?.pid && r.ev.event_type !== "edr_alert");
        expect(step.length, edr).toBeGreaterThan(0);
        // Every record of the step comes first; the alert follows them.
        for (const r of step.filter(r => r.ev.event_type === "process_create")) expect(r.due, edr).toBeLessThan(a.due);
        expect(a.ev.process?.hash?.sha256, edr).toBe(step[0].ev.process?.hash?.sha256);
        expect(a.ev.process?.cmdline, edr).toBe(step[0].ev.process?.cmdline);
        expect(edrPopOf(a.ev), edr).toBe("active");
      }
      const host = alerts[0].ev.hostname!;
      const cases = buildTeamEdrCases(rows.map(r => r.ev), { sessionId: "t", hosts: [host] });
      expect(cases[0].detections.some(d => d.pid === alerts[0].ev.process?.pid), edr).toBe(true);
      // The console names the detection with the product's own title, the one its native record prints.
      for (const a of alerts.filter(x => String(x.ans.original_id ?? "").includes("_sensor"))) {
        const title = nativeAlertTitle(a.ev, "nexacorp", { edr } as never);
        expect(title, edr).toBeTruthy();
        const d = cases[0].detections.find(x => x.pid === a.ev.process?.pid);
        expect(d?.name, edr).toBe(title);
        expect(d?.name, edr).not.toMatch(/^Endpoint detection on /);
      }
    }
  }, 300_000);

  it("adds no alert once the EDR killer silenced the sensor", () => {
    const story = ATTACK_STORIES.find(s => s.id === "core-byovd-edr-killer")!;
    for (const edr of ["crowdstrike", "mde", "sentinelone", "sophos"]) {
      if (!teamStoryFilter("nexacorp", { edr } as never, null)(story)) continue;
      const rows = feedOf("nexacorp", "core-byovd-edr-killer", edr);
      const silentAt = Math.min(...rows.filter(r => sensorSilenced(r.ev)).map(r => r.due));
      expect(Number.isFinite(silentAt), edr).toBe(true);
      const late = rows.filter(r => r.ev.event_type === "edr_alert" && r.due >= silentAt && String(r.ans.original_id ?? "").includes("_sensor"));
      expect(late, edr).toEqual([]);
      // The engine still alerts on this host before the sensor fell silent (the check above is not vacuous).
      expect(rows.some(r => String(r.ans.original_id ?? "").includes("_sensor") && r.due < silentAt), edr).toBe(true);
    }
  }, 300_000);
});
