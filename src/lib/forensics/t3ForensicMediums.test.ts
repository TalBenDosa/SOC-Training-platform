// Tier-3 forensic audit, MEDIUM findings (T3V-023..032) and the low T3V-033 (2026-12-09), plus the
// Sysmon 6/7 event-type fix found on the way. Pinned on the pilot stories as a session deals them.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { deal, table } from "./t3Deal.testkit";
import { eprocessOffset, hayabusaRule, prefetchHash, processStartTimes, threadHandleCounts } from "./workbench";
import { baselineTasks } from "@/lib/edr/hostBaseline";
import { buildInvestigationFromStory } from "@/lib/edr/fromLiveStory";
import { sampleFromPath, peInfo } from "@/lib/edr/staticLab";
import { resolveTeamStory } from "@/lib/team/buildTimeline";
import { hostKey } from "@/lib/team/format";
import type { EdrProcess } from "@/lib/edr/investigations";
import type { TelemetryEvent } from "@/lib/sim/types";

const BS = String.fromCharCode(92);
const winPath = (...parts: string[]) => parts.join(BS);
const utc = (s: string) => Date.parse(s.replace(" ", "T").replace(/\.\d+ UTC$/, "Z"));

describe("Sysmon 6 and 7 carry their own event types", () => {
  const sysmonOf = (id: string) => ATTACK_STORIES.flatMap(s => s.events).filter(e => e.source === "sysmon" && String((e.raw ?? {})["winlog.event_id"] ?? "") === id);
  it("event 6 (driver loaded) is driver_load, never service_install", () => {
    const rows = sysmonOf("6");
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every(e => e.event_type === "driver_load")).toBe(true);
  });
  it("event 7 (image loaded) is image_load, never process_create", () => {
    const rows = sysmonOf("7");
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every(e => e.event_type === "image_load")).toBe(true);
  });
});

describe("T3V-023: the EVTX view is a Hayabusa csv-timeline", () => {
  const d = deal("core-byovd-edr-killer", "medcore", "crowdstrike");
  const host = "WS-NURS-044";
  const evtx = table(d.view(host, "triage", d.lastOn(host) + 60_000), "evtx")!;
  it("prints the default profile columns", () => {
    expect(evtx.columns).toEqual(["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "RecordID", "Details", "ExtraFieldInfo", "RuleID"]);
  });
  it("uses Hayabusa channel abbreviations and levels", () => {
    const ch = evtx.columns.indexOf("Channel"), lv = evtx.columns.indexOf("Level");
    expect(evtx.rows.length).toBeGreaterThan(0);
    for (const r of evtx.rows) {
      expect(["Sec", "Sys", "Sysmon", "PwSh", "PwShClassic", "App"]).toContain(String(r[ch]));
      expect(["info", "low", "med", "high", "crit"]).toContain(String(r[lv]));
    }
  });
  it("includes the Security channel's own rows (4624) and the 7045 service install", () => {
    const ids = evtx.rows.map(r => `${r[evtx.columns.indexOf("Channel")]}|${r[evtx.columns.indexOf("EventID")]}`);
    expect(ids).toContain("Sec|4624");
    expect(ids).toContain("Sys|7045");
  });
  it("levels come from the rule, not the story: an unsigned driver is med, a signed one info", () => {
    expect(hayabusaRule("Microsoft-Windows-Sysmon/Operational", "6", k => (k === "Signed" ? "false" : undefined))?.level).toBe("med");
    expect(hayabusaRule("Microsoft-Windows-Sysmon/Operational", "6", k => (k === "Signed" ? "true" : undefined))?.level).toBe("info");
    expect(hayabusaRule("Security", "4799", () => undefined)).toBeNull();
  });
});

describe("T3V-024: start times come only from process-creation rows", () => {
  const d = deal("core-dll-sideload", "nexacorp", "mde");
  const host = "WS-FIN-0412";
  const first = Math.min(...d.rows.filter(x => hostKey(String(x.r.ev.hostname)) === hostKey(host)).map(x => x.r.atMs));
  const pslist = table(d.view(host, "memory", d.lastOn(host) + 60_000), "windows.pslist")!;
  const col = (n: string) => pslist.columns.indexOf(n);
  const rowOf = (name: string) => pslist.rows.find(r => String(r[col("ImageFileName")]).toLowerCase() === name)!;
  it("explorer.exe started at logon, before the telemetry window", () => {
    expect(utc(String(rowOf("explorer.exe")[col("CreateTime")]))).toBeLessThan(first);
  });
  it("the payload's CreateTime is its process-creation row", () => {
    const at = d.byId("csl04").atMs;
    expect(utc(String(rowOf("statement_q3.exe")[col("CreateTime")]))).toBe(Math.floor(at / 1000) * 1000);
  });
  it("the EDR console shows no start for a process it never saw start, and keeps when it was first seen", () => {
    const inv = d.inv(host, d.lastOn(host) + 60_000);
    const ex = inv.processes.find(p => p.name.toLowerCase() === "explorer.exe")!;
    expect(ex.startedAt).toBe("-");
    expect(ex.startedMs).toBeUndefined();
    expect(ex.firstSeenMs).toBeDefined();
  });
  it("a child whose start is unlogged never starts before its logged parent", () => {
    const procs: EdrProcess[] = [
      { pid: 500, ppid: 1, name: "dash", cmdline: "dash", user: "u", path: "/bin/dash", signed: true, startedAt: "x", verdict: "benign", createdMs: Date.parse("2026-10-10T08:09:37Z") },
      { pid: 600, ppid: 500, name: "curl", cmdline: "curl", user: "u", path: "/usr/bin/curl", signed: true, startedAt: "-", verdict: "benign", firstSeenMs: Date.parse("2026-10-10T08:10:53Z") },
    ];
    const t = processStartTimes("web-1", procs, Date.parse("2026-10-10T08:00:00Z"), true);
    expect(t.get(600)!).toBeGreaterThan(t.get(500)!);
    expect(t.get(600)!).toBeLessThan(Date.parse("2026-10-10T08:10:53Z"));
  });
});

describe("T3V-025: EPROCESS offsets and counts", () => {
  it("an offset is stable for the process lifetime, a 64-bit kernel address", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const host = "WS-FIN-0412";
    const a = table(d.view(host, "memory", d.byId("csl05").atMs + 1_000), "windows.pslist")!;
    const b = table(d.view(host, "memory", d.lastOn(host) + 60_000), "windows.pslist")!;
    const off = (t: typeof a, pid: number) => t.rows.find(r => r[0] === pid)?.[3];
    // The side-loading host's pid, as pslist prints it (the native pid generator assigns it; never pinned here).
    const pid = Number(a.rows.find(r => r[2] === "Statement_Q3.exe")?.[0]);
    expect(pid).toBeGreaterThan(4);
    expect(off(a, pid)).toBe(off(b, pid));
    expect(String(off(a, pid))).toMatch(/^0xb20c[0-9a-f]{8}$/);
    expect(eprocessOffset("H", 4, "System")).toBe(eprocessOffset("H", 4, "System"));
  });
  it("System runs with threads in the hundreds", () => {
    expect(threadHandleCounts("WS-1", { pid: 4, name: "System" })[0]).toBeGreaterThanOrEqual(100);
  });
});

describe("T3V-026: the Prefetch hash depends on the full path", () => {
  it("cmd.exe and explorer.exe hash as on a Windows 10 host (SCCA Vista hash)", () => {
    expect(prefetchHash(winPath("C:", "Windows", "System32", "cmd.exe"))).toBe("0BD30981");
    expect(prefetchHash(winPath("C:", "Windows", "explorer.exe"))).toBe("D5E97654");
  });
  it("the same name from two folders leaves two .pf files", () => {
    expect(prefetchHash(winPath("C:", "Users", "a", "Downloads", "GUP.exe"))).not.toBe(prefetchHash(winPath("C:", "Program Files", "Notepad++", "updater", "GUP.exe")));
  });
});

describe("T3V-027: scheduled tasks", () => {
  const asOf = Date.parse("2026-12-09T10:00:00Z");
  const tasks = baselineTasks({ name: "WS-1", os: "Windows 11" } as never, asOf);
  const enGb = (s: string) => { const m = s.match(/^(\d{2})\/(\d{2})\/(\d{4}) (\d{2}):(\d{2}):(\d{2})$/); return m ? Date.UTC(+m[3], +m[2] - 1, +m[1], +m[4], +m[5], +m[6]) : null; };
  it("every next run is after the capture", () => {
    for (const t of tasks) { const at = enGb(t.next); if (at !== null) expect(at).toBeGreaterThan(asOf - 86_400_000); }
    expect(tasks.some(t => enGb(t.next) !== null)).toBe(true);
  });
  it("each task has its real action, never a generic COM handler", () => {
    expect(tasks.every(t => !!t.action && !/COM handler/i.test(t.action))).toBe(true);
  });
  it("Autoruns lists a task by its file under System32\\Tasks", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const ar = table(d.view("WS-FIN-0412", "triage", d.lastOn("WS-FIN-0412") + 60_000), "autoruns")!;
    const loc = ar.rows.filter(r => r[0] === "Scheduled task").map(r => String(r[2]));
    expect(loc.length).toBeGreaterThan(0);
    expect(loc.every(l => l.startsWith(winPath("C:", "Windows", "System32", "Tasks") + BS))).toBe(true);
  });
});

describe("T3V-028: dlllist size and the Static Lab sample agree", () => {
  it("a module's SizeOfImage holds the collected file (one page of headers above it at most)", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const host = "WS-OPS-2214";
    const at = d.lastOn(host) + 60_000;
    const dl = table(d.view(host, "memory", at), "windows.dlllist")!;
    const inv = d.inv(host, at);
    for (const name of ["GUP.exe", "libcurl.dll"]) {
      const row = dl.rows.find(r => r[4] === name)!;
      const size = parseInt(String(row[3]), 16);
      const lab = sampleFromPath(inv, String(row[5]))!.sizeBytes;
      expect(size).toBeGreaterThanOrEqual(lab);
      expect(size - lab).toBeLessThanOrEqual(0x2000);
    }
  });
  it("a DLL a 64-bit process loaded is PE32+ like its host", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const inv = d.inv("WS-OPS-2214", d.lastOn("WS-OPS-2214") + 60_000);
    const dll = sampleFromPath(inv, winPath("C:", "Program Files", "Notepad++", "updater", "libcurl.dll"))!;
    const exe = sampleFromPath(inv, winPath("C:", "Program Files", "Notepad++", "updater", "GUP.exe"))!;
    expect(peInfo(dll)).toContain("PE32+ (x64)");
    expect(peInfo(exe)).toContain("PE32+ (x64)");
  });
});

describe("T3V-029: svcscan and the session genealogy", () => {
  const d = deal("core-dll-sideload", "nexacorp", "mde");
  const host = "WS-FIN-0412";
  const v = d.view(host, "memory", d.lastOn(host) + 60_000);
  it("a running shared service names its svchost's PID", () => {
    const sv = table(v, "windows.svcscan")!;
    const c = (n: string) => sv.columns.indexOf(n);
    const running = sv.rows.filter(r => r[c("State")] === "SERVICE_RUNNING" && r[c("Type")] === "SERVICE_WIN32_SHARE_PROCESS");
    expect(running.length).toBeGreaterThan(0);
    expect(running.every(r => r[c("PID")] !== "N/A")).toBe(true);
  });
  it("two csrss.exe; csrss+wininit share one exited parent, csrss+winlogon another", () => {
    const ps = table(v, "windows.pslist")!;
    const pid = new Set(ps.rows.map(r => r[0]));
    const of = (n: string) => ps.rows.filter(r => r[2] === n);
    const csrss = of("csrss.exe");
    expect(csrss.length).toBe(2);
    const s0 = csrss.find(r => r[6] === 0)!, s1 = csrss.find(r => r[6] === 1)!;
    expect(of("wininit.exe")[0][1]).toBe(s0[1]);
    expect(of("winlogon.exe")[0][1]).toBe(s1[1]);
    expect(s0[1]).not.toBe(s1[1]);
    expect(pid.has(s0[1])).toBe(false);
    expect(pid.has(s1[1])).toBe(false);
  });
});

describe("T3V-030: an isolated host keeps no session", () => {
  it("no socket after the isolation, every remaining TCP session CLOSED", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const host = "WS-FIN-0412";
    const iso = d.byId("csl07").atMs + 1_000;
    const ns = table(d.view(host, "memory", d.lastOn(host) + 60_000, { isolatedAtMs: iso, kills: [] }), "windows.netscan")!;
    const c = (n: string) => ns.columns.indexOf(n);
    expect(ns.rows.some(r => r[c("State")] === "ESTABLISHED")).toBe(false);
    for (const r of ns.rows) if (r[c("Created")] !== "N/A") expect(utc(String(r[c("Created")]))).toBeLessThanOrEqual(iso);
  });
});

describe("T3V-031 / T3V-032: synthesized parents", () => {
  it("a Linux orphan hangs off systemd (PID 1); only PID 1 and 2 have PPID 0", () => {
    const d = deal("web-inj-proto-shell", "nexacorp", "mde");
    const host = "web-charts-01.nexacorp.com";
    const ps = table(d.view(host, "memory", d.lastOn(host) + 60_000), "linux.pslist")!;
    const c = (n: string) => ps.columns.indexOf(n);
    const zero = ps.rows.filter(r => r[c("PPID")] === 0).map(r => r[c("PID")]);
    expect(zero.sort()).toEqual([1, 2]);
    const node = ps.rows.find(r => r[c("COMM")] === "node")!;
    expect(node[c("PPID")]).toBe(1);
    expect(ps.rows.find(r => r[c("PID")] === 1)![c("COMM")]).toBe("systemd");
  });
  it("a parent known only from its child's row gets its logged or install path and the user, never 'unknown'", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const inv = d.inv("WS-OPS-2214", d.lastOn("WS-OPS-2214") + 60_000);
    const npp = inv.processes.find(p => p.name.toLowerCase() === "notepad++.exe")!;
    expect(npp.path).toBe(winPath("C:", "Program Files", "Notepad++", "notepad++.exe"));
    expect(npp.user).toMatch(/^NEXACORP/);
  });
  it("ParentImage on the row wins over the well-known path", () => {
    const parent = winPath("D:", "Tools", "npp", "notepad++.exe");
    const inv = buildInvestigationFromStory({ id: "p", title: "p", events: [{
      id: "a", ts: "2026-11-09T10:00:00Z", source: "sysmon", event_type: "process_create", severity: "low", hostname: "WS-1", user_email: "a.b@nexacorp.com",
      process: { pid: 900, name: "x.exe", parent_pid: 800, parent_name: "notepad++.exe", user: "a.b", cmdline: "x.exe" } as TelemetryEvent["process"],
      raw: { "winlog.event_data.ParentImage": parent },
    } as TelemetryEvent] })!;
    expect(inv.processes.find(p => p.pid === 800)?.path).toBe(parent);
  });
});

describe("T3V-034: one explorer.exe per host and user", () => {
  const combos = [["core-byovd-edr-killer", "medcore", "crowdstrike"], ["core-byovd-edr-killer", "nexacorp", "mde"], ["core-dll-sideload", "globallogis", "crowdstrike"], ["net-c2-tunnel-connector-rdp-loopback", "medcore", "crowdstrike"]] as const;
  it("every row of a shift names one Explorer pid per host and user, as process or parent", () => {
    for (const [s, c, e] of combos) {
      const d = deal(s, c, e);
      const seen = new Map<string, Set<number>>();
      for (const { ev } of d.feed) {
        const p = ev.process;
        const u = (p?.user ?? "").split(BS).pop() || (ev.user_email ?? "").split("@")[0];
        if (!p || !ev.hostname || !u) continue;
        const k = `${String(ev.hostname).split(".")[0].toLowerCase()}|${u.toLowerCase()}`;
        const add = (pid?: number) => { if (pid !== undefined) (seen.get(k) ?? seen.set(k, new Set()).get(k)!).add(pid); };
        if (p.name?.toLowerCase() === "explorer.exe") add(p.pid);
        if (p.parent_name?.toLowerCase() === "explorer.exe") add(p.parent_pid);
      }
      expect([...seen].filter(([, v]) => v.size > 1).map(([k, v]) => `${s} ${c} ${k}: ${[...v].join(",")}`)).toEqual([]);
    }
  });
  it("the memory image of WS-MED-067 (WINWORD and SecuraPACS from company noise) lists one explorer.exe", () => {
    const d = deal("core-byovd-edr-killer", "medcore", "crowdstrike");
    const ps = table(d.view("WS-MED-067", "memory", d.lastOn("WS-MED-067") + 15 * 60_000), "windows.pslist")!;
    const ex = ps.rows.filter(r => String(r[2]).toLowerCase() === "explorer.exe");
    expect(ex.length).toBe(1);
    const kids = ps.rows.filter(r => ["winword.exe", "securapacs.exe"].includes(String(r[2]).toLowerCase()));
    expect(kids.length).toBeGreaterThan(0);
    expect(kids.every(r => r[1] === ex[0][0])).toBe(true);
  });
});

describe("T3V-033: a story the company cannot run is refused, not dealt empty", () => {
  it("net-c2-tunnel-connector-rdp-loopback runs on NexaCorp and MedCore only", () => {
    expect(resolveTeamStory("globallogis", "hard", "net-c2-tunnel-connector-rdp-loopback")).toBeNull();
    expect(resolveTeamStory("nexacorp", "hard", "net-c2-tunnel-connector-rdp-loopback")?.id).toBe("net-c2-tunnel-connector-rdp-loopback");
    expect(() => deal("net-c2-tunnel-connector-rdp-loopback", "globallogis", "crowdstrike")).toThrow(/not dealt on globallogis/);
  });
});
