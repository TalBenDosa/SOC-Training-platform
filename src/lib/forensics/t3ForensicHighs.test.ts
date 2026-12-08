// Tier-3 forensic audit, HIGH findings (T3V-007..022, 2026-12-09): each tool view reads the way the
// real tool prints it on the host the story ran on. Pinned on the pilot stories as a session deals them.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { processModules } from "@/lib/edr/modules";
import type { EdrProcess } from "@/lib/edr/investigations";
import { deal, table } from "./t3Deal.testkit";
import { sessionIdOf, volHivePath } from "./workbench";
import { regQuery } from "@/lib/edr/registry";
import { candidateIocs, capaOutput, flossOutput } from "@/lib/edr/staticLab";
import { buildInvestigationFromStory } from "@/lib/edr/fromLiveStory";
import { hostKey } from "@/lib/team/format";
import { runRtrCommand } from "@/lib/edr/rtr";
import { regTypeOf, serviceKindOf, serviceStartOf } from "@/lib/edr/fromLiveStory";
import { baselineRunKeys } from "@/lib/edr/hostBaseline";

const proc = (over: Partial<EdrProcess>): EdrProcess => ({ pid: 7000, ppid: 1, name: "x.exe", cmdline: "x.exe", user: "CORP\\u", path: "C:\\Program Files\\X\\x.exe", signed: true, startedAt: "-", verdict: "benign", ...over });

// ── Batch 1: DLL / memory views ──
describe("T3V-007: image bases and sizes", () => {
  const a = processModules(proc({ pid: 100, name: "a.exe", path: "C:\\Program Files\\A\\a.exe" }), { host: "WS-1" });
  const b = processModules(proc({ pid: 200, name: "b.exe", path: "C:\\Program Files\\B\\b.exe", network: [{ ts: "-", direction: "outbound", remote_ip: "203.0.113.9", remote_port: 443 }] }), { host: "WS-1" });
  it("stay inside the 64-bit user-mode range (below 0x7FFF'FFFFFFFF), 64 KB aligned", () => {
    for (const m of [...a, ...b]) {
      const v = BigInt(m._base);
      expect(v < 0x7fffffffffffn).toBe(true);
      expect(v >= 0x7ff600000000n).toBe(true);
      expect(v % 0x10000n).toBe(0n);
      expect(BigInt(m._size) % 0x1000n).toBe(0n);
    }
  });
  it("one base and one size per DLL on a host, across processes", () => {
    for (const m of a) {
      const o = b.find(x => x.path.toLowerCase() === m.path.toLowerCase());
      if (!o) continue;
      expect(o._base).toBe(m._base);
      expect(o._size).toBe(m._size);
    }
    const other = processModules(proc({ pid: 100, name: "a.exe", path: "C:\\Program Files\\A\\a.exe" }), { host: "WS-2" });
    expect(other.find(x => /ntdll/i.test(x.path))!._base).not.toBe(a.find(x => /ntdll/i.test(x.path))!._base);
  });
});

describe("T3V-008: windows.dlllist reads like Volatility 3", () => {
  const { byId, lastOn, view } = deal("core-dll-sideload", "nexacorp", "mde");
  const load = byId("csl05");
  const host = String(load.ev.hostname);
  const dl = table(view(host, "memory", lastOn(host) + 60_000), "windows.dlllist")!;
  it("has the plugin's columns, hex Base and Size, and LoadCount", () => {
    expect(dl.columns).toEqual(["PID", "Process", "Base", "Size", "Name", "Path", "LoadCount", "LoadTime", "File output"]);
    for (const r of dl.rows) {
      expect(String(r[2])).toMatch(/^0x[0-9a-f]+$/);
      expect(String(r[3])).toMatch(/^0x[0-9a-f]+$/);
      expect(typeof r[6]).toBe("number");
    }
  });
  it("lists the image first, then ntdll, KERNEL32, KERNELBASE, in load order", () => {
    const pid = load.ev.process!.pid;
    const mine = dl.rows.filter(r => r[0] === pid).map(r => String(r[4]));
    expect(mine.slice(0, 4)).toEqual(["Statement_Q3.exe", "ntdll.dll", "KERNEL32.DLL", "KERNELBASE.dll"]);
    expect(mine.at(-1)).toBe("libcurl.dll");                      // loaded at run time, after the static set
  });
});

describe("T3V-009: the module set fits the process", () => {
  it("a process that owns a connection has WS2_32 and mswsock", () => {
    const m = processModules(proc({ name: "svcupd.exe", path: "C:\\Users\\u\\AppData\\Local\\Temp\\svcupd.exe", network: [{ ts: "-", direction: "outbound", remote_ip: "203.0.113.9", remote_port: 443 }] })).map(x => x.path.toLowerCase());
    expect(m).toContain("c:\\windows\\system32\\ws2_32.dll");
    expect(m).toContain("c:\\windows\\system32\\mswsock.dll");
  });
  it("lsass.exe carries the LSA server and its authentication packages", () => {
    const m = processModules(proc({ name: "lsass.exe", path: "C:\\Windows\\System32\\lsass.exe" })).map(x => (x.path.split("\\").pop() ?? "").toLowerCase());
    for (const d of ["lsasrv.dll", "samsrv.dll", "msv1_0.dll", "kerberos.dll", "wdigest.dll"]) expect(m).toContain(d);
    expect(m).not.toContain("user32.dll");
  });
  it("MsMpEng.exe carries its platform DLLs from its own folder", () => {
    const dir = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24010.7-0\\";
    const m = processModules(proc({ name: "MsMpEng.exe", path: `${dir}MsMpEng.exe` })).map(x => x.path);
    expect(m).toContain(`${dir}MpSvc.dll`);
    expect(m).toContain(`${dir}MpClient.dll`);
  });
  it("the CLR sits only in .NET hosts, AMSI in System32", () => {
    const ps = processModules(proc({ name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" })).map(x => x.path.toLowerCase());
    expect(ps).toContain("c:\\windows\\system32\\amsi.dll");
    expect(ps).toContain("c:\\windows\\microsoft.net\\framework64\\v4.0.30319\\clr.dll");
    const native = processModules(proc({})).map(x => x.path.toLowerCase());
    expect(native.some(p => /\\clr\.dll$/.test(p))).toBe(false);
  });
});

// ── Batch 2: Windows internals ──
describe("T3V-020: pslist SessionId follows the account, not a name list", () => {
  it("services and service accounts in session 0, the user's processes and dwm in session 1, no-session processes N/A", () => {
    expect(sessionIdOf({ name: "spoolsv.exe", user: "NT AUTHORITY\\SYSTEM" })).toBe(0);
    expect(sessionIdOf({ name: "MsMpEng.exe", user: "NT AUTHORITY\\SYSTEM" })).toBe(0);
    expect(sessionIdOf({ name: "WmiPrvSE.exe", user: "NT AUTHORITY\\NETWORK SERVICE" })).toBe(0);
    expect(sessionIdOf({ name: "svchost.exe", user: "NT AUTHORITY\\LOCAL SERVICE" })).toBe(0);
    expect(sessionIdOf({ name: "dwm.exe", user: "Window Manager\\DWM-1" })).toBe(1);
    expect(sessionIdOf({ name: "winlogon.exe", user: "NT AUTHORITY\\SYSTEM" })).toBe(1);
    expect(sessionIdOf({ name: "Statement_Q3.exe", user: "NEXACORP\\d.levi" })).toBe(1);
    expect(sessionIdOf({ name: "System", user: "NT AUTHORITY\\SYSTEM" })).toBe("N/A");
    expect(sessionIdOf({ name: "smss.exe", user: "NT AUTHORITY\\SYSTEM" })).toBe("N/A");
  });
  it("on a dealt workstation every SYSTEM service sits in session 0", () => {
    const { lastOn, view } = deal("core-dll-sideload", "nexacorp", "mde");
    const ps = table(view("WS-FIN-0412", "memory", lastOn("WS-FIN-0412")), "windows.pslist")!;
    const sid = ps.columns.indexOf("SessionId");
    const row = (n: string) => ps.rows.find(r => String(r[2]).toLowerCase() === n);
    for (const n of ["spoolsv.exe", "msmpeng.exe", "services.exe", "lsass.exe"]) if (row(n)) expect(row(n)![sid]).toBe(0);
    if (row("dwm.exe")) expect(row("dwm.exe")![sid]).toBe(1);
    expect(row("system")![sid]).toBe("N/A");
  });
});

describe("T3V-021: boot-chain genealogy", () => {
  for (const [story, host] of [["net-c2-tunnel-connector-rdp-loopback", "SRV-NXC-APP03"], ["core-dll-sideload", "WS-FIN-0412"]] as const) {
    it(`${host}: services.exe under wininit.exe, explorer.exe under a PID that no longer exists`, () => {
      const { lastOn, view } = deal(story, "nexacorp", "mde");
      const ps = table(view(host, "memory", lastOn(host)), "windows.pslist")!;
      const pids = new Set(ps.rows.map(r => Number(r[0])));
      const byName = (n: string) => ps.rows.filter(r => String(r[2]).toLowerCase() === n);
      const wininit = byName("wininit.exe");
      expect(wininit.length).toBe(1);
      for (const s of [...byName("services.exe"), ...byName("lsass.exe")]) expect(Number(s[1])).toBe(Number(wininit[0][0]));
      for (const e of byName("explorer.exe")) { expect(Number(e[1])).not.toBe(0); expect(pids.has(Number(e[1]))).toBe(false); }
      // only the kernel's System process is a PID-0 child
      expect(ps.rows.filter(r => Number(r[1]) === 0).map(r => String(r[2]))).toEqual(["System"]);
    });
  }
});

describe("T3V-019: the OneDrive Run value points into the profile folder, not a UPN", () => {
  it("strips the UPN domain and the NetBIOS prefix", () => {
    const upn = baselineRunKeys({ name: "WS-OPS-2214", user: "l.ferreira@nexacorp.com" } as never).find(k => k.name === "OneDrive")!;
    expect(upn.data).toContain("C:\\Users\\l.ferreira\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe");
    expect(upn.data).not.toContain("@");
    const nb = baselineRunKeys({ name: "WS-OPS-2214", user: "NEXACORP\\l.ferreira" } as never).find(k => k.name === "OneDrive")!;
    expect(nb.data).toContain("C:\\Users\\l.ferreira\\");
  });
});

// ── Batch 3: registry and services ──
describe("T3V-012: printkey reads like Volatility 3", () => {
  const { byId, view } = deal("core-dll-sideload", "nexacorp", "mde");
  const w = byId("csl10");
  const host = String(w.ev.hostname);
  const pk = table(view(host, "memory", w.atMs + 60_000), "windows.registry.printkey")!;
  const col = (n: string) => pk.columns.indexOf(n);
  it("every value of a key carries the key's one Last Write Time (the newest write)", () => {
    const byKey = new Map<string, Set<string>>();
    for (const r of pk.rows) { const k = String(r[col("Key")]); if (!byKey.has(k)) byKey.set(k, new Set()); byKey.get(k)!.add(String(r[col("Last Write Time")])); }
    for (const [, times] of byKey) expect(times.size).toBe(1);
    const run = pk.rows.filter(r => /\\ntuser\.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\Run$/i.test(String(r[col("Key")])));
    expect(run.some(r => r[col("Name")] === "UpdateSvc")).toBe(true);
    const t = String(run[0][col("Last Write Time")]);
    expect(t).toContain(new Date(w.atMs).toISOString().slice(11, 19));
  });
  it("the Key column starts with the hive's own name, one spelling per key", () => {
    for (const r of pk.rows) expect(String(r[col("Key")])).toMatch(/^\\(REGISTRY\\MACHINE\\|SystemRoot\\System32\\Config\\|\?\?\\C:\\Users\\)/);
    const keys = [...new Set(pk.rows.map(r => String(r[col("Key")])))];
    expect(new Set(keys.map(k => k.toLowerCase())).size).toBe(keys.length);
    for (const r of pk.rows) expect(String(r[col("Key")])).not.toMatch(/^HKEY_/);
  });
  it("one hive offset per hive, page aligned", () => {
    for (const r of pk.rows) expect(BigInt(String(r[col("Hive Offset")])) % 0x1000n).toBe(0n);
  });
  it("volHivePath maps the hives and resolves CurrentControlSet", () => {
    expect(volHivePath("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\mgdsrv", "u").key).toBe("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\mgdsrv");
    expect(volHivePath("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "u").key).toBe("\\SystemRoot\\System32\\Config\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    expect(volHivePath("HKEY_CURRENT_USER\\Software\\Classes\\CLSID", "u").hive).toBe("\\??\\C:\\Users\\u\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat");
  });
});

describe("T3V-013: a policy dword is typed REG_DWORD and is not an autostart", () => {
  for (const [company, edr] of [["nexacorp", "mde"], ["globallogis", "crowdstrike"], ["medcore", "crowdstrike"]] as const) {
    it(`${company}/${edr}: DisableAntiSpyware`, () => {
      const { byId, view, inv } = deal("core-byovd-edr-killer", company, edr);
      const w = byId("cbv11");
      const host = String(w.ev.hostname);
      const at = w.atMs + 60_000;
      const q = regQuery(inv(host, at), "\"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\" /v DisableAntiSpyware");
      expect(q).toMatch(/DisableAntiSpyware\s+REG_DWORD\s+0x1/);
      const pk = table(view(host, "memory", at), "windows.registry.printkey")!;
      const row = pk.rows.find(r => r[4] === "DisableAntiSpyware")!;
      expect(row[2]).toBe("REG_DWORD");
      expect(row[5]).toBe("1");
      const auto = table(view(host, "triage", at), "autoruns")!;
      expect(auto.rows.some(r => r[1] === "DisableAntiSpyware")).toBe(false);
      const runQ = runRtrCommand("reg query Run", { inv: inv(host, at), killed: new Set(), isolated: false })!.out;
      expect(runQ).not.toContain("DisableAntiSpyware");
    });
  }
  it("regTypeOf reads Sysmon's DWORD Details and keeps a Run command REG_SZ", () => {
    expect(regTypeOf({}, "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential", "DWORD (0x00000001)")).toEqual({ type: "REG_DWORD", data: "0x1" });
    expect(regTypeOf({}, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Updater", "C:\\x.exe").type).toBe("REG_SZ");
    expect(regTypeOf({ RegistryValueType: "Dword" }, "HKLM\\X", "Y", "5")).toEqual({ type: "REG_DWORD", data: "0x5" });
  });
});

describe("T3V-014: drivers are kernel drivers and start types are the SCM's", () => {
  it("serviceKindOf / serviceStartOf map 7045 text", () => {
    expect(serviceKindOf("kernel mode driver")).toBe("kernel");
    expect(serviceKindOf("user mode service")).toBe("own");
    expect(serviceStartOf("demand start")).toBe("DEMAND_START");
    expect(serviceStartOf("auto start")).toBe("AUTO_START");
  });
  for (const [company, edr] of [["nexacorp", "mde"], ["globallogis", "crowdstrike"]] as const) {
    it(`${company}/${edr}: mgdsrv and KMHLPSVC read as kernel drivers everywhere`, () => {
      const { byId, view, inv, lastOn } = deal("core-byovd-edr-killer", company, edr);
      const host = String(byId("cbv04").ev.hostname);
      const at = lastOn(host) + 60_000;
      const sv = table(view(host, "memory", at), "windows.svcscan")!;
      expect(sv.columns).toEqual(["Offset", "Order", "PID", "Start", "State", "Type", "Name", "Display", "Binary", "Binary (Registry)", "Dll"]);
      for (const n of ["mgdsrv", "KMHLPSVC"]) {
        const r = sv.rows.find(x => x[6] === n)!;
        expect(r[5]).toBe("SERVICE_KERNEL_DRIVER");
        expect(r[3]).toBe("SERVICE_DEMAND_START");
        expect(r[2]).toBe("N/A");
        expect(r[8]).toBe(`\\Driver\\${n}`);
      }
      const i = inv(host, at);
      const qc = runRtrCommand("sc qc mgdsrv", { inv: i, killed: new Set(), isolated: false })!.out;
      expect(qc).toMatch(/TYPE\s+: 1\s+KERNEL_DRIVER/);
      expect(qc).toMatch(/START_TYPE\s+: 3\s+DEMAND_START/);
      const reg = regQuery(i, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\mgdsrv");
      expect(reg).toMatch(/Type\s+REG_DWORD\s+0x1\b/);
      expect(reg).not.toMatch(/ObjectName/);
      // `sc query` lists Win32 services by default; the driver shows with type= driver.
      expect(runRtrCommand("sc query", { inv: i, killed: new Set(), isolated: false })!.out).not.toContain("SERVICE_NAME: mgdsrv");
      expect(runRtrCommand("sc query type= driver", { inv: i, killed: new Set(), isolated: false })!.out).toContain("SERVICE_NAME: mgdsrv");
    });
  }
  it("an auto-start service from 7045 shows SERVICE_AUTO_START", () => {
    const { rows, view, lastOn } = deal("net-c2-tunnel-connector-rdp-loopback", "nexacorp", "mde");
    const svcRow = rows.find(x => /auto start/i.test(String((x.r.ev.raw as Record<string, unknown> | undefined)?.["winlog.event_data.StartType"] ?? "")));
    if (!svcRow) return;
    const host = String(svcRow.r.ev.hostname);
    const name = String((svcRow.r.ev.raw as Record<string, unknown>)["winlog.event_data.ServiceName"]);
    const sv = table(view(host, "memory", lastOn(host) + 60_000), "windows.svcscan")!;
    expect(sv.rows.find(x => x[6] === name)![3]).toBe("SERVICE_AUTO_START");
  });
});

// ── Batch 4: network ──
describe("T3V-015/016: one socket model across netscan and netstat, no resolver pseudo-sockets", () => {
  for (const [story, company, edr] of [["core-dll-sideload", "nexacorp", "mde"], ["core-dll-sideload", "globallogis", "crowdstrike"], ["net-c2-tunnel-connector-rdp-loopback", "nexacorp", "mde"]] as const) {
    it(`${story} ${company}/${edr}`, () => {
      const d = deal(story, company, edr);
      const hosts = [...new Set(d.rows.map(x => String(x.r.ev.hostname)).filter(h => !/^(-|undefined)$/.test(h)))];
      let checked = 0;
      for (const host of hosts) {
        const at = d.lastOn(host) + 60_000;
        const v = d.view(host, "memory", at);
        const ns = table(v, "windows.netscan");
        if (!ns) continue;
        const i = d.inv(host, at);
        const out = runRtrCommand("netstat -ano", { inv: i, killed: new Set(), isolated: false })!.out;
        const lines = out.split("\n").map(l => l.trim().split(/\s+/)).filter(p => /^(TCP|UDP)$/.test(p[0]));
        // every netstat row is a netscan row: same proto, local port and owner pid
        const nsKey = new Set(ns.rows.map(r => `${String(r[1]).slice(0, 3)}|${r[3]}|${r[7]}`));
        for (const p of lines) {
          const lport = Number(p[1].split(":").pop());
          const pid = Number(p[p.length - 1]);
          expect(nsKey.has(`${p[0]}|${lport}|${pid}`), `${host}: ${p.join(" ")}`).toBe(true);
          checked++;
        }
        // and the other way round for non-closed sockets
        const nsOpen = ns.rows.filter(r => r[6] !== "CLOSED");
        expect(nsOpen.length).toBe(lines.length);
        for (const r of ns.rows) {
          expect(String(r[4])).not.toBe("resolver");
          if (String(r[1]).startsWith("UDP")) { expect(r[4]).toBe("*"); expect(r[5]).toBe(0); expect(r[6]).toBe(""); }
        }
        expect(out).not.toContain("resolver");
        expect(runRtrCommand("netstat", { inv: i, killed: new Set(), isolated: false })!.out).not.toContain("resolver");
      }
      expect(checked).toBeGreaterThan(0);
    });
  }
  it("FLOSS decodes a looked-up name without a :53 endpoint", () => {
    const s = { name: "x.exe", sha256: "ab".repeat(32), signed: false, net: [
      { ts: "10:00:00", domain: "c2.example", ip: "resolver", port: 53, application: "DNS" },
      { ts: "10:00:01", domain: "c2.example", ip: "203.0.113.5", port: 443, application: "TLS" },
      { ts: "10:01:01", domain: "c2.example", ip: "203.0.113.5", port: 443, application: "TLS" },
    ], touched: [], exports: [], isPe: true, isDll: false, wroteRunKey: false, path: "x.exe", sizeBytes: 4096 } as unknown as Parameters<typeof flossOutput>[0];
    const f = flossOutput(s);
    expect(f).not.toContain(":53");
    expect(f).toContain("c2.example:443");
    expect(f).toContain("sleep 60000");
    expect(candidateIocs(s).map(x => x.value)).not.toContain("resolver");
  });
});

// ── Batch 5: Linux views, agents, leaks, sensor state, capa ──
describe("T3V-010: a Linux host gets Linux views only", () => {
  const d = deal("web-inj-proto-shell", "nexacorp", "mde");
  const host = "web-charts-01";
  const at = d.lastOn(host) + 60_000;
  it("memory: linux.pslist / psaux / sockstat / bash, nothing Windows", () => {
    const v = d.view(host, "memory", at);
    const plugins = v.tables.map(t => t.plugin);
    expect(plugins).toEqual(["linux.pslist", "linux.psaux", "linux.sockstat", "linux.bash"]);
    const ps = table(v, "linux.pslist")!;
    expect(ps.columns).toEqual(["OFFSET (V)", "PID", "TID", "PPID", "COMM", "UID", "GID", "EUID", "EGID", "CREATION TIME", "File output"]);
    for (const r of ps.rows) expect(String(r[4]).length).toBeLessThanOrEqual(15);
    const txt = JSON.stringify(v.tables);
    expect(txt).not.toMatch(/SessionId|Wow64|\.dll|HKEY_|svchost/i);
  });
  it("triage: cron, systemd, authorized_keys, auth/audit; no Prefetch, autoruns or EVTX", () => {
    const v = d.view(host, "triage", at);
    const plugins = v.tables.map(t => t.plugin);
    expect(plugins).toEqual(["linux.crontab", "linux.services", "linux.authorized_keys", "linux.logs"]);
    expect(JSON.stringify(v.tables)).not.toMatch(/\.pf\b|Prefetch|hayabusa|Run key|WinDefend/i);
  });
  it("the EDR Modules tab lists no Windows DLLs for a Linux process", () => {
    const i = d.inv(host, at);
    for (const p of i.processes) expect(processModules(p, { host, linux: true })).toEqual([]);
    const node = i.processes.find(p => /node/i.test(p.name));
    if (node) expect(processModules(node, { host })).toEqual([]);
  });
});

describe("T3V-011: the agent follows the session's EDR product and the host OS", () => {
  it("MDE on Linux is wdavdaemon under mdatp, never falcon-sensor", () => {
    const d = deal("web-inj-proto-shell", "nexacorp", "mde");
    const i = d.inv("web-charts-01", d.lastOn("web-charts-01") + 60_000);
    const ps = runRtrCommand("ps", { inv: i, killed: new Set(), isolated: false })!.out;
    expect(ps).toContain("wdavdaemon");
    expect(ps).not.toContain("falcon-sensor");
  });
  it("Sophos hosts run the Sophos agent and its service", () => {
    const d = deal("core-dll-sideload", "globallogis", "sophos");
    const host = String(d.byId("csl05").ev.hostname);
    const i = d.inv(host, d.lastOn(host) + 60_000);
    expect(i.edrAgent?.name).toBe("SEDService.exe");
    expect(runRtrCommand("ps", { inv: i, killed: new Set(), isolated: false })!.out).toContain("SEDService.exe");
    expect(runRtrCommand("sc query", { inv: i, killed: new Set(), isolated: false })!.out).toContain("Sophos Endpoint Defense Service");
  });
  it("a Sysmon-only host (no EDR product in the session) runs Sysmon64 and no EDR agent", () => {
    const d = deal("core-dll-sideload", "globallogis", "sophos");
    const host = String(d.byId("csl05").ev.hostname);
    const sysmonRows = d.feed.filter(r => hostKey(String(r.ev.hostname)) === hostKey(host) && r.ev.source === "sysmon").map(r => r.ev);
    if (!sysmonRows.length) return;
    const i = buildInvestigationFromStory({ id: "x", title: host, events: sysmonRows, iocTruth: null })!;
    expect(i.edrAgent).toBeUndefined();
    expect(i.sysmon).toBe(true);
    const ps = runRtrCommand("ps", { inv: i, killed: new Set(), isolated: false })!.out;
    expect(ps).toContain("Sysmon64.exe");
    expect(ps).not.toMatch(/MsSense|CSFalcon|SentinelAgent|SEDService/);
    expect(runRtrCommand("sc query", { inv: i, killed: new Set(), isolated: false })!.out).toContain("SERVICE_NAME: Sysmon64");
  });
});

describe("T3V-017: no judgement words in raw views", () => {
  it("autoruns and RTR wmi carry the consumer's fields only", () => {
    const d = deal("core-dll-sideload", "nexacorp", "mde");
    const host = String(d.byId("csl05").ev.hostname);
    const at = d.lastOn(host) + 60_000;
    const auto = JSON.stringify(table(d.view(host, "triage", at), "autoruns"));
    const wmi = runRtrCommand("wmi", { inv: d.inv(host, at), killed: new Set(), isolated: false })!.out;
    for (const s of [auto, wmi]) expect(s).not.toMatch(/benign|malicious|suspicious|built-in/i);
  });
});

describe("T3V-018: the sensor state and the kernel module list follow the EDR killer", () => {
  for (const [company, edr, agent] of [["nexacorp", "mde", "MsSense.exe"], ["globallogis", "crowdstrike", "CSFalconService.exe"]] as const) {
    it(`${company}/${edr}`, () => {
      const d = deal("core-byovd-edr-killer", company, edr);
      const off = d.byId("cbv11a");
      const host = String(d.byId("cbv05").ev.hostname);
      const before = d.view(host, "memory", off.atMs - 1);
      const after = d.view(host, "memory", off.atMs + 60_000);
      const names = (v: typeof before) => table(v, "windows.pslist")!.rows.map(r => String(r[2]));
      expect(names(before)).toContain(agent);
      expect(names(after)).not.toContain(agent);
      const svc = (v: typeof before) => table(v, "windows.svcscan")!.rows.find(r => String(r[8] === "N/A" ? r[9] : r[8]).includes(agent))!;
      expect(svc(before)[4]).toBe("SERVICE_RUNNING");
      expect(svc(after)[4]).toBe("SERVICE_STOPPED");
      // windows.modules: the vulnerable driver appears from its load time, with the loader's \??\ path.
      const mods = (v: typeof before) => table(v, "windows.modules")!;
      expect(mods(after).columns).toEqual(["Offset", "Base", "Size", "Name", "Path", "File output"]);
      const rw = mods(after).rows.find(r => /^rwdrv\.sys$/i.test(String(r[3])))!;
      expect(String(rw[4])).toMatch(/^\\\?\?\\C:\\Users\\.+\\rwdrv\.sys$/i);
      expect(String(rw[1])).toMatch(/^0xfffff80[0-7][0-9a-f]{8}$/);
      expect(mods(after).rows[0][3]).toBe("ntoskrnl.exe");
      const load = d.byId("cbv05");
      expect(mods(d.view(host, "memory", load.atMs - 1)).rows.some(r => /^rwdrv\.sys$/i.test(String(r[3])))).toBe(false);
    });
  }
});

describe("T3V-022: capa rules come from mandiant/capa-rules", () => {
  // name -> namespace, from the rule files' meta (github.com/mandiant/capa-rules, fetched 2026-12-09)
  const REAL: Record<string, string> = {
    "connect to HTTP server": "communication/http/client", "send HTTP request": "communication/http/client",
    "send data on socket": "communication/socket/send", "receive data on socket": "communication/socket/receive",
    "gather chrome based browser login information": "collection/browser", "read file on Windows": "host-interaction/file-system/read",
    "write file on Windows": "host-interaction/file-system/write", "persist via Run registry key": "persistence/registry/run",
    "parse PE header": "load-code/pe", "link function at runtime on Windows": "linking/runtime-linking",
  };
  it("every capability line names a real rule with its namespace", () => {
    const s = { name: "x.exe", path: "x.exe", sha256: "cd".repeat(32), signed: false, sizeBytes: 4096, isPe: true, isDll: false, exports: [], wroteRunKey: true,
      touched: ["C:\\Users\\u\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"],
      net: [{ ts: "10:00:00", domain: "c2.example", ip: "203.0.113.5", port: 443, application: "TLS" }, { ts: "10:00:05", ip: "203.0.113.6", port: 4444, application: "tcp" }] } as unknown as Parameters<typeof capaOutput>[0];
    const out = capaOutput(s).split("\n");
    const start = out.findIndex(l => l.startsWith("Capability"));
    const caps = out.slice(start + 2).filter(l => l && !/^capa reports|^match many/.test(l));
    expect(caps.length).toBeGreaterThan(5);
    for (const l of caps) {
      const name = Object.keys(REAL).find(n => l.startsWith(n + " "));
      expect(name, l).toBeDefined();
      expect(l.trim().endsWith(REAL[name!])).toBe(true);
    }
    expect(out.join("\n")).toContain("Shared Modules T1129");
    expect(out.join("\n")).not.toMatch(/HTTP\/HTTPS server|send and receive|resolve API by name|export a DLL entry point/);
  });
});

// ── Re-check follow-ups (render kit, 2026-12-09) ──
describe("T3V-021 follow-up: only System has PPID 0 on any dealt Windows host", () => {
  for (const [company, edr] of [["nexacorp", "mde"], ["globallogis", "crowdstrike"], ["medcore", "crowdstrike"]] as const) {
    it(`core-dll-sideload ${company}/${edr}: every host`, () => {
      const d = deal("core-dll-sideload", company, edr);
      for (const host of [...new Set(d.rows.map(x => String(x.r.ev.hostname)))]) {
        const ps = table(d.view(host, "memory", d.lastOn(host) + 60_000), "windows.pslist");
        if (!ps) continue;
        expect(ps.rows.filter(r => Number(r[1]) === 0).map(r => String(r[2])), host).toEqual(["System"]);
      }
    });
  }
});
describe("T3V-011 follow-up: a host whose own rows are Sysmon only still runs the session's EDR agent", () => {
  it("globallogis/crowdstrike WS-GL-ACC-04", () => {
    const d = deal("core-dll-sideload", "globallogis", "crowdstrike");
    const host = [...new Set(d.rows.map(x => String(x.r.ev.hostname)))].find(h => d.feed.filter(r => hostKey(String(r.ev.hostname)) === hostKey(h)).every(r => r.ev.source === "sysmon"));
    if (!host) return;
    const i = d.inv(host, d.lastOn(host) + 60_000);
    expect(i.edrAgent?.name).toBe("CSFalconService.exe");
    expect(i.sysmon).toBe(true);
  });
});
describe("T3V-010 follow-up: an empty collection lists no OS-specific artifacts", () => {
  it("web-charts-01 before its first row", () => {
    const d = deal("web-inj-proto-shell", "nexacorp", "mde");
    const host = String(d.rows[0].r.ev.hostname);
    const first = Math.min(...d.rows.filter(x => hostKey(String(x.r.ev.hostname)) === hostKey(host)).map(x => x.r.atMs));
    const v = d.view(host, "triage", first - 1);
    expect(v.tables.map(t => t.plugin)).toEqual(["none"]);
  });
});
