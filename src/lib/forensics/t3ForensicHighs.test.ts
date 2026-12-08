// Tier-3 forensic audit, HIGH findings (T3V-007..022, 2026-12-09): each tool view reads the way the
// real tool prints it on the host the story ran on. Pinned on the pilot stories as a session deals them.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { processModules } from "@/lib/edr/modules";
import type { EdrProcess } from "@/lib/edr/investigations";
import { deal, table } from "./t3Deal.testkit";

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
