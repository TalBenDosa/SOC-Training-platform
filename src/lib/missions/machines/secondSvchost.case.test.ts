// The Second Svchost case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (svchost rules hold for every genuine host, times
//    are ordered, the acquisition record's hash is the image's, netscan owners exist);
//  - the commands a learner would run with `vol` produce exactly the answers the missions accept;
//  - the image is fictional (documentation and private addresses, no real domains) and has no em dashes.
import { describe, it, expect } from "vitest";
import { buildSecondSvchost, buildSecondSvchostMemory, SECOND_SVCHOST_INTERNAL as I } from "./secondSvchost";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import { SECOND_SVCHOST_M1, SECOND_SVCHOST_M2, SECOND_SVCHOST_M3, SECOND_SVCHOST_M4, SECOND_SVCHOST_M5 } from "../rooms/secondSvchost";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildSecondSvchost();
const mem = buildSecondSvchostMemory();
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const vol = (args: string) => sh(`vol -q -f mem.raw ${args}`);
/** Table rows of a quick-rendered plugin, split on tabs (banner, header and blank line dropped). */
const rows = (args: string) => vol(args).split("\n").slice(3).filter(Boolean).map(l => l.split("\t"));
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const first = (task: MissionTask, step: string, id: string) => field(task, step, id).accept[0];

describe("second-svchost image: realism and consistency", () => {
  it("is registered, deterministic and opts into vol", () => {
    expect(machineIds()).toContain("second-svchost");
    expect(JSON.stringify(getMachine("second-svchost"))).toBe(JSON.stringify(buildSecondSvchost()));
    expect(image.tools).toContain("vol");
  });

  it("the acquisition record's SHA-256 is the image's", () => {
    const hash = sh("sha256sum mem.raw").split(/\s+/)[0];
    expect(sh("grep SHA-256 acquisition.txt")).toContain(hash);
    expect(sh("ls -l mem.raw")).toMatch(/ 18253611008 Nov 19 10:42 mem\.raw$/);
  });

  it("windows.info names a Windows 10 x64 kernel and the capture time", () => {
    const out = vol("windows.info");
    expect(out).toMatch(/^Volatility 3 Framework 2\.7\.0\n\nVariable\tValue\n\n/);
    expect(out).toContain("Major/Minor\t15.19041");
    expect(out).toContain("SystemTime\t2026-11-19 10:41:27+00:00");
  });

  it("every genuine svchost.exe passes the six rules; exactly one svchost fails them", () => {
    const procs = mem.procs.filter(p => p.listed && p.name === "svchost.exe");
    const scm = new Map<number, string[]>();
    for (const s of mem.services) if (s[2] !== null) scm.set(s[2], [...(scm.get(s[2]) ?? []), s[6]]);
    const bad = procs.filter(p => {
      const sids = mem.sidSets[p.sids!].map(([s]) => (s === "$USER" ? p.user : s));
      const perUser = /UnistackSvcGroup/.test(p.cmd ?? "");
      return !(p.ppid === 720
        && /^C:\\WINDOWS\\system32\\svchost\.exe -k \S+( -p)?( -s \S+)?$/.test(p.cmd ?? "")
        && (p.session === 0 || perUser)
        && (["S-1-5-18", "S-1-5-19", "S-1-5-20"].includes(sids[0]!) || perUser)
        && (scm.get(p.pid)?.length ?? 0) > 0
        && (p.extra ?? []).length > 0);
    }).map(p => p.pid);
    expect(bad).toEqual([6904]);
    expect(procs.length).toBeGreaterThan(40);
    expect(mem.procs.filter(p => p.listed).length).toBeGreaterThanOrEqual(80);
  });

  it("time and parentage are coherent: no process starts before its listed parent; netscan owners exist", () => {
    const byPid = new Map(mem.procs.map(p => [p.pid, p]));
    const early: string[] = [];
    for (const p of mem.procs) {
      const parent = byPid.get(p.ppid);
      // Registry is created a moment before System's own timestamp, as on every Windows 10 image.
      if (parent && p.name !== "Registry" && Date.parse(p.create) < Date.parse(parent.create)) early.push(`${p.pid} before ${p.ppid}`);
      if (Date.parse(p.create) > Date.parse("2026-11-19T10:41:27Z")) early.push(`${p.pid} after the capture`);
    }
    expect(early).toEqual([]);
    const ownerless = mem.net.filter(c => c[7] !== null && !byPid.get(c[7])?.listed).map(c => c[0]);
    expect(ownerless).toEqual([]);
  });

  it("is fictional: documentation and private addresses only, no real domains, no em dashes, no label that names a finding", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.|0\.0\.0\.0$)/.test(ip) || /^(4\.18\.|25\.201\.|6\.0\.|142\.0\.|7\.4\.)/.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    const domains = [...new Set([...blob.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|ru|cn|info|biz|xyz|top))\b/gi)].map(m => m[1].toLowerCase()))];
    // "Microsoft.NET" is the .NET Framework's own folder under C:\Windows, not a domain.
    expect(domains.filter(d => d !== "microsoft.net")).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    // Labels: every name and string in the evidence (the placeholder bytes of mem.raw aside).
    const labels = JSON.stringify({ ...image, files: { ...image.files, [`/cases/second-svchost/mem.raw`]: { ...image.files["/cases/second-svchost/mem.raw"], content: "" } } });
    expect(labels).not.toMatch(/malicious|attacker|implant|backdoor|injected|beacon|\bc2\b|payload|evil/i);
  });
});

describe("second-svchost: the learner's commands give the missions' answers", () => {
  it("m1: one svchost.exe has a parent other than services.exe, and that parent is not in pslist", () => {
    const odd = sh(`vol -q -f mem.raw windows.pslist | awk -F'\\t' '$3 == "svchost.exe" && $2 != 720 {print $1, $2}'`);
    expect(odd).toBe(`${first(SECOND_SVCHOST_M1, "which", "pid")} ${first(SECOND_SVCHOST_M1, "which", "ppid")}`);
    expect(rows("windows.pslist").some(r => r[0] === "5732")).toBe(false);
    expect(rows("windows.pslist").find(r => r[2] === "services.exe")![0]).toBe("720");
    // pstree draws it as a root of its own
    expect(vol("windows.pstree").split("\n").find(l => /^\d+\t5732\t/.test(l))).toMatch(/^6904\t5732\tsvchost\.exe\t/);
    // the red herrings are children of services.exe
    for (const pid of ["9872", "4604", "4652"]) expect(rows(`windows.pslist --pid ${pid}`)[0][1]).toBe("720");
  });

  it("m1: session, token, claimed service and svcscan all fail for 6904 and pass for its look-alike", () => {
    expect(rows("windows.pslist --pid 6904")[0][6]).toBe(first(SECOND_SVCHOST_M1, "proofs", "session"));
    expect(rows("windows.getsids --pid 6904")[0][3]).toBe(first(SECOND_SVCHOST_M1, "proofs", "account"));
    expect(rows("windows.getsids --pid 6904").map(r => r[3])).toContain("Medium Mandatory Level");
    expect(rows("windows.cmdline --pid 6904")[0][2]).toBe("C:\\Windows\\System32\\svchost.exe -k netsvcs -s UsoSyncSvc");
    expect(rows("windows.cmdline --pid 2904")[0][2]).toBe("C:\\WINDOWS\\system32\\svchost.exe -k netsvcs -p -s UsoSvc");
    expect(field(SECOND_SVCHOST_M1, "proofs", "service").accept).toEqual(["UsoSyncSvc"]);
    expect(sh("vol -q -f mem.raw windows.svcscan | grep -c -w 6904")).toBe(first(SECOND_SVCHOST_M1, "proofs", "rows"));
    expect(sh("vol -q -f mem.raw windows.svcscan | grep -ci UsoSync")).toBe("0");
    expect(sh("vol -q -f mem.raw windows.svcscan | grep -w 9872")).toMatch(/\twuauserv\tWindows Update\t/);
    expect(sh("vol -q -f mem.raw windows.svcscan | grep -w 4652")).toMatch(/\tWpnUserService_4c1f2\t/);
  });

  it("m2: psscan recovers the exited loader, its parent Word, Word's parent Outlook and the document", () => {
    const r = rows("windows.psscan").find(x => x[0] === "5732")!;
    expect(r[2]).toBe("rundll32.exe");
    expect(r[1]).toBe(first(SECOND_SVCHOST_M2, "chain", "grandparent"));
    expect(r[4]).toBe("0");
    expect(r[8]).toBe("2026-11-18 09:14:37.000000 UTC");
    expect(r[9]).toBe("2026-11-18 09:14:41.000000 UTC");
    expect(first(SECOND_SVCHOST_M2, "first", "time")).toBe("2026-11-18 09:14:37");
    expect(first(SECOND_SVCHOST_M2, "first", "life")).toBe("4");
    expect(rows("windows.pslist --pid 7368")[0][1]).toBe("6024");
    expect(rows("windows.pslist --pid 6024")[0][2]).toBe(first(SECOND_SVCHOST_M2, "chain", "above"));
    expect(rows("windows.cmdline --pid 7368")[0][2]).toContain(`\\${first(SECOND_SVCHOST_M2, "chain", "doc")}"`);
    expect(sh("vol -q -f mem.raw windows.dlllist --pid 7368 | grep -c VBE7.DLL")).toBe("1");
    expect(vol("windows.cmdline --pid 5732").split("\n").slice(3).filter(Boolean)).toEqual([]);
  });

  it("m3: malfind shows the PE region and the stub in 6904, and no module in dlllist covers either", () => {
    const hits = rows("windows.malfind").filter(x => x[4] === "VadS");
    expect([...new Set(hits.map(h => h[0]))].sort()).toEqual(["3104", "6904"]);
    const pe = hits.find(h => h[0] === "6904" && h[9] === "MZ header")!;
    expect(pe[2]).toBe(first(SECOND_SVCHOST_M3, "region", "base"));
    expect(pe[5]).toBe(first(SECOND_SVCHOST_M3, "region", "protection"));
    expect(pe[2]).toBe(`0x${I.IMPLANT_DLL.toString(16)}`);
    const mods = rows("windows.dlllist --pid 6904").map(m => [parseInt(m[2], 16), parseInt(m[3], 16)]);
    for (const start of [I.IMPLANT_DLL, I.IMPLANT_STUB]) expect(mods.some(([b, s]) => start >= b && start < b + s)).toBe(false);
    expect(vol("windows.malfind --pid 6904")).toContain("mov\trax, qword ptr gs:[0x60]");
  });

  it("m3: the other hits are the .NET updater's JIT memory", () => {
    expect(first(SECOND_SVCHOST_M3, "noise", "pid")).toBe("3104");
    expect(sh("vol -q -f mem.raw windows.dlllist --pid 3104 | grep -c -e clrjit.dll -e clr.dll")).toBe("2");
    expect(vol("windows.malfind --pid 3104")).not.toContain("MZ header");
    expect(sh("vol -q -f mem.raw windows.svcscan | grep -w 3104")).toMatch(/\tMDLinkUpdate\t/);
  });

  it("m4: netscan ties 6904 to one address on 443 about every five minutes", () => {
    const conns = rows("windows.netscan").filter(r => r[7] === "6904");
    expect(new Set(conns.map(r => `${r[4]}:${r[5]}`))).toEqual(new Set([`${first(SECOND_SVCHOST_M4, "c2", "ip")}:${first(SECOND_SVCHOST_M4, "c2", "port")}`]));
    expect(conns.filter(r => r[6] === "ESTABLISHED").length).toBe(1);
    const t = conns.map(r => Date.parse(r[9].replace(" UTC", "Z").replace(" ", "T"))).sort((a, b) => a - b);
    const gaps = t.slice(1).map((x, i) => (x - t[i]) / 60000);
    for (const g of gaps) expect(Math.abs(g - Number(first(SECOND_SVCHOST_M4, "c2", "interval")))).toBeLessThan(0.1);
    // the sort the worked answer uses gives them in time order
    expect(sh("vol -q -f mem.raw windows.netscan | grep -w 6904 | sort -k10,11 | tail -1")).toMatch(/\tESTABLISHED\t6904\t/);
  });

  it("m4: filescan finds the loader; the user's Run key relaunches it; the svchost holds handles to both", () => {
    expect(sh("vol -q -f mem.raw windows.filescan | grep -i devicesync | grep -c dsynchost.dll")).toBe("1");
    const run = sh(`vol -q -f mem.raw windows.registry.printkey --key 'Software\\Microsoft\\Windows\\CurrentVersion\\Run' | grep DeviceSync`);
    expect(run).toContain(`\t${first(SECOND_SVCHOST_M4, "persist", "value")}\t`);
    expect(run).toContain(first(SECOND_SVCHOST_M4, "persist", "loader"));
    expect(run).toMatch(/^2026-11-18 09:14:55\.000000 UTC\t0xb20c4cd8e000\tREG_SZ\t\\\?\?\\C:\\Users\\c\.baumann\\ntuser\.dat\\/);
    expect(sh(`vol -q -f mem.raw windows.registry.printkey --key 'Microsoft\\Windows\\CurrentVersion\\Run' | grep -c DeviceSync`)).toBe("0");
    const h = vol("windows.handles --pid 6904");
    expect(h).toContain("\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync");
    expect(h).toMatch(/USER\\S-1-5-21-[\d-]+-2417\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN/);
  });

  it("every mission's solution passes and the traps coach", () => {
    for (const m of [SECOND_SVCHOST_M1, SECOND_SVCHOST_M2, SECOND_SVCHOST_M3, SECOND_SVCHOST_M4, SECOND_SVCHOST_M5]) expect(m.machine).toBe("second-svchost");
    const g = gradeMissionStep(SECOND_SVCHOST_M1, 0, { values: { pid: "9872", ppid: "720", meaning: "It is services.exe, as for every service host" } }, 1, 0);
    expect(g.ok && !g.correct).toBe(true);
    const fields = g.ok ? (g.reveal.fields as { id: string; say?: string }[]) : [];
    expect(fields.find(f => f.id === "pid")!.say).toMatch(/Windows Update/);
    const ok = gradeMissionStep(SECOND_SVCHOST_M4, 1, { values: { loader: "\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll", value: "devicesynchost", where: field(SECOND_SVCHOST_M4, "persist", "where").accept[0] } }, 1, 0);
    expect(ok.ok && ok.correct).toBe(true);
    const base = gradeMissionStep(SECOND_SVCHOST_M3, 0, { values: { base: "21F4A6B0000", protection: "PAGE_EXECUTE_READWRITE", dlllist: field(SECOND_SVCHOST_M3, "region", "dlllist").accept[0] } }, 1, 0);
    expect(base.ok && base.correct).toBe(true);
  });
});
