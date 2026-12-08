// The Day After (quiet-installer-returns), checked end to end on the workstation itself:
//  - the evidence continues the first case's: every event of the first collection is still there
//    with its record id (Sysmon only from Friday's boot, after the wrap), and the new events follow
//    in each channel's native schema, in record and time order;
//  - the CSV is the EvtxECmd parse of the six .evtx files;
//  - the commands a learner would run (grep on the CSV, chainsaw, hayabusa) produce exactly the
//    answers the missions accept, and the traps are what the wrong reading gives;
//  - the Sigma reference rule passes its own bench, and the starter and a hash rule fail it;
//  - the image is fictional and inert.
import { describe, it, expect } from "vitest";
import { buildQuietInstallerReturns, QUIET_INSTALLER_RETURNS_INTERNAL as I } from "./quietInstallerReturns";
import { buildQuietInstaller } from "./quietInstaller";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import { evtxecmdCsv, type EvtxRecord } from "@/lib/machine/tools/evtx";
import { QIR, QIR_M1, QIR_M2, QIR_M3, QIR_M4, QIR_M5, QIR_M6, QIR_M7 } from "../rooms/quietInstallerReturns";
import { QI } from "../rooms/quietInstaller";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildQuietInstallerReturns();
const BASE = "/cases/quiet-installer-returns";
const L = "LAP-021/C/Windows/System32/winevt/Logs";
const CSV = "EvtxECmd/20261123084907_EvtxECmd_Output.csv";
const HUNT = `chainsaw hunt ${L} -s /opt/sigma/rules --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml -r /opt/chainsaw/rules`;
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const logs = () => Object.entries(image.files).filter(([p]) => p.endsWith(".evtx")).map(([p, f]) => ({ path: p, records: f.records as EvtxRecord[] }));
const all = () => logs().flatMap(l => l.records);
const v = (r: EvtxRecord, k: string) => r.data.find(([n]) => n === k)?.[1];
const s1 = (re: RegExp) => all().filter(r => r.prov === "Microsoft-Windows-Sysmon" && r.id === 1 && re.test(v(r, "Image")!));
const reveal = (g: ReturnType<typeof gradeMissionStep>, id: string) => (g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === id)!.say : "") ?? "";

describe("quiet-installer-returns image: realism and continuity", () => {
  it("is registered and deterministic", () => {
    expect(machineIds()).toContain("quiet-installer-returns");
    expect(JSON.stringify(getMachine("quiet-installer-returns"))).toBe(JSON.stringify(buildQuietInstallerReturns()));
    expect(image.tools).toEqual(["chainsaw", "hayabusa", "EvtxECmd", "evtx_dump"]);
  });

  it("carries the first collection over unchanged (Sysmon from Friday's boot), then continues each channel in order", () => {
    const first = buildQuietInstaller();
    for (const l of logs()) {
      const name = l.path.split("/").pop()!;
      const old = first.files[`/cases/quiet-installer/${L}/${name}`].records as EvtxRecord[];
      const kept = name.includes("Sysmon") ? old.filter(r => r.t >= "2026-11-20T06:00") : old;
      expect(JSON.stringify(l.records.slice(0, kept.length)), name).toBe(JSON.stringify(kept));
      expect(l.records.length).toBeGreaterThan(kept.length);
      for (let i = 1; i < l.records.length; i++) {
        expect(l.records[i].rid).toBe(l.records[i - 1].rid + 1);
        expect(l.records[i].t > l.records[i - 1].t, `${name} ${l.records[i].rid}`).toBe(true);
      }
      expect(l.records[l.records.length - 1].t < "2026-11-23T08:31:15").toBe(true);
    }
    const sys = logs().find(l => l.path.includes("Sysmon"))!.records;
    expect(sys[0].t.startsWith("2026-11-20T06:47")).toBe(true);
    expect(sys.filter(r => r.id === 4).map(r => r.t.slice(0, 10))).toEqual(["2026-11-20", "2026-11-23"]);
  });

  it("every new Sysmon event has its native schema fields, and one ProcessGuid is one process", () => {
    const SCHEMA: Record<number, string[]> = {
      1: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion", "Description", "Product", "Company", "OriginalFileName", "CommandLine", "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser"],
      3: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User", "Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort", "SourcePortName", "DestinationIsIpv6", "DestinationIp", "DestinationHostname", "DestinationPort", "DestinationPortName"],
      7: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "ImageLoaded", "FileVersion", "Description", "Product", "Company", "OriginalFileName", "Hashes", "Signed", "Signature", "SignatureStatus", "User"],
      11: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename", "CreationUtcTime", "User"],
      13: ["RuleName", "EventType", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetObject", "Details", "User"],
      15: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename", "CreationUtcTime", "Hash", "Contents", "User"],
      22: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "QueryName", "QueryStatus", "QueryResults", "Image", "User"],
      4: ["UtcTime", "State", "Version", "SchemaVersion"],
    };
    const bad: string[] = [];
    const sys = all().filter(x => x.prov === "Microsoft-Windows-Sysmon");
    const procs = new Map<string, { pid: string; image: string }>();
    for (const r of sys) {
      const want = SCHEMA[r.id];
      if (!want || JSON.stringify(r.data.map(([n]) => n)) !== JSON.stringify(want)) bad.push(`schema ${r.id} ${r.rid}`);
      const u = Date.parse(v(r, "UtcTime")!.replace(" ", "T") + "Z");
      const tc = Date.parse(r.t.slice(0, 23) + "Z");
      if (tc < u || tc - u > 3000) bad.push(`time ${r.rid}`);
      if (r.id === 1) procs.set(v(r, "ProcessGuid")!, { pid: v(r, "ProcessId")!, image: v(r, "Image")! });
    }
    for (const r of sys.filter(x => x.id !== 1 && x.id !== 4)) {
      const p = procs.get(v(r, "ProcessGuid")!);
      if (p && (p.pid !== v(r, "ProcessId") || p.image !== v(r, "Image"))) bad.push(`proc ${r.id} ${r.rid}`);
    }
    // Config v3.2: no module loads or connections for images outside C:\Users after the first collection.
    for (const r of sys.filter(x => (x.id === 3 || x.id === 7) && x.t > "2026-11-20T09:37")) if (!v(r, "Image")!.startsWith("C:\\Users\\")) bad.push(`scope ${r.id} ${r.rid}`);
    expect(bad.slice(0, 5)).toEqual([]);
  });

  it("cross-channel ids agree: 4699's ClientProcessId is the cleanup's PowerShell, the renamed start carries the agent's bytes", () => {
    const del = all().find(r => r.id === 4699)!;
    const ps = s1(/powershell\.exe$/).find(r => /cleanup\.ps1/.test(v(r, "CommandLine")!))!;
    expect(v(del, "ClientProcessId")).toBe(v(ps, "ProcessId"));
    expect(v(del, "TaskContent")).toContain("<Command>C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe</Command>");
    const t141 = all().find(r => r.id === 141)!;
    expect(Date.parse(t141.t) - Date.parse(del.t)).toBeLessThan(1000);
    const ret = s1(/wuhelper\.exe$/);
    expect(ret).toHaveLength(1);
    const old = s1(/TrellisSync\.exe$/);
    expect(v(ret[0], "Hashes")).toBe(v(old[0], "Hashes"));
    expect(v(ret[0], "Hashes")).toBe(QIR.agentHashes);
    expect(QIR.agentSha256).toBe(QI.agentSha256);
    // The Run value was written by the old agent's process, nine seconds after it wrote the files.
    const run13 = all().find(r => r.prov === "Microsoft-Windows-Sysmon" && r.id === 13 && v(r, "TargetObject")!.endsWith("\\Run\\WindowsUpdateHelper"))!;
    expect(v(run13, "ProcessGuid")).toBe(v(old[0], "ProcessGuid"));
    expect(v(run13, "Details")).toBe(`"${I.PATHS.newAgent}" --sync-agent`);
  });

  it("the CSV is exactly the EvtxECmd parse of the six .evtx files", () => {
    const csv = image.files[`${BASE}/${CSV}`].content;
    const order = ["Security.evtx", "System.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-PowerShell%4Operational.evtx", "Microsoft-Windows-TaskScheduler%4Operational.evtx", "Microsoft-Windows-Windows Defender%4Operational.evtx"];
    const files = logs().map(l => ({ sourceFile: `E:\\Cases\\IR-2611-0231\\LAP-021\\C\\Windows\\System32\\winevt\\Logs\\${l.path.split("/").pop()}`, records: l.records }));
    files.sort((a, b) => order.indexOf(a.sourceFile.split("\\").pop()!) - order.indexOf(b.sourceFile.split("\\").pop()!));
    expect(csv).toBe(evtxecmdCsv(files));
  });

  it("is fictional and inert: documentation/private addresses, .example attacker domains, no em dashes, no answers in names", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|172\.16\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.|0\.0\.0\.0$)/.test(ip) || /^(1\.421\.|4\.18\.|1\.1\.|10\.0\.|6\.2\.|2\.14\.|3\.8\.|51\.1052|1\.3\.0|1\.21\.|131\.0\.|2\.47\.|1\.95\.|4\.41\.|20\.18\.|2\.0\.0|24\.211\.|5\.15)/.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    expect(blob).not.toMatch(/lumenpath-static\.(com|net|io)|statuslink-api\.(com|net|io)/);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(Object.keys(image.files).join("\n")).not.toMatch(/malware|malicious|attacker|implant|c2|beacon|backdoor/i);
    // The new copy's folder and name appear in the evidence, never labelled.
    expect(image.files[`${BASE}/README.txt`].content).not.toMatch(/wuhelper|WindowsUpdate|lumenpath/);
    expect(image.files[`${BASE}/HANDOVER-IR-2611-0207.txt`].content).not.toMatch(/wuhelper|WindowsUpdate|lumenpath/);
  });
});

describe("quiet-installer-returns: the learner's commands give the missions' answers", () => {
  it("m1: the task was deleted at 13:02 (4699, 141) and never ran again; the old name's last query was 11:18", () => {
    const life = sh(`grep PDFFluxUpdateTaskUser ${CSV} | grep TaskScheduler | cut -d, -f3,4,13`).split("\n");
    expect(life.map(l => l.split(",")[1])).toEqual(["106", "119", "100", "129", "200", "141"]);
    expect(life[5]).toMatch(/^2026-11-20 13:02:\d\d\.\d{7},141,Scheduled Task deleted$/);
    const d = sh(`chainsaw search -q -t 'Event.System.EventID: =4699' ${L}`);
    expect(d).toContain("TaskName: \\PDFFluxUpdateTaskUser");
    expect(d).toContain("SubjectUserName: LAP-021$");
    expect(d).toContain('SystemTime: "2026-11-20T13:02:');
    // The Task Scheduler log runs to Monday, so the silence counts.
    expect(sh(`grep Microsoft-Windows-TaskScheduler ${CSV} | cut -d, -f3 | sort | tail -1`)).toMatch(/^2026-11-23 08:2/);
    expect(sh(`grep 'DNS query' ${CSV} | grep statuslink | grep -c 2026-11-23`)).toBe("0");
    expect(sh(`grep 'DNS query' ${CSV} | grep statuslink | cut -d, -f3 | tail -1`)).toMatch(/^2026-11-20 11:18:/);
    expect(field(QIR_M1, "held", "deleted").accept[0]).toBe("2026-11-20 13:02");
    expect(field(QIR_M1, "held", "last").accept[0]).toBe("2026-11-20 11:18");
    expect(sh(`grep -c 'Scheduled Task deleted' ${CSV}`)).toBe("2");
  });

  it("m2: Monday's start is wuhelper.exe in ProgramData, OriginalFileName TrellisSync.exe, the agent's SHA256, parent explorer.exe", () => {
    const s = sh(`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Hashes: i*65A827F7*' ${L} | grep -E '  Image|OriginalFileName|ParentImage|UtcTime'`);
    expect(s).toContain("OriginalFileName: TrellisSync.exe");
    expect(s).toContain("Image: C:\\ProgramData\\WindowsUpdateCache\\wuhelper.exe");
    expect(s).toContain("ParentImage: C:\\Windows\\explorer.exe");
    expect(s).toContain('UtcTime: "2026-11-23 06:49:');
    expect(sh(`grep 'Process creation' ${CSV} | grep 65A827F7 | cut -d, -f3`).split("\n").map(x => x.slice(0, 10))).toEqual(["2026-11-20", "2026-11-23"]);
    expect(field(QIR_M2, "return", "image").accept[0]).toBe(I.PATHS.newAgent);
    // Nineteen seconds after the logon, as Run entries are.
    expect(sh(`grep 'Successful logon' ${CSV} | grep 'LogonType 2' | tail -1 | cut -d, -f3`)).toMatch(/^2026-11-23 06:49:12/);
  });

  it("m3: the Run value, written at 10:14 Friday by the old agent between collection and containment; the cleanup searched by old names", () => {
    const reg = sh(`grep RegistryEvent ${CSV} | grep -o 'TargetObject: [^,]*'`).split("\n");
    expect(reg).toHaveLength(2);
    expect(reg[1]).toMatch(/\\Run\\WindowsUpdateHelper$/);
    const pd = sh(`grep ProgramData ${CSV} | cut -d, -f3,4,13`).split("\n");
    expect(pd.filter(l => l.startsWith("2026-11-20 10:14")).map(l => l.split(",")[1])).toEqual(["11", "11", "11", "13"]);
    const r = sh(`grep RegistryEvent ${CSV} | grep WindowsUpdateHelper`);
    expect(r).toContain("Image: C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe");
    expect(r).toContain("2026-11-20 10:14:31");
    // No reg.exe, cmd or PowerShell child of the agent on Friday.
    expect(sh(`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.ParentImage: i*TrellisSync.exe' ${L} | grep -c 'Image:'`)).toBe("0");
    const sc = sh(`chainsaw search -q -t 'Event.System.EventID: =4104' -t 'Event.EventData.Path: i*cleanup*' ${L} | grep -A14 ScriptBlockText`);
    expect(sc).toContain("Where-Object { $_.Value -match 'TrellisSync|PDFFlux' }");
    expect(sc).toContain("Start-MpScan -ScanType FullScan");
    expect(sc).not.toMatch(/ProgramData|WindowsUpdate/);
    expect(sh(`grep -c 'antimalware scan finished' ${CSV}`)).not.toBe("0");
    const okRun = gradeMissionStep(QIR_M3, 0, { values: { value: "windowsupdatehelper", written: "2026-11-20 10:14", writer: QIR.oldImage, window: "After the 09:35 collection and before the 11:20 containment" } }, 1, 0);
    expect(okRun.ok && okRun.correct).toBe(true);
  });

  it("m4: the new name every 600 s, its CNAME and address, and no Sysmon 3 or 7 for the ProgramData copy", () => {
    const names = sh(`grep 'DNS query' ${CSV} | grep wuhelper | grep -o 'QueryName: [^,]*' | sort | uniq -c`).split("\n").map(x => x.trim());
    expect(names[0]).toMatch(/^\d+ QueryName: cdn\.lumenpath-static\.example$/);
    expect(names[1]).toBe("1 QueryName: update.trellisdata.example");
    const times = sh(`chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryName: cdn.lumenpath-static.example' ${L} | grep UtcTime`)
      .split("\n").map(l => Date.parse(l.replace(/^.*"(.*)"$/, "$1").replace(" ", "T") + "Z"));
    expect(times.length).toBeGreaterThanOrEqual(9);
    const gaps = times.slice(1).map((t, i) => (t - times[i]) / 1000);
    expect(Math.min(...gaps)).toBeGreaterThanOrEqual(570);
    expect(Math.max(...gaps)).toBeLessThanOrEqual(630);
    expect(sh(`grep 'DNS query' ${CSV} | grep -m1 lumenpath`)).toContain(`type:  5 ${QIR.newC2Cname};::ffff:${QIR.newC2Ip};`);
    expect(sh(`grep 'Network connection' ${CSV} | grep -c wuhelper`)).toBe("0");
    expect(sh(`grep 'Image loaded' ${CSV} | grep -c wuhelper`)).toBe("0");
    expect(sh(`grep 'Network connection' ${CSV} | grep -c 2026-11-23`)).not.toBe("0");
    expect(sh("grep -A3 'config v3.2' README.txt")).toContain("ONLY for images under C:\\Users");
  });

  it("m5: on Monday only the hash rule fires; Friday's run-key rule fired on Slack; the old rules have nothing to say", () => {
    const mon = sh(`${HUNT} -q --from 2026-11-23T00:00:00`);
    expect(mon).toContain("Process Image Matches an");
    expect(mon).toContain("[+] 1 Detections found on 1 documents");
    expect(mon).not.toMatch(/Trellis Sync Agent Started|DNS Query for the IR|Run Key Value Points|System DLL Name|Scheduled Task Created/);
    const fri = sh(`${HUNT} -q --full --from 2026-11-20T09:36:00 --to 2026-11-22T00:00:00`);
    expect(fri).toContain("Run Key Value Points Into a");
    const flat = fri.replace(/[│\s]/g, "");
    expect(flat).toContain("com.squirrel.slack.slack");
    expect(flat).not.toContain("WindowsUpdateHelper");
    const hb = sh(`hayabusa csv-timeline -d ${L} -w -q -m medium`);
    expect(hb).toContain("2026-11-23 06:49:31");
  });

  it("m6: the reference rule passes the bench; Friday's rule, a hash rule and a loose filter do not", () => {
    const step = QIR_M6.steps[0] as { solution?: { source: string }; starter: string };
    const pass = gradeMissionStep(QIR_M6, 0, { source: step.solution!.source }, 1, 0);
    expect(pass.ok && pass.correct).toBe(true);
    const starter = gradeMissionStep(QIR_M6, 0, { source: step.starter }, 1, 0);
    expect(starter.ok && !starter.correct).toBe(true);
    const hash = step.starter.replace(/selection:\n(.|\n)*?condition: selection/, "selection:\n    Hashes|contains: 'SHA256=65A827F7C49AD152B6F982643A53DB85ED04453C09BE1ABADC22492B4FD194C4'\n  condition: selection");
    const gh = gradeMissionStep(QIR_M6, 0, { source: hash }, 1, 0);
    expect(gh.ok && !gh.correct).toBe(true);
    const loose = step.solution!.source.replace(/Image\|startswith:/, "Image|contains:").replace(/'C:\\Program Files\\Trellis Data Systems\\'\n.*\n/, "'\\Trellis Data Systems\\'\n");
    const gl = gradeMissionStep(QIR_M6, 0, { source: loose }, 1, 0);
    expect(gl.ok && !gl.correct).toBe(true);
  });

  it("grading: traps coach the classic wrong answers", () => {
    const g1 = gradeMissionStep(QIR_M1, 0, { values: { deleted: "15:02", proof: "Security 4699 and TaskScheduler 141", fired: "No: its last run is Friday 06:52, and nothing names it after the deletion", monday: "0", last: "09:36" } }, 1, 0);
    expect(reveal(g1, "deleted")).toMatch(/local clock/);
    expect(reveal(g1, "last")).toMatch(/first collection/);
    const g2 = gradeMissionStep(QIR_M2, 0, { values: { image: QIR.newImage, ofn: "wuhelper.exe", ioc: "The Trellis agent's SHA256", parent: "explorer.exe", time: "2026-11-23 06:49" } }, 1, 0);
    expect(reveal(g2, "ofn")).toMatch(/name on disk/);
    const g4 = gradeMissionStep(QIR_M4, 0, { values: { domain: "cdn[.]lumenpath-static[.]example", ip: "203.0.113.142", interval: "300", s3: "0", why: "Config v3.2 logs network connections only for images under C:\\Users" } }, 1, 0);
    expect(reveal(g4, "interval")).toMatch(/Friday/);
    const g5 = gradeMissionStep(QIR_M5, 1, { values: { run: "T1547.001", rename: "T1036.005", look: "T1036.005", dll: "T1574.002" } }, 1, 0);
    expect(reveal(g5, "rename")).toMatch(/own sub-technique/);
    expect(reveal(g5, "dll")).toMatch(/revoked/);
    const ok5 = gradeMissionStep(QIR_M5, 0, { values: { task: "No task was created: the new persistence is a Run value", dll: "The event it needs was never logged: no Sysmon 7 for images outside C:\\Users", name: "It matches the file name, and the file was renamed", dns: "It matches the old domain, and the copy uses a new one", run: "It needs \\Users\\ in the command, and the value points into C:\\ProgramData", caught: "Process Image Matches an IR-2611-0207 Hash" } }, 1, 0);
    expect(ok5.ok && ok5.correct).toBe(true);
    const sol = (QIR_M7.steps[0] as { solution?: { slots: Record<string, string> } }).solution!;
    const g7 = gradeMissionStep(QIR_M7, 0, { slots: sol.slots }, 1, 0);
    expect(g7.ok && g7.correct).toBe(true);
  });
});
