// The Quiet Installer case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (native EventData per channel, record ids and
//    time in order, the CSV is the EvtxECmd parse of the .evtx records, IDs that cross channels agree);
//  - the commands a learner would run (grep on the CSV, chainsaw, hayabusa) produce exactly the
//    answers the missions accept, and the traps are what the wrong reading gives;
//  - the image is fictional and inert (documentation/private addresses, .example attacker domains, no em dashes).
import { describe, it, expect } from "vitest";
import { buildQuietInstaller, QUIET_INSTALLER_INTERNAL } from "./quietInstaller";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import { evtxecmdCsv, type EvtxRecord } from "@/lib/machine/tools/evtx";
import { QUIET_INSTALLER_M1, QUIET_INSTALLER_M2, QUIET_INSTALLER_M3, QUIET_INSTALLER_M4, QUIET_INSTALLER_M5, QI } from "../rooms/quietInstaller";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildQuietInstaller();
const BASE = "/cases/quiet-installer";
const L = "LAP-021/C/Windows/System32/winevt/Logs";
const CSV = "EvtxECmd/20261120094412_EvtxECmd_Output.csv";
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

describe("quiet-installer image: realism and consistency", () => {
  it("is registered and deterministic", () => {
    expect(machineIds()).toContain("quiet-installer");
    expect(JSON.stringify(getMachine("quiet-installer"))).toBe(JSON.stringify(buildQuietInstaller()));
    expect(image.tools).toEqual(["chainsaw", "hayabusa", "EvtxECmd", "evtx_dump"]);
  });

  it("has six channels at a realistic volume, each with ordered record ids and times", () => {
    const ls = logs();
    expect(ls.map(l => l.path.split("/").pop()).sort()).toEqual([
      "Microsoft-Windows-PowerShell%4Operational.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-TaskScheduler%4Operational.evtx",
      "Microsoft-Windows-Windows Defender%4Operational.evtx", "Security.evtx", "System.evtx",
    ]);
    for (const l of ls) {
      for (let i = 1; i < l.records.length; i++) {
        expect(l.records[i].rid).toBe(l.records[i - 1].rid + 1);
        expect(l.records[i].t >= l.records[i - 1].t, `${l.path} ${l.records[i].rid}`).toBe(true);
      }
      expect(new Set(l.records.map(r => r.ch)).size).toBe(1);
    }
    expect(all().length).toBeGreaterThan(2000);
    expect(ls.find(l => l.path.includes("Sysmon"))!.records.length).toBeGreaterThan(1000);
  });

  it("every Sysmon event has its native schema fields, in order", () => {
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
    for (const r of all().filter(x => x.prov === "Microsoft-Windows-Sysmon")) {
      const want = SCHEMA[r.id];
      if (!want || JSON.stringify(r.data.map(([n]) => n)) !== JSON.stringify(want)) bad.push(`${r.id} ${r.rid}`);
      // UtcTime is when it happened; TimeCreated (when it was written) is the same moment or just after.
      const u = Date.parse(v(r, "UtcTime")!.replace(" ", "T") + "Z");
      const tc = Date.parse(r.t.slice(0, 23) + "Z");
      if (tc < u || tc - u > 3000) bad.push(`time ${r.rid}`);
      const g = v(r, "ProcessGuid");
      if (g && !/^\{4f3e9a2c-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/.test(g)) bad.push(`guid ${r.rid} ${g}`);
    }
    expect(bad.slice(0, 5)).toEqual([]);
  });

  it("one process, one ProcessGuid: every Sysmon event of a GUID names the same image and pid, and children point at real parents", () => {
    const procs = new Map<string, { pid: string; image: string }>();
    const bad: string[] = [];
    const sys = all().filter(x => x.prov === "Microsoft-Windows-Sysmon");
    for (const r of sys.filter(x => x.id === 1)) procs.set(v(r, "ProcessGuid")!, { pid: v(r, "ProcessId")!, image: v(r, "Image")! });
    for (const r of sys.filter(x => [3, 7, 11, 13, 15, 22].includes(x.id))) {
      const p = procs.get(v(r, "ProcessGuid")!);
      if (p && (p.pid !== v(r, "ProcessId") || p.image !== v(r, "Image"))) bad.push(`${r.id} ${r.rid}`);
    }
    expect(bad).toEqual([]);
    // The case chain is fully linked.
    const byImage = (re: RegExp) => sys.filter(r => r.id === 1 && re.test(v(r, "Image")!));
    const setup = byImage(/PDFFlux_Setup_3\.8\.2\.exe$/)[0];
    const tmp = byImage(/PDFFlux_Setup_3\.8\.2\.tmp$/)[0];
    const agents = byImage(/TrellisSync\.exe$/);
    expect(v(tmp, "ParentProcessGuid")).toBe(v(setup, "ProcessGuid"));
    expect(v(agents[0], "ParentProcessGuid")).toBe(v(tmp, "ProcessGuid"));
    expect(v(agents[1], "ParentCommandLine")).toBe("C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule");
  });

  it("cross-channel ids agree: 4698's ClientProcessId is the setup child, 129's ProcessID is the relaunched agent", () => {
    const sec = all().filter(r => r.id === 4698 && v(r, "TaskName") === QUIET_INSTALLER_INTERNAL.TASK_NAME)[0];
    const tmp = all().find(r => r.id === 1 && /PDFFlux_Setup_3\.8\.2\.tmp$/.test(v(r, "Image")!))!;
    expect(v(sec, "ClientProcessId")).toBe(v(tmp, "ProcessId"));
    const t129 = all().find(r => r.id === 129 && v(r, "TaskName") === QUIET_INSTALLER_INTERNAL.TASK_NAME)!;
    const agent2 = all().filter(r => r.id === 1 && /TrellisSync\.exe$/.test(v(r, "Image")!))[1];
    expect(v(t129, "ProcessID")).toBe(v(agent2, "ProcessId"));
    // The Zone.Identifier stream's Hash is the installer's own hash (Sysmon 15 hashes the file).
    const z = all().find(r => r.id === 15 && /PDFFlux_Setup/.test(v(r, "TargetFilename")!))!;
    const s1 = all().find(r => r.id === 1 && /PDFFlux_Setup_3\.8\.2\.exe$/.test(v(r, "Image")!))!;
    expect(v(z, "Hash")).toBe(v(s1, "Hashes"));
  });

  it("the CSV is exactly the EvtxECmd parse of the six .evtx files, with the tool's columns", () => {
    const csv = image.files[`${BASE}/${CSV}`].content;
    const files = logs().map(l => ({ sourceFile: `E:\\Cases\\IR-2611-0207\\LAP-021\\C\\Windows\\System32\\winevt\\Logs\\${l.path.split("/").pop()}`, records: l.records }));
    const order = ["Security.evtx", "System.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx", "Microsoft-Windows-PowerShell%4Operational.evtx", "Microsoft-Windows-TaskScheduler%4Operational.evtx", "Microsoft-Windows-Windows Defender%4Operational.evtx"];
    files.sort((a, b) => order.indexOf(a.sourceFile.split("\\").pop()!) - order.indexOf(b.sourceFile.split("\\").pop()!));
    expect(csv).toBe(evtxecmdCsv(files));
    expect(csv.split("\r\n")[0]).toBe("\ufeffRecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,ChunkNumber,UserId,MapDescription,UserName,RemoteHost,PayloadData1,PayloadData2,PayloadData3,PayloadData4,PayloadData5,PayloadData6,ExecutableInfo,HiddenRecord,SourceFile,Keywords,ExtraDataOffset,Payload");
  });

  it("is fictional and inert: documentation/private addresses, .example attacker domains, no em dashes, no answers in names", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|172\.16\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.|0\.0\.0\.0$)/.test(ip) || /^(1\.421\.|4\.18\.|1\.1\.|10\.0\.|6\.2\.|2\.14\.|3\.8\.|51\.1052|1\.3\.0|1\.21\.|131\.0\.|2\.47\.|1\.95\.|4\.41\.|20\.18\.|2\.0\.0)/.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    for (const d of ["pdfflux-converter.example", "files.flux-cdn.example", "cdn.statuslink-api.example", "update.trellisdata.example"]) expect(blob).toContain(d);
    expect(blob).not.toMatch(/pdfflux-converter\.(com|net|io)|statuslink-api\.(com|net|io)/);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(Object.keys(image.files).join("\n")).not.toMatch(/malware|malicious|attacker|implant|c2|beacon|backdoor/i);
  });
});

describe("quiet-installer: the learner's commands give the missions' answers", () => {
  it("m1: the Zone.Identifier stream names the host, the URL and the referrer", () => {
    expect(sh(`grep -c Zone.Identifier ${CSV}`)).toBe("3");
    const z = sh(`chainsaw search -q -i zone.identifier ${L} | grep Contents | grep PDFFlux`);
    expect(z).toContain("HostUrl=https://files.flux-cdn.example/r/3.8.2/PDFFlux_Setup_3.8.2.exe");
    expect(z).toContain("ReferrerUrl=https://pdfflux-converter.example/download/?src=gads&kw=pdf+to+word+free");
    expect(field(QUIET_INSTALLER_M1, "download", "host").accept).toEqual(["files.flux-cdn.example"]);
    expect(field(QUIET_INSTALLER_M1, "download", "url").accept[0]).toBe("https://files.flux-cdn.example/r/3.8.2/PDFFlux_Setup_3.8.2.exe");
    expect(field(QUIET_INSTALLER_M1, "download", "referrer").accept).toEqual(["pdfflux-converter.example"]);
    expect(sh(`grep Zone.Identifier ${CSV} | grep -c dl.pstmn.io`)).toBe("1");
  });

  it("m2: the installer's SHA256 and its .tmp child; the unsigned version.dll in TrellisSync.exe", () => {
    const s = sh(`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Image: i*PDFFlux_Setup*' ${L}`);
    expect(s).toContain(`SHA256=${QI.installerSha256}`);
    expect(s).toContain(`SHA1=${QI.installerSha1},MD5=${QI.installerMd5}`);
    expect(s).toContain(`IMPHASH=${QI.installerImphash}`);
    expect(s).toMatch(/Image: C:\\Users\\AviMizrahi\\AppData\\Local\\Temp\\is-K3V9P\.tmp\\PDFFlux_Setup_3\.8\.2\.tmp/);
    expect(s).toContain('UtcTime: "2026-11-19 10:04:37.512"');
    const u = sh(`chainsaw search -q -t 'Event.System.EventID: =7' -t 'Event.EventData.Signed: false' ${L} | grep ImageLoaded | sort | uniq -c`);
    expect(u).toMatch(/ 2 +ImageLoaded: C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\version\.dll/);
    expect(u.split("\n").length).toBe(2); // version.dll and node's bcrypt_lib.node, nothing else unsigned
    const loads = sh(`grep 'Image loaded' ${CSV} | grep -i trellis`);
    expect(loads).toContain(`SHA256=${QI.dllSha256}`);
    expect(loads).toContain(`SHA256=${QI.agentSha256}`);
    expect(loads).toContain(`SHA256=${QI.coreSha256}`);
    expect(sh(`grep 'Image loaded' ${CSV} | grep bcrypt_lib | head -1`)).toContain(`SHA256=${QI.bcryptSha256}`);
    const high = sh(`${HUNT} --level high -q`);
    expect(high).toContain("Windows System DLL Name Loaded");
    expect(high).toContain("Scheduled Task Created With an");
    expect(high).toContain("[+] 4 Detections found on 4 documents");
  });

  it("m3: the task in 4698, its trigger and action; it fired at 06:52 UTC from svchost (Schedule)", () => {
    const t = sh(`chainsaw search -q -t 'Event.System.EventID: =4698' ${L}`);
    expect(t).toContain("TaskName: \\PDFFluxUpdateTaskUser");
    expect(t).toContain("<Date>2026-11-19T12:05:24.7718236</Date>");
    expect(t).toMatch(/<LogonTrigger>\s*<Enabled>true<\/Enabled>\s*<UserId>AzureAD\\AviMizrahi<\/UserId>\s*<Delay>PT30S<\/Delay>/);
    expect(t).toContain("<Command>C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe</Command>");
    expect(t).toContain("<Hidden>true</Hidden>");
    expect(sh(`chainsaw search -q -t 'Event.System.EventID: =4698' ${L} | grep -c 'TaskName:'`)).toBe("2");
    const fired = sh(`grep PDFFluxUpdateTaskUser ${CSV} | grep TaskScheduler | cut -d, -f3,4,13`).split("\n");
    expect(fired[0]).toMatch(/^2026-11-19 10:05:24\.\d{7},106,Scheduled Task created$/);
    expect(fired.slice(1).map(l => l.split(",")[1])).toEqual(["119", "100", "129", "200"]);
    expect(fired.slice(1).every(l => l.startsWith("2026-11-20 06:52:"))).toBe(true);
    const p = sh(`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Image: i*TrellisSync.exe' ${L} | grep -E 'UtcTime|ParentCommandLine'`);
    expect(p).toContain("ParentCommandLine: C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule");
    expect(p).toContain('UtcTime: "2026-11-20 06:52:28');
    expect(sh(`grep 'Successful logon' ${CSV} | grep 'LogonType 2' | tail -1 | cut -d, -f3`)).toMatch(/^2026-11-20 06:51:58/);
    expect(field(QUIET_INSTALLER_M3, "fired", "time").accept[0]).toBe("2026-11-20 06:52");
  });

  it("m4: the beacon's name, address and five-minute rhythm; the vendor check is once per start", () => {
    const names = sh(`grep 'DNS query' ${CSV} | grep TrellisSync | grep -o 'QueryName: [^,]*' | sort | uniq -c`).split("\n").map(s => s.trim());
    expect(names).toEqual(["105 QueryName: cdn.statuslink-api.example", "2 QueryName: update.trellisdata.example"]);
    const times = sh(`chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryName: cdn.statuslink-api.example' ${L} | grep UtcTime`)
      .split("\n").map(l => Date.parse(l.replace(/^.*"(.*)"$/, "$1").replace(" ", "T") + "Z"));
    const gaps = times.slice(1).map((t, i) => (t - times[i]) / 1000).filter(g => g < 1000);
    expect(Math.min(...gaps)).toBeGreaterThanOrEqual(296);
    expect(Math.max(...gaps)).toBeLessThanOrEqual(304);
    expect(sh(`grep 'Network connection' ${CSV} | grep TrellisSync | grep -c 'DestinationIp: 203.0.113.77'`)).toBe("105");
    expect(sh(`grep 'DNS query' ${CSV} | grep -m1 'cdn.statuslink-api.example' | grep -o 'type:  5 [^;]*' | head -1`)).toBe("type:  5 edge-77.statuslink-api.example");
  });

  it("m5: first run 10:04:37, Defender's 13:41 quarantine of the installer only, the beacon after it", () => {
    const av = sh(`${HUNT} -q --level critical`);
    expect(av).toContain("2026-11-19 13:41:07");
    expect(av).toContain("Trojan:Win32/Wacatac.H!ml");
    expect(av.match(/Windows Defender Detections/g)!.length).toBe(2);
    expect(av).not.toMatch(/version\.dll|TrellisSync/);
    const after = sh(`grep 'DNS query' ${CSV} | grep statuslink | cut -d, -f3`).split("\n");
    expect(after.filter(t => t > "2026-11-19 13:41:09" && t < "2026-11-19 16:03").length).toBeGreaterThan(20);
    expect(after.filter(t => t.startsWith("2026-11-20")).length).toBeGreaterThan(20);
    expect(field(QUIET_INSTALLER_M5, "defender", "first").accept[0]).toBe("2026-11-19 10:04:37");
    // Hayabusa at medium and above shows the whole chain in one screen.
    const hb = sh(`hayabusa csv-timeline -d ${L} -w -q -m medium`);
    expect(hb).toContain("Defender Alert (Severe) · high");
    expect(hb).toContain("2026-11-19 10:05:31");
  });

  it("grading: traps coach the classic wrong answers, formats are forgiving", () => {
    const g = gradeMissionStep(QUIET_INSTALLER_M1, 0, { values: { host: "pdfflux-converter.example", url: "https://files.flux-cdn.example/r/3.8.2/PDFFlux_Setup_3.8.2.exe", referrer: "pdfflux-converter.example" } }, 1, 0);
    expect(g.ok && !g.correct).toBe(true);
    expect(g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === "host")!.say : "").toMatch(/ReferrerUrl/);
    const ok = gradeMissionStep(QUIET_INSTALLER_M2, 0, { values: { sha256: QI.installerSha256.toLowerCase(), child: "PDFFlux_Setup_3.8.2.tmp" } }, 1, 0);
    expect(ok.ok && ok.correct).toBe(true);
    const t = gradeMissionStep(QUIET_INSTALLER_M5, 0, { values: { first: "12:04", what: "The installer in Downloads (PDFFlux_Setup_3.8.2.exe)", when: "13:41", after: "Yes: it went on until the 16:02 shutdown, and came back after Friday's logon" } }, 1, 0);
    expect(t.ok ? (t.reveal.fields as { id: string; say?: string }[]).find(f => f.id === "first")!.say : "").toMatch(/local time/);
    const m = gradeMissionStep(QUIET_INSTALLER_M5, 1, { values: { exec: "T1204.002", sideload: "T1574.002", task: "T1053.005", c2: "T1071.001", ps: "T1059.001" } }, 1, 0);
    expect(m.ok ? (m.reveal.fields as { id: string; say?: string }[]).find(f => f.id === "sideload")!.say : "").toMatch(/revoked/);
    const ok3 = gradeMissionStep(QUIET_INSTALLER_M3, 0, { values: { name: "PDFFluxUpdateTaskUser", trigger: "At log on of AzureAD\\AviMizrahi, after a 30-second delay", action: "C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe" } }, 1, 0);
    expect(ok3.ok && ok3.correct).toBe(true);
    const ok4 = gradeMissionStep(QUIET_INSTALLER_M4, 0, { values: { domain: "cdn[.]statuslink-api[.]example", ip: "203.0.113.77", interval: "302" } }, 1, 0);
    expect(ok4.ok && ok4.correct).toBe(true);
  });
});
