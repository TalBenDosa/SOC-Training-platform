// The Directory Notes case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (native EventData per event ID, record ids and
//    times in order, the LDIF export is what the snapshot serves, ids that cross machines agree);
//  - the commands a learner would run (ldapsearch, chainsaw search, evtx_dump, grep) produce exactly
//    the answers the missions accept, and the traps are what the wrong reading gives;
//  - the image is fictional and inert (private/documentation addresses, no em dashes, no answers in names).
import { describe, it, expect } from "vitest";
import { buildDirectoryNotes, DIRECTORY_NOTES_INTERNAL } from "./directoryNotes";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import type { EvtxRecord } from "@/lib/machine/tools/evtx";
import { LDAP_INTERNAL } from "@/lib/machine/tools/ldap";
import { DIRECTORY_NOTES_M1, DIRECTORY_NOTES_M2, DIRECTORY_NOTES_M3, DIRECTORY_NOTES_M4, DIRECTORY_NOTES_M5, DN } from "../rooms/directoryNotes";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildDirectoryNotes();
const DC = "SRV-QB-DC01/C/Windows/System32/winevt/Logs";
const DSLOG = `'${DC}/Directory Service.evtx'`;
const LS = "ldapsearch -x -y ~/.irpass -LLL";
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const logs = () => Object.entries(image.files).filter(([p]) => p.endsWith(".evtx")).map(([p, f]) => ({ path: p, records: f.records as EvtxRecord[] }));
const all = () => logs().flatMap(l => l.records);
const v = (r: EvtxRecord, k: string) => r.data.find(([n]) => n === k)?.[1];
const host = (r: EvtxRecord) => r.comp.split(".")[0];
const reveal = (g: ReturnType<typeof gradeMissionStep>, id: string) => (g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === id)!.say : "");

describe("directory-notes image: realism and consistency", () => {
  it("is registered and deterministic", () => {
    expect(machineIds()).toContain("directory-notes");
    expect(JSON.stringify(getMachine("directory-notes"))).toBe(JSON.stringify(buildDirectoryNotes()));
    expect(image.tools).toEqual(["ldapsearch", "chainsaw", "EvtxECmd", "evtx_dump"]);
  });

  it("has six logs at a realistic volume, each with ordered record ids and times", () => {
    const ls = logs();
    expect(ls.length).toBe(6);
    for (const l of ls) {
      for (let i = 1; i < l.records.length; i++) {
        expect(l.records[i].rid).toBe(l.records[i - 1].rid + 1);
        expect(l.records[i].t >= l.records[i - 1].t, `${l.path} ${l.records[i].rid}`).toBe(true);
      }
      expect(new Set(l.records.map(r => r.ch)).size).toBe(1);
      expect(new Set(l.records.map(r => r.comp)).size).toBe(1);
    }
    expect(all().length).toBeGreaterThan(4000);
  });

  it("every Security event has its native schema, in order; 1644 has its seventeen unnamed values", () => {
    const SCHEMA: Record<number, string[]> = {
      4625: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason", "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort"],
      4634: ["TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"],
      4648: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "LogonGuid", "TargetUserName", "TargetDomainName", "TargetLogonGuid", "TargetServerName", "TargetInfo", "ProcessId", "ProcessName", "IpAddress", "IpPort"],
      4662: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectServer", "ObjectType", "ObjectName", "OperationType", "HandleId", "AccessList", "AccessMask", "Properties", "AdditionalInfo", "AdditionalInfo2"],
      4768: ["TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid", "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType", "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"],
      4769: ["TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType", "IpAddress", "IpPort", "Status", "LogonGuid", "TransmittedServices"],
      4771: ["TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType", "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"],
      4776: ["PackageName", "TargetUserName", "Workstation", "Status"],
      5140: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "AccessMask", "AccessList"],
      4800: ["TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "SessionId"],
    };
    const V2 = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode", "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount", "TargetLinkedLogonId", "ElevatedToken"];
    const V3 = [...V2.slice(0, 22), "RemoteCredentialGuard", "TargetOutboundUserSid", ...V2.slice(22)];
    const bad: string[] = [];
    for (const r of all()) {
      if (r.prov === "Microsoft-Windows-Security-Auditing") {
        const want = r.id === 4624 ? (host(r) === "WKS-QB-061" ? V3 : V2) : SCHEMA[r.id];
        if (!want || JSON.stringify(r.data.map(([n]) => n)) !== JSON.stringify(want)) bad.push(`${host(r)} ${r.id} ${r.rid}`);
        if ((r.id === 4625 || r.id === 4771) !== (r.kw === "0x8010000000000000") && r.id !== 4776) bad.push(`kw ${r.id} ${r.rid}`);
      } else if (r.id === 1644) {
        if (r.data.length !== 17 || r.data.some(([n]) => n !== "")) bad.push(`1644 ${r.rid}`);
        if (!/^\d+\.\d+\.\d+\.\d+:\d+$/.test(r.data[4][1])) bad.push(`client ${r.rid}`);
      } else if (r.id === 4104) {
        if (JSON.stringify(r.data.map(([n]) => n)) !== JSON.stringify(["MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path"])) bad.push(`4104 ${r.rid}`);
      }
    }
    expect(bad.slice(0, 5)).toEqual([]);
  });

  it("1644's counts are what the directory really gives for each filter", () => {
    const { entries } = DIRECTORY_NOTES_INTERNAL.build();
    const sweep = all().find(r => r.id === 1644 && r.data[1][1].includes("description=*pass*"))!;
    const m = LDAP_INTERNAL.matcher(LDAP_INTERNAL.parseFilter(DN.sweep), DIRECTORY_NOTES_INTERNAL.NC);
    expect(String(entries.filter(m).length)).toBe(sweep.data[3][1]);
    expect(sweep.data[3][1]).toBe(DN.returned);
    expect(sweep.data[2][1]).toBe(DN.visited);
    expect(sweep.data[1][1]).toBe(DIRECTORY_NOTES_INTERNAL.render1644(DN.sweep));
  });

  it("ids agree across machines: 4662's logon session is the sweep's client; 4769's LogonGuid is the server's 4624", () => {
    const read = all().find(r => r.id === 4662 && v(r, "SubjectUserName") === "n.frei")!;
    const session = all().find(r => r.id === 4624 && host(r) === "SRV-QB-DC01" && v(r, "TargetLogonId") === v(read, "SubjectLogonId"))!;
    expect(v(session, "IpAddress")).toBe("10.100.1.61");
    expect(v(read, "ObjectName")).toBe(`%{${DN.decoyGuid}}`);
    for (const [srv, svc] of [["SRV-QB-FS01", "SRV-QB-FS01$"], ["SRV-QB-SQL01", "SRV-QB-SQL01$"]]) {
      const tgs = all().find(r => r.id === 4769 && v(r, "ServiceName") === svc && v(r, "IpAddress") === "::ffff:10.100.1.61" && v(r, "TargetUserName")!.startsWith("svc_finrecon@"))!;
      const logon = all().find(r => r.id === 4624 && host(r) === srv && v(r, "TargetUserName") === "svc_finrecon" && v(r, "IpAddress") === "10.100.1.61")!;
      expect(v(logon, "LogonGuid")).toBe(v(tgs, "LogonGuid"));
    }
    const share = all().find(r => r.id === 5140 && v(r, "SubjectUserName") === "svc_finrecon" && v(r, "IpAddress") === "10.100.1.61")!;
    const fsLogon = all().find(r => r.id === 4624 && host(r) === "SRV-QB-FS01" && v(r, "TargetUserName") === "svc_finrecon" && v(r, "IpAddress") === "10.100.1.61")!;
    expect(v(share, "SubjectLogonId")).toBe(v(fsLogon, "TargetLogonId"));
  });

  it("the LDIF export is what the snapshot serves, and it is a well-formed AD export", () => {
    const f = image.files[DIRECTORY_NOTES_INTERNAL.LDIF_PATH];
    const entries = LDAP_INTERNAL.parseLdif(f.content);
    expect(entries.length).toBeGreaterThan(550);
    expect(new Set(entries.map(e => LDAP_INTERNAL.normDn(e.dn))).size).toBe(entries.length);
    expect(new Set(entries.flatMap(e => e.attrs.filter(a => a.name === "sAMAccountName").map(a => a.vals[0].text!.toLowerCase()))).size)
      .toBe(entries.filter(e => e.attrs.some(a => a.name === "sAMAccountName")).length);
    expect(f.content).not.toMatch(/\n [^\n]/); // written with ldif_wrap=no
    expect(f.content).toMatch(/^dn:: /m); // names with umlauts are base64
    expect(f.content.trimEnd().split("\n").slice(-1)[0]).toMatch(/^# refldap:\/\//);
  });

  it("is fictional and inert: private addresses, no em dashes, no answers in names", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|127\.|0\.0\.0\.0$)/.test(ip) || /^(10\.0\.|1\.2\.840)/.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(Object.keys(image.files).join("\n")).not.toMatch(/malware|malicious|attacker|honey|decoy|sweep|stolen/i);
    // Only the README says a decoy exists (as an IR note would); no evidence names which account it is.
    const withWord = Object.entries(image.files).filter(([, f]) => /honey|decoy/i.test(f.content) || /honey|decoy/i.test(JSON.stringify(f.records ?? ""))).map(([p]) => p);
    expect(withWord).toEqual(["/cases/directory-notes/README.txt"]);
  });
});

describe("directory-notes: the learner's commands give the missions' answers", () => {
  it("m1: the sweep in 1644: filter, client, user, counts; the registry explains why it was logged", () => {
    const hit = sh(`chainsaw search -q -i pass ${DSLOG}`);
    expect(hit).toContain("[+] Found 1 hits");
    expect(hit).toContain("description=*pass*");
    const x = sh(`evtx_dump ${DSLOG} | grep -B2 -A15 'description=\\*pass'`);
    expect(x).toContain("<Data>16</Data>");
    expect(x).toContain("<Data>474</Data>");
    expect(x).toMatch(/<Data>10\.100\.1\.61:\d+<\/Data>/);
    expect(x).toContain("<Data>QUANTUMBANK\\n.frei</Data>");
    const f = field(DIRECTORY_NOTES_M1, "sweep", "filter");
    const rendered = x.split("\n").find(l => l.includes("description=*pass*"))!.replace(/^\s*<Data>|<\/Data>\s*$/g, "").replace(/&amp;/g, "&");
    expect(gradeMissionStep(DIRECTORY_NOTES_M1, 0, { values: { filter: rendered, ip: "10.100.1.61", host: "WKS-QB-061", user: "QUANTUMBANK\\n.frei", returned: "16" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    // Pasted straight from evtx_dump, the XML escape &amp; is still in the filter: that grades correct too.
    const asDumped = x.split("\n").find(l => l.includes("description=*pass*"))!.replace(/^\s*<Data>|<\/Data>\s*$/g, "");
    expect(asDumped).toContain("&amp;");
    expect(gradeMissionStep(DIRECTORY_NOTES_M1, 0, { values: { filter: asDumped, ip: "10.100.1.61", host: "WKS-QB-061", user: "QUANTUMBANK\\n.frei", returned: "16" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    expect(gradeMissionStep(DIRECTORY_NOTES_M1, 0, { values: { filter: DN.sweep, ip: "10.100.1.61:60343", host: "wks-qb-061.corp.quantumbank.ch", user: "n.frei", returned: "16" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    expect(f.traps!.map(t => t.value)).toContain(DN.adminSweep);
    expect(sh(`evtx_dump ${DSLOG} | grep -A2 'adminCount=1'`)).toContain("<Data>5</Data>");
    const reg = sh("grep -E 'Field|Threshold' SRV-QB-DC01/ntds-registry.txt");
    expect(reg).toContain("15 Field Engineering    REG_DWORD    0x5");
    expect(reg).toContain("Inefficient Search Results Threshold    REG_DWORD    0x64");
    expect(reg).toContain("Expensive Search Results Threshold    REG_DWORD    0x7d0");
    expect(reg).not.toContain("Search Time Threshold");
    // Visited over the threshold, under 10% returned: inefficient.
    expect(474 > 0x64 && 16 / 474 < 0.1 && 474 < 0x7d0).toBe(true);
    const g = gradeMissionStep(DIRECTORY_NOTES_M1, 1, { values: { criterion: field(DIRECTORY_NOTES_M1, "why", "criterion").options![0], threshold: "64", value: "15 Field Engineering" } }, 1, 0);
    expect(reveal(g, "threshold")).toMatch(/hexadecimal/);
  });

  it("m2: the decoy's GUID resolves to svc_bkpadmin; the nightly reader and the sweep's read; two failures on FS01", () => {
    const r = sh(`chainsaw search -q -t 'Event.System.EventID: =4662' ${DC}/Security.evtx | grep -E 'SystemTime|SubjectUserName|ObjectName|AccessMask'`);
    expect(r.match(/SubjectUserName: svc_idsync/g)!.length).toBe(2);
    expect(r).toContain("SubjectUserName: n.frei");
    expect(r).toContain('SystemTime: "2026-11-24T09:12:41');
    expect(r).toContain('AccessMask: "0x10"');
    expect(new Set(r.match(/ObjectName: .*/g)).size).toBe(1);
    const byGuid = sh(`${LS} '(objectGUID=${DN.decoyGuidEscaped})' sAMAccountName description`);
    expect(byGuid).toContain("sAMAccountName: svc_bkpadmin");
    // the other way round: the base64 objectGUID decodes to the same bytes
    const b64 = sh(`${LS} '(sAMAccountName=svc_bkpadmin)' objectGUID`).match(/objectGUID:: (\S+)/)![1];
    expect(Buffer.from(b64, "base64").toString("hex")).toBe(DN.decoyGuidEscaped.replace(/\\/g, ""));
    const fails = sh("chainsaw search -q -t 'Event.System.EventID: =4625' SRV-QB-FS01/ | grep -E 'TargetUserName|SubStatus'");
    expect(fails.match(/TargetUserName: svc_bkpadmin/g)!.length).toBe(2);
    expect(fails).toContain('SubStatus: "0xc000006a"');
    expect(sh(`chainsaw search -q -t 'Event.System.EventID: =4771' ${DC}/Security.evtx | grep -c 'Status: "0x18"'`)).toBe("2");
    expect(gradeMissionStep(DIRECTORY_NOTES_M2, 0, { values: { object: "svc_bkpadmin", reader: "n.frei", time: "09:12", right: field(DIRECTORY_NOTES_M2, "decoy", "right").options![0] } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    expect(reveal(gradeMissionStep(DIRECTORY_NOTES_M2, 0, { values: { object: "svc_bkpadmin", reader: "svc_idsync", time: "09:12", right: "x" } }, 1, 0), "reader")).toMatch(/01:00/);
    expect(gradeMissionStep(DIRECTORY_NOTES_M2, 1, { values: { host: "SRV-QB-FS01", count: "2", substatus: "0xC000006A" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
  });

  it("m3: every secret in description, info and comment; the attacker's filter missed the German one, grep on the export misses it too", () => {
    const notes = sh(`${LS} -o ldif_wrap=no '(|(info=*)(comment=*)(description=*pass*)(description=*pw*)(description=*kennw*))' sAMAccountName description info comment`);
    expect(notes).toContain("temp pw Recon!Oct2026qb");
    expect(notes).toContain("pwd=Sc4nToF0lder!");
    expect(notes).toContain("Initial pw Welcome2026!Qb");
    const kiosk = sh(`${LS} '(info=*kennwort*)' sAMAccountName info`);
    expect(kiosk).toContain("sAMAccountName: kiosk.lobby02");
    const enc = kiosk.replace(/\n /g, "").match(/info:: (\S+)/)![1];
    expect(Buffer.from(enc, "base64").toString("utf8")).toBe("Autologon Lobby-Kiosk 2. Kennwort: Lobby-Kiosk-77 (vierteljährlich wechseln)");
    expect(sh("grep -ci kennwort ldap/corp.quantumbank.ch_20261124.ldif")).toBe("0");
    const theirs = sh(`${LS} '${DN.sweep}' sAMAccountName`).split("\n").filter(l => l.startsWith("sAMAccountName: ")).map(l => l.slice(16));
    expect(theirs.length).toBe(16);
    expect(theirs).not.toContain("kiosk.lobby02");
    for (const s of ["svc_finrecon", "svc_scan2folder", "t.marti", "svc_bkpadmin"]) expect(theirs).toContain(s);
    // Every trap in the set field is a real account that the sweep or the notes search returns.
    for (const t of field(DIRECTORY_NOTES_M3, "secrets", "accounts").traps!) expect(theirs.concat(["kiosk.lobby01"]), t.value).toContain(t.value);
    expect(gradeMissionStep(DIRECTORY_NOTES_M3, 0, { values: { accounts: "t.marti, kiosk.lobby02, QUANTUMBANK\\svc_finrecon\nsvc_scan2folder" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    expect(reveal(gradeMissionStep(DIRECTORY_NOTES_M3, 0, { values: { accounts: "svc_finrecon, svc_scan2folder, kiosk.lobby02, t.marti, svc_bkpadmin" } }, 1, 0), "accounts")).toMatch(/decoy/);
    expect(gradeMissionStep(DIRECTORY_NOTES_M3, 1, { values: { account: "kiosk.lobby02", attr: "info", word: "Kennwort", why: field(DIRECTORY_NOTES_M3, "missed", "why").options![0] } }, 1, 0)).toMatchObject({ ok: true, correct: true });
  });

  it("m4: svc_finrecon from the workstation at 09:16 UTC, type 3 on FS01 and SQL01, Recon$ and WinRM", () => {
    const e = sh("chainsaw search -q -t 'Event.System.EventID: =4648' WKS-QB-061/ | grep -E 'SystemTime|TargetUserName|TargetInfo|ProcessName'");
    expect(e).toContain("TargetUserName: svc_finrecon");
    expect(e).toContain('SystemTime: "2026-11-24T09:16:32');
    expect(e).toContain("TargetInfo: HTTP/SRV-QB-SQL01");
    expect(e).toContain("ProcessName: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    const ws = sh("chainsaw search -q -t 'Event.System.EventID: =4624' -t 'Event.EventData.IpAddress: 10.100.1.61' SRV-QB-FS01/ SRV-QB-SQL01/ | grep -E 'Computer|TargetUserName|LogonType'");
    expect(ws.match(/TargetUserName: svc_finrecon/g)!.length).toBe(2);
    expect(ws).toContain("Computer: SRV-QB-FS01.corp.quantumbank.ch");
    expect(ws).toContain("Computer: SRV-QB-SQL01.corp.quantumbank.ch");
    expect(ws.match(/LogonType: (\d+)/g)!.every(x => x === "LogonType: 3")).toBe(true);
    // The first successful use of the account from the workstation is 09:16 (the nightly job is from SQL01).
    const fromWs = all().filter(r => ["4768", "4769"].includes(String(r.id)) && /svc_finrecon/.test(v(r, "TargetUserName") ?? "") && v(r, "IpAddress") === "::ffff:10.100.1.61").map(r => r.t).sort();
    expect(fromWs[0]).toMatch(/^2026-11-24T09:16:32/);
    const nightly = all().filter(r => r.id === 4624 && host(r) === "SRV-QB-FS01" && v(r, "TargetUserName") === "svc_finrecon" && v(r, "IpAddress") === "10.100.0.31");
    expect(nightly.length).toBe(2);
    expect(all().some(r => r.id === 4624 && host(r) === "SRV-QB-SQL01" && v(r, "TargetUserName") === "svc_finrecon" && v(r, "LogonType") === "4")).toBe(true);
    expect(sh("chainsaw search -q -t 'Event.System.EventID: =5140' SRV-QB-FS01/ | grep -B9 'SubjectUserName: svc_finrecon' | grep -c 'Recon\\$'")).not.toBe("0");
    expect(sh("chainsaw search -q -t 'Event.System.EventID: =4104' WKS-QB-061/ | grep -c Invoke-Command")).toBe("1");
    expect(gradeMissionStep(DIRECTORY_NOTES_M4, 0, { values: { account: "svc_finrecon", time: "2026-11-24 09:16", process: "powershell.exe" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    expect(reveal(gradeMissionStep(DIRECTORY_NOTES_M4, 0, { values: { account: "svc_finrecon", time: "10:16", process: "powershell.exe" } }, 1, 0), "time")).toMatch(/Zurich/);
    expect(gradeMissionStep(DIRECTORY_NOTES_M4, 1, { values: { hosts: "srv-qb-sql01, SRV-QB-FS01", type: "3", share: "\\\\*\\Recon$", how: field(DIRECTORY_NOTES_M4, "where", "how").options![0] } }, 1, 0)).toMatchObject({ ok: true, correct: true });
  });

  it("m5: ATT&CK and remediation grade, with the parent T1552 and its traps", () => {
    expect(gradeMissionStep(DIRECTORY_NOTES_M5, 0, { values: { sweep: "T1087.002", secret: "T1552", valid: "T1078.002", winrm: "T1021.006" } }, 1, 0)).toMatchObject({ ok: true, correct: true });
    expect(reveal(gradeMissionStep(DIRECTORY_NOTES_M5, 0, { values: { sweep: "T1087.002", secret: "T1552.001", valid: "T1078.002", winrm: "T1021.006" } }, 1, 0), "secret")).toMatch(/no sub-technique/);
    const fix = (id: string) => field(DIRECTORY_NOTES_M5, "fix", id).options![0];
    expect(gradeMissionStep(DIRECTORY_NOTES_M5, 1, { values: { first: fix("first"), decoy: fix("decoy"), audit: fix("audit") } }, 1, 0)).toMatchObject({ ok: true, correct: true });
  });

  it("ldapsearch behaves like AD: no anonymous search, wrong password 52e, the RootDSE is open", () => {
    expect(sh("ldapsearch -x -LLL '(sAMAccountName=n.frei)'")).toContain("000004DC");
    const bad = run("ldapsearch -x -w nope -LLL '(sAMAccountName=n.frei)'", state);
    expect(bad.output).toContain("data 52e");
    expect(sh("ldapsearch -x -b '' -s base -LLL defaultNamingContext")).toContain("defaultNamingContext: DC=corp,DC=quantumbank,DC=ch");
    expect(sh("ldapsearch -LLL '(sAMAccountName=n.frei)'")).toContain("No Kerberos credentials available");
  });
});
