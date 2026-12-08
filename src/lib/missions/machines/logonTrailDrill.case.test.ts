// The Logon Trail field drill, checked end to end on the workstation itself:
//  - the events follow the Security auditing schema (4624 v2 and 4625 field order, failure keywords,
//    NLA's type 3 before every type 10, 4647 then 4634, a 4672 after every SYSTEM service logon);
//  - EvtxECmd plus awk/cut/sort/uniq produce exactly the answers the missions accept, and the
//    traps are what the usual slips produce;
//  - the image is fictional and has no em dashes.
import { describe, it, expect } from "vitest";
import { buildLogonTrailDrill, LOGON_TRAIL_DRILL_INTERNAL as I } from "./logonTrailDrill";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import type { EvtxRecord } from "@/lib/machine/tools/evtx";
import { LOGON_TRAIL_DRILL_M1, LOGON_TRAIL_DRILL_M2, LOGON_TRAIL_DRILL_M3, LOGON_TRAIL_DRILL_M4, LOGON_TRAIL_DRILL_M5 } from "../rooms/logonTrailDrill";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildLogonTrailDrill();
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField =>
  (task.steps.find(x => x.id === step) as { fields: MissionField[] }).fields.find(f => f.id === id)!;
const recs = (host: string) => image.files[`${I.BASE}/${host}/Security.evtx`].records as EvtxRecord[];
const v = (r: EvtxRecord, k: string) => r.data.find(([n]) => n === k)?.[1];

const F4624 = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode", "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount", "TargetLinkedLogonId", "ElevatedToken"];
const F4625 = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason", "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort"];

describe("logon-trail-drill image: Security auditing schema and consistency", () => {
  it("is registered and deterministic", () => {
    expect(machineIds()).toContain("logon-trail-drill");
    expect(JSON.stringify(getMachine("logon-trail-drill"))).toBe(JSON.stringify(buildLogonTrailDrill()));
  });

  it("4624 and 4625 carry the documented fields in order; keywords and versions match", () => {
    for (const host of ["MC-RDS-02", "MC-FS-01"]) {
      for (const r of recs(host)) {
        expect(r.prov).toBe("Microsoft-Windows-Security-Auditing");
        expect(r.ch).toBe("Security");
        if (r.id === 4624) { expect(r.data.map(([n]) => n)).toEqual(F4624); expect(r.ver).toBe(2); expect(r.kw).toBe("0x8020000000000000"); }
        if (r.id === 4625) { expect(r.data.map(([n]) => n)).toEqual(F4625); expect(r.kw).toBe("0x8010000000000000"); }
      }
    }
  });

  it("record ids and times run forward in each file", () => {
    for (const host of ["MC-RDS-02", "MC-FS-01"]) {
      const rs = recs(host);
      rs.forEach((r, i) => {
        if (i === 0) return;
        expect(r.rid).toBe(rs[i - 1].rid + 1);
        expect(r.t > rs[i - 1].t).toBe(true);
      });
      expect(rs.every(r => /^2026-11-2[12]T\d\d:\d\d:\d\d\.\d{7}Z$/.test(r.t))).toBe(true);
    }
  });

  it("every type 10 logon follows a type 3 from the same address, and every SYSTEM service logon has its 4672", () => {
    const rds = recs("MC-RDS-02");
    rds.forEach((r, i) => {
      if (r.id === 4624 && v(r, "LogonType") === "10") {
        const prev = rds.slice(Math.max(0, i - 4), i).find(p => p.id === 4624 && v(p, "LogonType") === "3" && v(p, "IpAddress") === v(r, "IpAddress") && v(p, "TargetUserName") === v(r, "TargetUserName"));
        expect(prev, `NLA logon before ${r.t}`).toBeTruthy();
        // NLA from these clients is NTLM (home laptops, ward PCs by address); the desktop logon is made on the
        // server, so it names the server as WorkstationName and svchost.exe as the process (Server 2016 and later).
        expect(v(prev!, "AuthenticationPackageName")).toBe("NTLM");
        expect([v(r, "WorkstationName"), v(r, "ProcessName"), v(r, "IpPort")]).toEqual(["MC-RDS-02", "C:\\Windows\\System32\\svchost.exe", "0"]);
      }
      if (r.id === 5140) expect(r.pid).toBe(4);
      if (r.id === 4624 && v(r, "LogonType") === "5") expect(rds[i + 1].id).toBe(4672);
      if (r.id === 4625) expect(v(r, "SubStatus")).toMatch(/^0xc000006[a4]$/);
    });
  });

  it("is fictional and has no em dashes; no file is named after a finding", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    expect(ips.filter(ip => !/^(10\.|127\.|5\.15\.)/.test(ip))).toEqual([]);
    expect([...blob.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|ru|cn|info|biz|xyz|top))\b/gi)].map(m => m[1])).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(Object.keys(image.files).join("\n")).not.toMatch(/spray|guess|attacker|malicious|brute/i);
  });
});

describe("logon-trail-drill: the learner's commands give the missions' answers", () => {
  it("parses both logs with EvtxECmd to /tmp", () => {
    expect(sh("EvtxECmd -f MC-RDS-02/Security.evtx --csv /tmp --csvf rds.csv")).toMatch(/CSV output will be saved to \/tmp\/rds\.csv/);
    expect(sh("EvtxECmd -f MC-FS-01/Security.evtx --csv /tmp --csvf fs.csv")).toMatch(/CSV output will be saved to \/tmp\/fs\.csv/);
  });

  it("m1: 36 failures, most from the VPN-pool address", () => {
    expect(sh("awk -F, '$4==4625' /tmp/rds.csv | wc -l")).toBe(field(LOGON_TRAIL_DRILL_M1, "fail-count", "n").accept[0]);
    const top = sh("awk -F, '$4==4625 {print $15}' /tmp/rds.csv | sort | uniq -c | sort -nr | head -2").split("\n").map(s => s.trim());
    expect(top).toEqual([`27 ${I.GUESS.ws} (${I.GUESS.ip})`, "5 MC-WRD-3144 (10.20.31.44)"]);
    expect(field(LOGON_TRAIL_DRILL_M1, "fail-source", "ip").accept).toEqual([I.GUESS.ip]);
  });

  it("m2: twelve names, seven of them real; the client's name", () => {
    expect(sh("awk -F, '$4==4625' /tmp/rds.csv | grep '(10.20.88.143)' | cut -d, -f16 | sort -u | wc -l")).toBe(field(LOGON_TRAIL_DRILL_M2, "names", "n").accept[0]);
    expect(I.GUESS_NAMES.length).toBe(12);
    const real = recs("MC-RDS-02").filter(r => r.id === 4625 && v(r, "IpAddress") === I.GUESS.ip && v(r, "SubStatus") === "0xc000006a").map(r => v(r, "TargetUserName"));
    expect(new Set(real).size).toBe(7);
    expect(sh("awk -F, '$4==4625 {print $15}' /tmp/rds.csv | grep 10.20.88.143 | sort -u")).toBe(`${I.GUESS.ws} (${I.GUESS.ip})`);
    expect(field(LOGON_TRAIL_DRILL_M2, "client-name", "ws").accept).toEqual([I.GUESS.ws]);
  });

  it("m3: the account that got in, NLA then the desktop", () => {
    const rows = sh("awk -F, '$4==4624' /tmp/rds.csv | grep '10.20.88.143' | cut -d, -f15,16,17,18").split("\n");
    expect(rows).toEqual([
      `${I.GUESS.ws} (${I.GUESS.ip}),Target: MEDCORE\\${I.VICTIM},LogonType 3,LogonId: ${I.PLANTED.nla}`,
      `${I.RDS.name} (${I.GUESS.ip}),Target: MEDCORE\\${I.VICTIM},LogonType 10,LogonId: ${I.PLANTED.desktop}`,
    ]);
    expect(field(LOGON_TRAIL_DRILL_M3, "account", "acct").accept).toEqual([I.VICTIM]);
    expect(field(LOGON_TRAIL_DRILL_M3, "type", "type").accept).toEqual(["10"]);
    // The success comes after the last failure from that address.
    const lastFail = sh("awk -F, '$4==4625' /tmp/rds.csv | grep '(10.20.88.143)' | cut -d, -f3 | tail -1");
    expect(lastFail < "2026-11-21 21:33:05").toBe(true);
  });

  it("m4: the desktop session's id and its logoff", () => {
    expect(field(LOGON_TRAIL_DRILL_M4, "logon-id", "id").accept).toEqual([I.PLANTED.desktop]);
    const rows = sh(`grep '${I.PLANTED.desktop}' /tmp/rds.csv | cut -d, -f3,4`).split("\n");
    expect(rows.map(r => r.split(",")[1])).toEqual(["4624", "4647", "4634"]);
    expect(rows[2]).toMatch(/^2026-11-21 22:19:47\.\d{7},4634$/);
    expect(field(LOGON_TRAIL_DRILL_M4, "logoff", "t").accept[0]).toBe("2026-11-21 22:19:47");
  });

  it("m5: the file server logon from the desktop server, and the share", () => {
    const rows = sh("grep 'l.osei' /tmp/fs.csv | grep -v '^,' | cut -d, -f3,4,15,16").split("\n");
    const evening = rows.filter(r => r >= "2026-11-21 21:33" && r < "2026-11-21 22:20");
    expect(evening[0]).toMatch(/,4624,- \(10\.20\.6\.12\),Target: MEDCORE\.LOCAL\\l\.osei$/);
    expect(evening[1]).toMatch(/,5140,10\.20\.6\.12,Share: \\\\\*\\HR-Records\$ \(\\\?\?\\E:\\Shares\\HR-Records\)$/);
    expect(field(LOGON_TRAIL_DRILL_M5, "fs-source", "ip").accept).toEqual([I.RDS.ip]);
    expect(sh("awk -F, '$4==5140' /tmp/fs.csv | grep 'l.osei' | cut -d, -f3,16")).toMatch(/WardRota[\s\S]*HR-Records\$/);
  });

  it("grading: the share and the time are forgiving about form; the traps coach", () => {
    for (const share of ["HR-Records$", "\\\\*\\HR-Records$", "hr-records"]) {
      const g = gradeMissionStep(LOGON_TRAIL_DRILL_M5, 1, { values: { share } }, 1, 0);
      expect(g.ok && g.correct, share).toBe(true);
    }
    const t = gradeMissionStep(LOGON_TRAIL_DRILL_M4, 1, { values: { t: "22:19 UTC" } }, 1, 0);
    expect(t.ok && t.correct).toBe(true);
    const trap = gradeMissionStep(LOGON_TRAIL_DRILL_M3, 1, { values: { type: "3" } }, 1, 0);
    expect(trap.ok ? (trap.reveal.fields as { say?: string }[])[0].say : "").toMatch(/Network Level Authentication/);
  });
});
