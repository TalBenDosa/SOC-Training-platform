/**
 * Drill image "logon-trail-drill": the Security event logs of two MedCore servers,
 * mounted read-only on the analysis workstation at /cases/logon-trail-drill:
 *   MC-RDS-02  the remote desktop server clinicians use from the wards and from home
 *   MC-FS-01   the file server behind it
 * EVIDENCE ONLY: it ships to the browser, so nothing here names an answer; the
 * questions live in src/lib/missions/rooms/logonTrailDrill.ts.
 *
 * Each .evtx stores its events structured (EvtxRecord[] on `records`), read by the
 * workstation's EvtxECmd, chainsaw and evtx_dump. Event layouts follow the Security
 * auditing schema (docs/log-schemas/windows-security.md): 4624 v2 and 4625 field
 * order, Kerberos versus NTLM network logons, an RDP desktop logon with NLA as a
 * type 3 NTLM logon followed by a type 10 logon (svchost.exe, the server's own name
 * as WorkstationName), 4672 after every SYSTEM service logon,
 * 4647 then 4634 when a desktop user signs out, 5140 on the file server.
 *
 * The day (UTC), Saturday 21 Nov 2026 00:00 to Sunday 22 Nov 06:40:
 *  - background: SYSTEM service logons, the monitoring account's polls every 15 min,
 *    weekend clinicians on the desktop server from ward PCs and from home (VPN),
 *    their drive mappings on the file server, a few mistyped passwords.
 *  - 21:20-21:33: one VPN-pool address guesses passwords over RDP (NLA, so the
 *    failures are type 3 NTLM) against a list of names, three rounds; in round three
 *    one account works and a desktop session opens; it signs out at 22:19.
 *  - 21:41: from inside that session, the account opens a share on the file server.
 */
import type { MachineFile, MachineImage } from "@/lib/machine/types";
import type { EvtxRecord } from "@/lib/machine/tools/evtx";

const BASE = "/cases/logon-trail-drill";
const NB = "MEDCORE";
const DNS = "medcore.local";
const DSID = "S-1-5-21-2844162170-1902556347-3180954412";
const RDS = { name: "MC-RDS-02", ip: "10.20.6.12" };
const FS = { name: "MC-FS-01", ip: "10.20.6.20" };
const MON = { name: "MC-MON-01", ip: "10.20.5.40" };

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function fnv(s: string) { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); } return h >>> 0; }
function hexOf(seed: string, n: number) { const r = mulberry32(fnv(seed)); let s = ""; for (let i = 0; i < n; i++) s += "0123456789abcdef"[Math.floor(r() * 16)]; return s; }
const guidB = (seed: string) => { const r = hexOf(seed, 32); const h = r.slice(0, 12) + "4" + r.slice(13, 16) + "89ab"[parseInt(r[16], 16) % 4] + r.slice(17); return `{${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}}`; };
const ZERO = "{00000000-0000-0000-0000-000000000000}";

const U = (day: number, hh: number, mm: number, ss = 0, ms = 0) => Date.UTC(2026, 10, day, hh, mm, ss, ms);
const START = U(21, 0, 0);
const COLLECT = U(22, 6, 41, 0);
const iso7 = (t: number, extra: number) => new Date(t).toISOString().replace(/\.(\d{3})Z$/, (_m, f: string) => `.${f}${String(extra).padStart(4, "0")}Z`);

// ─── People and machines ─────────────────────────────────────────────────────

const STAFF = ["a.brandt", "b.ncube", "c.dahl", "d.ferraro", "e.nakamura", "f.oyelaran", "g.lindgren", "h.mwangi", "i.santos", "j.prasad", "k.vos", "l.osei", "m.horvat", "n.achebe", "o.kowal", "p.rasmussen"];
const RID: Record<string, number> = Object.fromEntries(STAFF.map((s, i) => [s, 2104 + i * 7]));
RID["svc-mcmon"] = 1611;
RID["svc-mcbackup"] = 1614;
const sidOf = (u: string) => `${DSID}-${RID[u] ?? 1000 + (fnv(u) % 900)}`;
const WARD_PCS = ["MC-WRD-3104", "MC-WRD-3111", "MC-WRD-3118", "MC-WRD-3126", "MC-WRD-3133", "MC-WRD-3144", "MC-WRD-3152"];
const wardIp = (name: string) => `10.20.31.${Number(name.slice(-2)) + (name.endsWith("44") ? 0 : 10)}`;
const HOME_PCS: Record<string, { name: string; ip: string }> = {
  "d.ferraro": { name: "LAPTOP-DFERRARO", ip: "10.20.88.61" },
  "j.prasad": { name: "MC-LT-0417", ip: "10.20.88.27" },
  "o.kowal": { name: "DESKTOP-OKOWAL1", ip: "10.20.88.95" },
};

// The guessing client and its list (round order).
const GUESS = { ip: "10.20.88.143", ws: "WIN-8HV2K0Q1RJS" };
const GUESS_NAMES = ["admin", "a.brandt", "rdsadmin", "l.osei", "m.horvat", "scan", "j.prasad", "backup", "k.vos", "test", "h.mwangi", "n.achebe"];
const VICTIM = "l.osei";
const EXISTS = new Set([...STAFF, "svc-mcmon"]);

// ─── Event plumbing ──────────────────────────────────────────────────────────

const SEC = { prov: "Microsoft-Windows-Security-Auditing", guid: "{54849625-5478-4994-a5ba-3e3b0328c30d}", ch: "Security" };
const TASK: Record<number, number> = { 4624: 12544, 4625: 12544, 4634: 12545, 4647: 12545, 4672: 12548, 5140: 12808 };
const VER: Record<number, number> = { 4624: 2, 5140: 1 };
type Ch = "rds" | "fs";
const COMP: Record<Ch, string> = { rds: `${RDS.name}.${DNS}`, fs: `${FS.name}.${DNS}` };
const LSASS: Record<Ch, number> = { rds: 748, fs: 712 };
/** 5140 is written by the SMB server in the kernel: its events carry the System process id, 4. */
const SYSTEM_PID = 4;
/** The svchost.exe that makes Remote Desktop's type 10 logons on MC-RDS-02 (one process, so one id all day). */
const RDP_SVCHOST = "0x5c8";
const SYS_PRIVS = "SeAssignPrimaryTokenPrivilege\r\n\t\t\tSeTcbPrivilege\r\n\t\t\tSeSecurityPrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeAuditPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege";

/** The planted session's two logon ids (the NLA network logon and the desktop logon). */
export const PLANTED = { nla: "0x4f29e07", desktop: "0x4f2a91c", fsLogon: "0x2b7d4e1" };

function buildLogs(seed: number) {
  const rnd = mulberry32(seed);
  const int = (a: number, b: number) => a + Math.floor(rnd() * (b - a + 1));
  const pick = <X,>(xs: readonly X[]) => xs[Math.floor(rnd() * xs.length)];
  const evs: { ch: Ch; t: number; seq: number; r: Omit<EvtxRecord, "rid"> }[] = [];
  let seq = 0;
  const sec = (ch: Ch, t: number, id: number, data: [string, string][]) => {
    if (t < START || t > COLLECT) return;
    if (t % 1000 === 0) t += int(3, 996);
    evs.push({ ch, t, seq: seq++, r: { t: iso7(t, int(0, 9999)), id, ver: VER[id] ?? 0, lvl: 0, task: TASK[id] ?? 0, op: 0, kw: id === 4625 ? "0x8010000000000000" : "0x8020000000000000",
      prov: SEC.prov, guid: SEC.guid, ch: SEC.ch, pid: id === 5140 ? SYSTEM_PID : LSASS[ch], tid: int(120, 4200) * 4, comp: COMP[ch], data } });
  };
  const used = new Set<string>(Object.values(PLANTED));
  const lid = () => { let x: string; do x = `0x${int(0x1000000, 0x5ffffff).toString(16)}`; while (used.has(x)); used.add(x); return x; };
  const port = () => String(int(49700, 65200));
  const host = (ch: Ch) => (ch === "rds" ? RDS.name : FS.name);

  const v2 = (o: { subj?: [string, string, string, string]; user: string; dom: string; sid: string; id: string; type: string; proc: string; pkg: string; ws: string; guid: string; lm: string; key: string; pid: string; pname: string; ip: string; ipPort: string; elevated: boolean; linked?: string }): [string, string][] => {
    const s = o.subj ?? ["S-1-0-0", "-", "-", "0x0"];
    return [["SubjectUserSid", s[0]], ["SubjectUserName", s[1]], ["SubjectDomainName", s[2]], ["SubjectLogonId", s[3]], ["TargetUserSid", o.sid], ["TargetUserName", o.user], ["TargetDomainName", o.dom],
      ["TargetLogonId", o.id], ["LogonType", o.type], ["LogonProcessName", o.proc], ["AuthenticationPackageName", o.pkg], ["WorkstationName", o.ws], ["LogonGuid", o.guid], ["TransmittedServices", "-"],
      ["LmPackageName", o.lm], ["KeyLength", o.key], ["ProcessId", o.pid], ["ProcessName", o.pname], ["IpAddress", o.ip], ["IpPort", o.ipPort], ["ImpersonationLevel", "%%1833"], ["RestrictedAdminMode", o.type === "10" ? "%%1843" : "-"],
      ["TargetOutboundUserName", "-"], ["TargetOutboundDomainName", "-"], ["VirtualAccount", "%%1843"], ["TargetLinkedLogonId", o.linked ?? "0x0"], ["ElevatedToken", o.elevated ? "%%1842" : "%%1843"]];
  };
  const kerbNet = (ch: Ch, t: number, user: string, ip: string, id = lid()) => {
    sec(ch, t, 4624, v2({ user, dom: DNS.toUpperCase(), sid: sidOf(user), id, type: "3", proc: "Kerberos", pkg: "Kerberos", ws: "-", guid: guidB(`lg${ch}${t}${user}`), lm: "-", key: "0", pid: "0x0", pname: "-", ip, ipPort: port(), elevated: false }));
    return id;
  };
  const ntlmNet = (ch: Ch, t: number, user: string, ws: string, ip: string, id = lid()) => {
    sec(ch, t, 4624, v2({ user, dom: NB, sid: sidOf(user), id, type: "3", proc: "NtLmSsp ", pkg: "NTLM", ws, guid: ZERO, lm: "NTLM V2", key: "128", pid: "0x0", pname: "-", ip, ipPort: "0", elevated: false }));
    return id;
  };
  const logoff = (ch: Ch, t: number, user: string, id: string, type: string) => sec(ch, t, 4634, [["TargetUserSid", sidOf(user)], ["TargetUserName", user], ["TargetDomainName", NB], ["TargetLogonId", id], ["LogonType", type]]);
  const failed = (t: number, user: string, ws: string, ip: string) => sec("rds", t, 4625, [["SubjectUserSid", "S-1-0-0"], ["SubjectUserName", "-"], ["SubjectDomainName", "-"], ["SubjectLogonId", "0x0"], ["TargetUserSid", "S-1-0-0"], ["TargetUserName", user], ["TargetDomainName", NB],
    ["Status", "0xc000006d"], ["FailureReason", "%%2313"], ["SubStatus", EXISTS.has(user) ? "0xc000006a" : "0xc0000064"], ["LogonType", "3"], ["LogonProcessName", "NtLmSsp "], ["AuthenticationPackageName", "NTLM"], ["WorkstationName", ws],
    ["TransmittedServices", "-"], ["LmPackageName", "-"], ["KeyLength", "0"], ["ProcessId", "0x0"], ["ProcessName", "-"], ["IpAddress", ip], ["IpPort", "0"]]);
  const share = (t: number, user: string, id: string, ip: string, name: string, path: string) => sec("fs", t, 5140, [["SubjectUserSid", sidOf(user)], ["SubjectUserName", user], ["SubjectDomainName", NB], ["SubjectLogonId", id], ["ObjectType", "File"], ["IpAddress", ip], ["IpPort", port()], ["ShareName", `\\\\*\\${name}`], ["ShareLocalPath", `\\??\\${path}`], ["AccessMask", "0x1"], ["AccessList", "%%4416\r\n\t\t\t\t"]]);

  /**
   * A desktop session over RDP with NLA: the network logon, then the desktop logon.
   * The NLA logon is NTLM from every client here: home laptops are not in the domain, and the ward PCs
   * open the server from a shortcut to its address (README), and Kerberos needs a name, not an address.
   * That is also why a mistyped password from a ward PC is a 4625 on this server (a Kerberos failure
   * would only be a 4771 on the domain controller).
   * The desktop logon (type 10, User32/Negotiate) is made on the server itself: Windows Server 2016 and
   * later record svchost.exe as its ProcessName and the server's own name as WorkstationName; the
   * client's address stays in IpAddress.
   */
  const desktop = (o: { t: number; user: string; ws: string; ip: string; domainPc: boolean; mins: number; nlaId?: string; deskId?: string; shares?: { at: number; name: string; path: string; id?: string }[] }) => {
    const nlaId = o.nlaId ?? lid();
    if (o.domainPc) port(); // keeps the generator's sequence (and so every later value) stable for ward PCs
    const nla = ntlmNet("rds", o.t, o.user, o.ws, o.ip, nlaId);
    const id = o.deskId ?? lid();
    const t10 = o.t + int(1400, 2600);
    sec("rds", t10, 4624, v2({ subj: ["S-1-5-18", `${RDS.name}$`, NB, "0x3e7"], user: o.user, dom: NB, sid: sidOf(o.user), id, type: "10", proc: "User32 ", pkg: "Negotiate", ws: RDS.name, guid: guidB(`d${o.t}${o.user}`), lm: "-", key: "0", pid: RDP_SVCHOST, pname: "C:\\Windows\\System32\\svchost.exe", ip: o.ip, ipPort: "0", elevated: false }));
    logoff("rds", o.t + int(3100, 4800), o.user, nla, "3");
    const end = o.t + o.mins * 60_000 + int(0, 59_000);
    for (const s of o.shares ?? []) {
      const fsAt = s.at + 137; // off the whole second, so the share event always follows its logon
      const fsId = kerbNet("fs", fsAt, o.user, RDS.ip, s.id ?? lid());
      share(fsAt + int(30, 400), o.user, fsId, RDS.ip, s.name, s.path);
      logoff("fs", Math.min(end - 4000, s.at + int(8, 40) * 60_000), o.user, fsId, "3");
    }
    sec("rds", end, 4647, [["TargetUserSid", sidOf(o.user)], ["TargetUserName", o.user], ["TargetDomainName", NB], ["TargetLogonId", id]]);
    logoff("rds", end + int(300, 900), o.user, id, "10");
    return { id, end };
  };

  // ── SYSTEM service logons (and their 4672) on both servers ──
  for (const ch of ["rds", "fs"] as Ch[]) {
    for (let t = START + int(1, 20) * 60_000; t < COLLECT; t += int(14, 55) * 60_000) {
      const at = t + int(5, 900);
      sec(ch, at, 4624, v2({ subj: ["S-1-5-18", `${host(ch)}$`, NB, "0x3e7"], user: "SYSTEM", dom: "NT AUTHORITY", sid: "S-1-5-18", id: "0x3e7", type: "5", proc: "Advapi  ", pkg: "Negotiate", ws: "-", guid: ZERO, lm: "-", key: "0", pid: ch === "rds" ? "0x2f8" : "0x2e4", pname: "C:\\Windows\\System32\\services.exe", ip: "-", ipPort: "-", elevated: true }));
      sec(ch, at + 2, 4672, [["SubjectUserSid", "S-1-5-18"], ["SubjectUserName", "SYSTEM"], ["SubjectDomainName", "NT AUTHORITY"], ["SubjectLogonId", "0x3e7"], ["PrivilegeList", SYS_PRIVS]]);
    }
  }
  // ── The monitoring account polls both servers every 15 minutes (Kerberos, network) ──
  for (let t = START + 4 * 60_000; t < COLLECT; t += 15 * 60_000) {
    for (const ch of ["rds", "fs"] as Ch[]) {
      const at = t + int(0, 20_000);
      const id = kerbNet(ch, at, "svc-mcmon", MON.ip);
      logoff(ch, at + int(2_000, 9_000), "svc-mcmon", id, "3");
    }
  }
  // ── File server: the night backup server (10.20.5.22) logs on as its own service account ──
  {
    const at = U(22, 1, 30, 12);
    const id = kerbNet("fs", at, "svc-mcbackup", "10.20.5.22");
    logoff("fs", at + 40 * 60_000, "svc-mcbackup", id, "3");
  }

  // ── Weekend clinicians on the desktop server ──
  const SHARES = [["WardRota", "E:\\Shares\\WardRota"], ["ClinicalForms", "E:\\Shares\\ClinicalForms"], ["Pharmacy", "E:\\Shares\\Pharmacy"], ["Users", "E:\\Shares\\Users"]] as const;
  const onWard = STAFF.filter(s => !["d.ferraro", "j.prasad", "o.kowal", VICTIM].includes(s));
  const shifts = [U(21, 7, 12), U(21, 7, 40), U(21, 9, 5), U(21, 11, 22), U(21, 13, 48), U(21, 15, 3), U(21, 16, 31), U(21, 19, 6), U(21, 19, 44), U(22, 1, 12), U(22, 3, 57), U(22, 5, 21)];
  shifts.forEach((t, i) => {
    const user = onWard[i % onWard.length];
    const ws = WARD_PCS[i % WARD_PCS.length];
    const mins = int(25, 170);
    const n = int(1, 2);
    const shares = Array.from({ length: n }, (_x, k) => { const sh = pick(SHARES); return { at: t + (3 + k * int(5, 20)) * 60_000, name: sh[0], path: sh[1] }; });
    desktop({ t, user, ws, ip: wardIp(ws), domainPc: true, mins, shares });
  });
  // On-call doctors from home over the VPN (their laptops are not domain-joined: NTLM).
  [[U(21, 8, 3, 41), "d.ferraro", 42], [U(21, 14, 26, 9), "j.prasad", 18], [U(21, 22, 48, 30), "o.kowal", 35], [U(22, 4, 12, 2), "d.ferraro", 27]].forEach(([t, user, mins]) => {
    const pc = HOME_PCS[user as string];
    desktop({ t: t as number, user: user as string, ws: pc.name, ip: pc.ip, domainPc: false, mins: mins as number, shares: [{ at: (t as number) + 6 * 60_000, name: "ClinicalForms", path: "E:\\Shares\\ClinicalForms" }] });
  });
  // The victim's own morning shift from a ward PC, with the ward rota share.
  desktop({ t: U(21, 10, 12, 33), user: VICTIM, ws: "MC-WRD-3126", ip: wardIp("MC-WRD-3126"), domainPc: true, mins: 64, shares: [{ at: U(21, 10, 15, 2), name: "WardRota", path: "E:\\Shares\\WardRota" }] });

  // ── Mistyped passwords (then the right one) ──
  {
    const ws = "MC-WRD-3144", ip = wardIp(ws);
    let t = U(21, 18, 2, 11);
    for (let i = 0; i < 5; i++) { failed(t, "e.nakamura", ws, ip); t += int(6, 22) * 1000; }
    desktop({ t: t + 40_000, user: "e.nakamura", ws, ip, domainPc: true, mins: 51, shares: [{ at: t + 4 * 60_000, name: "Pharmacy", path: "E:\\Shares\\Pharmacy" }] });
  }
  failed(U(21, 7, 11, 40), onWard[0], WARD_PCS[0], wardIp(WARD_PCS[0]));
  failed(U(21, 13, 47, 21), onWard[4], WARD_PCS[4], wardIp(WARD_PCS[4]));
  failed(U(21, 14, 25, 30), "j.prasad", HOME_PCS["j.prasad"].name, HOME_PCS["j.prasad"].ip);
  failed(U(22, 4, 11, 17), "d.ferraro", HOME_PCS["d.ferraro"].name, HOME_PCS["d.ferraro"].ip);

  // ── 21:20: the guessing from the VPN pool, three rounds ──
  {
    // Its own clock, so the rest of the day never moves it: three rounds, the last failure 30 s
    // before the success.
    const g = mulberry32(seed ^ 0x6e55);
    const gi = (a: number, b: number) => a + Math.floor(g() * (b - a + 1));
    const offsets: [number, string][] = [];
    let off = 0;
    let done = false;
    for (let round = 0; round < 3 && !done; round++) {
      if (round > 0) off += gi(180, 300) * 1000;
      for (const name of GUESS_NAMES) {
        if (round === 2 && name === VICTIM) { done = true; break; }
        offsets.push([off + gi(0, 999), name]);
        off += gi(6, 18) * 1000;
      }
    }
    // Round three: the victim's password works. Desktop until 22:19.
    const at = U(21, 21, 33, 5, 506);
    const first = at - 30_000 - offsets[offsets.length - 1][0];
    for (const [o, name] of offsets) failed(first + o, name, GUESS.ws, GUESS.ip);
    ntlmNet("rds", at, VICTIM, GUESS.ws, GUESS.ip, PLANTED.nla);
    sec("rds", at + 1830, 4624, v2({ subj: ["S-1-5-18", `${RDS.name}$`, NB, "0x3e7"], user: VICTIM, dom: NB, sid: sidOf(VICTIM), id: PLANTED.desktop, type: "10", proc: "User32 ", pkg: "Negotiate", ws: RDS.name, guid: guidB(`victim${at}`), lm: "-", key: "0", pid: RDP_SVCHOST, pname: "C:\\Windows\\System32\\svchost.exe", ip: GUESS.ip, ipPort: "0", elevated: false }));
    logoff("rds", at + 3920, VICTIM, PLANTED.nla, "3");
    const fsAt = U(21, 21, 41, 10, 412);
    kerbNet("fs", fsAt, VICTIM, RDS.ip, PLANTED.fsLogon);
    share(fsAt + 188, VICTIM, PLANTED.fsLogon, RDS.ip, "HR-Records$", "E:\\Shares\\HR-Records");
    logoff("fs", U(21, 22, 18, 52, 240), VICTIM, PLANTED.fsLogon, "3");
    sec("rds", U(21, 22, 19, 46, 770), 4647, [["TargetUserSid", sidOf(VICTIM)], ["TargetUserName", VICTIM], ["TargetDomainName", NB], ["TargetLogonId", PLANTED.desktop]]);
    logoff("rds", U(21, 22, 19, 47, 315), VICTIM, PLANTED.desktop, "10");
  }
  return evs;
}

// ─── The image ───────────────────────────────────────────────────────────────

const SEED = 0x10a7e1;
const CH_FILES: Record<Ch, { path: string; start: number; size: number }> = {
  rds: { path: "MC-RDS-02/Security.evtx", start: 2_418_906, size: 20_975_616 },
  fs: { path: "MC-FS-01/Security.evtx", start: 7_730_114, size: 67_112_960 },
};
const ELF_HEADER = "ElfFile\0" + "\0".repeat(8) + "\x80\x00\x00\x00\x01\x00\x03\x00" + "\0".repeat(104);

const README = `MedCore Regional Hospital - Security Operations
Evidence: Security event logs (.evtx) copied from two servers on Sun 22 Nov 2026 06:40 UTC
  MC-RDS-02/Security.evtx   remote desktop server for clinical staff (Windows Server 2022), 10.20.6.12
  MC-FS-01/Security.evtx    departmental file server (Windows Server 2022), 10.20.6.20
Window kept: Sat 21 Nov 2026 00:00 UTC onwards

Clock: Windows stores event times in UTC, and EvtxECmd prints them in UTC.

Audit policy on both servers: Logon, Logoff, Special Logon, File Share: success and failure.
Remote Desktop requires Network Level Authentication (NLA).
Ward PCs open MC-RDS-02 from a desktop shortcut to its address (10.20.6.12), not its name.

Address ranges:
  10.20.5.0/24    infrastructure (MC-MON-01 monitoring .40, backup .22)
  10.20.6.0/24    servers
  10.20.31.0/24   ward PCs (MC-WRD-31xx), domain-joined
  10.20.88.0/24   staff and contractor VPN pool (home laptops, not domain-joined)

Tools on this workstation: EvtxECmd (to CSV), chainsaw search, evtx_dump.
`;

export function buildLogonTrailDrill(): MachineImage {
  const evs = buildLogs(SEED);
  evs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const byCh: Partial<Record<Ch, EvtxRecord[]>> = {};
  for (const e of evs) {
    const list = (byCh[e.ch] ??= []);
    const rec: EvtxRecord = { rid: CH_FILES[e.ch].start + list.length, ...e.r };
    const prev = list[list.length - 1];
    if (prev && rec.t <= prev.t) {
      const ticks = Number(prev.t.slice(20, 27)) + 1 + (rec.rid % 7);
      rec.t = prev.t.slice(0, 20) + String(Math.min(ticks, 9_999_999)).padStart(7, "0") + "Z";
    }
    list.push(rec);
  }
  const files: Record<string, MachineFile> = {};
  for (const ch of Object.keys(CH_FILES) as Ch[]) {
    const recs = byCh[ch] ?? [];
    const { path, size } = CH_FILES[ch];
    files[`${BASE}/${path}`] = { content: ELF_HEADER, binary: true, records: recs, size, mtime: recs[recs.length - 1].t.replace(/\.\d+Z$/, "Z"), owner: "analyst", mode: "-r--r--r--",
      magic: `MS Windows Vista Event Log, ${Math.ceil(size / 65536) - 1} chunks (no. ${Math.ceil(recs.length / 130) % Math.max(1, Math.ceil(size / 65536) - 1)} in use), next record no. ${recs[recs.length - 1].rid + 1}` };
  }
  files[`${BASE}/README.txt`] = { content: README, owner: "analyst", mode: "-r--r--r--", mtime: "2026-11-22T06:44:10Z" };
  files["/home/analyst/README"] = { content: "Scratch space for your own notes and output files: /tmp (it lasts while this room is open).\nThe drill evidence is mounted read-only at /cases/logon-trail-drill.\n", owner: "analyst", mtime: "2026-11-22T06:30:00Z" };
  const dir = (mtime: string, owner = "analyst:analyst", mode = "dr-xr-xr-x") => ({ mtime, owner, mode });
  return {
    id: "logon-trail-drill",
    host: "casebench",
    user: "analyst",
    home: "/home/analyst",
    cwd: BASE,
    now: "2026-11-22T07:02:00Z",
    uid: 1000,
    groups: "1000(analyst),4(adm)",
    kernel: "5.15.0-91-generic",
    tools: ["EvtxECmd", "chainsaw", "evtx_dump"],
    banner: [
      "CaseBench analysis workstation (Ubuntu 22.04 base, isolated from the network)",
      "Field drill LOGON TRAIL: evidence mounted read-only at /cases/logon-trail-drill",
      "Case tools: EvtxECmd (to CSV in /tmp), chainsaw search, evtx_dump. Scratch space: /tmp. Type 'help'.",
    ].join("\n"),
    dirs: {
      "/cases": dir("2026-11-22T06:44:10Z", "root:root", "drwxr-xr-x"),
      [BASE]: dir("2026-11-22T06:44:10Z"),
      [`${BASE}/MC-RDS-02`]: dir("2026-11-22T06:41:02Z"),
      [`${BASE}/MC-FS-01`]: dir("2026-11-22T06:41:05Z"),
      "/tmp": dir("2026-11-22T07:00:00Z", "root:root", "drwxrwxrwt"),
      "/home/analyst": dir("2026-11-22T06:30:00Z", "analyst:analyst", "drwxr-xr-x"),
    },
    files,
  };
}

/** For tests: the planted facts, as the generator holds them. */
export const LOGON_TRAIL_DRILL_INTERNAL = { BASE, GUESS, GUESS_NAMES, VICTIM, RDS, FS, PLANTED, buildLogs: () => buildLogs(SEED) };
