/**
 * Case image "quiet-installer-returns": "The Day After" for the quiet-installer case.
 * RocketStack's Windows 11 laptop LAP-021 again, collected a second time with KAPE
 * (EventLogs target) on Monday 23 November and parsed once with EvtxECmd, mounted
 * read-only on the analysis workstation at /cases/quiet-installer-returns.
 * EVIDENCE ONLY: it ships to the browser, so nothing here names an answer; the
 * questions and answers live in src/lib/missions/rooms/quietInstallerReturns.ts.
 *
 * The same laptop, so the same logs: every event of the first collection (Friday
 * 09:36 UTC) is carried over with its record id, except the Sysmon events older
 * than Friday's boot, which the 64 MB Sysmon log has since overwritten. After that,
 * seeded code (same bytes on every build) writes what happened next, in the same
 * native schemas:
 *
 *  - Fri 20 Nov 09:36-11:20: Avi works on; the old agent (TrellisSync.exe in
 *    AppData\Roaming) keeps calling out every 300 s. At 10:14 it writes a second
 *    copy of itself, renamed, with a new version.dll and config, into a folder of
 *    its own under C:\ProgramData, and sets a Run value in Avi's hive pointing at
 *    it. No child process: both writes are its own API calls (Sysmon 11 and 13).
 *  - 11:20: IT's remote agent stops the old agent (PowerShell 4104). Avi locks up.
 *  - 13:02: IT's cleanup job: deletes the task (Security 4699, TaskScheduler 141)
 *    and the AppData folder, checks the Run key for the OLD names only, starts a
 *    Defender full scan (1000, 1001, nothing found). 13:55: IT shuts the laptop down.
 *  - Mon 23 Nov 06:44 boot, 06:49 logon: explorer.exe runs the Run entries, the
 *    renamed copy among them. Sysmon config v3.2 logs module loads and network
 *    connections only for images under C:\Users, so the renamed copy leaves process
 *    creation and DNS queries only: a new name every 600 s. 08:30: the collection.
 */
import type { MachineFile, MachineImage } from "@/lib/machine/types";
import { evtxecmdCsv, type EvtxRecord } from "@/lib/machine/tools/evtx";
import { buildQuietInstaller } from "./quietInstaller";

const BASE = "/cases/quiet-installer-returns";
const LOGS = `${BASE}/LAP-021/C/Windows/System32/winevt/Logs`;
const WIN_LOGS = "E:\\Cases\\IR-2611-0231\\LAP-021\\C\\Windows\\System32\\winevt\\Logs";
const OLD_BASE = "/cases/quiet-installer";
const OLD_LOGS = `${OLD_BASE}/LAP-021/C/Windows/System32/winevt/Logs`;
const COMP = "LAP-021";
const U = "AviMizrahi";
const UD = "AzureAD";
const USER = `${UD}\\${U}`;
const USID = "S-1-12-1-3427805127-1194370315-2516739235-2848731452";
const HOME = `C:\\Users\\${U}`;
const MY_IP = "172.16.10.21";

// ─── Seeded randomness and hashes (the same functions as the first image) ────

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
function hexOf(seed: string, n: number) { const r = mulberry32(fnv(seed)); let s = ""; for (let i = 0; i < n; i++) s += "0123456789ABCDEF"[Math.floor(r() * 16)]; return s; }
/** Sysmon's Hashes value (config: SHA1,MD5,SHA256,IMPHASH), stable per file. Same function as the first image. */
function hashes(path: string, pe = true) {
  const k = path.toLowerCase();
  return `SHA1=${hexOf(k + "#1", 40)},MD5=${hexOf(k + "#5", 32)},SHA256=${hexOf(k + "#256", 64)},IMPHASH=${pe ? hexOf(k + "#imp", 32) : "00000000000000000000000000000000"}`;
}
const guidOf = (seed: string) => { const h = hexOf(seed, 32).toLowerCase(); return `{${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}}`; };

// ─── Time ────────────────────────────────────────────────────────────────────

const D = (day: number, hh: number, mm: number, ss = 0, msv?: number) => Date.UTC(2026, 10, day, hh, mm, ss, msv ?? fnv(`r${day}:${hh}:${mm}:${ss}`) % 997);
const iso7 = (t: number, extra = 0) => new Date(t).toISOString().replace(/\.(\d{3})Z$/, (_m, f: string) => `.${f}${String(extra).padStart(4, "0")}Z`);
const utc3 = (t: number) => new Date(t).toISOString().replace("T", " ").replace("Z", "");

const FIRST_COLLECT = D(20, 9, 36, 5);
const SYSMON_KEEP_FROM = "2026-11-20T06:00";
const BOOT3 = D(23, 6, 44, 10);
const COLLECT = D(23, 8, 31, 12);

// ─── Providers ───────────────────────────────────────────────────────────────

const SYSMON = { prov: "Microsoft-Windows-Sysmon", guid: "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}", ch: "Microsoft-Windows-Sysmon/Operational" };
const SEC = { prov: "Microsoft-Windows-Security-Auditing", guid: "{54849625-5478-4994-a5ba-3e3b0328c30d}", ch: "Security" };
const TSK = { prov: "Microsoft-Windows-TaskScheduler", guid: "{de7b24ea-73c8-4a09-985d-5bdadcfa9017}", ch: "Microsoft-Windows-TaskScheduler/Operational" };
const DEF = { prov: "Microsoft-Windows-Windows Defender", guid: "{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}", ch: "Microsoft-Windows-Windows Defender/Operational" };
const PSH = { prov: "Microsoft-Windows-PowerShell", guid: "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}", ch: "Microsoft-Windows-PowerShell/Operational" };

type Ch = "sysmon" | "sec" | "tsk" | "def" | "ps" | "sys";
const CH_FILES: Record<Ch, string> = {
  sec: "Security.evtx",
  sys: "System.evtx",
  sysmon: "Microsoft-Windows-Sysmon%4Operational.evtx",
  ps: "Microsoft-Windows-PowerShell%4Operational.evtx",
  tsk: "Microsoft-Windows-TaskScheduler%4Operational.evtx",
  def: "Microsoft-Windows-Windows Defender%4Operational.evtx",
};

interface Proc {
  pid: number; guid: string; image: string; cmd: string; user: string; integrity: string; cwd: string;
  logonId: string; logonGuid: string; session: string; ver: string; desc: string; product: string; company: string; orig: string;
}

const PATHS = {
  chrome: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  slack: `${HOME}\\AppData\\Local\\slack\\app-4.41.105\\slack.exe`,
  code: `${HOME}\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe`,
  node: `${HOME}\\AppData\\Local\\nvm\\v20.18.0\\node.exe`,
  git: "C:\\Program Files\\Git\\mingw64\\bin\\git.exe",
  gitRemote: "C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git-remote-https.exe",
  ps: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  wt: "C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\\WindowsTerminal.exe",
  explorer: "C:\\Windows\\explorer.exe",
  svchost: "C:\\Windows\\System32\\svchost.exe",
  oldAgent: `${HOME}\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe`,
  newDir: "C:\\ProgramData\\WindowsUpdateCache",
  newAgent: "C:\\ProgramData\\WindowsUpdateCache\\wuhelper.exe",
  newDll: "C:\\ProgramData\\WindowsUpdateCache\\version.dll",
  newCfg: "C:\\ProgramData\\WindowsUpdateCache\\tsync.cfg",
  rsitJob: "C:\\ProgramData\\RSIT\\jobs\\88412\\IR-2611-0207-cleanup.ps1",
};

const RUN_KEY = `HKU\\${USID}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run`;
const RUN_VALUE = "WindowsUpdateHelper";
const OLD_TASK = "\\PDFFluxUpdateTaskUser";
const OLD_C2 = "cdn.statuslink-api.example";
const NEW_C2 = "cdn.lumenpath-static.example";
const NEW_C2_CNAME = "edge-14.lumenpath-static.example";
const NEW_C2_IP = "203.0.113.142";
const BEACON2 = 600;

const IPS: Record<string, string> = {
  "www.google.com": "198.51.100.12", "mail.google.com": "198.51.100.13", "docs.google.com": "198.51.100.14", "drive.google.com": "198.51.100.15",
  "accounts.google.com": "198.51.100.16", "github.com": "198.51.100.21", "api.github.com": "198.51.100.22", "objects.githubusercontent.com": "198.51.100.23",
  "registry.npmjs.org": "198.51.100.31", "slack.com": "198.51.100.41", "wss-primary.slack.com": "198.51.100.42", "edgeapi.slack.com": "198.51.100.43",
  "rocketstack.atlassian.net": "198.51.100.61", "rocketstack.okta.com": "198.51.100.62", "stackoverflow.com": "198.51.100.71", "nodejs.org": "198.51.100.81",
  "learn.microsoft.com": "192.0.2.54", "marketplace.visualstudio.com": "192.0.2.56", "update.code.visualstudio.com": "192.0.2.57",
  "default.exp-tas.com": "192.0.2.58", "api.nuget.org": "192.0.2.61", "dc.services.visualstudio.com": "192.0.2.62",
  "update.trellisdata.example": "198.51.100.140", "cdn.statuslink-api.example": "203.0.113.77",
  "oneclient.sfx.ms": "192.0.2.71", "g.live.com": "192.0.2.72", "downloads.slack-edge.com": "198.51.100.44",
  [NEW_C2]: NEW_C2_IP,
};
const CNAME: Record<string, string> = { "cdn.statuslink-api.example": "edge-77.statuslink-api.example", [NEW_C2]: NEW_C2_CNAME };

// ─── What the first image already holds ──────────────────────────────────────

interface Carried {
  byCh: Record<Ch, EvtxRecord[]>;
  /** Execution ProcessId per channel during Friday's boot. */
  fridayPid: Record<Exclude<Ch, "ps">, number>;
}

const CH_OF: Record<string, Ch> = {};
for (const [k, f] of Object.entries(CH_FILES)) CH_OF[f] = k as Ch;

function carryOver(): Carried {
  const first = buildQuietInstaller();
  const byCh = {} as Record<Ch, EvtxRecord[]>;
  for (const [p, f] of Object.entries(first.files)) {
    if (!p.startsWith(OLD_LOGS) || !p.endsWith(".evtx")) continue;
    const ch = CH_OF[p.split("/").pop()!];
    let recs = f.records as EvtxRecord[];
    if (ch === "sysmon") recs = recs.filter(r => r.t >= SYSMON_KEEP_FROM);
    byCh[ch] = recs.map(r => ({ ...r, data: r.data.map(([k, v]) => [k, v] as [string, string]) }));
  }
  const lastPid = (ch: Ch) => byCh[ch][byCh[ch].length - 1].pid;
  return { byCh, fridayPid: { sysmon: lastPid("sysmon"), sec: lastPid("sec"), tsk: lastPid("tsk"), def: lastPid("def"), sys: lastPid("sys") } };
}

const v = (r: EvtxRecord, k: string) => r.data.find(([n]) => n === k)?.[1] ?? "";

/** Rebuild a running process from its Sysmon event 1 in the carried-over log. */
function procFromS1(r: EvtxRecord): Proc {
  return {
    pid: Number(v(r, "ProcessId")), guid: v(r, "ProcessGuid"), image: v(r, "Image"), cmd: v(r, "CommandLine"), user: v(r, "User"), integrity: v(r, "IntegrityLevel"),
    cwd: v(r, "CurrentDirectory"), logonId: v(r, "LogonId"), logonGuid: v(r, "LogonGuid"), session: v(r, "TerminalSessionId"), ver: v(r, "FileVersion"),
    desc: v(r, "Description"), product: v(r, "Product"), company: v(r, "Company"), orig: v(r, "OriginalFileName"),
  };
}
function parentFromS1(r: EvtxRecord): Proc {
  return {
    pid: Number(v(r, "ParentProcessId")), guid: v(r, "ParentProcessGuid"), image: v(r, "ParentImage"), cmd: v(r, "ParentCommandLine"), user: v(r, "ParentUser"),
    integrity: "", cwd: "", logonId: "", logonGuid: "", session: "", ver: "-", desc: "-", product: "-", company: "-", orig: "-",
  };
}

// ─── The new events ──────────────────────────────────────────────────────────

function buildNew(seed: number, carried: Carried) {
  const rnd = mulberry32(seed);
  const int = (a: number, b: number) => a + Math.floor(rnd() * (b - a + 1));
  const pick = <X,>(xs: X[]) => xs[Math.floor(rnd() * xs.length)];
  const pid4 = () => int(600, 9800) * 4;

  const evs: { ch: Ch; t: number; seq: number; r: Omit<EvtxRecord, "rid"> }[] = [];
  let seq = 0;
  const MONDAY_PID: Record<Exclude<Ch, "ps">, number> = { sysmon: 3204, sec: 996, tsk: 1580, def: 4420, sys: 4 };
  const add = (ch: Ch, t: number, base: { prov: string; guid?: string; ch: string }, id: number, data: [string, string][], o: Partial<EvtxRecord> = {}) => {
    if (t >= COLLECT + 2000) return;
    const execPid = ch === "ps" ? 0 : (t >= D(23, 0, 0) ? MONDAY_PID : carried.fridayPid)[ch];
    evs.push({ ch, t, seq: seq++, r: { t: iso7(t, int(0, 9999)), id, lvl: 4, kw: "0x8000000000000000", prov: base.prov, guid: base.guid, ch: base.ch, pid: execPid, tid: int(1100, 9900) * 4, comp: COMP, data, ...o } });
  };

  // ── carried-over processes ──
  const sysS1 = carried.byCh.sysmon.filter(r => r.id === 1);
  const lastS1 = (re: RegExp, cmdRe?: RegExp) => [...sysS1].reverse().find(r => re.test(v(r, "Image")) && (!cmdRe || cmdRe.test(v(r, "CommandLine"))))!;
  const agentOld = procFromS1(lastS1(/\\TrellisSync\.exe$/));
  const chromeFri = procFromS1(lastS1(/\\chrome\.exe$/, /^"[^"]+"\s*$/));
  const slackFri = procFromS1(lastS1(/\\slack\.exe$/));
  const codeFri = procFromS1(lastS1(/\\Code\.exe$/));
  const explorerFri = parentFromS1(lastS1(/\\chrome\.exe$/, /^"[^"]+"\s*$/));
  const kapeS1 = lastS1(/\\kape\.exe$/);
  const rsitFri = parentFromS1(kapeS1);
  const dcomFri = parentFromS1(lastS1(/\\(RuntimeBroker|backgroundTaskHost|SearchProtocolHost|taskhostw)\.exe$/));
  const schedFri = parentFromS1(lastS1(/\\TrellisSync\.exe$/));
  const oldTaskXml = v(carried.byCh.sec.find(r => r.id === 4698 && v(r, "TaskName") === OLD_TASK)!, "TaskContent");
  const lastSig = [...carried.byCh.def].reverse().find(r => r.id === 2000)!;
  let sigVer = Number(v(lastSig, "Current Signature Version").split(".")[2]);
  const lastOldBeacon = [...carried.byCh.sysmon].reverse().find(r => r.id === 22 && v(r, "QueryName") === OLD_C2)!;
  const LOGON2 = { id: agentOld.logonId, guid: agentOld.logonGuid };
  const s3 = Math.floor(D(23, 6, 49, 12) / 1000);
  const LOGON3 = { id: "0x4c1f27", guid: `{4f3e9a2c-${(s3 & 0xffff).toString(16).padStart(4, "0")}-${(s3 >>> 16).toString(16).padStart(4, "0")}-0000-0020271f4c00}` };

  // ── Sysmon helpers (as in the first image) ──
  let gcount = 0x6400;
  const proc = (t: number, image: string, cmd: string, o: Partial<Proc> = {}): Proc => {
    const s = Math.floor(t / 1000);
    gcount += int(1, 6);
    const name = image.split("\\").pop()!;
    const mon = t >= D(23, 0, 0);
    return {
      pid: pid4(), guid: `{4f3e9a2c-${(s & 0xffff).toString(16).padStart(4, "0")}-${(s >>> 16 & 0xffff).toString(16).padStart(4, "0")}-${(0x0f00 + int(0, 0xff)).toString(16).padStart(4, "0")}-000000${gcount.toString(16).padStart(4, "0")}00}`,
      image, cmd, user: USER, integrity: "Medium", cwd: `${HOME}\\`, logonId: mon ? LOGON3.id : LOGON2.id, logonGuid: mon ? LOGON3.guid : LOGON2.guid,
      session: "1", ver: "-", desc: "-", product: "-", company: "-", orig: name, ...o,
    };
  };
  const SYSTEM_PROC = (image: string, cmd: string, pid: number, guid: string): Proc => ({ pid, guid, image, cmd, user: "NT AUTHORITY\\SYSTEM", integrity: "System", cwd: "C:\\Windows\\system32\\", logonId: "0x3e7", logonGuid: "{4f3e9a2c-0000-0000-e703-000000000000}", session: "0", ver: "-", desc: "-", product: "-", company: "-", orig: "-" });
  const S1 = (t: number, p: Proc, parent: Proc, hashOf = p.image) => add("sysmon", t + int(1, 9), SYSMON, 1, [
    ["RuleName", "-"], ["UtcTime", utc3(t)], ["ProcessGuid", p.guid], ["ProcessId", String(p.pid)], ["Image", p.image], ["FileVersion", p.ver], ["Description", p.desc], ["Product", p.product], ["Company", p.company], ["OriginalFileName", p.orig],
    ["CommandLine", p.cmd], ["CurrentDirectory", p.cwd], ["User", p.user], ["LogonGuid", p.logonGuid], ["LogonId", p.logonId], ["TerminalSessionId", p.session], ["IntegrityLevel", p.integrity],
    ["Hashes", hashes(hashOf)], ["ParentProcessGuid", parent.guid], ["ParentProcessId", String(parent.pid)], ["ParentImage", parent.image], ["ParentCommandLine", parent.cmd], ["ParentUser", parent.user],
  ], { ver: 5, task: 1, sid: "S-1-5-18" });
  let sport = 51877;
  const S3 = (t: number, p: Proc, dst: string, port: number) => {
    // Sysmon config v3.2 logs network connections only for images under C:\Users.
    if (!p.image.startsWith("C:\\Users\\")) return;
    sport += int(1, 17); if (sport > 65400) sport = 49700;
    add("sysmon", t + int(400, 1800), SYSMON, 3, [
      ["RuleName", "-"], ["UtcTime", utc3(t)], ["ProcessGuid", p.guid], ["ProcessId", String(p.pid)], ["Image", p.image], ["User", p.user], ["Protocol", "tcp"], ["Initiated", "true"],
      ["SourceIsIpv6", "false"], ["SourceIp", MY_IP], ["SourceHostname", `${COMP}.lan`], ["SourcePort", String(sport)], ["SourcePortName", "-"],
      ["DestinationIsIpv6", "false"], ["DestinationIp", dst], ["DestinationHostname", "-"], ["DestinationPort", String(port)], ["DestinationPortName", port === 443 ? "https" : "-"],
    ], { ver: 5, task: 3, sid: "S-1-5-18" });
  };
  const S22 = (t: number, p: Proc, name: string) => {
    const ip = IPS[name] ?? `198.51.100.${(fnv(name) % 200) + 20}`;
    const cn = CNAME[name];
    add("sysmon", t + int(20, 200), SYSMON, 22, [
      ["RuleName", "-"], ["UtcTime", utc3(t)], ["ProcessGuid", p.guid], ["ProcessId", String(p.pid)], ["QueryName", name], ["QueryStatus", "0"],
      ["QueryResults", `${cn ? `type:  5 ${cn};` : ""}::ffff:${ip};`], ["Image", p.image], ["User", p.user],
    ], { ver: 5, task: 22, sid: "S-1-5-18" });
    return ip;
  };
  const S7 = (t: number, p: Proc, dll: string, sig: string, company: string) => {
    // Module loads are logged only for images under C:\Users (config v3.2).
    if (!p.image.startsWith("C:\\Users\\")) return;
    add("sysmon", t + int(1, 30), SYSMON, 7, [
      ["RuleName", "-"], ["UtcTime", utc3(t)], ["ProcessGuid", p.guid], ["ProcessId", String(p.pid)], ["Image", p.image], ["ImageLoaded", dll],
      ["FileVersion", "-"], ["Description", "-"], ["Product", "-"], ["Company", company], ["OriginalFileName", "-"],
      ["Hashes", hashes(dll)], ["Signed", "true"], ["Signature", sig], ["SignatureStatus", "Valid"], ["User", p.user],
    ], { ver: 3, task: 7, sid: "S-1-5-18" });
  };
  const S11 = (t: number, p: Proc, target: string) => add("sysmon", t + int(1, 9), SYSMON, 11, [
    ["RuleName", "-"], ["UtcTime", utc3(t)], ["ProcessGuid", p.guid], ["ProcessId", String(p.pid)], ["Image", p.image], ["TargetFilename", target], ["CreationUtcTime", utc3(t)], ["User", p.user],
  ], { ver: 2, task: 11, sid: "S-1-5-18" });
  const S13 = (t: number, p: Proc, key: string, details: string) => add("sysmon", t + int(1, 9), SYSMON, 13, [
    ["RuleName", "-"], ["EventType", "SetValue"], ["UtcTime", utc3(t)], ["ProcessGuid", p.guid], ["ProcessId", String(p.pid)], ["Image", p.image], ["TargetObject", key], ["Details", details], ["User", p.user],
  ], { ver: 2, task: 13, sid: "S-1-5-18" });

  // ── Security helpers ──
  const SEC_TASK: Record<number, number> = { 4608: 12288, 4624: 12544, 4634: 12545, 4647: 12545, 4672: 12548, 4698: 12804, 4699: 12804, 4798: 13824, 4800: 12551, 4801: 12551, 5379: 13824 };
  const secAdd = (t: number, id: number, data: [string, string][]) => add("sec", t, SEC, id, data, { kw: "0x8020000000000000", lvl: 0, task: SEC_TASK[id] ?? 0, ver: id === 4624 ? 3 : id === 4634 ? 0 : 1 });
  const subjSys: [string, string][] = [["SubjectUserSid", "S-1-5-18"], ["SubjectUserName", "LAP-021$"], ["SubjectDomainName", "WORKGROUP"], ["SubjectLogonId", "0x3e7"]];
  const subjUser = (lid: string): [string, string][] => [["SubjectUserSid", USID], ["SubjectUserName", U], ["SubjectDomainName", UD], ["SubjectLogonId", lid]];
  const logon = (t: number, type: number, lid: string, lguid: string) => secAdd(t, 4624, [
    ...subjSys, ["TargetUserSid", USID], ["TargetUserName", U], ["TargetDomainName", UD], ["TargetLogonId", lid], ["LogonType", String(type)],
    ["LogonProcessName", "User32 "], ["AuthenticationPackageName", "Negotiate"], ["WorkstationName", COMP], ["LogonGuid", lguid], ["TransmittedServices", "-"], ["LmPackageName", "-"], ["KeyLength", "0"],
    ["ProcessId", "0x3a8"], ["ProcessName", "C:\\Windows\\System32\\svchost.exe"], ["IpAddress", "127.0.0.1"], ["IpPort", "0"], ["ImpersonationLevel", "%%1833"], ["RestrictedAdminMode", "-"],
    ["RemoteCredentialGuard", "-"], ["TargetOutboundUserSid", "S-1-0-0"], ["TargetOutboundUserName", "-"], ["TargetOutboundDomainName", "-"], ["VirtualAccount", "%%1843"], ["TargetLinkedLogonId", "0x0"], ["ElevatedToken", "%%1843"],
  ]);
  const sysLogon = (t: number) => {
    secAdd(t, 4624, [...subjSys, ["TargetUserSid", "S-1-5-18"], ["TargetUserName", "SYSTEM"], ["TargetDomainName", "NT AUTHORITY"], ["TargetLogonId", "0x3e7"], ["LogonType", "5"],
      ["LogonProcessName", "Advapi  "], ["AuthenticationPackageName", "Negotiate"], ["WorkstationName", "-"], ["LogonGuid", "{00000000-0000-0000-0000-000000000000}"], ["TransmittedServices", "-"], ["LmPackageName", "-"], ["KeyLength", "0"],
      ["ProcessId", "0x3ec"], ["ProcessName", "C:\\Windows\\System32\\services.exe"], ["IpAddress", "-"], ["IpPort", "-"], ["ImpersonationLevel", "%%1833"], ["RestrictedAdminMode", "-"], ["RemoteCredentialGuard", "-"],
      ["TargetOutboundUserSid", "S-1-0-0"], ["TargetOutboundUserName", "-"], ["TargetOutboundDomainName", "-"], ["VirtualAccount", "%%1843"], ["TargetLinkedLogonId", "0x0"], ["ElevatedToken", "%%1842"]]);
    secAdd(t, 4672, [["SubjectUserSid", "S-1-5-18"], ["SubjectUserName", "SYSTEM"], ["SubjectDomainName", "NT AUTHORITY"], ["SubjectLogonId", "0x3e7"],
      ["PrivilegeList", "SeAssignPrimaryTokenPrivilege\r\n\t\t\tSeTcbPrivilege\r\n\t\t\tSeSecurityPrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeAuditPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege"]]);
  };
  const credRead = (t: number, lid: string, target: string) => secAdd(t, 5379, [...subjUser(lid), ["TargetName", target], ["Type", "1"], ["CountOfCredentialsReturned", "1"], ["ReadOperation", "%%8100"], ["ReturnCode", "0"], ["ProcessCreationTime", iso7(t - int(60_000, 3_600_000))], ["ClientProcessId", String(pid4())]]);
  const groupEnum = (t: number, lid: string, caller: string) => secAdd(t, 4798, [["TargetUserName", U], ["TargetDomainName", UD], ["TargetSid", USID], ...subjUser(lid), ["CallerProcessId", `0x${pid4().toString(16)}`], ["CallerProcessName", caller]]);
  const lock = (t: number, lid: string) => secAdd(t, 4800, [["TargetUserSid", USID], ["TargetUserName", U], ["TargetDomainName", UD], ["TargetLogonId", lid], ["SessionId", "1"]]);

  // ── Task Scheduler ──
  const tsk = (t: number, id: number, data: [string, string][], op = 0) => add("tsk", t, TSK, id, data, { ver: id === 106 || id === 140 || id === 141 ? 0 : 1, task: id, op });
  const taskRun = (t: number, name: string, action: string, ctx: string, dur: number) => {
    const inst = guidOf(`r2${name}${t}`);
    const pid = pid4();
    tsk(t, 100, [["TaskName", name], ["UserContext", ctx], ["InstanceId", inst]], 1);
    tsk(t + 20, 129, [["TaskName", name], ["Path", action], ["ProcessID", String(pid)], ["Priority", "16384"]]);
    tsk(t + 30, 200, [["TaskName", name], ["ActionName", action], ["TaskInstanceId", inst], ["EnginePID", String(pid)]], 1);
    tsk(t + dur * 1000, 201, [["TaskName", name], ["TaskInstanceId", inst], ["ActionName", action], ["ResultCode", "0"], ["EnginePID", String(pid)]], 2);
    tsk(t + dur * 1000 + 15, 102, [["TaskName", name], ["UserContext", ctx], ["InstanceId", inst]], 2);
  };
  const EDGE_TASK = "\\MicrosoftEdgeUpdateTaskMachineUA{8E1C3F57-5A1B-4D2C-9E7F-3B0A6C1D2E48}";
  const EDGE_EXE = "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe";

  // ── System ──
  const sysEv = (t: number, prov: string, id: number, data: [string, string][], o: Partial<EvtxRecord> = {}) => add("sys", t, { prov, ch: "System", guid: o.guid }, id, data, { kw: "0x8080000000000000", ...o });
  const svc = (t: number, name: string, state: string, short: string) => sysEv(t, "Service Control Manager", 7036, [["param1", name], ["param2", state], ["Binary", `${Array.from(short).map(c => c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0") + "00").join("")}${state === "running" ? "2F0034000000" : "2F0031000000"}`]], { guid: "{555908d1-a6d7-4695-8e1e-26931d2012f4}" });
  const timeSync = (t: number) => sysEv(t, "Microsoft-Windows-Time-Service", 37, [["TimeSource", "time.windows.com,0x9 (ntp.m|0x9|0.0.0.0:123->192.0.2.123:123)"]], { guid: "{06edcfeb-0fd0-4e53-acbc-f9fd43a8f0a5}", kw: "0x8000000000000000" });

  // ── Defender ──
  const prodV = "4.18.24090.11", engV = "1.1.24090.11";
  const defAdd = (t: number, id: number, data: [string, string][], o: Partial<EvtxRecord> = {}) => add("def", t, DEF, id, data, { ver: 0, ...o });
  const sigUpdate = (t: number) => {
    const prev = `1.421.${sigVer}.0`; sigVer += int(8, 31); const cur = `1.421.${sigVer}.0`;
    for (const [i, ty] of [["1", "AntiVirus"], ["2", "AntiSpyware"]] as const) {
      defAdd(t + (i === "1" ? 0 : 15), 2000, [["Product Name", "Microsoft Defender Antivirus"], ["Product Version", prodV], ["Current Signature Version", cur], ["Previous Signature Version", prev], ["Signature Type Index", i], ["Signature Type", ty], ["Update Type Index", "1"], ["Update Type", "Delta"], ["User", "SYSTEM"], ["Current Engine Version", engV], ["Previous Engine Version", engV], ["Domain", "NT AUTHORITY"], ["SID", "S-1-5-18"]]);
    }
  };

  // ── PowerShell ──
  const psAdd = (t: number, id: number, data: [string, string][], pid: number, sid: string, o: Partial<EvtxRecord> = {}) => {
    evs.push({ ch: "ps", t, seq: seq++, r: { t: iso7(t, int(0, 9999)), id, lvl: 4, kw: "0x0", prov: PSH.prov, guid: PSH.guid, ch: PSH.ch, pid, tid: int(1100, 9900) * 4, comp: COMP, sid, data, ...o } });
  };
  const psSession = (t: number, p: Proc, blocks: { text: string; path?: string }[], interactive: boolean) => {
    const sid = p.user === USER ? USID : "S-1-5-18";
    psAdd(t + 400, 40961, [], p.pid, sid, { op: 1, task: 4, ver: 1 });
    psAdd(t + 1100, 53504, [["param1", String(p.pid)], ["param2", "DefaultAppDomain"]], p.pid, sid, { task: 4, ver: 1 });
    psAdd(t + 1600, 40962, [], p.pid, sid, { op: 2, task: 4, ver: 1 });
    if (p.user === USER) S11(t + 1300, p, `${HOME}\\AppData\\Local\\Temp\\__PSScriptPolicyTest_${hexOf(`r2pst${t}`, 8).toLowerCase()}.${hexOf(`r2ps2${t}`, 3).toLowerCase()}.ps1`);
    let at = t + (interactive ? int(15, 60) * 1000 : 2000);
    for (const b of blocks) {
      psAdd(at, 4104, [["MessageNumber", "1"], ["MessageTotal", "1"], ["ScriptBlockText", b.text], ["ScriptBlockId", guidOf(`r2sb${at}${b.text}`)], ["Path", b.path ?? ""]], p.pid, sid, { lvl: 5, op: 15, task: 2, ver: 1 });
      at += (interactive ? int(20, 300) : 1) * 1000;
    }
    return at;
  };

  // ── Ordinary work, as on the first image ──
  const appMeta = {
    chrome: { ver: "131.0.6778.86", desc: "Google Chrome", product: "Google Chrome", company: "Google LLC", orig: "chrome.exe" },
    slack: { ver: "4.41.105", desc: "Slack", product: "Slack", company: "Slack Technologies, LLC", orig: "slack.exe" },
    code: { ver: "1.95.3", desc: "Visual Studio Code", product: "Visual Studio Code", company: "Microsoft Corporation", orig: "electron.exe" },
    node: { ver: "20.18.0", desc: "Node.js JavaScript Runtime", product: "Node.js", company: "Node.js", orig: "node.exe" },
    git: { ver: "2.47.1.windows.1", desc: "Git for Windows", product: "Git", company: "The Git Development Community", orig: "git.exe" },
    ps: { ver: "10.0.26100.2314 (WinBuild.160101.0800)", desc: "Windows PowerShell", product: "Microsoft® Windows® Operating System", company: "Microsoft Corporation", orig: "PowerShell.EXE" },
    win: { ver: "10.0.26100.1 (WinBuild.160101.0800)", product: "Microsoft® Windows® Operating System", company: "Microsoft Corporation" },
  };
  const BROWSE = ["github.com", "api.github.com", "stackoverflow.com", "learn.microsoft.com", "rocketstack.atlassian.net", "docs.google.com", "drive.google.com", "mail.google.com", "www.google.com", "objects.githubusercontent.com", "api.nuget.org", "nodejs.org"];
  const PS_BLOCKS = ["git status", "git pull --rebase", "npm run dev", "npm test -- --watch=false", "git log --oneline -n 15", "Set-Location C:\\Users\\AviMizrahi\\src\\rs-desktop", "dotnet build .\\src\\RocketStack.Desktop.sln -c Debug", "Get-Process node | Stop-Process"];
  const running: { chrome: Proc; slack: Proc; code: Proc; explorer: Proc; dcom: Proc } = { chrome: chromeFri, slack: slackFri, code: codeFri, explorer: explorerFri, dcom: dcomFri };
  const activity = (t0: number) => {
    const t = t0 + int(0, 59) * 1000 + int(0, 999);
    const mon = t >= D(23, 0, 0);
    const lid = mon ? LOGON3.id : LOGON2.id;
    const k = rnd();
    if (k < 0.34) {
      for (let i = 0, n = int(1, 5); i < n; i++) S22(t + i * int(2000, 40_000), running.chrome, pick(BROWSE));
    } else if (k < 0.5) {
      const wt = proc(t, PATHS.wt, `"${PATHS.wt}" `, { ver: "1.21.2411.12001", desc: "Windows Terminal", product: "Windows Terminal", company: "Microsoft Corporation", orig: "WindowsTerminal.exe" });
      S1(t, wt, running.explorer);
      const ps = proc(t + 900, PATHS.ps, `"${PATHS.ps}" `, { ...appMeta.ps });
      S1(t + 900, ps, wt);
      const blocks = Array.from({ length: int(2, 4) }, () => pick(PS_BLOCKS));
      let at = psSession(t + 900, ps, blocks.map(text => ({ text })), true);
      for (const b of blocks) {
        if (b.startsWith("git")) {
          const g = proc(at, PATHS.git, `"${PATHS.git}" ${b.slice(4)}`, { ...appMeta.git, cwd: `${HOME}\\src\\rs-desktop\\` });
          S1(at, g, ps);
          if (/pull/.test(b)) { const gr = proc(at + 300, PATHS.gitRemote, `"${PATHS.gitRemote}" origin https://github.com/rocketstack/rs-desktop.git`, { ...appMeta.git, orig: "git-remote-https.exe", cwd: `${HOME}\\src\\rs-desktop\\` }); S1(at + 300, gr, g); S22(at + 500, gr, "github.com"); credRead(at + 700, lid, "LegacyGeneric:target=git:https://github.com"); }
        }
        if (b.startsWith("npm")) {
          const n = proc(at, PATHS.node, `"${PATHS.node}" "${HOME}\\AppData\\Local\\nvm\\v20.18.0\\node_modules\\npm\\bin\\npm-cli.js" ${b.slice(4)}`, { ...appMeta.node, cwd: `${HOME}\\src\\rs-desktop\\web\\` });
          S1(at, n, ps);
        }
        at += int(30, 200) * 1000;
      }
    } else if (k < 0.64) {
      for (let i = 0, n = int(1, 3); i < n; i++) S22(t + i * 9000, running.slack, pick(["slack.com", "edgeapi.slack.com", "wss-primary.slack.com"]));
      if (rnd() < 0.5) S3(t + 2000, running.slack, IPS["edgeapi.slack.com"], 443);
    } else if (k < 0.8) {
      const w = pick([
        ["C:\\Windows\\System32\\RuntimeBroker.exe", "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding", "Runtime Broker", "RuntimeBroker.exe"],
        ["C:\\Windows\\System32\\backgroundTaskHost.exe", `"C:\\Windows\\system32\\backgroundTaskHost.exe" -ServerName:BackgroundTaskHost.WebAccountBackgroundManagerTask`, "Background Task Host", "backgroundTaskHost.exe"],
        ["C:\\Windows\\System32\\taskhostw.exe", "taskhostw.exe Install $(Arg0)", "Host Process for Windows Tasks", "taskhostw.exe"],
      ]);
      S1(t, proc(t, w[0], w[1], { ...appMeta.win, desc: w[2], orig: w[3], cwd: "C:\\Windows\\system32\\" }), running.dcom);
    } else {
      for (let i = 0, n = int(1, 3); i < n; i++) { const ip = S22(t + i * 7000, running.code, pick(["marketplace.visualstudio.com", "api.github.com", "dc.services.visualstudio.com", "default.exp-tas.com"])); S3(t + i * 7000 + 300, running.code, ip, 443); }
    }
  };
  const workBetween = (from: number, to: number) => { for (let t = from; t < to; t += int(3, 8) * 60_000) activity(t); };
  const securityChatter = (from: number, to: number, lid: string) => {
    for (let i = 0, n = Math.max(1, Math.round((to - from) / 1_500_000)); i < n; i++) sysLogon(from + int(0, to - from));
    for (let i = 0, n = Math.max(1, Math.round((to - from) / 900_000)); i < n; i++) credRead(from + int(0, to - from), lid, pick(["LegacyGeneric:target=git:https://github.com", "LegacyGeneric:target=Slack Safe Storage", "LegacyGeneric:target=Google Chrome:AviMizrahi"]));
  };

  // ══════════════════ Friday 20 Nov, after the first collection ══════════════════
  const FRI_START = FIRST_COLLECT + 4000;
  const T_KILL = D(20, 11, 20, 31, 604);
  workBetween(FRI_START + 120_000, D(20, 11, 18));
  securityChatter(FRI_START, D(20, 11, 18), LOGON2.id);
  for (const h of [10, 11, 12, 13]) { const t = D(20, h, 24, int(0, 50)); taskRun(t, EDGE_TASK, EDGE_EXE, "NT AUTHORITY\\System", int(4, 20)); }
  taskRun(D(20, 11, 31, 22), "\\Microsoft\\Office\\Office Automatic Updates 2.0", "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeC2RClient.exe", "NT AUTHORITY\\System", int(20, 90));
  sigUpdate(D(20, 11, 18, 37));
  svc(D(20, 10, 2, 11), "Windows Update", "running", "wuauserv");
  svc(D(20, 10, 11, 48), "Windows Update", "stopped", "wuauserv");

  // The old agent keeps its five-minute rhythm until IT stops it.
  {
    let t = Date.parse(v(lastOldBeacon, "UtcTime").replace(" ", "T") + "Z") + (300 + int(-2, 2)) * 1000 + int(0, 900);
    for (; t < T_KILL; t += (300 + int(-2, 2)) * 1000 + int(0, 900)) {
      const ip = S22(t, agentOld, OLD_C2);
      S3(t + int(60, 240), agentOld, ip, 443);
    }
  }
  // 09:58 Slack updates itself and rewrites its own Run value (ordinary, and a Run-key rule fires on it).
  {
    const t = D(20, 9, 58, 12, 404);
    const su = proc(t, `${HOME}\\AppData\\Local\\slack\\Update.exe`, `"${HOME}\\AppData\\Local\\slack\\Update.exe" --processStart "slack.exe" --process-start-args "--startup"`, { ver: "2.0.0", desc: "Slack", product: "Slack", company: "Slack Technologies, LLC", orig: "Update.exe" });
    S1(t, su, running.slack);
    S22(t + 600, su, "downloads.slack-edge.com");
    S3(t + 900, su, IPS["downloads.slack-edge.com"], 443);
    S13(t + 4400, su, `${RUN_KEY}\\com.squirrel.slack.slack`, `"${HOME}\\AppData\\Local\\slack\\slack.exe" --process-start-args --startup`);
  }
  // 10:14 the old agent writes a second copy of itself, renamed, and a Run value for it. Its own API calls: no child process.
  const T_STAGE = D(20, 10, 14, 22, 310);
  S11(T_STAGE, agentOld, PATHS.newAgent);
  S11(T_STAGE + 2574, agentOld, PATHS.newDll);
  S11(T_STAGE + 2792, agentOld, PATHS.newCfg);
  const T_RUNKEY = D(20, 10, 14, 31, 507);
  S13(T_RUNKEY, agentOld, `${RUN_KEY}\\${RUN_VALUE}`, `"${PATHS.newAgent}" --sync-agent`);

  // 11:20 containment: the RSIT agent stops the old agent. Avi locks the laptop and takes a loaner.
  const winMeta = { ...appMeta.ps, user: "NT AUTHORITY\\SYSTEM", integrity: "System", logonId: "0x3e7", logonGuid: "{4f3e9a2c-0000-0000-e703-000000000000}", session: "0", cwd: "C:\\Windows\\system32\\" };
  {
    const killText = "Get-Process -Name TrellisSync -ErrorAction SilentlyContinue | Stop-Process -Force";
    const ps = proc(T_KILL - 1800, PATHS.ps, `"${PATHS.ps}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "${killText}"`, winMeta);
    S1(T_KILL - 1800, ps, rsitFri);
    psSession(T_KILL - 1800, ps, [{ text: killText }], false);
    sysLogon(T_KILL - 2600);
    lock(D(20, 11, 22, 40), LOGON2.id);
  }
  // 13:02 the cleanup job
  const T_CLEAN = D(20, 13, 2, 14, 118);
  const CLEAN_SCRIPT = [
    "# IR-2611-0207 cleanup for LAP-021 (RSIT job 88412)",
    "$sid  = 'S-1-12-1-3427805127-1194370315-2516739235-2848731452'",
    "$prof = 'C:\\Users\\AviMizrahi'",
    "Get-Process -Name TrellisSync -ErrorAction SilentlyContinue | Stop-Process -Force",
    "Unregister-ScheduledTask -TaskName 'PDFFluxUpdateTaskUser' -Confirm:$false",
    "Remove-Item -LiteralPath \"$prof\\AppData\\Roaming\\TrellisSync\" -Recurse -Force",
    "$run = \"Registry::HKEY_USERS\\$sid\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\"",
    "(Get-ItemProperty -Path $run).PSObject.Properties |",
    "    Where-Object { $_.Value -match 'TrellisSync|PDFFlux' } |",
    "    ForEach-Object { Remove-ItemProperty -Path $run -Name $_.Name; \"removed Run value $($_.Name)\" }",
    "Start-MpScan -ScanType FullScan",
    "\"cleanup done\"",
  ].join("\r\n");
  {
    sysLogon(T_CLEAN - 3100);
    const ps = proc(T_CLEAN, PATHS.ps, `"${PATHS.ps}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${PATHS.rsitJob}"`, winMeta);
    S1(T_CLEAN, ps, rsitFri);
    psSession(T_CLEAN, ps, [{ text: CLEAN_SCRIPT, path: PATHS.rsitJob }], false);
    const T_DEL = T_CLEAN + 3207;
    secAdd(T_DEL, 4699, [...subjSys, ["TaskName", OLD_TASK], ["TaskContent", oldTaskXml], ["ClientProcessStartKey", "8725724278031904"], ["ClientProcessId", String(ps.pid)], ["ParentProcessId", String(rsitFri.pid)], ["RpcCallClientLocality", "0"], ["FQDN", "LAP-021"]]);
    tsk(T_DEL + 41, 141, [["TaskName", OLD_TASK], ["UserName", "NT AUTHORITY\\System"]]);
    const scanId = guidOf(`r2fullscan${T_CLEAN}`).toUpperCase();
    const scan: [string, string][] = [["Product Name", "Microsoft Defender Antivirus"], ["Product Version", prodV], ["Scan ID", scanId], ["Scan Type Index", "1"], ["Scan Type", "Antimalware"], ["Scan Parameters Index", "2"], ["Scan Parameters", "Full Scan"], ["Domain", "NT AUTHORITY"], ["User", "SYSTEM"], ["SID", "S-1-5-18"]];
    defAdd(T_CLEAN + 6400, 1000, scan);
    defAdd(D(20, 13, 49, 37), 1001, [...scan, ["Scan Time Hours", "0"], ["Scan Time Minutes", "47"], ["Scan Time Seconds", "16"]]);
  }
  // 13:55 IT shuts the laptop down until Monday.
  {
    const t = D(20, 13, 55, 30, 207);
    const sd = proc(t, "C:\\Windows\\System32\\shutdown.exe", "\"C:\\Windows\\system32\\shutdown.exe\" /s /t 30 /c \"IR-2611-0207 cleanup complete\"", { ...winMeta, ver: appMeta.win.ver, desc: "Windows Shutdown and Annotation Tool", product: appMeta.win.product, company: appMeta.win.company, orig: "shutdown.exe" });
    S1(t, sd, rsitFri);
    sysEv(t + 300, "User32", 1074, [["param1", "C:\\Windows\\system32\\shutdown.exe (LAP-021)"], ["param2", "LAP-021"], ["param3", "No title for this reason could be found"], ["param4", "0x800000ff"], ["param5", "power off"], ["param6", "IR-2611-0207 cleanup complete"], ["param7", "NT AUTHORITY\\SYSTEM"]], { guid: "{b0aa8734-56f7-41cc-b2f4-de228e98b946}" });
    secAdd(t + 31_400, 4634, [["TargetUserSid", USID], ["TargetUserName", U], ["TargetDomainName", UD], ["TargetLogonId", LOGON2.id], ["LogonType", "2"]]);
    sysEv(t + 32_100, "Microsoft-Windows-Winlogon", 7002, [["TSId", "1"], ["UserSid", USID]], { guid: "{dbe9b383-7cf3-4331-91cc-a3cb16a3b538}", kw: "0x2000200000000000", task: 1102, ver: 0 });
    sysEv(t + 44_000, "EventLog", 6006, [], { kw: "0x80000000000000" });
    sysEv(t + 45_000, "Microsoft-Windows-Kernel-General", 13, [["StopTime", iso7(t + 45_000, 0)]], { guid: "{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}", kw: "0x8000000000000080", task: 2, ver: 1 });
  }

  // ══════════════════════════ Monday 23 Nov ══════════════════════════
  sysEv(BOOT3, "Microsoft-Windows-Kernel-General", 12, [["MajorVersion", "10"], ["MinorVersion", "0"], ["BuildVersion", "26100"], ["QfeVersion", "2314"], ["ServiceVersion", "0"], ["BootMode", "0"], ["StartTime", iso7(BOOT3 - 3200, 0)]], { guid: "{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}", kw: "0x8000000000000080", task: 1, ver: 2 });
  secAdd(BOOT3 + 7000, 4608, []);
  sysEv(BOOT3 + 9000, "EventLog", 6005, [], { kw: "0x80000000000000" });
  sysEv(BOOT3 + 9000, "EventLog", 6013, [["param1", ""], ["param2", ""], ["param3", ""], ["param4", ""], ["param5", "11"], ["param6", "-120 Israel Standard Time"]], { kw: "0x80000000000000" });
  sysLogon(BOOT3 + 11_000);
  add("sysmon", BOOT3 + 14_000, SYSMON, 4, [["UtcTime", utc3(BOOT3 + 14_000)], ["State", "Started"], ["Version", "15.15"], ["SchemaVersion", "4.90"]], { ver: 3, task: 4, sid: "S-1-5-18" });
  svc(BOOT3 + 60_000, "Background Intelligent Transfer Service", "running", "BITS");
  svc(BOOT3 + 95_000, "Windows Update", "running", "wuauserv");
  svc(BOOT3 + 1_400_000, "Windows Update", "stopped", "wuauserv");
  timeSync(BOOT3 + 70_000);

  const T_LOGON = D(23, 6, 49, 12, 618);
  logon(T_LOGON, 2, LOGON3.id, LOGON3.guid);
  sysEv(T_LOGON + 1200, "Microsoft-Windows-Winlogon", 7001, [["TSId", "1"], ["UserSid", USID]], { guid: "{dbe9b383-7cf3-4331-91cc-a3cb16a3b538}", kw: "0x2000200000000000", task: 1101, ver: 0 });
  groupEnum(T_LOGON + 9000, LOGON3.id, "C:\\Windows\\explorer.exe");
  const winlogon = SYSTEM_PROC("C:\\Windows\\System32\\winlogon.exe", "winlogon.exe", 808, "{4f3e9a2c-e0bc-6b03-0c00-000000005e00}");
  const userinit = proc(T_LOGON + 1500, "C:\\Windows\\System32\\userinit.exe", "C:\\Windows\\system32\\userinit.exe", { ...appMeta.win, desc: "Userinit Logon Application", orig: "USERINIT.EXE", cwd: "C:\\Windows\\system32\\" });
  S1(T_LOGON + 1500, userinit, winlogon);
  const explorer3 = proc(T_LOGON + 2300, PATHS.explorer, "C:\\Windows\\Explorer.EXE", { ver: "10.0.26100.2314 (WinBuild.160101.0800)", desc: "Windows Explorer", product: appMeta.win.product, company: appMeta.win.company, orig: "EXPLORER.EXE", cwd: "C:\\Windows\\system32\\" });
  S1(T_LOGON + 2300, explorer3, userinit);
  running.explorer = explorer3;
  const svcDcom3 = SYSTEM_PROC(PATHS.svchost, "C:\\Windows\\system32\\svchost.exe -k DcomLaunch -p", 1008, "{4f3e9a2c-e0bd-6b03-0d00-000000003f00}");
  running.dcom = svcDcom3;

  // explorer.exe runs the Run entries, machine-wide then per user.
  const T_RUN = T_LOGON + 17_000;
  S1(T_RUN, proc(T_RUN, "C:\\Windows\\System32\\SecurityHealthSystray.exe", "\"C:\\Windows\\System32\\SecurityHealthSystray.exe\" ", { ...appMeta.win, desc: "Windows Security notification icon", orig: "SecurityHealthSystray.exe", cwd: "C:\\Windows\\system32\\" }), explorer3);
  const onedrive = proc(T_RUN + 1210, "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background", { ver: "24.211.1020.0003", desc: "Microsoft OneDrive", product: "Microsoft OneDrive", company: "Microsoft Corporation", orig: "OneDrive.exe", cwd: "C:\\Windows\\system32\\" });
  S1(T_RUN + 1210, onedrive, explorer3);
  S22(T_RUN + 4100, onedrive, "oneclient.sfx.ms");
  S22(T_RUN + 4900, onedrive, "g.live.com");
  const slack3 = proc(T_RUN + 1630, PATHS.slack, `"${PATHS.slack}" --process-start-args --startup`, { ...appMeta.slack, cwd: "C:\\Windows\\system32\\" });
  S1(T_RUN + 1630, slack3, explorer3);
  S7(T_RUN + 1900, slack3, `${HOME}\\AppData\\Local\\slack\\app-4.41.105\\ffmpeg.dll`, "Slack Technologies, LLC", "Slack Technologies, LLC");
  running.slack = slack3;
  for (const n of ["slack.com", "wss-primary.slack.com", "edgeapi.slack.com"]) { const ip = S22(T_RUN + 3500 + int(0, 3000), slack3, n); S3(T_RUN + 4000 + int(0, 3000), slack3, ip, 443); }
  // The renamed copy: the genuine signed program (same bytes, same version resource), started from the Run value.
  const T_RET = T_RUN + 2041;
  const agentNew = proc(T_RET, PATHS.newAgent, `"${PATHS.newAgent}" --sync-agent`, { ver: "2.14.7.1022", desc: "Trellis Sync Agent", product: "Trellis Sync", company: "Trellis Data Systems Inc.", orig: "TrellisSync.exe", cwd: "C:\\Windows\\system32\\" });
  S1(T_RET, agentNew, explorer3, PATHS.oldAgent);
  S7(T_RET + 40, agentNew, PATHS.newDll, "-", "-"); // not logged: the image is outside C:\Users
  S22(T_RET + 1630, agentNew, "update.trellisdata.example");
  S3(T_RET + 2210, agentNew, IPS["update.trellisdata.example"], 443); // not logged either
  for (let t = T_RET + 9_000 + int(0, 900); t < COLLECT - 3000; t += (BEACON2 + int(-20, 20)) * 1000 + int(0, 900)) {
    const ip = S22(t, agentNew, NEW_C2);
    S3(t + int(60, 240), agentNew, ip, 443); // not logged: config scope
  }
  // Avi's morning
  const chrome3 = proc(D(23, 6, 51, 10, 33), PATHS.chrome, `"${PATHS.chrome}" `, { ...appMeta.chrome, cwd: "C:\\Program Files\\Google\\Chrome\\Application\\" });
  S1(D(23, 6, 51, 10, 33), chrome3, explorer3);
  running.chrome = chrome3;
  for (const n of ["www.google.com", "mail.google.com", "accounts.google.com", "rocketstack.okta.com"]) S22(D(23, 6, 51, 12) + int(0, 30_000), chrome3, n);
  const code3 = proc(D(23, 6, 56, 2, 771), PATHS.code, `"${PATHS.code}" `, { ...appMeta.code, cwd: `${HOME}\\AppData\\Local\\Programs\\Microsoft VS Code\\` });
  S1(D(23, 6, 56, 2, 771), code3, explorer3);
  for (const d of ["ffmpeg.dll", "libEGL.dll", "libGLESv2.dll"]) S7(D(23, 6, 56, 3), code3, `${HOME}\\AppData\\Local\\Programs\\Microsoft VS Code\\${d}`, "Microsoft Corporation", "Microsoft Corporation");
  running.code = code3;
  for (const n of ["marketplace.visualstudio.com", "update.code.visualstudio.com", "default.exp-tas.com", "api.github.com"]) { const ip = S22(D(23, 6, 56, 6) + int(0, 8000), code3, n); S3(D(23, 6, 56, 7) + int(0, 8000), code3, ip, 443); }
  credRead(T_LOGON + 70_000, LOGON3.id, "LegacyGeneric:target=Slack Safe Storage");
  credRead(T_LOGON + 71_000, LOGON3.id, "LegacyGeneric:target=Google Chrome:AviMizrahi");
  workBetween(D(23, 7, 0), COLLECT - 120_000);
  securityChatter(T_LOGON, COLLECT - 60_000, LOGON3.id);
  defAdd(D(23, 6, 50, 41), 1150, [["Platform version", prodV], ["Product status", "0x00080000"], ["Security intelligence version", `1.421.${sigVer}.0`], ["Engine version", engV], ["AV security intelligence creation time", iso7(D(23, 3, 0), 0)]]);
  sigUpdate(D(23, 7, 18, 9));
  for (const h of [7, 8]) taskRun(D(23, h, 24, int(0, 50)), EDGE_TASK, EDGE_EXE, "NT AUTHORITY\\System", int(4, 20));
  taskRun(D(23, 7, 52, 18), "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan", "%systemroot%\\system32\\usoclient.exe", "NT AUTHORITY\\System", int(5, 40));
  // 08:30 the second collection (KAPE through the RSIT agent)
  const rsit3 = SYSTEM_PROC("C:\\Program Files\\RocketStack\\RSIT Agent\\rsit-agent.exe", "\"C:\\Program Files\\RocketStack\\RSIT Agent\\rsit-agent.exe\" --service", 3876, "{4f3e9a2c-e0c3-6b03-0f00-000000006a00}");
  sysLogon(D(23, 8, 30, 39, 502));
  const kape = proc(D(23, 8, 30, 41, 87), "C:\\ProgramData\\RSIT\\KAPE\\kape.exe", "C:\\ProgramData\\RSIT\\KAPE\\kape.exe --tsource C: --tdest C:\\ProgramData\\RSIT\\out\\IR-2611-0231 --target EventLogs --zip LAP-021", { ver: "1.3.0.2", desc: "KAPE", product: "KAPE", company: "Kroll", orig: "kape.exe", user: "NT AUTHORITY\\SYSTEM", integrity: "System", logonId: "0x3e7", logonGuid: "{4f3e9a2c-0000-0000-e703-000000000000}", session: "0", cwd: "C:\\ProgramData\\RSIT\\KAPE\\" });
  S1(D(23, 8, 30, 41, 87), kape, rsit3);
  void schedFri;

  return { evs, anchors: { T_STAGE, T_RUNKEY, T_KILL, T_CLEAN, T_RET, agentOldGuid: agentOld.guid, agentNewGuid: agentNew.guid } };
}

// ─── Rule packs: the first case's packs plus the rules written after it ─────

const FOLLOW_UP_RULES: Record<string, string> = {
  "process_creation/proc_creation_win_trellissync_user_folder.yml": `title: Trellis Sync Agent Started From a User Folder
id: 5e0b7c21-9a43-4d18-b6f2-0c8e1d7a3f95
status: experimental
description: The Trellis Sync agent abused in IR-2611-0207 ran from a user's AppData folder. The genuine product installs under Program Files.
author: RocketStack SOC (IR-2611-0207 follow-up)
date: 2026-11-20
tags:
  - attack.persistence
  - attack.t1574.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\TrellisSync.exe'
    Image|contains: '\\AppData\\'
  condition: selection
falsepositives:
  - Unknown
level: high
`,
  "dns_query/dns_query_win_ir2611_0207_domain.yml": `title: DNS Query for the IR-2611-0207 Command and Control Domain
id: 8c4d2e10-6f37-4b9a-a1d5-3e72b0c9f468
status: experimental
description: A lookup of the domain the side-loaded agent beaconed to in IR-2611-0207.
author: RocketStack SOC (IR-2611-0207 follow-up)
date: 2026-11-20
tags:
  - attack.command-and-control
  - attack.t1071.001
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName|endswith: '.statuslink-api.example'
  condition: selection
falsepositives:
  - None expected
level: critical
`,
  "process_creation/proc_creation_win_ir2611_0207_hashes.yml": `title: Process Image Matches an IR-2611-0207 Hash
id: 2a9f6d83-1c50-4e7b-9d24-b8e3f0a51c76
status: experimental
description: Sysmon hashed a starting program and one of its hashes is on the IR-2611-0207 list. The TrellisSync.exe hash is the GENUINE signed agent, which Finance runs from Program Files; a hit on it is a lead, not a verdict.
author: RocketStack SOC (IR-2611-0207 follow-up)
date: 2026-11-20
tags:
  - attack.execution
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Hashes|contains:
      - 'SHA256=97FBF1CBAC9CAEBD0ABC4EECE5333F8A38151949D0CBF1A277EC808609FC5F9B'
      - 'SHA256=65A827F7C49AD152B6F982643A53DB85ED04453C09BE1ABADC22492B4FD194C4'
  condition: selection
falsepositives:
  - Finance laptops running Trellis Sync from C:\\Program Files\\Trellis Data Systems
level: medium
`,
};

const HANDOVER = `RocketStack Technologies - Security Operations
HANDOVER NOTE   Case IR-2611-0207 (LAP-021)   closed Fri 20 Nov 2026 15:10 UTC
Written by: the case analyst, for whoever picks up LAP-021 next.
All times UTC.

WHAT WE FOUND (from the 09:35 collection)
  - Thu 19 Nov 10:04  Avi ran PDFFlux_Setup_3.8.2.exe from a search ad
                      (pdfflux-converter.example -> files.flux-cdn.example).
  - 10:05  The setup dropped a signed TrellisSync.exe with an unsigned
           version.dll beside it in C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync
           (DLL side-loading) and registered a hidden logon task,
           \\PDFFluxUpdateTaskUser, through the Task Scheduler API.
  - The agent beaconed to cdn.statuslink-api.example (203.0.113.77:443)
    every 300 s, and listed Avi's .ssh, .aws and .azure folders.
  - Defender quarantined the installer only (13:41 Thu). The task brought
    the agent back after Friday's logon (06:52).

INDICATORS
  installer        SHA256 97FBF1CBAC9CAEBD0ABC4EECE5333F8A38151949D0CBF1A277EC808609FC5F9B
  version.dll      SHA256 62A2601BBC0F2C40742AD2A42AD25DEE003243242E2EF2A8F2520DAA8BB0FC9E
  TrellisSync.exe  SHA256 65A827F7C49AD152B6F982643A53DB85ED04453C09BE1ABADC22492B4FD194C4
                   (the GENUINE signed Trellis Data Systems agent. Finance runs
                   it from C:\\Program Files\\Trellis Data Systems\\Trellis Sync:
                   hunt on it, do not block it fleet-wide)
  domains          cdn.statuslink-api.example, pdfflux-converter.example,
                   files.flux-cdn.example
  address          203.0.113.77

WHAT WAS DONE (Fri 20 Nov)
  09:35  Evidence collected (KAPE EventLogs) and parsed.
  11:18  DNS block (RPZ) on statuslink-api.example, pdfflux-converter.example,
         flux-cdn.example; proxy block on 203.0.113.77.
  11:20  LAP-021 moved to the quarantine VLAN; RSIT job 88391 stopped
         TrellisSync.exe. Avi on a loaner for the afternoon.
  12:30  Avi's SSH keys, AWS access keys and Azure CLI tokens revoked and reissued.
  13:02  RSIT job 88412 (C:\\ProgramData\\RSIT\\jobs\\88412): task deleted,
         TrellisSync folder deleted, Run key checked for TrellisSync/PDFFlux
         values (none found), Defender full scan (clean).
  13:55  LAP-021 shut down by RSIT. Back on the office network for release week;
         reimage booked for Wed 25 Nov.

DETECTIONS ADDED (in /opt/sigma/rules with the rest of the pack)
  - Trellis Sync Agent Started From a User Folder           (process_creation)
  - DNS Query for the IR-2611-0207 C2 Domain                 (dns_query)
  - Process Image Matches an IR-2611-0207 Hash               (process_creation,
    also run hourly in the SIEM on the forwarded Sysmon 1 of all 14 laptops)
  Already in the pack: the system-DLL-from-user-folder rule, the 4698
  task-in-user-folder rule, the Run-key-into-user-folder rule.

STATUS: contained and eradicated. Closed.
`;

const README = `RocketStack Technologies - Security Operations
Case IR-2611-0231: LAP-021 (Windows 11 Pro 24H2, developer laptop), second collection
Collected: 2026-11-23 08:30-08:32 UTC through the RSIT agent with KAPE (target: EventLogs)
Parsed:    2026-11-23 08:49 UTC with EvtxECmd 1.5.2 (all maps, default options)
Earlier case on this host: IR-2611-0207 (see HANDOVER-IR-2611-0207.txt)

Clock: TimeCreated and Sysmon's UtcTime are UTC. The laptop itself runs
Asia/Jerusalem (UTC+2 in November): anything Windows writes in LOCAL time
is two hours ahead of UTC.

Contents (owners, modes and timestamps preserved):
  HANDOVER-IR-2611-0207.txt                   the first case's handover note
  LAP-021/C/Windows/System32/winevt/Logs/    the six channels the target collects
      Security.evtx
      System.evtx
      Microsoft-Windows-Sysmon%4Operational.evtx
      Microsoft-Windows-PowerShell%4Operational.evtx
      Microsoft-Windows-TaskScheduler%4Operational.evtx
      Microsoft-Windows-Windows Defender%4Operational.evtx
  EvtxECmd/20261123084907_EvtxECmd_Output.csv   all six, one row per event

About LAP-021 (unchanged since IR-2611-0207):
  - Intune managed, Entra ID joined (accounts read AzureAD\\FirstnameLastname),
    local user rights only. Microsoft Defender Antivirus; Sysmon 15.15 with
    RocketStack config v3.2.
  - Sysmon config v3.2: logs every process creation; network connections and
    module loads ONLY for images under C:\\Users; DNS queries; file creation
    for executables, scripts, configs and downloads; Zone.Identifier streams;
    Run keys. Its log is 64 MB and wraps: the oldest Sysmon event left is from
    Fri 20 Nov 06:47. The other channels reach back to Mon 16 Nov.
  - Script block logging is on (PowerShell/Operational 4104). Process creation
    auditing (4688) is off: use Sysmon 1.

Address ranges:
  172.16.10.0/24   office Wi-Fi (LAP-021 is 172.16.10.21)
  172.16.0.2       office DNS resolver

Rule packs on this workstation:
  /opt/sigma/rules                       SOC Sigma rules (a subset, with the
                                         IR-2611-0207 follow-up rules)
  /opt/chainsaw/mappings                 Chainsaw's Sigma mapping
  /opt/chainsaw/rules                    Chainsaw's own rules
  /opt/hayabusa/rules                    Hayabusa rules (timeline + the same Sigma rules)
`;

// ─── The image ───────────────────────────────────────────────────────────────

const SEED = 0x2b1e231;
const ELF_HEADER = "ElfFile\0" + "\0".repeat(8) + "\x80\x00\x00\x00\x01\x00\x03\x00" + "\0".repeat(104);
const SIZES: Record<Ch, number> = { sec: 20_975_616, sys: 3_215_360, sysmon: 67_112_960, ps: 15_798_272, tsk: 2_166_784, def: 1_118_208 };

let cache: { byCh: Record<Ch, EvtxRecord[]>; anchors: ReturnType<typeof buildNew>["anchors"] } | null = null;

function records() {
  if (cache) return cache;
  const carried = carryOver();
  const { evs, anchors } = buildNew(SEED, carried);
  evs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const byCh = carried.byCh;
  for (const e of evs) {
    const list = byCh[e.ch];
    const prev = list[list.length - 1];
    const rec: EvtxRecord = { rid: prev.rid + 1, ...e.r };
    // Two events written in the same millisecond still get increasing 100 ns ticks.
    if (rec.t <= prev.t) {
      const ticks = Number(prev.t.slice(20, 27)) + 1 + (rec.rid % 7);
      rec.t = prev.t.slice(0, 20) + String(Math.min(ticks, 9_999_999)).padStart(7, "0") + "Z";
    }
    list.push(rec);
  }
  cache = { byCh, anchors };
  return cache;
}

export function buildQuietInstallerReturns(): MachineImage {
  const { byCh } = records();
  const first = buildQuietInstaller();
  const files: Record<string, MachineFile> = {};
  const csvInputs: { sourceFile: string; records: EvtxRecord[] }[] = [];
  const evtxMtime = (recs: EvtxRecord[]) => recs[recs.length - 1].t.replace(/\.\d+Z$/, "Z");
  for (const k of ["sec", "sys", "sysmon", "ps", "tsk", "def"] as Ch[]) {
    const recs = byCh[k];
    const name = CH_FILES[k];
    const size = SIZES[k];
    const chunks = Math.ceil(size / 65536) - 1;
    files[`${LOGS}/${name}`] = { content: ELF_HEADER, binary: true, records: recs, size, mtime: evtxMtime(recs), owner: "analyst", mode: "-r--r--r--", magic: `MS Windows Vista Event Log, ${chunks} chunks (no. ${Math.ceil(recs.length / 130) % Math.max(1, chunks)} in use), next record no. ${recs[recs.length - 1].rid + 1}` };
    csvInputs.push({ sourceFile: `${WIN_LOGS}\\${name}`, records: recs });
  }
  files[`${BASE}/EvtxECmd/20261123084907_EvtxECmd_Output.csv`] = { content: evtxecmdCsv(csvInputs), owner: "analyst", mode: "-r--r--r--", mtime: "2026-11-23T08:49:15Z" };
  files[`${BASE}/README.txt`] = { content: README, owner: "analyst", mode: "-r--r--r--", mtime: "2026-11-23T08:51:40Z" };
  files[`${BASE}/HANDOVER-IR-2611-0207.txt`] = { content: HANDOVER, owner: "analyst", mode: "-r--r--r--", mtime: "2026-11-20T15:10:22Z" };
  // The rule packs as they were for the first case, plus the follow-up rules.
  for (const [p, f] of Object.entries(first.files)) if (p.startsWith("/opt/")) files[p] = { ...f };
  for (const [p, text] of Object.entries(FOLLOW_UP_RULES)) {
    files[`/opt/sigma/rules/windows/${p}`] = { content: text, mtime: "2026-11-20T14:40:00Z" };
    files[`/opt/hayabusa/rules/sigma/${p}`] = { content: text, mtime: "2026-11-20T14:40:00Z" };
  }
  files["/home/analyst/README"] = { content: "Scratch space for your own notes and output files: /tmp (it lasts while this room is open).\nThe case evidence is mounted read-only at /cases/quiet-installer-returns.\nRule packs: /opt/sigma, /opt/chainsaw, /opt/hayabusa.\n", owner: "analyst", mtime: "2026-11-23T08:00:00Z" };

  const dir = (mtime: string, owner = "root:root", mode = "drwxr-xr-x") => ({ mtime, owner, mode });
  return {
    id: "quiet-installer-returns",
    host: "casebench",
    user: "analyst",
    home: "/home/analyst",
    cwd: BASE,
    now: "2026-11-23T09:12:00Z",
    uid: 1000,
    groups: "1000(analyst),4(adm)",
    kernel: "5.15.0-91-generic",
    tools: ["chainsaw", "hayabusa", "EvtxECmd", "evtx_dump"],
    banner: [
      "CaseBench analysis workstation (Ubuntu 22.04 base, isolated from the network)",
      "Case THE DAY AFTER: evidence mounted read-only at /cases/quiet-installer-returns",
      "Case tools: chainsaw, hayabusa, EvtxECmd, evtx_dump. Scratch space: /tmp. Type 'help'.",
    ].join("\n"),
    dirs: {
      "/cases": dir("2026-11-23T08:51:40Z"),
      [BASE]: dir("2026-11-23T08:51:40Z", "analyst:analyst"),
      [`${BASE}/EvtxECmd`]: dir("2026-11-23T08:49:15Z", "analyst:analyst"),
      [LOGS]: dir("2026-11-23T08:32:20Z", "analyst:analyst"),
      "/tmp": dir("2026-11-23T09:10:00Z", "root:root", "drwxrwxrwt"),
      "/home/analyst": dir("2026-11-23T08:00:00Z", "analyst:analyst"),
      "/opt": dir("2026-11-20T14:40:00Z"),
    },
    files,
  };
}

/** For tests: the anchor facts, derived by the generator. */
export const QUIET_INSTALLER_RETURNS_INTERNAL = {
  records: () => records(),
  PATHS, RUN_KEY, RUN_VALUE, OLD_TASK, OLD_C2, NEW_C2, NEW_C2_CNAME, NEW_C2_IP, BEACON2, LOGS, FIRST_COLLECT, COLLECT,
};
