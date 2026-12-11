/**
 * One process instance → one identity, for every EDR / host-telemetry module (not a module itself).
 *
 * Rendering is per event (stateless), and the authored corpus does not number processes
 * consistently: the same USB_Backup_Tool.exe is pid 7712 on its process event and 4216 on the
 * registry write it made; an installer has a pid on its own row and none on the scheduled task it
 * registered. A UPID / S1 uid / MDE ProcessUniqueId seeded from the authored pid therefore broke
 * every parent → child and actor → action pivot. The identity is instead the INSTANCE KEY below,
 * and the OS pid is derived from it - so a process's own record, its children's parent fields, its
 * DNS / network / file / registry actions and the alert about it all carry the same ids.
 *
 * Instance key = company + host + image name + lifetime scope:
 *   - boot-scoped system singletons (services.exe, lsass.exe, svchost.exe, systemd …): one per host;
 *   - session-scoped shells (explorer.exe, userinit.exe, sihost.exe …): one per host + user + day -
 *     one user's Explorer never parents another user's process, or the same user's next-day work;
 *   - everything else: one per host + incident when the event belongs to one (a clipper that runs for
 *     two days before the alert is still ONE process), else one per host + day.
 * Two instances of one image on a host stay apart when a story says so: the story pass gives each a
 * distinct `inst` when its process rows carry different authored pids (four cmd.exe under WmiPrvSE,
 * Quick Assist for two users), or when an image is shown as its own parent (powershell.exe →
 * powershell.exe), so no process is ever listed as its own parent.
 *
 * Windows pids / tids are multiples of 4 (the kernel allocates handle-table indexes in steps of 4);
 * Linux / macOS pids are plain integers.
 */
import type { NativeCtx } from "../types";
import type { TelemetryEvent } from "@/lib/sim/types";
import { edrFacts, threadOf, withThread, type EdrFacts, type EndpointThread, type ThreadProc } from "./edr-normalize";

export type Os = "Win" | "Lin" | "Mac";
/** Where and when a process reference is made (the host, its OS, the event time, the event's user and incident). */
export interface ProcScope { host: string; os: Os; timeMs: number; user?: string; incident?: string }
/**
 * Whatever an event says about a process. `inst` tells apart two instances of one image that the
 * story shows as parent and child (powershell.exe spawning powershell.exe) - see {@link threadEndpointStory}.
 */
export interface ProcRef { name?: string; path?: string; cmdline?: string; inst?: string; pid?: number; /** The pid the row already shows (process.pid): a record prints that number. */ shownPid?: number }

/** An authored OS pid worth printing (a positive integer). */
const authoredPid = (ctx: NativeCtx, p: ProcRef): number | undefined =>
  ctx.authoredPids && typeof p.pid === "number" && Number.isInteger(p.pid) && p.pid > 0 ? p.pid : undefined;

const lc = (s?: string) => (s ?? "").toLowerCase();
const baseOf = (p?: string) => (p ? p.split(/[\\/]/).pop() : undefined);
/** "C:\a\X.exe\X.exe" → "C:\a\X.exe" (a legacy FolderPath that already held the file name). */
const undouble = (p?: string) => {
  if (!p) return p;
  const m = /^(.*)([\\/])([^\\/]+)\2\3$/i.exec(p);
  return m ? `${m[1]}${m[2]}${m[3]}` : p;
};

/** The image name that identifies a process: name, else the path's file name, else the command line's first token. */
export function identityName(p: ProcRef): string | undefined {
  if (p.name) return p.name;
  const fromPath = baseOf(undouble(p.path));
  if (fromPath) return fromPath;
  const tok = p.cmdline?.trim().match(/^"([^"]+)"|^(\S+)/);
  return tok ? baseOf(tok[1] ?? tok[2]) : undefined;
}

/** One instance per host for the life of the boot. */
const SINGLETON = new Set(["system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
  "lsaiso.exe", "svchost.exe", "spoolsv.exe", "msmpeng.exe", "dns.exe", "sysmon64.exe", "sysmon.exe", "wmiprvse.exe",
  "systemd", "init", "sshd", "cron", "crond", "dockerd", "containerd", "kubelet", "auditd", "rsyslogd", "launchd", "kernel_task"]);
/** One instance per user logon session. */
const SESSION = new Set(["explorer.exe", "userinit.exe", "sihost.exe", "taskhostw.exe", "runtimebroker.exe", "dwm.exe", "ctfmon.exe",
  "finder", "dock", "loginwindow", "gnome-shell"]);

const dayOf = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** The instance key every id of this process is seeded from (undefined when the event names no image at all). */
export function procKey(ctx: NativeCtx, s: ProcScope, p: ProcRef): string | undefined {
  const name = lc(identityName(p));
  if (!name) return undefined;
  const host = lc(s.host);
  if (SINGLETON.has(name)) return `${ctx.companyId}:${host}:proc:boot:${name}`;
  if (SESSION.has(name)) return `${ctx.companyId}:${host}:proc:session:${lc(s.user) || "-"}:${dayOf(s.timeMs)}:${name}`;
  // A standalone scenario numbers its processes itself: two authored pids of one image are two
  // instances (the next-day relaunch of a persisted payload is a new process, a new GUID).
  const ap = authoredPid(ctx, p);
  return `${ctx.companyId}:${host}:proc:${s.incident ? `inc:${s.incident}` : dayOf(s.timeMs)}:${name}${p.inst ? `:${p.inst}` : ""}${ap !== undefined ? `:pid${ap}` : ""}`;
}

/** Round to the Windows allocation granularity (multiples of 4, never 0). */
export const win4 = (n: number) => Math.max(4, n - (n % 4));

/** The OS pid of the process - derived from its instance key, so every reference agrees. */
export function procPid(ctx: NativeCtx, s: ProcScope, p: ProcRef): number | undefined {
  const key = procKey(ctx, s, p);
  if (!key) return undefined;
  // The session fixed this process's pid when it built the row: a row re-timed on a client keeps it.
  if (p.shownPid !== undefined) return p.shownPid;
  // A standalone scenario: the pid its author gave the process (the number its EDR console prints).
  const ap = authoredPid(ctx, p);
  if (ap !== undefined) return ap;
  const name = lc(identityName(p));
  // The numbering follows the image itself (an .exe is a Windows process), never the event's OS
  // guess - which varies between events of one host when some carry no platform hint.
  const windows = name === "system" || name === "registry" || (/\.(exe|com|scr|pif)$/i.test(name) && !(p.path ?? "").startsWith("/"));
  if (windows) {
    if (name === "system") return 4;
    if (name === "registry") return 92;
    if (SINGLETON.has(name)) return ctx.int(`${key}:pid`, 100, 320) * 4;
    // Two live processes never share a pid, so a child never reads as its own parent. Session processes
    // (Explorer and the rest, started at logon) take the lower range and every later process the upper one,
    // so a story process can never land on any user's Explorer pid. The pid then follows the instance key
    // alone, never the user a row happens to name (a detection row without a user used to step past a
    // different Explorer pid than its own process row). Windows pids past 20,000 are ordinary on a busy host.
    if (SESSION.has(name)) return ctx.int(`${key}:pid`, 250, 1249) * 4;
    return ctx.int(`${key}:pid`, 1250, 12_000) * 4;
  }
  if (name === "systemd" || name === "init" || name === "launchd") return 1;
  return SINGLETON.has(name) ? ctx.int(`${key}:pid`, 300, 2000) : ctx.int(`${key}:pid`, 1000, 65000);
}

/**
 * The process that wrote a file when the event names none: a file a user drops into a profile
 * folder (Desktop, Documents …) by hand - a copy from a USB stick, a drag-and-drop out of a ZIP -
 * is written by that user's Explorer. Downloads / AppData / Temp writes are not inferred (a browser,
 * an installer or a script writes there, and the event would have to say which).
 */
export function inferredFileWriter(path: string | undefined, os: Os, systemUser: boolean): ProcRef | undefined {
  if (!path || os !== "Win" || systemUser) return undefined;
  if (/^[A-Za-z]:\\Users\\(?!Public\\)[^\\]+\\(Desktop|Documents|Pictures|Music|Videos)\\/i.test(path)) return { name: "explorer.exe", path: "C:\\Windows\\explorer.exe" };
  // A copy onto a removable drive (E:\…) by a user is Explorer's write too.
  if (/^[E-Ze-z]:\\/.test(path)) return { name: "explorer.exe", path: "C:\\Windows\\explorer.exe" };
  return undefined;
}

/** Command lines the OS itself starts these images with - the only parent command lines that can be stated without the event saying so. */
export const OS_COMMAND_LINE: Record<string, string> = {
  "explorer.exe": "C:\\WINDOWS\\Explorer.EXE",
  "userinit.exe": "C:\\WINDOWS\\system32\\userinit.exe",
  "services.exe": "C:\\WINDOWS\\system32\\services.exe",
  "wininit.exe": "wininit.exe",
  "winlogon.exe": "winlogon.exe",
  "lsass.exe": "C:\\WINDOWS\\system32\\lsass.exe",
};
/** The fixed parent of an OS image (explorer.exe is started by userinit.exe, services.exe by wininit.exe …). */
export const OS_PARENT: Record<string, string> = {
  "explorer.exe": "userinit.exe", "userinit.exe": "winlogon.exe", "services.exe": "wininit.exe", "lsass.exe": "wininit.exe",
  "svchost.exe": "services.exe", "spoolsv.exe": "services.exe", "msmpeng.exe": "services.exe", "wmiprvse.exe": "svchost.exe",
};
/** Service-hosted images and the account they run as (a child of WmiPrvSE is not started BY the user's account). */
export const SERVICE_ACCOUNT: Record<string, string> = {
  "services.exe": "NT AUTHORITY\\SYSTEM", "svchost.exe": "NT AUTHORITY\\SYSTEM", "spoolsv.exe": "NT AUTHORITY\\SYSTEM",
  "msmpeng.exe": "NT AUTHORITY\\SYSTEM", "wininit.exe": "NT AUTHORITY\\SYSTEM", "winlogon.exe": "NT AUTHORITY\\SYSTEM",
  "smss.exe": "NT AUTHORITY\\SYSTEM", "lsass.exe": "NT AUTHORITY\\SYSTEM", "psexesvc.exe": "NT AUTHORITY\\SYSTEM",
  "wmiprvse.exe": "NT AUTHORITY\\NETWORK SERVICE",
};

// ── Well-known images ───────────────────────────────────────────────────────

const S32 = "C:\\Windows\\System32\\";
const OFFICE16 = "C:\\Program Files\\Microsoft Office\\root\\Office16\\";
/** Install path of a well-known image (lower-case name → full path) - used only when an event names the binary without a path. */
export const OS_IMAGE_PATH: Record<string, string> = {
  "powershell.exe": `${S32}WindowsPowerShell\\v1.0\\powershell.exe`, "pwsh.exe": "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
  "wmic.exe": `${S32}wbem\\WMIC.exe`, "wmiprvse.exe": `${S32}wbem\\WmiPrvSE.exe`, "explorer.exe": "C:\\Windows\\explorer.exe",
  "psexesvc.exe": "C:\\Windows\\PSEXESVC.exe", "robocopy.exe": `${S32}Robocopy.exe`, "taskmgr.exe": `${S32}Taskmgr.exe`,
  "computerdefaults.exe": `${S32}ComputerDefaults.exe`,
  "chrome.exe": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "msedge.exe": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "firefox.exe": "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
  "officeclicktorun.exe": "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe",
  "sqlcmd.exe": "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\SQLCMD.EXE",
  "sapgui.exe": "C:\\Program Files (x86)\\SAP\\FrontEnd\\SAPgui\\sapgui.exe",
  "msmpeng.exe": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe",
  "ccmexec.exe": "C:\\Windows\\CCM\\CcmExec.exe",
  "acrord32.exe": "C:\\Program Files (x86)\\Adobe\\Acrobat Reader DC\\Reader\\AcroRd32.exe",
};
for (const n of ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe"]) OS_IMAGE_PATH[n] = `${OFFICE16}${n.toUpperCase()}`;
for (const n of ["cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "schtasks.exe", "sc.exe", "net.exe", "net1.exe",
  "whoami.exe", "wevtutil.exe", "vssadmin.exe", "certutil.exe", "bitsadmin.exe", "reg.exe", "svchost.exe", "services.exe", "lsass.exe", "conhost.exe",
  "taskhostw.exe", "ntdsutil.exe", "gpupdate.exe", "msiexec.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe", "tasklist.exe", "taskkill.exe",
  "curl.exe", "fodhelper.exe", "eventvwr.exe", "sdclt.exe", "notepad.exe", "calc.exe", "mstsc.exe", "winlogon.exe", "csrss.exe", "smss.exe", "wininit.exe",
  "dllhost.exe", "bcdedit.exe", "wbadmin.exe", "netsh.exe", "quser.exe", "query.exe", "nslookup.exe", "ping.exe", "arp.exe", "route.exe", "hostname.exe",
  "dsquery.exe", "adfind.exe", "esentutl.exe", "makecab.exe", "expand.exe", "forfiles.exe", "cmstp.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
  "odbcconf.exe", "searchindexer.exe", "spoolsv.exe", "lsm.exe", "wuauclt.exe", "userinit.exe", "sihost.exe", "runtimebroker.exe", "consent.exe"]) {
  OS_IMAGE_PATH[n] ??= `${S32}${n}`;
}
export const osImagePath = (name?: string) => (name ? OS_IMAGE_PATH[name.toLowerCase()] : undefined);
/** A well-known image: its path is fixed by the OS / vendor, so a ref's own authored path is kept (a masquerading copy elsewhere is a different binary). */
const knownImage = (n: string) => n in OS_IMAGE_PATH || SINGLETON.has(n) || SESSION.has(n);

// ── Hashes ──────────────────────────────────────────────────────────────────

/** Long deterministic hex with full diffusion (each 8-char block's seed varies at its FIRST character). */
function hx(ctx: NativeCtx, seed: string, len: number): string {
  let out = "";
  for (let i = 0; out.length < len; i++) out += ctx.hex(`${i}|${seed}`, 8);
  return out.slice(0, len);
}
/**
 * One binary → one hash: a binary the story gives no hash for is hashed from its path (company-independent,
 * so the fleet build of powershell.exe is the same file on every host and in every product's record).
 */
export function imageHashes(ctx: NativeCtx, path: string): { sha256: string; md5: string } {
  const p = path.toLowerCase();
  return { sha256: hx(ctx, `img:${p}`, 64), md5: hx(ctx, `img:${p}:md5`, 32) };
}
/** SHA1 of one file: from its SHA256 when known (so it follows the binary), else from its path. */
export const sha1Of = (ctx: NativeCtx, sha256OrPath: string) => ctx.hex(`sha1:${sha256OrPath.toLowerCase()}`, 40);
/** The MD5 of a file known by its SHA-256 (stable per file, like sha1Of): every product that prints MD5 prints this one. */
export const md5Of = (ctx: NativeCtx, sha256: string) => ctx.hex(`md5:${sha256.toLowerCase()}`, 32);

// ── Accounts ────────────────────────────────────────────────────────────────

export { accountSid, domainSidOf } from "./_sid";

/** "WS-FIN-01.nexacorp.local" → "ws-fin-01": the key one host is known by in every record. */
export const hostKey = (host: string) => host.trim().toLowerCase().split(".")[0];
/**
 * The host's own private IPv4: the address the story gives it anywhere (ctx.hostIps), else a stable
 * address derived from the company + host name alone, so every product prints one IP per host.
 */
export function hostIpFor(ctx: NativeCtx, host: string): string {
  const known = ctx.hostIps?.get(hostKey(host));
  if (known) return known;
  const s = `${ctx.companyId}:${hostKey(host)}:ip`;
  return `10.${ctx.int(`${s}:b`, 10, 80)}.${ctx.int(`${s}:c`, 1, 250)}.${ctx.int(`${s}:d`, 10, 250)}`;
}
/**
 * The logon session id (LUID) of a user on a host: the authored one (4624 TargetLogonId / Sysmon LogonId,
 * "0x…") when the story has it; else the session the Windows Security module gives that (host, account) -
 * so an EDR row's LogonId equals the 4624 TargetLogonId of the same session - and, for a later day of the
 * story (`seq` > 0, set by the story pass), a new session. 999 (0x3E7) for SYSTEM, 996 / 997 for the
 * network / local service accounts.
 */
export function logonLuid(ctx: NativeCtx, host: string, user: string, _timeMs: number, authored?: string, seq = 0): number {
  const u = user.toLowerCase().split("\\").pop()!;
  if (u === "system" || u === "local system" || u.endsWith("$")) return 999;
  if (u === "network service") return 996;
  if (u === "local service") return 997;
  if (authored && /^0x[0-9a-f]+$/i.test(authored)) return parseInt(authored, 16);
  if (authored && /^\d+$/.test(authored)) return Number(authored);
  const h = host.toLowerCase().split(".")[0];
  return parseInt(ctx.hex(`${ctx.companyId}:${h}:${u}:luid${seq ? `:${seq}` : ""}`, 6), 16);
}

// ── Story pass ──────────────────────────────────────────────────────────────

const lcBase = (p?: string) => lc(baseOf(undouble(p)));
const s = (v: unknown): string | undefined => (v === undefined || v === null || v === "" || v === "-" ? undefined : String(v));
const num = (v: unknown): number | undefined => { const n = Number(v); return v === undefined || v === null || v === "" || isNaN(n) ? undefined : n; };
const HOSTED = new Set(["edr", "av", "sysmon"]);
/**
 * Sources whose rows name host processes and get a thread. auditd rows are in it (R6): a Linux story's
 * two `find` (enumeration, then the SUID exploit) or two `bash` (installer, then the cron writer) are
 * two processes on the auditd rows too, not one pid with two command lines.
 */
const THREADED = new Set([...HOSTED, "linux_audit"]);
const SCRIPT_HOST = /^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/;

interface PView { name?: string; path?: string; pid?: number; cmdline?: string; sha256?: string; md5?: string; integrity?: string; user?: string }
interface View { i: number; host: string; t: number; f: EdrFacts; et: string; proc: PView; parent: PView; user?: string; filePath?: string; fileSha?: string; fileMd5?: string }

/** The facts of one hosted event, completed from a Sysmon EventData block when the event carries only that. */
function viewOf(e: TelemetryEvent, i: number): View | null {
  if (!THREADED.has(e.source)) return null;
  const f = edrFacts(e);
  const host = lc(f.host);
  if (!host) return null;
  const r = (e.raw ?? {}) as Record<string, unknown>;
  const ed = (k: string) => s(r[`winlog.event_data.${k}`]);
  const sha = (h?: string) => (h ? /SHA256=([0-9A-Fa-f]{64})/.exec(h)?.[1] : undefined);
  const md5 = (h?: string) => (h ? /MD5=([0-9A-Fa-f]{32})/.exec(h)?.[1] : undefined);
  const img = ed("Image") ?? ed("SourceImage");
  const proc: PView = {
    name: f.proc.name ?? baseOf(img), path: f.proc.path ?? img, pid: f.proc.pid ?? num(ed("ProcessId") ?? ed("SourceProcessId")),
    cmdline: f.proc.cmdline ?? ed("CommandLine"), sha256: f.proc.sha256 ?? sha(ed("Hashes")), md5: f.proc.md5 ?? md5(ed("Hashes")),
    integrity: f.proc.integrity ?? ed("IntegrityLevel"), user: ed("User") ?? e.process?.user,
  };
  const parent: PView = {
    name: f.parent.name ?? baseOf(ed("ParentImage")), path: f.parent.path ?? ed("ParentImage"), pid: f.parent.pid ?? num(ed("ParentProcessId")),
    cmdline: f.parent.cmdline ?? ed("ParentCommandLine"), sha256: f.parent.sha256, md5: f.parent.md5,
  };
  const user = lc((f.user ?? ed("User") ?? f.userEmail?.split("@")[0])?.split("\\").pop());
  const filePath = f.file.path ?? ed("TargetFilename");
  return { i, host, t: Date.parse(e.ts), f, et: e.event_type, proc, parent, user: user || undefined, filePath, fileSha: f.file.sha256, fileMd5: f.file.md5 };
}

/** (user, SID) pairs an event's raw states, in every vocabulary the corpus uses. */
const SID_PAIRS: [string, string][] = [
  ["winlog.event_data.TargetUserName", "winlog.event_data.TargetUserSid"], ["winlog.event_data.SubjectUserName", "winlog.event_data.SubjectUserSid"],
  ["TargetUserName", "TargetUserSid"], ["SubjectUserName", "SubjectUserSid"], ["user.name", "user.id"], ["AccountName", "AccountSid"],
  ["InitiatingProcessAccountName", "InitiatingProcessAccountSid"], ["crowdstrike.UserName", "crowdstrike.UserSid"],
];
const URL_KEY = /^(pan\.url|url\.full|url\.original|data\.url|request\.url|http\.url|cs-uri|c-uri)$/i;
const REFERRER_KEY = /^(pan\.referer|http\.request\.referrer|url\.referrer|referer|referrer|data\.referralurl)$/i;
const BROWSER = /^(chrome|msedge|firefox|iexplore|brave|opera|outlook)\.exe$/;

/** Rows of corpus stories whose process numbering the instance split cannot follow (see threadEndpointStory). */
const UNSPLIT_STORY_ROWS = new Set(["k8s_01c_container_shell", "evt_dc_02_mimidetect", "evt_04d_nltest"]);

/**
 * One story, one set of endpoint identities. Rendering is per event, but the story knows what one row
 * cannot: the hash of the binary a child row names only as its parent, the folder of an installer a
 * file row names only by file name, who wrote a file the row does not attribute. This pass (run by
 * instantiateStory after the story is re-homed) records those facts on each hosted event
 * (edr-normalize EndpointThread) so every record of the story agrees:
 *   - one path per (host, custom image) - its own process row wins; a well-known image keeps an
 *     authored path (a copy elsewhere is a different binary) and is located by the OS table otherwise;
 *   - one hash per (host, path) - the process's own row, then an alert, then the file row that wrote
 *     it, then an authored parent / actor hash; never two values for one binary;
 *   - a parent's integrity, account and command line from its own row (a service host's account
 *     when the story has no row for it);
 *   - an image the story shows as its own parent (powershell.exe → powershell.exe, authored pids
 *     differ) gets a child instance, so ids never self-parent;
 *   - a file / registry row with no actor gets the writer the story implies: the parent of the later
 *     process that ran the written file, else the latest custom binary (or script host) on that host;
 *   - the user's authored SID, the logon id of the user's latest authored logon on that host, and a
 *     download's origin / referrer URL from the story's own web request for that file name.
 */
export function threadEndpointStory(events: TelemetryEvent[]): TelemetryEvent[] {
  const views = events.map((e, i) => viewOf(e, i));
  const vs = views.filter((v): v is View => !!v).sort((a, b) => a.t - b.t || a.i - b.i);
  if (!vs.length) return events;
  const k2 = (h: string, n?: string) => `${h}|${lc(n)}`;

  // 1. An image shown as its own parent: the child is another instance.
  const instTag = new Map<string, string>();
  for (const v of vs) {
    const n = lc(v.proc.name);
    if (n && n === lc(v.parent.name) && v.proc.pid !== undefined && v.parent.pid !== undefined && v.proc.pid !== v.parent.pid) instTag.set(`${v.host}|${n}|${v.proc.pid}`, `i${v.proc.pid}`);
  }
  // Process rows of one image with different authored pids are different processes (singletons stay one).
  const pidsOf = new Map<string, Set<number>>();
  for (const v of vs) {
    const n = lc(v.proc.name);
    if (v.f.kind !== "process" || !n || v.proc.pid === undefined || SINGLETON.has(n) || SESSION.has(n)) continue;
    pidsOf.set(`${v.host}|${n}`, (pidsOf.get(`${v.host}|${n}`) ?? new Set<number>()).add(v.proc.pid));
  }
  // A reference by path alone names the image too.
  const nm = (p: PView) => lc(p.name ?? baseOf(p.path));
  const known = (p: PView) => p.pid !== undefined && p.pid > 0;
  const parentPidOf = new Map<string, number>();
  const rowPids = new Map<string, Set<number>>();
  for (const v of vs) if (v.f.kind === "process" && known(v.proc)) {
    if (known(v.parent)) parentPidOf.set(`${v.host}|${nm(v.proc)}|${v.proc.pid}`, v.parent.pid!);
    rowPids.set(`${v.host}|${nm(v.proc)}`, (rowPids.get(`${v.host}|${nm(v.proc)}`) ?? new Set<number>()).add(v.proc.pid!));
  }
  // A row naming the image with no pid (an alert, a DNS or file action): the instance running then, the
  // latest one started on that host at or before the row, else the first.
  const runAt = (v: View, n: string) => {
    const runs = vs.filter(x => x.f.kind === "process" && x.host === v.host && nm(x.proc) === n && known(x.proc));
    return (runs.filter(x => x.t <= v.t).pop() ?? runs[0])?.proc.pid;
  };
  // A row naming the image as a parent with no pid (a detection's chain): the child's own process row says which.
  const parentAt = (v: View) => {
    const only = rowPids.get(`${v.host}|${nm(v.proc)}`);
    const own = known(v.proc) ? v.proc.pid : v.f.kind !== "process" && only?.size === 1 ? [...only][0] : undefined;
    return own === undefined ? undefined : parentPidOf.get(`${v.host}|${nm(v.proc)}|${own}`);
  };
  // Only where every reference resolves to one of those rows; a story that gives a parent or an alert a
  // number of its own, or a parent nothing resolves, keeps one instance, as before.
  const consistent = (key: string, pids: Set<number>) => vs.every(v => {
    const procOk = `${v.host}|${nm(v.proc)}` !== key || (known(v.proc) ? pids.has(v.proc.pid!) : v.f.kind !== "process");
    const pp = !nm(v.parent) || `${v.host}|${nm(v.parent)}` !== key ? undefined : known(v.parent) ? v.parent.pid : parentAt(v);
    return procOk && (pp === undefined ? !nm(v.parent) || `${v.host}|${nm(v.parent)}` !== key ? true : false : pids.has(pp));
  });
  const split = new Set<string>();
  // Three older corpus stories (k8s-pod-escape, dcsync, ransomware) number their processes in a way the
  // split cannot follow and keep one instance per image until their numbering is audited.
  const numbered = !events.some(e => UNSPLIT_STORY_ROWS.has(e.id));
  // Their leaf images (never named as a parent) split safely: no child's parent fields depend on it
  // (`net group` then `net view`, `vssadmin list` then `vssadmin delete`, two curl calls), R6.
  // Every other row naming the image must carry one of those pids (an alert with no number would have to guess).
  const parentKeys = new Set(vs.filter(v => nm(v.parent)).map(v => `${v.host}|${nm(v.parent)}`));
  const names = (v: View, key: string) => `${v.host}|${nm(v.proc)}` === key || (v.f.kind === "detection" && `${v.host}|${lcBase(v.filePath)}` === key);
  const pinned = (key: string, pids: Set<number>) => vs.every(v => !names(v, key) || (known(v.proc) && pids.has(v.proc.pid!)));
  for (const [key, pids] of pidsOf) if ((numbered || (!parentKeys.has(key) && pinned(key, pids))) && pids.size > 1 && consistent(key, pids)) { split.add(key); for (const pid of pids) instTag.set(`${key}|${pid}`, `i${pid}`); }
  for (const v of vs) {
    const pk = `${v.host}|${nm(v.proc)}`, ak = `${v.host}|${nm(v.parent)}`;
    if (split.has(ak) && !known(v.parent)) { const pid = parentAt(v); if (pid !== undefined) v.parent = { ...v.parent, pid }; }
    if (split.has(pk) && !known(v.proc) && v.f.kind !== "process") { const pid = runAt(v, nm(v.proc)); if (pid !== undefined) v.proc = { ...v.proc, pid }; }
  }
  const instOf = (h: string, p: PView) => (p.name && p.pid !== undefined ? instTag.get(`${h}|${lc(p.name)}|${p.pid}`) : undefined);

  // 2. One path per (host, custom image): own process rows, then alerts, then the file that wrote it, then any ref.
  const pathBy = new Map<string, string>();
  const notePath = (h: string, n: string | undefined, p: string | undefined) => {
    const name = lc(n ?? baseOf(p));
    if (!name || !p || !/[\\/]/.test(p) || lcBase(p) !== name || pathBy.has(k2(h, name))) return;
    pathBy.set(k2(h, name), undouble(p)!);
  };
  for (const v of vs) if (v.f.kind === "process") notePath(v.host, v.proc.name, v.proc.path);
  for (const v of vs) if (v.f.kind === "detection") notePath(v.host, v.proc.name, v.proc.path);
  for (const v of vs) if (v.filePath && !knownImage(lcBase(v.filePath))) notePath(v.host, undefined, v.filePath);
  for (const v of vs) { notePath(v.host, v.proc.name, v.proc.path); notePath(v.host, v.parent.name, v.parent.path); }
  const resolve = (h: string, p: PView): string | undefined => {
    const n = lc(p.name ?? baseOf(p.path));
    if (!n) return p.path;
    const canon = pathBy.get(k2(h, n));
    return knownImage(n) ? undouble(p.path) ?? canon ?? OS_IMAGE_PATH[n] : canon ?? undouble(p.path);
  };

  // 3. One hash per (host, path).
  const hashBy = new Map<string, { sha256?: string; md5?: string }>();
  const hkey = (h: string, path: string | undefined, name?: string) => (path ? `${h}|${path.toLowerCase()}` : name ? `${h}|name:${lc(name)}` : undefined);
  const noteHash = (key: string | undefined, sha256?: string, md5?: string) => {
    if (!key || (!sha256 && !md5)) return;
    const cur = hashBy.get(key) ?? {};
    if (!cur.sha256 && sha256) cur.sha256 = sha256;
    if (!cur.md5 && md5 && (!sha256 || lc(cur.sha256) === lc(sha256))) cur.md5 = md5;
    hashBy.set(key, cur);
  };
  // A binary the story overwrites on disk (file rows write two different hashes to one path, a service binary swap)
  // and runs again is two instances (split above): each keeps the hash its own row shows. Elsewhere one hash per path.
  const writtenHashes = new Map<string, Set<string>>();
  for (const v of vs) if (v.f.kind === "file" && v.filePath && v.fileSha) {
    const k = hkey(v.host, v.filePath)!;
    writtenHashes.set(k, (writtenHashes.get(k) ?? new Set<string>()).add(lc(v.fileSha)));
  }
  const replaced = (k: string | undefined) => !!k && (writtenHashes.get(k)?.size ?? 0) > 1;
  const instKey = (h: string, p: PView, path = resolve(h, p)) => {
    const k = hkey(h, path, p.name); const i = instOf(h, p);
    return k && i && replaced(k) ? `${k}#${i}` : k;
  };
  const procHashKey = (v: View, p: PView) => instKey(v.host, p);
  const hashOf = (h: string, p: PView, path: string | undefined) =>
    hashBy.get(instKey(h, p, path) ?? "") ?? hashBy.get(hkey(h, path, p.name) ?? "") ?? {};
  for (const v of vs) if (v.f.kind === "process") noteHash(procHashKey(v, v.proc), v.proc.sha256, v.proc.md5);
  for (const v of vs) if (v.f.kind === "detection") noteHash(procHashKey(v, v.proc), v.proc.sha256, v.proc.md5);
  for (const v of vs) if (v.filePath && v.f.kind !== "detection") noteHash(hkey(v.host, v.filePath), v.fileSha, v.fileMd5);
  for (const v of vs) if (v.filePath && v.f.kind === "detection") noteHash(hkey(v.host, v.filePath), v.fileSha, v.fileMd5);
  for (const v of vs) noteHash(procHashKey(v, v.parent), v.parent.sha256, v.parent.md5);
  for (const v of vs) if (v.f.kind !== "process" && v.f.kind !== "detection") noteHash(procHashKey(v, v.proc), v.proc.sha256, v.proc.md5);

  // 4. A process's own row: integrity, account, command line (for the rows that name it as a parent).
  const ownBy = new Map<string, PView>();
  const startBy = new Map<string, number>();
  /** The parent a process's own row names: an action row of that process (a DNS lookup, a file write) has the same parent. */
  const ownParentBy = new Map<string, PView>();
  for (const v of vs) {
    if (v.f.kind !== "process" || !v.proc.name) continue;
    const key = `${k2(v.host, v.proc.name)}|${instOf(v.host, v.proc) ?? ""}`;
    if (!ownBy.has(key)) { ownBy.set(key, v.proc); startBy.set(key, v.t); if (nm(v.parent)) ownParentBy.set(key, v.parent); }
  }

  const threadProc = (v: View, p: PView, asParent: boolean): ThreadProc | undefined => {
    if (!p.name && !p.path) return undefined;
    const path = resolve(v.host, p);
    const inst = instOf(v.host, p);
    const h = hashOf(v.host, p, path);
    const own = p.name ? ownBy.get(`${k2(v.host, p.name)}|${inst ?? ""}`) : undefined;
    const svc = SERVICE_ACCOUNT[lc(p.name)];
    const t: ThreadProc = {
      path: path && path !== p.path ? path : undefined,
      sha256: h.sha256 && lc(h.sha256) !== lc(p.sha256) ? h.sha256 : undefined,
      md5: h.md5 && lc(h.md5) !== lc(p.md5) ? h.md5 : undefined,
      inst,
      cmdline: own && own !== p ? own.cmdline : undefined,
      integrity: own && own !== p ? own.integrity : asParent && svc ? "system" : undefined,
      user: asParent ? (own?.user ?? svc) : undefined,
      startMs: p.name ? startBy.get(`${k2(v.host, p.name)}|${inst ?? ""}`) : undefined,
    };
    return Object.values(t).some(x => x !== undefined) ? t : undefined;
  };

  // 5. Writer of an unattributed file / registry row.
  const writerOf = (v: View): ThreadProc | undefined => {
    if (v.f.kind !== "file" && v.f.kind !== "registry") return undefined;
    if (v.proc.name || v.proc.path || v.proc.cmdline) return undefined;
    // A user's hand copy (profile folder, removable drive) is Explorer's - the modules attribute it themselves.
    if (v.f.kind === "file" && inferredFileWriter(v.filePath, "Win", /^(system|local service|network service)$/.test(v.user ?? ""))) return undefined;
    let w: { host: string; p: PView; v: View } | undefined;
    if (v.f.kind === "file" && v.filePath) {
      const target = v.filePath.toLowerCase();
      const runner = vs.find(x => x.host === v.host && x.t >= v.t && x.f.kind === "process" && resolve(x.host, x.proc)?.toLowerCase() === target && x.parent.name);
      if (runner) w = { host: v.host, p: runner.parent, v: runner };
    }
    if (!w) {
      // The process each earlier row shows running on this host (an alert on an executable file counts: it ran).
      const running = (x: View): PView | undefined => x.proc.name ? x.proc
        : x.f.kind === "detection" && x.filePath && /\.(exe|scr|com)$/i.test(x.filePath) ? { name: baseOf(x.filePath), path: x.filePath, sha256: x.fileSha } : undefined;
      const before = vs.filter(x => x.host === v.host && x !== v && x.t <= v.t && v.t - x.t <= 6 * 3_600_000 && x.f.kind !== "file" && x.f.kind !== "registry" && running(x));
      const pick = [...before].reverse().find(x => !knownImage(lc(running(x)!.name))) ?? [...before].reverse().find(x => SCRIPT_HOST.test(lc(running(x)!.name)));
      if (pick) w = { host: v.host, p: running(pick)!, v: pick };
    }
    if (!w) return undefined;
    const path = resolve(w.host, w.p);
    const inst = instOf(w.host, w.p);
    const h = hashOf(w.host, w.p, path);
    const own = w.p.name ? ownBy.get(`${k2(w.host, w.p.name)}|${inst ?? ""}`) : undefined;
    return { name: w.p.name ?? baseOf(path), path, sha256: h.sha256, md5: h.md5, inst, cmdline: own?.cmdline ?? w.p.cmdline, integrity: own?.integrity, user: own?.user, pid: w.p.pid };
  };

  // 7. The user's authored SID.
  const sidBy = new Map<string, string>();
  for (const e of events) for (const [uk, sk] of SID_PAIRS) {
    const u = lc(s(e.raw?.[uk])?.split("\\").pop()), sid = s(e.raw?.[sk]);
    // A domain account (S-1-5-21-…) or a virtual service account (IIS APPPOOL S-1-5-82-…, NT SERVICE S-1-5-80-…).
    if (u && sid && /^S-1-5-(21|80|82)-/.test(sid) && !u.endsWith("$") && !sidBy.has(u)) sidBy.set(u, sid);
  }
  // 8. Authored logon sessions per (host, user): 4624 TargetLogonId, Sysmon LogonId.
  const logons = new Map<string, { t: number; id: string }[]>();
  const noteLogon = (host: string | undefined, user: string | undefined, t: number, id: string | undefined) => {
    const u = lc(user?.split("\\").pop());
    if (!host || !u || !id || /^0x0*3e[4-7]$/i.test(id) || u.endsWith("$") || /^(system|anonymous logon|-)$/.test(u)) return;
    const key = k2(lc(host).split(".")[0], u);
    logons.set(key, [...(logons.get(key) ?? []), { t, id }]);
  };
  for (const e of events) {
    const r = (e.raw ?? {}) as Record<string, unknown>;
    const code = s(r["event.code"] ?? r["winlog.event_id"] ?? r["EventID"]);
    if (code === "4624") noteLogon(e.hostname ?? s(r["winlog.computer_name"]), s(r["winlog.event_data.TargetUserName"] ?? r["TargetUserName"]), Date.parse(e.ts), s(r["winlog.event_data.TargetLogonId"] ?? r["TargetLogonId"]));
    if (e.source === "sysmon" && code === "1") noteLogon(e.hostname ?? s(r["winlog.computer_name"]), s(r["winlog.event_data.User"]), Date.parse(e.ts), s(r["winlog.event_data.LogonId"]));
  }
  for (const list of logons.values()) list.sort((a, b) => a.t - b.t);
  const daysBy = new Map<string, string[]>();
  for (const v of vs) if (v.user) {
    const key = k2(v.host.split(".")[0], v.user), d = dayOf(v.t), list = daysBy.get(key) ?? [];
    if (!list.includes(d)) daysBy.set(key, [...list, d].sort());
  }
  // 9. A download's origin: the story's own web request for that file name.
  const urls: { t: number; name: string; url: string; ref?: string }[] = [];
  for (const e of events) {
    if (HOSTED.has(e.source)) continue;
    const r = (e.raw ?? {}) as Record<string, unknown>;
    const ref = Object.entries(r).find(([k, v]) => REFERRER_KEY.test(k) && s(v))?.[1] as string | undefined;
    const port = s(r["pan.dport"] ?? r["destination.port"]);
    for (const [, v] of [...Object.entries(r).filter(([k]) => URL_KEY.test(k)), ["network.url", e.network?.url] as [string, unknown]]) {
      const url = s(v);
      if (!url) continue;
      const name = lc(decodeURIComponent(url.split(/[?#]/)[0].split("/").pop() ?? ""));
      if (!name || !name.includes(".") || /^[\w-]+\.(com|net|org|io|xyz|top|live|ru|cn)$/.test(name)) continue;
      urls.push({ t: Date.parse(e.ts), name, url: /^[a-z]+:\/\//i.test(url) ? url : `${port === "80" ? "http" : "https"}://${url}`, ref: ref ? s(ref) : undefined });
    }
  }

  // 10. One file → one verdict name: a detection that names no threat takes the name the story's other detection of that file authored.
  const threatBy = new Map<string, string>();
  const threatKey = (v: View) => lc(v.fileSha ?? v.proc.sha256) || undefined;
  for (const v of vs) {
    const name = v.f.detection?.name, key = threatKey(v);
    if (key && name && !/^(none|suspicious activity detected|troj\/agent-a)$/i.test(name) && !threatBy.has(key)) threatBy.set(key, name);
  }

  return events.map((e, i) => {
    const v = views[i];
    if (!v) return e;
    const t: EndpointThread = { ...(threadOf(e) ?? {}) };
    const proc = threadProc(v, v.proc, false);
    // An action row that names its process but not the parent: the parent that process's own row names.
    // Only a parent the story pins down: an image with several instances in the story needs its pid to say which.
    const pinnedView = (p: PView | undefined) => !!p && !!nm(p) && (known(p) || !split.has(`${v.host}|${nm(p)}`));
    const inheritedRaw = v.f.kind !== "process" && !nm(v.parent) && v.proc.name
      ? ownParentBy.get(`${k2(v.host, v.proc.name)}|${instOf(v.host, v.proc) ?? ""}`) : undefined;
    const inherited = pinnedView(inheritedRaw) ? inheritedRaw : undefined;
    const parent = inherited
      ? (() => { const tp = threadProc(v, inherited, true); return { ...(tp ?? {}), name: inherited.name ?? baseOf(inherited.path), pid: inherited.pid, ...(tp?.path || !inherited.path ? {} : { path: inherited.path }) }; })()
      : threadProc(v, v.parent, true);
    const writer = writerOf(v);
    // A process row's creator: its own creator, from the creator's own row (so the creator's parent is not guessed).
    const gpView = v.f.kind === "process" && nm(v.parent) && v.parent.name
      ? ownParentBy.get(`${k2(v.host, v.parent.name)}|${instOf(v.host, v.parent) ?? ""}`) : undefined;
    if (gpView && pinnedView(gpView)) {
      const tp = threadProc(v, gpView, true);
      t.grandparent = { ...(tp ?? {}), name: gpView.name ?? baseOf(gpView.path), pid: gpView.pid, ...(tp?.path || !gpView.path ? {} : { path: gpView.path }) };
    }
    if (proc) t.proc = proc;
    if (parent) t.parent = parent;
    if (writer) t.writer = writer;
    // A row that names no user: the account the story shows on this host nearest in time (within two hours).
    if (!v.user && !v.proc.user) {
      const near = vs.filter(x => x.host === v.host && x.user && Math.abs(x.t - v.t) <= 2 * 3_600_000).sort((a, b) => Math.abs(a.t - v.t) - Math.abs(b.t - v.t))[0];
      const acct = near ? (near.proc.user ?? near.f.user ?? near.user) : undefined;
      if (acct) t.user = near!.f.userDomain && !acct.includes("\\") ? `${near!.f.userDomain}\\${acct}` : acct;
    }
    const tk = v.f.kind === "detection" && !v.f.detection?.name ? threatKey(v) : undefined;
    if (tk && threatBy.has(tk)) t.threatName = threatBy.get(tk);
    if (v.user && sidBy.has(v.user) && !v.f.sid) t.sid = sidBy.get(v.user);
    const sess = v.user ? logons.get(k2(v.host.split(".")[0], v.user)) : undefined;
    const latest = sess?.filter(x => x.t <= v.t + 1_000).pop();
    if (latest) t.logonId = latest.id;
    // A later day of the story is a new logon session (ordinal of the event's day among the user's days on this host).
    const days = v.user ? daysBy.get(k2(v.host.split(".")[0], v.user)) : undefined;
    const seq = days ? days.indexOf(dayOf(v.t)) : 0;
    if (!latest && seq > 0) t.logonSeq = seq;
    if (v.f.kind === "file" && v.filePath && !v.f.originUrl) {
      const name = lcBase(v.filePath);
      const dl = urls.filter(u => u.name === name && u.t <= v.t + 60_000 && v.t - u.t <= 2 * 3_600_000).pop();
      const writerName = lc(v.proc.name ?? writer?.name);
      if (dl && (BROWSER.test(writerName) || !writerName)) { t.originUrl = dl.url; if (dl.ref) t.referrerUrl = dl.ref; }
    }
    return Object.keys(t).length ? withThread(e, t) : e;
  });
}
