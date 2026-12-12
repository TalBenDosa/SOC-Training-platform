/**
 * Build a live EdrInvestigation from the attack story running in the SOC
 * Dashboard feed — so "Investigate in EDR" opens the SAME attack the analyst is
 * watching, from the endpoint's point of view (SIEM + EDR = one product).
 *
 * The story's telemetry events already carry real endpoint process data
 * (process.pid / parent_pid / cmdline / path / user / hash.sha256 — see
 * TelemetryEvent in src/lib/sim/types.ts), so we reconstruct the true process
 * ANCESTRY rather than inventing one. Network/file activity and MITRE detections
 * are lifted from the same events.
 *
 * Returns null when the story has no endpoint process telemetry (a pure
 * identity/cloud attack — impossible travel, OAuth consent, password spray):
 * there is no process tree to walk, so the caller falls back to the static
 * console instead of showing an empty tree.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { describeEvent as describeRow } from "@/lib/sim/describeEvent";
import { lookupHash } from "@/lib/sim/hashDatabase";
import { COMPANY_ASSETS, LINUX_HOST_NAME, type HostOs } from "@/lib/sim/companyProfilesMeta";
import { classifyScope } from "./classifyScope";
import { baselinePid, edrAgentFor, isServerHost } from "./hostBaseline";
import type { IocTruth } from "./iocIntel";
import { ecsTechniqueId, signState } from "@/lib/logs/ecsFields";
import { accessMask } from "@/lib/logs/native/sources/edr-normalize";
import type { EdrInvestigation, EdrProcess, EdrDetection, EdrFileFact, EdrFileOp, EdrTimelineEvent, Verdict } from "./investigations";
import { isProcessStartRow } from "./processStart";

/** RFC 1918 / link-local / ULA: an address a host's own NIC holds. */
const PRIVATE_IP = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:)/i;
const USER_WRITABLE =/\\(AppData|Temp|Users\\[^\\]+\\Downloads|ProgramData)\\|\/tmp\/|\/home\/[^/]+\//i;

/**
 * HH:MM:SS of an instant on the clock the feed's time column prints (EventFeed.tsx: the viewer's
 * local time, en-GB, 24 h), so a process the feed shows at 12:04:56 starts at 12:04:56 in the
 * console too (R4). It used to cut the clock digits out of the ISO string, which is UTC: two hours
 * off the feed for a viewer in Israel. A value that is not an instant keeps its own digits.
 */
function hhmmss(ts?: string): string {
  const ms = ts ? Date.parse(ts) : NaN;
  if (Number.isFinite(ms)) return new Date(ms).toLocaleTimeString("en-GB", { hour12: false, ...(clockZone ? { timeZone: clockZone } : {}) });
  const m = ts?.match(/T(\d{2}:\d{2}:\d{2})/);
  return m ? m[1] : (ts ?? "").slice(11, 19) || "00:00:00";
}
/**
 * The viewer's time zone while a case is built on the server (Stage B2): the server's own zone (UTC on the host)
 * is not the clock the trainee's feed prints. Set only for the synchronous build (withClockZone).
 */
let clockZone: string | undefined;
/** A browser-reported IANA time zone the runtime knows, else undefined. */
export function validClockZone(tz: unknown): string | undefined {
  if (typeof tz !== "string" || !tz || tz.length > 64 || !/^[A-Za-z0-9_+\-/]+$/.test(tz)) return undefined;
  try { new Intl.DateTimeFormat("en-GB", { timeZone: tz }); return tz; } catch { return undefined; }
}
/** Run a (synchronous) case build printing clock times in `tz` (the feed's clock in the trainee's browser). */
export function withClockZone<T>(tz: string | undefined, build: () => T): T {
  const prev = clockZone;
  clockZone = validClockZone(tz);
  try { return build(); } finally { clockZone = prev; }
}
/** A time as the case prints it (the feed's clock, in the build's zone). */
export const caseClock = (ts?: string) => hhmmss(ts);
/** Epoch ms of an instant, when it is one (for consoles that order or gate by time). */
function epochOf(ts?: string): number | undefined {
  const ms = ts ? Date.parse(ts) : NaN;
  return Number.isFinite(ms) ? ms : undefined;
}

/**
 * The OS the company's asset inventory records for a host (COMPANY_ASSETS hostOs), else Linux when the
 * name says so (LINUX_HOST_NAME). Undefined when the inventory is silent: the rows then decide.
 */
export function inventoryHostOs(host: string): HostOs | undefined {
  const h = host.toLowerCase();
  for (const a of Object.values(COMPANY_ASSETS)) {
    for (const [name, os] of Object.entries(a.hostOs ?? {})) if (name.toLowerCase() === h) return os;
  }
  return LINUX_HOST_NAME.test(host) ? "linux" : undefined;
}

function mostCommon(values: (string | undefined)[]): string | undefined {
  const counts = new Map<string, number>();
  for (const v of values) if (v) counts.set(v, (counts.get(v) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
}

/** Hostname from a URL string, tolerant of relative/garbage values. */
function hostOf(url?: string): string | undefined {
  if (!url) return undefined;
  try { return new URL(url).hostname; } catch { return undefined; }
}

// Canonical on-disk locations of well-known Windows binaries. A real EDR always shows
// the full image path; the corpus often gives only the bare name for system/parent
// processes (explorer.exe, svchost.exe, WINWORD.EXE). We resolve those to their real
// location — but ONLY for a NON-malicious process, so a payload masquerading as a
// system binary from the wrong folder is never falsely given the legit system path
// (that wrong path is the tell the analyst is meant to catch).
const CANONICAL_IMAGE_PATHS: Record<string, string> = {
  "explorer.exe": "C:\\Windows\\explorer.exe",
  "svchost.exe": "C:\\Windows\\System32\\svchost.exe",
  "services.exe": "C:\\Windows\\System32\\services.exe",
  "lsass.exe": "C:\\Windows\\System32\\lsass.exe",
  "winlogon.exe": "C:\\Windows\\System32\\winlogon.exe",
  "csrss.exe": "C:\\Windows\\System32\\csrss.exe",
  "wininit.exe": "C:\\Windows\\System32\\wininit.exe",
  "smss.exe": "C:\\Windows\\System32\\smss.exe",
  "taskhostw.exe": "C:\\Windows\\System32\\taskhostw.exe",
  "cmd.exe": "C:\\Windows\\System32\\cmd.exe",
  "powershell.exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "pwsh.exe": "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
  "rundll32.exe": "C:\\Windows\\System32\\rundll32.exe",
  "regsvr32.exe": "C:\\Windows\\System32\\regsvr32.exe",
  "mshta.exe": "C:\\Windows\\System32\\mshta.exe",
  "wscript.exe": "C:\\Windows\\System32\\wscript.exe",
  "cscript.exe": "C:\\Windows\\System32\\cscript.exe",
  "conhost.exe": "C:\\Windows\\System32\\conhost.exe",
  "dllhost.exe": "C:\\Windows\\System32\\dllhost.exe",
  "schtasks.exe": "C:\\Windows\\System32\\schtasks.exe",
  "net.exe": "C:\\Windows\\System32\\net.exe",
  "net1.exe": "C:\\Windows\\System32\\net1.exe",
  "reg.exe": "C:\\Windows\\System32\\reg.exe",
  "sc.exe": "C:\\Windows\\System32\\sc.exe",
  "wmic.exe": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "certutil.exe": "C:\\Windows\\System32\\certutil.exe",
  "bitsadmin.exe": "C:\\Windows\\System32\\bitsadmin.exe",
  "curl.exe": "C:\\Windows\\System32\\curl.exe",
  "whoami.exe": "C:\\Windows\\System32\\whoami.exe",
  "ipconfig.exe": "C:\\Windows\\System32\\ipconfig.exe",
  "userinit.exe": "C:\\Windows\\System32\\userinit.exe",
  "wmiprvse.exe": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
  "w3wp.exe": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
  "fodhelper.exe": "C:\\Windows\\System32\\fodhelper.exe",
  "psexesvc.exe": "C:\\Windows\\PSEXESVC.exe",
  "vssadmin.exe": "C:\\Windows\\System32\\vssadmin.exe",
  "wbadmin.exe": "C:\\Windows\\System32\\wbadmin.exe",
  "bcdedit.exe": "C:\\Windows\\System32\\bcdedit.exe",
  "wevtutil.exe": "C:\\Windows\\System32\\wevtutil.exe",
  "netsh.exe": "C:\\Windows\\System32\\netsh.exe",
  "nltest.exe": "C:\\Windows\\System32\\nltest.exe",
  "dsquery.exe": "C:\\Windows\\System32\\dsquery.exe",
  "taskkill.exe": "C:\\Windows\\System32\\taskkill.exe",
  "tasklist.exe": "C:\\Windows\\System32\\tasklist.exe",
  "systeminfo.exe": "C:\\Windows\\System32\\systeminfo.exe",
  "nslookup.exe": "C:\\Windows\\System32\\nslookup.exe",
  "arp.exe": "C:\\Windows\\System32\\arp.exe",
  "route.exe": "C:\\Windows\\System32\\route.exe",
  "ping.exe": "C:\\Windows\\System32\\PING.EXE",
  "findstr.exe": "C:\\Windows\\System32\\findstr.exe",
  "msiexec.exe": "C:\\Windows\\System32\\msiexec.exe",
  "wusa.exe": "C:\\Windows\\System32\\wusa.exe",
  "robocopy.exe": "C:\\Windows\\System32\\Robocopy.exe",
  "icacls.exe": "C:\\Windows\\System32\\icacls.exe",
  "takeown.exe": "C:\\Windows\\System32\\takeown.exe",
  "spoolsv.exe": "C:\\Windows\\System32\\spoolsv.exe",
  "msdt.exe": "C:\\Windows\\System32\\msdt.exe",
  "odbcconf.exe": "C:\\Windows\\System32\\odbcconf.exe",
  "installutil.exe": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\InstallUtil.exe",
  "msbuild.exe": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe",
  "winword.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  "excel.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
  "powerpnt.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\POWERPNT.EXE",
  "outlook.exe": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
  "chrome.exe": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "msedge.exe": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "firefox.exe": "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
  "notepad++.exe": "C:\\Program Files\\Notepad++\\notepad++.exe",
  // macOS / Linux system binaries (RocketStack and other *nix estates)
  "finder": "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
  "launchd": "/sbin/launchd",
  "sh": "/bin/sh",
  "bash": "/bin/bash",
  "zsh": "/bin/zsh",
  "dash": "/bin/dash",
  "docker": "/usr/bin/docker",
  "dockerd": "/usr/bin/dockerd",
  "containerd": "/usr/bin/containerd",
  "kubectl": "/usr/bin/kubectl",
  "python3": "/usr/bin/python3",
  "node": "/usr/bin/node",
  "curl": "/usr/bin/curl",
  "wget": "/usr/bin/wget",
  "ssh": "/usr/bin/ssh",
  "sshd": "/usr/sbin/sshd",
  "sudo": "/usr/bin/sudo",
  "crontab": "/usr/bin/crontab",
  "osascript": "/usr/bin/osascript",
};

/**
 * The image path a real EDR shows — the on-disk location the process ran from, the
 * first field an analyst reads to answer "where did this run from?". When the
 * structured process.path is missing or is a bare filename with no directory, recover
 * the folder from the FIRST executable token of the command line (which carries the
 * full path); then, for a NON-malicious well-known system binary, its canonical
 * location. Only when nothing yields a directory do we fall back to the bare name.
 */
function imagePathOf(p: NonNullable<TelemetryEvent["process"]>, opts?: { malicious?: boolean }): string {
  if (p.path && /[\\/]/.test(p.path)) return p.path;         // already a real path
  const cl = p.cmdline ?? "";
  const m = cl.match(/^\s*"([^"]+?\.[A-Za-z0-9]{2,4})"/)      // "C:\dir\prog.exe" …
        ?? cl.match(/^\s*([A-Za-z]:\\[^\s"]+?\.[A-Za-z0-9]{2,4})(?=\s|$)/)  // C:\dir\prog.exe …
        ?? cl.match(/^\s*(\/[^\s"]+?)(?=\s|$)/);              // /usr/bin/prog …
  if (m && /[\\/]/.test(m[1])) return m[1];
  if (!opts?.malicious) {
    const canon = CANONICAL_IMAGE_PATHS[p.name?.toLowerCase() ?? ""];
    if (canon) return canon;
  }
  return p.path ?? p.name;
}

// R-07: benign "look twice" processes seeded into an otherwise two-node tree so the
// analyst has to actually rule suspects out rather than flag the one tagged node. All
// are genuine signed background processes from real install paths (no bad hash, no
// detection) — a careful reader clears them; they are never the answer.
const DISTRACTOR_POOL: { name: string; path: string; cmdline: string }[] = [
  { name: "OneDrive.exe",        path: "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe",                                  cmdline: "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background" },
  { name: "ms-teams.exe",        path: "C:\\Program Files\\WindowsApps\\MSTeams_24295.605.3225.8804_x64__8wekyb3d8bbwe\\ms-teams.exe", cmdline: "\"ms-teams.exe\" msteams:system-initiated" },
  { name: "GoogleUpdate.exe",    path: "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe",                            cmdline: "\"GoogleUpdate.exe\" /ua /installsource scheduler" },
  { name: "MsMpEng.exe",         path: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24010.7-0\\MsMpEng.exe", cmdline: "\"MsMpEng.exe\"" },
  { name: "SearchIndexer.exe",   path: "C:\\Windows\\System32\\SearchIndexer.exe",                                            cmdline: "C:\\Windows\\System32\\SearchIndexer.exe /Embedding" },
  { name: "RuntimeBroker.exe",   path: "C:\\Windows\\System32\\RuntimeBroker.exe",                                            cmdline: "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding" },
  { name: "SecurityHealthService.exe", path: "C:\\Windows\\System32\\SecurityHealthService.exe",                             cmdline: "C:\\Windows\\System32\\SecurityHealthService.exe" },
  { name: "backgroundTaskHost.exe", path: "C:\\Windows\\System32\\backgroundTaskHost.exe",                                    cmdline: "\"backgroundTaskHost.exe\" -ServerName:App.AppXmtcan0h2tfbfy7k9kn8hbxb6dmzz1zh0.mca" },
];

// Signed system binaries and interpreters an attacker "lives off the land" with. When
// one of these is the payload and carries no known-bad hash it is ABUSED, not malware.
const EXTRA_LOLBINS = new Set(["sqlservr.exe", "w3wp.exe", "java.exe", "java", "httpd", "nginx", "node"]);

// Unix/Linux binaries — used to tell a Linux/container host from a Windows one so the
// console never puts an explorer.exe parent over a bash/nsenter tree (R-13 OS mismatch).
const UNIX_PROCS = new Set(["bash", "sh", "zsh", "dash", "curl", "wget", "nsenter", "docker",
  "dockerd", "containerd", "kubectl", "cron", "crond", "sshd", "ssh", "python3", "python",
  "sudo", "systemd", "launchd", "perl", "ruby", "xmrig", "chmod", "chown", "cat", "grep", "scp"]);
function isLolBin(name?: string): boolean {
  const n = name?.toLowerCase() ?? "";
  return Object.prototype.hasOwnProperty.call(CANONICAL_IMAGE_PATHS, n) || EXTRA_LOLBINS.has(n);
}

// Compare two HH:MM:SS stamps for "latest". localeCompare is correct within a day; a
// tree that crosses midnight is vanishingly rare in one incident, so this stays simple.
const tsSort = (a: string, b: string) => a.localeCompare(b);

// Parents that have no business launching another executable — an Office doc or
// a script host spawning a child is the classic "living off the land" tell.
const ANOMALOUS_PARENTS = new Set([
  "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
  "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe", "powershell.exe",
]);

/**
 * The behavioural "why this stands out" a real EDR surfaces BEYOND the raw log
 * line — the enrichment the student reasons from. Shown in the debrief after the
 * decision (never up front, so it can't leak the answer). Built from the same
 * telemetry, so it stays tied to the case.
 */
function whyItStandsOut(
  p: NonNullable<TelemetryEvent["process"]>,
  o: { signed: boolean; malicious?: boolean; userWritable: boolean; imagePath?: string },
): string | undefined {
  const path = o.imagePath ?? p.path ?? "?";
  const bits: string[] = [];
  if (o.malicious) bits.push("its SHA-256 matches a known-bad sample on record");
  if (!o.signed && o.userWritable) bits.push(`it runs UNSIGNED from a user-writable path (${path}): a real system binary never does`);
  else if (!o.signed) bits.push("it is not digitally signed");
  else if (o.userWritable) bits.push(`it runs from a user-writable path (${path})`);
  const parent = p.parent_name?.toLowerCase();
  if (parent && ANOMALOUS_PARENTS.has(parent) && p.name.toLowerCase() !== parent)
    bits.push(`its parent is ${p.parent_name}, which has no legitimate reason to launch this`);
  if (bits.length === 0) return undefined;
  return "Why it stands out: " + bits.join("; ") + ".";
}

// R-11: recover a process object from an endpoint detection that carries the binary
// only in its vendor-native raw block (CrowdStrike `crowdstrike.ContextBaseFileName`,
// SentinelOne `s1.process_name` / native `src.process.name`, Sysmon `Image` / native
// `winlog.event_data.Image`, MDE `process.name`…), so a case whose
// EDR events never populated the structured `process` field still opens with a walkable
// tree. Returns [] when nothing names a real binary — a sensor-silence or pure-network
// detection legitimately has no process tree and stays a non-EDR investigation.
const PROC_NAME_KEYS = ["process.name", "process.image", "crowdstrike.ContextBaseFileName", "crowdstrike.ImageFileName", "s1.process_name", "src.process.name", "Image", "winlog.event_data.Image", "winlog.event_data.SourceImage", "InitiatingProcessFileName", "proc.name", "ProcessName"];
const CMDLINE_KEYS   = ["process.command_line", "crowdstrike.CommandLine", "s1.command_line", "src.process.cmdline", "CommandLine", "winlog.event_data.CommandLine", "cmdline", "ProcessCommandLine", "InitiatingProcessCommandLine"];
const PARENT_KEYS    = ["process.parent.name", "crowdstrike.ParentBaseFileName", "ParentImage", "winlog.event_data.ParentImage", "s1.parent_process_name", "src.process.parent.name", "InitiatingProcessParentFileName"];
const PROC_START_ET = /^(process_create|linux_execve|edr_alert|av_detection)$/;
const PROC_USER_KEYS = ["process.user", "crowdstrike.UserName", "user.name", "s1.process_user", "src.process.user", "User", "winlog.event_data.User", "SubjectUserName"];
// Sysmon Event 6 (driver loaded): the kernel loads a driver, so its actor is the System process.
const isDriverLoad = (e: TelemetryEvent) => !!pickRaw(e.raw, ["winlog.event_data.ImageLoaded", "ImageLoaded"])
  && !pickRaw(e.raw, ["winlog.event_data.Image", "Image"]) && String(e.raw?.["winlog.event_id"] ?? e.raw?.["event.code"] ?? "6") === "6";
const baseName = (v: string) => v.split(/[\\/]/).pop() ?? v;
/** An image load (Sysmon 7, an EDR image-load record) or a driver load (Sysmon 6): the row's file
 *  is something mapped into memory, never something written (T3V-006). */
export function isLoadRow(e: TelemetryEvent): boolean {
  const raw = e.raw ?? {};
  const id = String(raw["winlog.event_id"] ?? raw["event.code"] ?? "");
  if ((id === "6" || id === "7") && pickRaw(raw, ["winlog.event_data.ImageLoaded", "ImageLoaded"])) return true;
  if (/^(library|driver)$/.test(String(raw["event.category"] ?? ""))) return true;
  if (/^(ImageLoaded|DriverLoad)$/.test(String(raw["ActionType"] ?? ""))) return true;
  if (/^(image-loaded|driver-loaded)$/.test(String(raw["event.action"] ?? ""))) return true;
  return /^(image_load|module_load|library_load|driver_load)$/.test(e.event_type ?? "");
}
function pickRaw(raw: Record<string, unknown> | undefined, keys: string[]): string | undefined {
  for (const k of keys) { const v = raw?.[k]; if (typeof v === "string" && v.trim()) return v.trim(); }
  return undefined;
}
/** Does the event's file name the process image itself (not a file the process wrote)?
 *  A file with no name/path on a start/detection row is the image by construction. */
function fileIsImage(file: NonNullable<TelemetryEvent["file"]>, procName: string): boolean {
  const fname = file.name ?? (file.path ? baseName(file.path) : undefined);
  return !fname || baseName(fname).toLowerCase() === procName.toLowerCase();
}
export function synthesizeProcessEvents(endpointEvents: TelemetryEvent[]): TelemetryEvent[] {
  const out: TelemetryEvent[] = [];
  const byName = new Map<string, number>();  // name → assigned pid (dedupe)
  let nextPid = 4000;
  for (const e of endpointEvents) {
    // On a process start / detection, Falcon names the image in crowdstrike.FileName (on a
    // file event that key is the written file, so it is only a last resort for process rows).
    // An AV / EDR detection names the detected binary as its file (CrowdStrike memory://svchost.exe,
    // Sophos C:\Temp\x.exe): on a process start or detection that file IS the process.
    const startOrDetect = PROC_START_ET.test(e.event_type ?? "");
    const rawName = pickRaw(e.raw, PROC_NAME_KEYS)
      ?? (startOrDetect ? pickRaw(e.raw, ["crowdstrike.FileName", "FileName"]) ?? e.file?.path ?? e.file?.name : undefined)
      ?? (isDriverLoad(e) ? "System" : undefined);
    const name = rawName ? baseName(rawName) : undefined;
    if (!name || !/^[\w.-]+$/.test(name)) continue;      // must be a real binary token
    const cmdline = pickRaw(e.raw, CMDLINE_KEYS) ?? name;
    const parent = pickRaw(e.raw, PARENT_KEYS);
    const user = pickRaw(e.raw, PROC_USER_KEYS) ?? (name === "System" ? SYSTEM_USER : e.user_email);
    let pid = byName.get(`${name}|${cmdline}`);
    // The kernel's System process is PID 4 on every Windows host (T3V-001): a driver load is its act.
    if (pid == null) { pid = name === "System" && isDriverLoad(e) ? 4 : nextPid++; byName.set(`${name}|${cmdline}`, pid); }
    out.push({
      ...e,
      process: {
        pid,
        name,
        // The log's full image path when it has one (a reflective "memory://" image has none).
        path: rawName && /[\\/]/.test(rawName) && !/^\w+:\/\//.test(rawName) ? rawName : undefined,
        cmdline,
        parent_name: parent ? baseName(parent) : undefined,
        user,
        // Only a process start / detection names the process's own image as its file.
        // On a file write the file is what the process WROTE (chrome.exe downloading a
        // zip): giving the process that hash would brand the browser as the payload.
        hash: startOrDetect && e.file?.sha256 && fileIsImage(e.file, name) ? { sha256: e.file.sha256 } : undefined,
      },
    });
  }
  return out;
}


// Endpoint telemetry sources — what an EDR sensor (or the host's own audit log) records.
const ENDPOINT_SOURCES = new Set(["edr", "sysmon", "linux_audit", "windows_security"]);
// Perimeter / network-sensor sources. The firewall's line for a connection is the
// NETWORK's view of it, not endpoint telemetry: mixing it into the EDR timeline showed
// one upload twice (sensor NetworkConnectIP4 + PAN TRAFFIC), and pinning it on a
// process guessed at an owner the log never names.
const PERIMETER_SOURCES = new Set(["firewall", "proxy", "ids", "waf", "web_server", "dns", "vpn", "nac", "email_gateway", "dhcp"]);

// Binaries the Service Control Manager launches — on a real host their parent is
// services.exe (PSEXESVC runs as SYSTEM under services.exe), never a user's explorer.
const SERVICE_BINARIES = new Set(["psexesvc.exe", "svchost.exe", "spoolsv.exe", "msmpeng.exe", "sqlservr.exe",
  "dfssvc.exe", "vmtoolsd.exe", "csfalconservice.exe", "mssense.exe", "sentinelagent.exe", "veeamagent.exe"]);
const SYSTEM_PRINCIPAL = /^(nt authority\\(system|local ?service|network ?service)|system|localsystem)$/i;
const SYSTEM_USER = "NT AUTHORITY\\SYSTEM";

// Processes that legitimately sit at (or near) the top of a tree — never re-parented.
const WIN_ROOTS = new Set(["system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
  "lsass.exe", "explorer.exe", "userinit.exe"]);
// On Linux / macOS only init (systemd, launchd) is a root: every other process, a daemon or a shell
// whose parent the logs never show, hangs off it (T3V-031).

const HIGH = (e: TelemetryEvent) => e.severity === "high" || e.severity === "critical";

/** MITRE technique id — typed field, else the vendor raw copy (it survives the
 *  scenario page's F-02 projection, which strips only the typed mapping). */
function techniqueOf(e: TelemetryEvent): string | undefined {
  return e.mitre_technique ?? ecsTechniqueId(e.raw) ?? pickRaw(e.raw, ["AttackTechniques"]);
}

/** The process chain a behavioural detection names: a Falcon detection's Grandparent → Parent →
 *  triggering image (GrandparentImageFileName / ParentImageFileName / FileName), else a
 *  free-text tree ("services.exe > PSEXESVC.exe > cmd.exe") from another product. */
function detectionChain(e: TelemetryEvent): string[] {
  const v = pickRaw(e.raw, ["process_tree", "ProcessTree"]);
  if (v) return v.split(/\s*(?:>|›|→)\s*/).map(s => baseName(s.trim())).filter(Boolean);
  if (!pickRaw(e.raw, ["crowdstrike.ParentImageFileName"])) return [];
  return ["crowdstrike.GrandparentImageFileName", "crowdstrike.ParentImageFileName", "crowdstrike.FileName"]
    .map(k => pickRaw(e.raw, [k])).filter((s): s is string => !!s).map(s => baseName(s));
}

function tsMs(ts?: string): number {
  const n = ts ? Date.parse(ts) : NaN;
  return Number.isNaN(n) ? 0 : n;
}

function fmtBytes(n?: number): string {
  if (!n) return "";
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} GB`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MB`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} KB`;
  return `${n} B`;
}
const trunc = (s: string | undefined, n: number) => !s ? "" : s.length > n ? `${s.slice(0, n - 1)}…` : s;

/**
 * The timeline line for an event. The authored description when the surface has it;
 * on the scenario page (where descriptions are stripped until the debrief) a factual
 * line built from the event's own fields — never "process create".
 */
function describeEvent(e: TelemetryEvent): string {
  if (e.description) return e.description;
  const p = e.process;
  const raw = e.raw ?? {};
  const det = pickRaw(raw, ["crowdstrike.DetectName", "threat.name", "AlertTitle", "alert.name"]);
  const chain = detectionChain(e);
  const t = e.event_type;
  if (t === "edr_alert" || t === "av_detection" || (!p && det && e.is_detection)) {
    const disp = pickRaw(raw, ["crowdstrike.PatternDispositionDescription", "remediation.action"]);
    return `Detection: ${det || "EDR alert"}${e.severity ? ` (${e.severity})` : ""}${chain.length ? `: ${chain.join(" › ")}` : ""}${disp ? ` · ${disp}` : ""}`;
  }
  if (t === "process_access" && p) {
    const target = pickRaw(raw, ["crowdstrike.TargetProcessImageFileName", "TargetImage", "target.process.name"]);
    const tpid = e.process?.target?.pid ?? pickRaw(raw, ["TargetProcessId"]);
    const access = accessMask(pickRaw(raw, ["crowdstrike.DesiredAccess"])) ?? pickRaw(raw, ["GrantedAccess"]);
    return `${p.name}(${p.pid}) opened ${target ? baseName(target) : "another process"}${tpid ? `(${tpid})` : ""}${access ? ` with access ${access}` : ""}`;
  }
  if (p && (t === "process_create" || t === "linux_execve" || t === "scheduled_task" || t === "service_install")) {
    return `${p.parent_name ?? "?"}${p.parent_pid ? `(${p.parent_pid})` : ""} → ${p.name}(${p.pid}): ${trunc(p.cmdline, 110)}`;
  }
  if (t === "net_connection" || t === "http_request" || t === "net_blocked" || t === "http_blocked") {
    const dom = e.network?.domain ?? hostOf(e.network?.url);
    return `${p ? `${p.name}(${p.pid}) → ` : `${e.src_ip ?? "?"} → `}${e.dst_ip ?? "?"}:${e.dst_port ?? "?"}${dom ? ` (${dom})` : ""}${e.network?.bytes_out ? ` · ${fmtBytes(e.network.bytes_out)} out` : ""}`;
  }
  if (t === "dns_query") return `DNS query ${e.dns?.query ?? e.network?.domain ?? "?"}${e.dns?.response ? ` → ${e.dns.response}` : ""}`;
  if (t.startsWith("file") && e.file?.path) return `${t.replace("file_", "File ")}: ${e.file.path}${p ? ` by ${p.name}(${p.pid})` : ""}`;
  const share = pickRaw(raw, ["winlog.event_data.ShareName"]);
  if (t.startsWith("file") && share) {
    const who = pickRaw(raw, ["winlog.event_data.SubjectUserName", "user.name"]);
    const from = pickRaw(raw, ["winlog.event_data.IpAddress"]) ?? e.src_ip;
    return `Network share access ${share}${who ? ` by ${who}` : ""}${from ? ` from ${from}` : ""}`;
  }
  if (t === "service_install" || pickRaw(raw, ["winlog.event_id"]) === "7045") {
    const svc = pickRaw(raw, ["winlog.event_data.ServiceName", "service.name"]);
    const img = pickRaw(raw, ["winlog.event_data.ImagePath", "service.path"]);
    return `Service installed: ${svc ?? "?"}${img ? ` (${img})` : ""}`;
  }
  if (t.startsWith("registry") && e.registry) return `Registry value set: ${e.registry.path ?? ""}${e.registry.key ? `\\${e.registry.key}` : ""}`;
  if (t === "auth_success" || t === "auth_failure") {
    const lt = pickRaw(raw, ["winlog.event_data.LogonType"]) ?? (e.authentication?.logon_type != null ? String(e.authentication.logon_type) : "");
    const who = pickRaw(raw, ["winlog.event_data.TargetUserName", "user.name"]) ?? e.user_email ?? "?";
    return `Logon ${t === "auth_success" ? "success" : "failure"}: ${who}${lt ? ` (type ${lt})` : ""}${e.src_ip ? ` from ${e.src_ip}` : ""}`;
  }
  // Anything else: the record's own words (the Event Viewer text, the alert or operation name),
  // never the event-type label, which can state a conclusion ("privilege escalation" for a 4672).
  return describeRow(e, { fieldsOnly: true, preferFields: true }) || t.replace(/_/g, " ");
}

function timelineKind(e: TelemetryEvent): EdrTimelineEvent["kind"] {
  const t = e.event_type;
  if (t === "edr_alert" || t === "av_detection") return "detection";
  if (t.startsWith("net") || t === "http_request" || t === "dns_query" || t === "http_blocked") return "network";
  if (t.startsWith("file")) return "file";
  if ((techniqueOf(e) || e.is_detection) && HIGH(e)) return "detection";
  return "process";
}

/** Deterministic multiple-of-4 PID for an ancestor we have evidence for but no PID. */
function ancestorPid(host: string, name: string, used: Set<number>): number {
  let h = 2166136261;
  for (const c of `${host}|${name}`) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); }
  let pid = 1000 + (Math.abs(h) % 1500) * 4;
  while (used.has(pid)) pid += 4;
  return pid;
}

// ── Persistence parsing (scheduled tasks / services / WMI / Run keys) ────────────
const argOf = (cl: string, flag: string) =>
  cl.match(new RegExp(`${flag}\\s+"([^"]+)"`, "i"))?.[1] ?? cl.match(new RegExp(`${flag}\\s+(\\S+)`, "i"))?.[1];

// Values Windows stores as REG_DWORD (policy switches and the security settings attackers flip).
// DisableAntiSpyware is a dword under HKLM\SOFTWARE\Policies\Microsoft\Windows Defender
// (learn.microsoft.com/en-us/defender-endpoint/troubleshoot-settings).
const DWORD_VALUES = new Set(["disableantispyware", "disableantivirus", "disablerealtimemonitoring", "disablebehaviormonitoring",
  "disableioavprotection", "disablescriptscanning", "disableonaccessprotection", "uselogoncredential", "disablerestrictedadmin",
  "enablelua", "consentpromptbehavioradmin", "fdenytsconnections", "runasppl", "limitblankpassworduse", "nolmhash",
  "localaccounttokenfilterpolicy", "lmcompatibilitylevel", "tamperprotection", "start", "type", "errorcontrol"]);
const REG_TYPE_NAMES: Record<string, string> = {
  string: "REG_SZ", sz: "REG_SZ", expandstring: "REG_EXPAND_SZ", expand_sz: "REG_EXPAND_SZ", multistring: "REG_MULTI_SZ",
  multi_sz: "REG_MULTI_SZ", dword: "REG_DWORD", qword: "REG_QWORD", binary: "REG_BINARY", "1": "REG_SZ", "2": "REG_EXPAND_SZ",
  "3": "REG_BINARY", "4": "REG_DWORD", "7": "REG_MULTI_SZ", "11": "REG_QWORD",
};
/**
 * T3V-013: the value's type as `reg query` prints it, from the row: an explicit type field
 * (MDE RegistryValueType, a REG_* name or number), Sysmon 13's "DWORD (0x00000001)" Details,
 * else a numeric value under a policy key or a known dword setting. A DWORD prints as 0x<hex>.
 */
export function regTypeOf(raw: Record<string, unknown>, key: string, name: string, data: string): { type: string; data: string } {
  const explicit = pickRaw(raw, ["RegistryValueType", "registry.data.type", "registry.value_type", "crowdstrike.RegType"]);
  const sysmon = /^(DWORD|QWORD)\s*\((0x[0-9a-f]+)\)/i.exec(data.trim());
  let type = explicit ? REG_TYPE_NAMES[explicit.trim().toLowerCase().replace(/^reg_/, "")] ?? (/^REG_/i.test(explicit) ? explicit.toUpperCase() : undefined) : undefined;
  if (!type && sysmon) type = `REG_${sysmon[1].toUpperCase()}`;
  const num = sysmon ? Number(sysmon[2]) : /^(0x[0-9a-f]+|\d+)$/i.test(data.trim()) ? Number(data.trim()) : NaN;
  if (!type) type = !Number.isNaN(num) && (/\\Policies\\/i.test(key) || DWORD_VALUES.has(name.toLowerCase())) ? "REG_DWORD" : "REG_SZ";
  const shown = (type === "REG_DWORD" || type === "REG_QWORD") && !Number.isNaN(num) ? `0x${num.toString(16)}` : data;
  return { type, data: shown };
}

/** dwServiceType as the SCM stores it (CreateService): driver, file-system driver, own or shared process. */
export function serviceKindOf(text?: string): "kernel" | "filesys" | "own" | "share" {
  const t = (text ?? "").toLowerCase().trim();
  if (/kernel|^0?x?0*1$|^kernel_driver$/.test(t)) return "kernel";
  if (/file ?sys|^0?x?0*2$/.test(t)) return "filesys";
  if (/share|^0?x?0*20$|^32$/.test(t)) return "share";
  return "own";
}
/** dwStartType as the SCM names it: BOOT_START 0, SYSTEM_START 1, AUTO_START 2, DEMAND_START 3, DISABLED 4. */
export function serviceStartOf(text?: string): string {
  const t = (text ?? "").toLowerCase().replace(/[\s_-]+/g, " ").trim();
  if (/^(boot( start)?|0)$/.test(t)) return "BOOT_START";
  if (/^(system( start)?|1)$/.test(t)) return "SYSTEM_START";
  if (/^(auto( start)?|automatic|delayed auto( start)?|2)$/.test(t)) return "AUTO_START";
  if (/^(disabled|4)$/.test(t)) return "DISABLED";
  return "DEMAND_START";
}

function persistenceFrom(events: TelemetryEvent[], procs: EdrProcess[]) {
  const tasks: NonNullable<EdrInvestigation["persistence"]>["tasks"] = [];
  const services: NonNullable<EdrInvestigation["persistence"]>["services"] = [];
  const wmi: NonNullable<EdrInvestigation["persistence"]>["wmi"] = [];
  const autoruns: { key: string; value: string }[] = [];
  const seen = new Set<string>();
  const once = (k: string) => (seen.has(k) ? false : (seen.add(k), true));
  for (const e of events) {
    const raw = e.raw ?? {};
    const cl = e.process?.cmdline ?? "";
    const pname = e.process?.name?.toLowerCase() ?? "";
    // Run keys: registry telemetry, an ASEP update, or `reg add …\Run /v … /d …`.
    const regPath = e.registry?.path ?? pickRaw(raw, ["registry.path", "TargetObject", "RegistryKey"]);
    if ((e.event_type ?? "").startsWith("registry") || pickRaw(raw, ["crowdstrike.event_simpleName"]) === "AsepValueUpdate") {
      if (regPath || e.registry?.key) {
        const key = regPath ?? "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        const name = e.registry?.key ?? pickRaw(raw, ["registry.value", "RegistryValueName"]) ?? "(Default)";
        const data = e.registry?.value ?? pickRaw(raw, ["registry.data.strings", "Details", "RegistryValueData"]) ?? e.process?.cmdline ?? "(unnamed)";
        const typed = regTypeOf(raw, key, name, data);
        if (once(`run|${key}|${name}`)) autoruns.push({ key, value: `${name}    ${typed.type}    ${typed.data}` });
      }
    }
    // `reg add <key> /v … /t … /d …` writes the value the RTR `reg query` must then show,
    // on any key (Run, Winlogon, IFEO, WDigest, Terminal Server…), not only Run.
    const regAdd = cl.match(/\breg(?:\.exe)?\s+add\s+(?:"([^"]+)"|(\S+))/i);
    if (regAdd) {
      const key = regAdd[1] ?? regAdd[2];
      const name = argOf(cl, "/v") ?? "(Default)";
      const data = argOf(cl, "/d") ?? "";
      const type = (argOf(cl, "/t") ?? "REG_SZ").toUpperCase();
      const shown = type === "REG_DWORD" && /^\d+$/.test(data) ? `0x${Number(data).toString(16)}` : data;
      if (once(`run|${key}|${name}`)) autoruns.push({ key, value: `${name}    ${type}    ${shown}` });
    }
    // Defender exclusions: Set-MpPreference / Add-MpPreference -ExclusionPath|Process|Extension
    // are stored as values (data 0x0) under …\Windows Defender\Exclusions\<Kind>.
    const mp = cl.match(/\b(?:Set|Add)-MpPreference\b[^\n]*?-Exclusion(Path|Process|Extension)\s+(?:"([^"]+)"|'([^']+)'|(\S+))/i);
    if (mp) {
      const kind = { path: "Paths", process: "Processes", extension: "Extensions" }[mp[1].toLowerCase()]!;
      const val = mp[2] ?? mp[3] ?? mp[4];
      const key = `HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\${kind}`;
      if (once(`run|${key}|${val}`)) autoruns.push({ key, value: `${val}    REG_DWORD    0x0` });
    }
    // Scheduled tasks: schtasks /create, the typed scheduled_task event, or 4698.
    if ((pname === "schtasks.exe" && /\/create/i.test(cl)) || e.event_type === "scheduled_task" || pickRaw(raw, ["winlog.event_id"]) === "4698") {
      const name = argOf(cl, "/tn") ?? pickRaw(raw, ["winlog.event_data.TaskName", "task.name"]);
      const action = argOf(cl, "/tr") ?? pickRaw(raw, ["winlog.event_data.TaskContent", "task.action"]) ?? cl;
      if (name && once(`task|${name}`)) tasks.push({ name: name.startsWith("\\") ? name : `\\${name}`, action, author: e.process?.user });
    }
    // Services: sc create, the typed service_install event, or 7045.
    const scCreate = pname === "sc.exe" && cl.match(/\bcreate\s+"?([\w.-]+)"?/i);
    if (scCreate || e.event_type === "service_install" || pickRaw(raw, ["winlog.event_id"]) === "7045") {
      const name = (scCreate ? scCreate[1] : undefined) ?? pickRaw(raw, ["winlog.event_data.ServiceName", "service.name"]);
      const bin = argOf(cl, "binPath=") ?? pickRaw(raw, ["winlog.event_data.ImagePath", "service.path"]) ?? "";
      // T3V-014: 7045 carries the type and start mode as text ("kernel mode driver", "auto start");
      // `sc create` as type= / start= arguments. Both map to the SCM's own codes.
      const kind = serviceKindOf(argOf(cl, "type=") ?? pickRaw(raw, ["winlog.event_data.ServiceType", "ServiceType", "service.type", "data.win.eventdata.serviceType"]));
      const start = serviceStartOf(argOf(cl, "start=") ?? pickRaw(raw, ["winlog.event_data.StartType", "StartType", "service.start_type", "data.win.eventdata.startType"]));
      const driver = kind === "kernel" || kind === "filesys";
      if (name && once(`svc|${name.toLowerCase()}`)) services.push({ name, binPath: bin, kind, account: driver ? "" : pickRaw(raw, ["winlog.event_data.AccountName"]) ?? "LocalSystem", start, running: true });
    }
    // WMI event subscriptions: the wmic / PowerShell creation or Sysmon 19-21 fields.
    if (/__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding/i.test(cl) || pickRaw(raw, ["EventNamespace", "Consumer"])) {
      const filter = cl.match(/Name\s*=\s*['"]([^'"]+)['"]/i)?.[1] ?? pickRaw(raw, ["Name", "wmi.filter"]) ?? "Unnamed filter";
      const query = cl.match(/Query\s*=\s*['"]([^'"]+)['"]/i)?.[1] ?? pickRaw(raw, ["Query"]);
      const command = cl.match(/CommandLineTemplate\s*=\s*['"]([^'"]+)['"]/i)?.[1] ?? pickRaw(raw, ["Destination", "wmi.command"]) ?? cl;
      if (once(`wmi|${filter}`)) wmi.push({ filter, query, consumer: pickRaw(raw, ["Consumer"]) ?? "CommandLineEventConsumer", command });
    }
  }
  // A PsExec landing means the PSEXESVC service is installed on this host.
  const psexe = procs.find(p => p.name.toLowerCase() === "psexesvc.exe");
  if (psexe && !services.some(s => s.name.toLowerCase() === "psexesvc")) {
    services.push({ name: "PSEXESVC", binPath: "%SystemRoot%\\PSEXESVC.exe", account: "LocalSystem", start: "DEMAND_START", running: true });
  }
  return { autoruns, persistence: { tasks, services, wmi } };
}

/** A command line as prose: wrapped in quotes unless it already opens with its own quoted path. */
function quoteCmd(cmd: string): string {
  return cmd.trimStart().startsWith('"') ? cmd : `"${cmd}"`;
}

export function buildInvestigationFromStory(
  story: {
    id: string; title: string; events: TelemetryEvent[]; iocTruth?: IocTruth | null;
    /** A false-positive incident (resolved server-side from the full bundle): nothing on the
     *  host is the payload, and "Resolve as benign" is the right decision. */
    benign?: boolean;
    /** The EDR vendors seen anywhere in the session (T3V-011): the product runs on every endpoint. */
    sessionEdrVendors?: string[];
  },
): EdrInvestigation | null {
  // A copy — the synthesis step below appends events, and the caller's array (a
  // scenario bundle or the Dashboard's story) must never be mutated.
  const events = [...(story.events ?? [])];

  // R-02: a story with NO endpoint (EDR / Sysmon / host-audit / Windows Security)
  // telemetry is not an endpoint investigation. Kerberoasting, for example, lives in
  // AD + DB-audit + SIEM; opening an EDR console for it forces the student to flag the
  // victim's own legitimate, signed SQL Server as "malware" — the exact opposite of
  // what the Kerberoasting room teaches. Such cases stay identity/DB investigations.
  if (!events.some(e => ENDPOINT_SOURCES.has(e.source))) return null;

  let procEvents = events.filter(e => e.process?.name && typeof e.process.pid === "number");

  // R-11: endpoint telemetry exists but the EDR detections carry no process object
  // (ESXi ransomware, k8s pod escape, some chains) — synthesise a minimal process from
  // the endpoint detections that DO name a binary, so the case opens instead of leaving
  // the "Investigate in EDR" button silently dead. Only synthesise when we can name a
  // real binary (file.path/name or a process-like token in the raw); never fabricate.
  if (procEvents.length === 0) {
    const synth = synthesizeProcessEvents(events.filter(e => ENDPOINT_SOURCES.has(e.source)));
    if (synth.length === 0) return null; // nothing nameable — leave it non-EDR
    // Each synthesised row REPLACES its source row (same log, now with its process), so
    // the timeline does not show one DNS lookup twice.
    const replaced = new Set(synth.map(s => s.id));
    for (let i = events.length - 1; i >= 0; i--) if (replaced.has(events[i].id) && !events[i].process) events.splice(i, 1);
    events.push(...synth);
    procEvents = synth;
  } else {
    // A driver load is the kernel's act whatever else the host ran (T3V-001): with process rows from the
    // EDR beside it, the Sysmon 6 row still belongs to System at PID 4, not to no process at all.
    const drivers = synthesizeProcessEvents(events.filter(e => ENDPOINT_SOURCES.has(e.source) && !e.process?.name && isDriverLoad(e)));
    if (drivers.length) {
      const replaced = new Set(drivers.map(s => s.id));
      for (let i = events.length - 1; i >= 0; i--) if (replaced.has(events[i].id) && !events[i].process) events.splice(i, 1);
      events.push(...drivers);
      procEvents = [...procEvents, ...drivers];
    }
  }

  // Is this a Linux / container / macOS host? Drives OS-correct tree roots, the host
  // header, and the user format (R-13). T3V-001: the OS follows what the host IS, in this
  // order: a platform field on its own rows, the company's asset inventory, a source that
  // only exists on Windows (Sysmon, the Windows Security / System log, any winlog.* record,
  // a drive-letter path) or only on Linux (auditd), and only then the shape of the process
  // names. A Windows host whose one row is a Sysmon 6 driver load is Windows, not "Linux"
  // because its single synthesized process ("System") has no .exe.
  const winProcCount = procEvents.filter(e => /\.exe$/i.test(e.process?.name ?? "")).length;
  const nixProcCount = procEvents.filter(e => {
    const n = e.process?.name?.toLowerCase() ?? "";
    return UNIX_PROCS.has(n) || (!!n && !/\.\w{2,4}$/.test(n));
  }).length;
  const osHost = mostCommon(procEvents.map(e => e.hostname)) ?? mostCommon(events.map(e => e.hostname));
  const hostRowsForOs = events.filter(e => !osHost || !e.hostname || e.hostname === osHost);
  const platformOs = mostCommon(hostRowsForOs.map(e => {
    const v = String(e.raw?.["host.os.type"] ?? e.raw?.["host.os.family"] ?? e.raw?.["host.os.platform"] ?? e.raw?.["platform"]
      ?? e.raw?.["event_platform"] ?? e.raw?.["crowdstrike.event_platform"] ?? "").toLowerCase();
    return /^(win|windows)/.test(v) ? "windows" : /^(mac|macos|os ?x|darwin)$/.test(v) ? "mac" : /^(lin|linux|ubuntu|debian|rhel|centos)/.test(v) ? "linux" : undefined;
  }));
  const inventoryOs = osHost ? inventoryHostOs(osHost) : undefined;
  const windowsOnlySource = hostRowsForOs.some(e => e.source === "sysmon" || e.source === "windows_security"
    || Object.keys(e.raw ?? {}).some(k => k.startsWith("winlog."))
    || [e.process?.path, e.file?.path].some(p => !!p && /^[a-z]:\\/i.test(p)));
  const linuxOnlySource = events.some(e => e.source === "linux_audit" || e.source === "k8s_audit");
  const shapeLinux = nixProcCount > winProcCount || procEvents.some(e => (e.process?.path ?? "").startsWith("/"));
  const isLinux = platformOs ? platformOs !== "windows"
    : inventoryOs ? inventoryOs !== "windows"
    : linuxOnlySource ? true
    : windowsOnlySource ? false
    : shapeLinux;
  // A Mac is a unix tree too, but it is not "Linux": its paths and platform field say so,
  // and its orphans hang off launchd, not a fabricated bash.
  const isMac = isLinux && (platformOs === "mac" || inventoryOs === "mac"
    || procEvents.some(e => /^\/(Applications|Users|Library|System|private|Volumes)\//.test(e.process?.path ?? "") || /\.app\//.test(e.process?.path ?? ""))
    || events.some(e => /^(mac|macos|os ?x|darwin)$/i.test(String(e.raw?.["platform"] ?? e.raw?.["event_platform"] ?? e.raw?.["host.os.platform"] ?? e.raw?.["crowdstrike.event_platform"] ?? "")))
  );

  // R-13: one user format across the whole tree (DOMAIN\user on Windows, bare on unix).
  const caseDomain = mostCommon(events.map(e => e.user_email?.includes("@") ? e.user_email.split("@")[1] : undefined));
  // R3: the NetBIOS realm the rows themselves print ("MEDCORE\m.verhoeven"), else the company's own
  // (medcorehealth.org is MEDCORE, not MEDCOREHEALTH), else the first label of the mail domain.
  const SKIP_REALM = /^(nt authority|builtin|nt service|nt virtual|window manager|font driver|workgroup|-)$/i;
  const rawRealm = mostCommon(events.flatMap(e => {
    const out: string[] = [];
    const take = (v: unknown) => { const m = typeof v === "string" ? /^([A-Za-z][\w-]{0,14})\\[^\\\s]+$/.exec(v.trim()) : null; if (m && !SKIP_REALM.test(m[1])) out.push(m[1].toUpperCase()); };
    take(e.process?.user);
    for (const k of ["winlog.event_data.User", "User", "crowdstrike.UserName", "UserName", "username", "src.process.user", "user.name"]) take(e.raw?.[k]);
    for (const k of ["winlog.event_data.TargetDomainName", "winlog.event_data.SubjectDomainName", "AccountDomain", "user.domain"]) {
      const v = e.raw?.[k];
      if (typeof v === "string" && /^[A-Za-z][\w-]{0,14}$/.test(v) && !SKIP_REALM.test(v)) out.push(v.toUpperCase());
    }
    return out;
  }));
  const ownRealm = caseDomain ? Object.values(COMPANY_ASSETS).find(a => a.domain?.toLowerCase() === caseDomain.toLowerCase())?.netbios : undefined;
  const netbios = (rawRealm ?? ownRealm ?? caseDomain?.split(".")[0] ?? "").toUpperCase();
  const normUser = (u?: string): string => {
    if (!u || !u.trim()) return "unknown";
    const v = u.trim();
    if (v.includes("\\")) return v;
    if (/^(nt authority|builtin|nt service|nt virtual|window manager|font driver)/i.test(v)) return v;
    const bare = v.includes("@") ? v.split("@")[0] : v;
    if (isLinux) return bare;
    // The machine's own accounts are NT AUTHORITY's, never the domain's (a record's bare "SYSTEM").
    if (/^system$/i.test(bare)) return "NT AUTHORITY\\SYSTEM";
    if (/^local ?service$/i.test(bare)) return "NT AUTHORITY\\LOCAL SERVICE";
    if (/^network ?service$/i.test(bare)) return "NT AUTHORITY\\NETWORK SERVICE";
    return netbios ? `${netbios}\\${bare}` : bare;
  };

  // ── Host identity (needed early: the baseline PIDs are seeded from it) ──
  const hostName = mostCommon(procEvents.map(e => e.hostname)) ?? mostCommon(events.map(e => e.hostname)) ?? "endpoint";
  const rawOs = mostCommon(events.filter(e => e.hostname === hostName).map(e =>
    pickRaw(e.raw, ["host.os.name", "host.os.full", "os.name", "OSVersion", "OsVersion", "OSPlatform", "crowdstrike.ProductType"])));
  const server = !isLinux && (/server/i.test(rawOs ?? "") || isServerHost({ name: hostName })
    || /(^|-)(ADFS|PSM|VAULT|PKI|CA|MSSQL|RDS|JUMP|DEPLOY|SCCM|WSUS|PRINT|FILE)(-|\d|$)/i.test(hostName));
  // T3V-011: the sensor of the session's EDR product, on this host's OS; Sysmon when its rows are here.
  const vendorPool = [...events.filter(e => ENDPOINT_SOURCES.has(e.source)).map(e => e.vendor ?? ""), ...(story.sessionEdrVendors ?? [])]
    .filter(v => !/sysmon|windows security|auditd|linux audit/i.test(v));
  const agentBase = edrAgentFor(vendorPool, isLinux);
  const sysmon = !isLinux && events.some(e => e.source === "sysmon" || /sysmon/i.test(e.vendor ?? ""));
  // T3V-018: a sensor that stopped reporting (the host's own "sensor offline" record) is no longer
  // running from that time: its process is gone and its service reads STOPPED.
  const silenced = events.filter(e => /^offline$/i.test(String(pickRaw(e.raw, ["ExtendedProperties.SensorStatus", "SensorStatus", "sensor.status"]) ?? "")))
    .map(e => tsMs(e.ts)).filter(t => Number.isFinite(t)).sort((a, b) => a - b)[0];
  const edrAgent = agentBase ? { ...agentBase, ...(silenced != null ? { stoppedMs: silenced } : {}) } : undefined;

  // PIDs the telemetry names for background processes — the lsass.exe an LSASS dump
  // targeted, so `ps` prints the same PID the access event did.
  const knownPids: Record<string, number> = {};
  for (const e of events) {
    const target = pickRaw(e.raw, ["crowdstrike.TargetProcessImageFileName", "TargetImage", "target.process.name"]);
    const tpid = Number(e.process?.target?.pid ?? pickRaw(e.raw, ["TargetProcessId"]) ?? NaN);
    if (target && Number.isFinite(tpid) && tpid > 0) knownPids[baseName(target).toLowerCase()] = tpid;
  }

  // ── Processes (deduped by pid), plus stubs for referenced-but-unseen parents ──
  const procByPid = new Map<number, EdrProcess>();
  // When each process came into existence (epoch ms); null = before the telemetry
  // window (an ancestor we only know from a child). Drives "who could own this
  // connection at this moment" — a process never owns traffic from before it existed.
  const startMs = new Map<number, number | null>();
  const seedProcess = (e: TelemetryEvent) => {
    const p = e.process!;
    if (procByPid.has(p.pid)) return;
    const sha256 = p.hash?.sha256;
    const malicious = sha256 ? lookupHash(sha256)?.malicious : false;
    const imagePath = imagePathOf(p, { malicious });   // real on-disk path (recovered from cmdline / canonical if needed)
    const userWritable = USER_WRITABLE.test(imagePath);
    // E-02: signing is authoritative when the log states it (the log always wins over
    // the heuristic); only when the log is silent do we fall back to it.
    // ECS process.code_signature.*: any signature (trusted or not) counts as signed; a
    // revoked certificate or no signature at all does not.
    const sign = signState(e.raw, "process");
    const rawSigned =
      ((sign ? sign === "trusted" || sign === "untrusted" : undefined) ?? e.raw?.["file.code_signature.valid"] ??
       e.raw?.["mde.SignatureStatus"]) as unknown;
    const signed = rawSigned != null
      ? !/^(false|no|0|unsigned|invalid|revoked|untrusted)$/i.test(String(rawSigned).trim())
      : !malicious && !userWritable;
    // Suspicion signals that survive the scenario page's projection (which strips the
    // typed MITRE mapping): a raw technique id, the alert-grade flag, an unsigned image.
    const tech = techniqueOf(e);
    const verdict: Verdict = malicious
      ? "malicious"
      : (tech && HIGH(e)) || (e.is_detection && (HIGH(e) || e.severity === "medium")) || userWritable || (rawSigned != null && !signed)
        ? "suspicious"
        : "benign";
    const ofn = pickRaw(e.raw, ["process.original_file_name", "pe.original_file_name", "OriginalFileName",
      "ProcessVersionInfoOriginalFileName", "crowdstrike.OriginalFilename"]);
    // The kernel's System process (PID 4) runs from boot: a driver load is something it did, not its start.
    if (p.pid === 4 && p.name === "System") {
      procByPid.set(4, { pid: 4, ppid: 0, name: "System", cmdline: "System", user: SYSTEM_USER, path: "System", signed: true,
        startedAt: "-", verdict, note: verdict === "benign" ? undefined : whyItStandsOut(p, { signed: true, malicious, userWritable: false, imagePath: "System" }), network: [], files: [] });
      startMs.set(4, null);
      return;
    }
    procByPid.set(p.pid, {
      pid: p.pid,
      ppid: p.parent_pid ?? 0,
      name: p.name,
      cmdline: p.cmdline ?? p.name,
      user: normUser(p.user ?? e.user_email ?? e.user?.email),
      path: imagePath,
      signed,
      sha256,
      ...(ofn ? { originalFileName: ofn } : {}),
      startedAt: hhmmss(e.ts),
      ...(epochOf(e.ts) !== undefined ? { startedMs: epochOf(e.ts) } : {}),
      verdict,
      note: verdict === "benign" ? undefined : whyItStandsOut(p, { signed, malicious, userWritable, imagePath }),
      network: [],
      files: [],
    });
    // A process_create/exec IS the start; any other event only proves "alive by then".
    startMs.set(p.pid, tsMs(e.ts));
  };
  for (const e of [...procEvents].sort((a, b) => tsMs(a.ts) - tsMs(b.ts))) {
    seedProcess(e);
    const p = e.process!;
    // userinit.exe starts explorer.exe at logon and exits: a console shows explorer with a parent
    // that no longer runs, never a live userinit row above it.
    const exitedParent = /^userinit\.exe$/i.test(p.parent_name ?? "");
    if (p.parent_pid != null && p.parent_pid !== 0 && !procByPid.has(p.parent_pid) && !exitedParent) {
      // A parent we never saw a create event for — add a benign stub so the tree
      // connects (real consoles show the ancestor even without its own row). It
      // started before the telemetry window, so its start time is unknown ("-").
      const parentName = p.parent_name ?? "process";
      const ln = parentName.toLowerCase();
      // T3V-032: the parent's image path as the row logs it (Sysmon / 4688 ParentImage, an EDR
      // parent path), else its well-known install path; its user is the row's (the user's own app
      // started the child), never "unknown".
      const loggedParent = pickRaw(e.raw, ["winlog.event_data.ParentImage", "ParentImage", "process.parent.executable"]);
      const parentPath = loggedParent && /[\\/]/.test(loggedParent) && baseName(loggedParent).toLowerCase() === ln
        ? loggedParent
        : imagePathOf({ pid: p.parent_pid, name: parentName, cmdline: parentName }, { malicious: false });
      const loggedCmd = pickRaw(e.raw, ["winlog.event_data.ParentCommandLine", "ParentCommandLine", "process.parent.command_line"]);
      procByPid.set(p.parent_pid, {
        pid: p.parent_pid, ppid: 0, name: parentName,
        cmdline: loggedCmd ?? (p.parent_name ? (/\s/.test(parentPath) ? `"${parentPath}"` : parentPath) : "-"),
        user: SERVICE_BINARIES.has(ln) || ln === "services.exe" ? SYSTEM_USER : normUser(p.user ?? e.user_email ?? e.user?.email),
        path: parentPath, signed: true, startedAt: "-", verdict: "benign",
        network: [], files: [],
      });
      startMs.set(p.parent_pid, null);
    }
  }

  // ── Ancestry — from the events, never invented ──
  // #8: every tree used to start at a synthetic explorer.exe (PID 90000, PPID 0) on
  // every host, servers included, with PSEXESVC sitting under it as the user. Now an
  // orphan's parent comes from evidence only:
  //   1. the detection's own process chain ("services.exe > PSEXESVC.exe > cmd.exe");
  //   2. the Service Control Manager for service binaries / SYSTEM-owned processes;
  //   3. the host's REAL explorer.exe, when the telemetry has one, for user apps.
  // An ancestor we have evidence for but no PID (services.exe) takes the same PID the
  // RTR `ps` baseline prints for it. With no evidence the process stays a root.
  const chainParent = new Map<string, string>();
  for (const e of events) {
    const chain = detectionChain(e);
    for (let i = 1; i < chain.length; i++) {
      const k = chain[i].toLowerCase();
      if (!chainParent.has(k)) chainParent.set(k, chain[i - 1]);
    }
  }
  const realExplorer = [...procByPid.values()].find(p => p.name.toLowerCase() === "explorer.exe");
  const hostUser = normUser(mostCommon(procEvents.map(e => e.process?.user ?? e.user_email).filter(u => u && !SYSTEM_PRINCIPAL.test(u))));
  const usedPids = new Set(procByPid.keys());
  const findByName = (n: string) => [...procByPid.values()].find(p => p.name.toLowerCase() === n.toLowerCase());
  const ensureAncestor = (name: string): EdrProcess => {
    const existing = findByName(name);
    if (existing) return existing;
    const ln = name.toLowerCase();
    // T3V-031: init is PID 1 on Linux (systemd) and on macOS (launchd).
    const init = isLinux && (ln === "systemd" || ln === "launchd") && !usedPids.has(1);
    let pid = init ? 1 : (!isLinux ? baselinePid(hostName, ln, knownPids) : undefined) ?? ancestorPid(hostName, ln, usedPids);
    while (usedPids.has(pid)) pid += 4;
    usedPids.add(pid);
    const sessionZero = /^(services|wininit|smss|csrss|lsass|winlogon|svchost)\.exe$/.test(ln) || SERVICE_BINARIES.has(ln);
    const proc: EdrProcess = {
      pid, ppid: ln === "services.exe" ? (baselinePid(hostName, "wininit.exe") ?? 0) : 0, name,
      cmdline: init && ln === "systemd" ? "/sbin/init" : imagePathOf({ pid, name, cmdline: name }, { malicious: false }),
      user: isLinux ? "root" : sessionZero ? SYSTEM_USER : hostUser,
      path: init && ln === "systemd" ? "/sbin/init" : imagePathOf({ pid, name, cmdline: name }, { malicious: false }),
      signed: true, startedAt: "-", verdict: "benign", network: [], files: [],
    };
    procByPid.set(pid, proc);
    startMs.set(pid, null);
    return proc;
  };
  const isAncestorOf = (anc: EdrProcess, p: EdrProcess) => {
    let cur: EdrProcess | undefined = anc;
    for (let i = 0; cur && i < 64; i++) { if (cur.pid === p.pid) return true; cur = procByPid.get(cur.ppid); }
    return false;
  };
  for (let pass = 0; pass < 6; pass++) {
    let changed = false;
    for (const p of [...procByPid.values()]) {
      if (p.ppid !== 0 && procByPid.has(p.ppid)) continue;          // already connected
      const n = p.name.toLowerCase();
      if (isLinux ? (n === "systemd" || n === "launchd" || n === "init") && !chainParent.has(n) : WIN_ROOTS.has(n)) continue;
      let parentName = chainParent.get(n);
      if (!parentName && !isLinux) {
        if (SERVICE_BINARIES.has(n) || SYSTEM_PRINCIPAL.test(p.user)) parentName = "services.exe";
        else if (realExplorer && realExplorer.pid !== p.pid) parentName = "explorer.exe";
      }
      // R-13 / T3V-031: a Linux orphan hangs off init (systemd, PID 1; launchd on a Mac), the
      // process that adopts every orphan and starts every service; never a fabricated shell.
      if (!parentName && isLinux) parentName = isMac ? "launchd" : "systemd";
      if (!parentName || parentName.toLowerCase() === n) continue;
      const parent = ensureAncestor(parentName);
      if (parent.pid === p.pid || isAncestorOf(parent, p)) continue;  // no cycles
      if (p.ppid !== 0 && p.ppid !== parent.pid && !procByPid.has(p.ppid)) {
        // the log named a parent PID we have no row for — keep it; don't overwrite evidence
        continue;
      }
      p.ppid = parent.pid;
      changed = true;
    }
    if (!changed) break;
  }
  // T3V-021: the boot chain (SANS Hunt Evil genealogy). services.exe and lsass.exe are children
  // of wininit.exe, never roots; explorer.exe is started by userinit.exe, which exits, so its PPID
  // names a PID no process holds any more (a value the host's baseline never hands out).
  if (!isLinux) {
    const wininit = findByName("wininit.exe")?.pid ?? baselinePid(hostName, "wininit.exe", knownPids);
    for (const p of procByPid.values()) {
      const n = p.name.toLowerCase();
      if ((n === "services.exe" || n === "lsass.exe") && p.ppid === 0 && wininit != null && wininit !== p.pid) p.ppid = wininit;
      // Only the kernel's System process has PPID 0 on Windows: any other process whose parent the
      // logs never show (explorer's exited userinit, a stub started before the window) names a PID
      // that no live process holds.
      if (n === "smss.exe" && p.ppid === 0) p.ppid = 4;
      if (p.ppid === 0 && p.pid !== 4 && !/^(system|registry|memcompression|memory compression)$/.test(n)) {
        let h = 2166136261;
        for (const c of `${hostName}|${n === "explorer.exe" ? "userinit.exe" : `parent-of-${n}`}`) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); }
        let dead = 6000 + (Math.abs(h) % 1000) * 4;
        while (usedPids.has(dead) || procByPid.has(dead)) dead += 4;
        usedPids.add(dead);
        p.ppid = dead;
      }
    }
  }
  // T3V-024: when each process was created, from its own process-creation rows only (Sysmon 1, 4688,
  // an EDR process start; never an image or driver load). A process first seen through a file write,
  // a connection or an alert started before that row, at a time the logs do not give.
  for (const e of procEvents) {
    const p = e.process!;
    const proc = procByPid.get(p.pid);
    if (!proc || proc.name !== p.name || isLoadRow(e) || !isProcessStartRow(e)) continue;
    const at = epochOf(e.ts);
    if (at !== undefined && (proc.createdMs === undefined || at < proc.createdMs)) proc.createdMs = at;
  }
  // A service-launched stub runs as SYSTEM (PsExec's service does), whatever user
  // its child later impersonates.
  for (const p of procByPid.values()) {
    const parent = procByPid.get(p.ppid);
    if (startMs.get(p.pid) === null && parent?.name.toLowerCase() === "services.exe" && !isLinux) p.user = SYSTEM_USER;
  }

  const processes = [...procByPid.values()];

  // Falcon keys processes by its own id (UPID): a NetworkConnectIP4 / DnsRequest /
  // file event names its actor by ContextProcessId = that process's TargetProcessId,
  // and the OS PID is RawProcessId. Map both back to the tree's PIDs so an event with
  // no structured process block still lands on the process it names — and ONLY that one.
  const upidToPid = new Map<string, number>();
  for (const e of procEvents) {
    const upid = pickRaw(e.raw, ["crowdstrike.TargetProcessId"]);
    if (upid && e.process?.pid != null) upidToPid.set(upid, e.process.pid);
  }
  const pidFromRaw = (raw: Record<string, unknown> | undefined): number | undefined => {
    const osPid = Number(pickRaw(raw, ["crowdstrike.RawProcessId", "InitiatingProcessId", "ProcessId"]) ?? NaN);
    if (Number.isFinite(osPid) && procByPid.has(osPid)) return osPid;
    for (const k of ["crowdstrike.ContextProcessId", "crowdstrike.ProcessId"]) {
      const v = pickRaw(raw, [k]);
      if (!v) continue;
      const viaUpid = upidToPid.get(v);
      if (viaUpid != null) return viaUpid;
      const n = Number(v);
      if (Number.isFinite(n) && procByPid.has(n)) return n;
    }
    return undefined;
  };

  // ── Detections ────────────────────────────────────────────────────────────
  // E-03: map EVERY EDR-source detection to a console detection, not only the ones
  // carrying a MITRE technique (a prevention/quarantine is the decisive detection of a
  // case yet carries no technique id). #23: a behavioural DetectionSummaryEvent that
  // has no process node of its own is attributed to the LAST process of the chain it
  // names, so its severity and ATT&CK technique reach the header ("Critical · T1003.001")
  // instead of the console reading "40 · High · ATT&CK: none".
  const ACTION_LABEL: Record<string, string> = {
    quarantine: "Quarantine", kill: "Kill Process", block: "Prevention", prevent: "Prevention",
  };
  // R-10: the detection NAME — authored rule name, then a vendor threat name, then the
  // first real CLAUSE of the description (never split on a bare dot), then a name
  // built from the process itself. Never returns a sub-4-character name.
  const detectionName = (e: TelemetryEvent, pid: number): string => {
    const rule = e.rule?.name?.trim();
    if (rule && rule.length >= 4) return rule.slice(0, 80);
    const threat = pickRaw(e.raw, ["crowdstrike.DetectName", "threat.name", "s1.threat_name", "detection_name", "alert.name", "AlertTitle"]);
    if (threat && threat.length >= 4) return threat.slice(0, 80);
    const d = (e.description ?? "").trim();
    if (d) {
      const clause = d.split(/(?:\.\s)|[—;]/)[0].trim();
      return (clause.length >= 8 ? clause : d).slice(0, 80);
    }
    const p = procByPid.get(pid);
    const tech = techniqueOf(e);
    if (e.event_type === "process_access" && p) {
      const target = pickRaw(e.raw, ["crowdstrike.TargetProcessImageFileName", "TargetImage"]);
      return `Suspicious process access by ${p.name}${target ? ` → ${baseName(target)}` : ""}`;
    }
    if ((e.event_type ?? "").startsWith("net") && p) return `Suspicious network activity by ${p.name}`;
    if (p) return `Suspicious process: ${p.name}`;
    return tech ? `Detection ${tech}` : (e.event_type ?? "EDR Detection");
  };
  const detectionKind = (e: TelemetryEvent) => {
    const hay = `${e.event_type ?? ""} ${String(e.raw?.["action_result"] ?? "")} ${String(e.raw?.["quarantine.status"] ?? "")}`.toLowerCase();
    if (/quarantin/.test(hay)) return "quarantine";
    if (/kill|terminat/.test(hay)) return "kill";
    if (/block|prevent/.test(hay)) return "block";
    return null;
  };
  const isDetectionEvent = (e: TelemetryEvent) =>
    e.is_detection === true ||
    /detection|threat|malware|ransom|quarantin|prevent/i.test(`${e.event_type ?? ""} ${String(e.raw?.["action_result"] ?? "")}`);
  // The process a process-less alert is about: the last binary of its chain (or the
  // file it names), latest instance alive at alert time.
  const alertPid = new Map<string, number>();   // event id → attributed pid
  const attributeAlert = (e: TelemetryEvent): number | undefined => {
    const direct = pidFromRaw(e.raw);                       // the alert names its process
    if (direct != null) return direct;
    const chain = detectionChain(e);
    const target = chain.at(-1) ?? pickRaw(e.raw, ["crowdstrike.FileName", "FileName", "process.name"]);
    if (!target) return undefined;
    const at = tsMs(e.ts);
    const cands = processes
      .filter(p => p.name.toLowerCase() === baseName(target).toLowerCase())
      .filter(p => { const s = startMs.get(p.pid); return s == null || s <= at || !at; })
      .sort((a, b) => (startMs.get(b.pid) ?? 0) - (startMs.get(a.pid) ?? 0));
    return cands[0]?.pid;
  };
  const seenDet = new Set<string>();
  const detections: EdrDetection[] = [];
  for (const e of events) {
    let pid = e.process?.pid;
    const tech = techniqueOf(e);
    const edrDet = e.source === "edr" && isDetectionEvent(e);
    if (pid == null) {
      if (!edrDet) continue;
      pid = attributeAlert(e);
      if (pid == null) continue;
      alertPid.set(e.id, pid);
    }
    const sevOk = e.severity === "critical" || e.severity === "high" || e.severity === "medium";
    // R-03: an EDR-source event carrying a technique is a detection at ANY severity;
    // non-EDR technique events (a firewall/AD line) need medium+.
    const techniqueDet = !!tech && (sevOk || e.source === "edr");
    if (!techniqueDet && !edrDet) continue;
    const action = detectionKind(e);
    const key = `${pid}:${tech ?? `${e.event_type}:${action ?? String(e.raw?.["action_result"] ?? "")}`}`;
    if (seenDet.has(key)) continue;
    seenDet.add(key);
    const technique = tech ?? (action ? ACTION_LABEL[action] : "EDR Detection");
    const severity = (["critical", "high", "medium", "low"].includes(e.severity as string)
      ? e.severity : "high") as EdrDetection["severity"];
    detections.push({
      pid,
      technique,
      name: detectionName(e, pid),
      severity,
      ioa: e.description ?? pickRaw(e.raw, ["crowdstrike.DetectDescription", "threat.technique.name", "crowdstrike.Technique"]),
    });
  }
  // One behaviour, one row: a generic "EDR Detection" on a pid that also carries a
  // real ATT&CK-mapped detection is the same event seen twice (the process telemetry
  // + its alert summary). Fold it into the mapped row, keeping the worse severity
  // and the more specific name.
  const SEV_ORDER = ["low", "medium", "high", "critical"];
  for (let i = detections.length - 1; i >= 0; i--) {
    const d = detections[i];
    if (d.technique !== "EDR Detection") continue;
    const mapped = detections.find(x => x !== d && x.pid === d.pid && /^T\d{4}/.test(x.technique));
    if (!mapped) continue;
    if (SEV_ORDER.indexOf(d.severity) > SEV_ORDER.indexOf(mapped.severity)) mapped.severity = d.severity;
    if (/^(Suspicious |Detection T)/.test(mapped.name) && !/^(Suspicious |Detection T)/.test(d.name)) mapped.name = d.name;
    mapped.ioa = mapped.ioa ?? d.ioa;
    detections.splice(i, 1);
  }
  // A process a detection fired on is never shown as plain benign.
  for (const d of detections) {
    const p = procByPid.get(d.pid);
    if (p && p.verdict === "benign") {
      p.verdict = "suspicious";
      p.note = p.note ?? `Why it stands out: a ${d.severity} detection fired on it (${d.name}).`;
    }
  }

  // ── Payload = the process to flag. Prefer a known-bad hash; else the highest-
  //    severity endpoint detection; else the last-started suspicious process. ──
  const byHash = processes.filter(p => p.sha256 && lookupHash(p.sha256!)?.malicious);
  const SEV_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
  const detSev = new Map<number, number>();
  for (const d of detections) detSev.set(d.pid, Math.max(detSev.get(d.pid) ?? 0, SEV_RANK[d.severity] ?? 0));
  const SYSTEM_TOOLS = new Set(["security", "sqlcmd", "wevtutil", "vssadmin", "bcdedit", "wmic.exe", "ntdsutil.exe", "ntdsutil", "ssh", "scp", "curl", "wget",
    "osascript", "launchctl", "installer", "sh", "bash", "zsh", "dash", "python", "python3", "perl", "sudo", "crontab", "chmod"]);
  const isSystemTool = (p: EdrProcess) => isLolBin(p.name) || SYSTEM_TOOLS.has(p.name.toLowerCase()) || SYSTEM_TOOLS.has(p.name.toLowerCase().replace(/\.exe$/, ""));
  const payloadScore = (p: EdrProcess) =>
    (!p.signed ? 40 : 0) + (USER_WRITABLE.test(p.path) ? 25 : 0) + (isSystemTool(p) ? -35 : 20) + (detSev.get(p.pid) ?? 0) * 10;
  const suspects = processes.filter(p => p.verdict !== "benign" && p.startedAt !== "-");
  const payload = story.benign ? null :
    byHash.sort((a, b) => tsSort(a.startedAt, b.startedAt)).at(-1)
    // highest score; on a tie the EARLIER process, the root cause rather than its children
    ?? suspects.sort((a, b) => payloadScore(b) - payloadScore(a) || tsSort(a.startedAt, b.startedAt))[0]
    ?? null;
  // R-04: a system binary / LOLBin with no known-bad hash is ABUSED, not malware. A signed
  // binary that is not a system tool (an attacker's own helper) is still the payload.
  const LEGIT_TOOLS = /^(quickassist|msra|mstsc|anydesk|teamviewer|teamviewerqs|screenconnect\.clientservice|screenconnect\.windowsclient|bcp|sqlcmd|sqlservr|rclone|psexec|psexec64|winscp|putty|plink)(\.exe)?$/i;
  if (payload) {
    const badHash = !!(payload.sha256 && lookupHash(payload.sha256)?.malicious);
    payload.verdict = badHash ? "malicious" : (isSystemTool(payload) || (payload.signed && LEGIT_TOOLS.test(payload.name))) ? "abused" : "malicious";
  }

  // R-07: seed benign look-twice siblings into a thin tree so flagging is a decision.
  // They are desktop background apps (OneDrive, Teams, an updater), so only on a
  // WORKSTATION and only under the user's REAL explorer.exe from the telemetry —
  // never as invented PPID-0 roots, never under the attacker's cmd.exe, never on a
  // server. (The RTR `ps` baseline supplies the rest of the host's normal noise.)
  if (payload && realExplorer && !server && !isLinux && processes.length <= 2) {
    const anchorPpid = realExplorer.pid;
    const startedAt = payload.startedAt;
    // Seeded from the HOST, not the case id (R6): the EDR case (team-<session>-<host>) and the forensic
    // workbench (fw-<session>-<host>) build the same host, and must give its OneDrive one pid.
    const hash = (() => { let x = 2166136261; for (const c of hostName.toLowerCase()) { x ^= c.charCodeAt(0); x = Math.imul(x, 16777619); } return Math.abs(x); })();
    const chosen = [DISTRACTOR_POOL[hash % DISTRACTOR_POOL.length], DISTRACTOR_POOL[(hash + 1) % DISTRACTOR_POOL.length]];
    let dpid = 7000 + (hash % 500) * 4;
    for (const d of chosen) {
      if (processes.some(p => p.name.toLowerCase() === d.name.toLowerCase())) continue; // don't duplicate a real one
      while (usedPids.has(dpid)) dpid += 4;
      usedPids.add(dpid);
      const proc = { pid: dpid, ppid: anchorPpid, name: d.name, cmdline: d.cmdline, user: payload.user,
        path: d.path, signed: true, startedAt, ...(payload.startedMs !== undefined ? { startedMs: payload.startedMs } : {}), verdict: "benign" as Verdict, network: [], files: [] };
      procByPid.set(proc.pid, proc);
      startMs.set(proc.pid, tsMs(story.events.find(e => e.process?.pid === payload.pid)?.ts));
      processes.push(proc);
    }
  }

  // ── Network / file activity → the process the EVENT names ──
  // #9: a connection belongs to the process whose PID (Falcon ContextProcessId) the
  // event carries — never to whichever process happens to be flagged, and never to a
  // process that did not exist yet (the 18:40 download used to land on a cmd.exe that
  // started at 18:43). Endpoint-attributed connections come first; a perimeter line
  // (firewall/proxy/DNS) with no process is the network's view of a connection the
  // sensor may already own — dropped as a duplicate when it is, otherwise attributed
  // only to the payload (or, on a no-payload case, the app that browsed) IF it was
  // alive at that moment.
  const HOST_IP_KEYS = ["host.ip", "LocalIP", "LocalAddressIP4", "aip", "crowdstrike.aip", "crowdstrike.LocalAddressIP4",
    "DeviceIp", "agent.ip", "local_ip", "observer.ip", "mde.LocalIP"];
  const ownIp = (e: TelemetryEvent) => pickRaw(e.raw, HOST_IP_KEYS);
  const isLogon = (e: TelemetryEvent) => /auth|logon|login|sign_?in/i.test(e.event_type ?? "");
  // R3: the sensor reports the host's own internal address. A public address on these rows is the
  // other end (an attacker's inbound session, the office egress Falcon calls aip), never the host.
  const internal = (ip?: string) => (ip && PRIVATE_IP.test(ip) ? ip : undefined);
  const hostOwnIp: string | undefined =
    mostCommon(events.filter(e => e.hostname === hostName && ENDPOINT_SOURCES.has(e.source)).map(e => internal(ownIp(e))))
    ?? mostCommon(procEvents.filter(e => !isLogon(e) && /^process/.test(e.event_type ?? "")).map(e => internal(e.src_ip)))
    ?? mostCommon(procEvents.filter(e => !isLogon(e)).map(e => internal(e.src_ip)))
    ?? mostCommon(events.filter(e => e.hostname === hostName && !isLogon(e)).map(e => internal(e.src_ip)))
    ?? mostCommon(events.filter(e => e.hostname === hostName).map(e => internal(e.dst_ip)));
  const hostIp = hostOwnIp;
  const aliveAt = (pid: number, ms: number) => { const s = startMs.get(pid); return s == null || !ms || s <= ms; };
  const connKey = (ip?: string, port?: number, domain?: string) => `${ip ?? ""}|${port ?? ""}|${domain ?? ""}`;
  const ownedConns = new Set<string>();
  const ownedTargets = new Set<string>();
  const netOf = (e: TelemetryEvent) => {
    const net = e.network;
    const isDns = e.source === "dns" || e.event_type === "dns_query" || (e.event_type ?? "").includes("dns");
    const domain = net?.domain ?? hostOf(net?.url) ?? e.dns?.query
      ?? pickRaw(e.raw, ["dns.question.name", "dns.query", "question.name", "query", "dns_query"]);
    if (!(domain || net?.url || e.dst_ip)) return null;
    // R-05: a connection whose DESTINATION is our own host is INBOUND.
    const inbound = !!(e.dst_ip && hostIp && e.dst_ip === hostIp);
    // A DNS request's remote end is the host's resolver (not an IP the log names).
    const rawRemote = pickRaw(e.raw, ["destination.ip", "RemoteAddressIP4", "RemoteIP", "dst", "dstip", "DestinationIp",
      "crowdstrike.RemoteAddressIP4", "network.destination.ip", "mde.RemoteIP", "data.dstip"]);
    const remote_ip = inbound ? (e.src_ip ?? "-") : (e.dst_ip ?? rawRemote ?? (isDns ? "resolver" : "-"));
    // R-08: transport in `proto`, layer-7 in `application`.
    const rawProto = String(e.protocol ?? "").toLowerCase();
    const isTransport = /^(tcp|udp|icmp)$/.test(rawProto);
    const port = e.dst_port ?? (net?.url?.startsWith("https") ? 443 : isDns ? 53 : 80);
    const application =
      isDns || port === 53 ? "DNS"
      : net?.url?.startsWith("https") || port === 443 ? "TLS"
      : net?.url?.startsWith("http") || net?.method || net?.status || port === 80 || port === 8080 ? "HTTP"
      : !isTransport && rawProto ? rawProto.toUpperCase()
      : undefined;
    const proto = isTransport ? rawProto : (isDns || port === 53 ? "udp" : "tcp");
    return {
      ts: hhmmss(e.ts), ...(epochOf(e.ts) !== undefined ? { atMs: epochOf(e.ts) } : {}),
      direction: (inbound ? "inbound" : "outbound") as "inbound" | "outbound",
      remote_ip, remote_port: port, domain, proto, application,
      bytes: inbound ? (net?.bytes_in ?? net?.bytes_out) : (net?.bytes_out ?? net?.bytes_in),
      method: net?.method, status: net?.status, url: net?.url,
    };
  };
  const namedPid = (e: TelemetryEvent): number | undefined => {
    if (e.process?.pid != null) return e.process.pid;
    return pidFromRaw(e.raw);
  };
  const sorted = events.slice().sort((a, b) => tsMs(a.ts) - tsMs(b.ts));
  const orphans: TelemetryEvent[] = [];
  // T3V-005: the destinations a process itself named (its DNS lookups and the addresses they
  // returned, its own sensor connections), so a perimeter line with no PID is tied to the process
  // the host's logs link it to, never to whichever process happens to be the payload.
  const tiedTo = new Map<string, number>();
  const tie = (k: string | undefined, pid: number) => { const v = k?.trim().toLowerCase(); if (v && v !== "-" && v !== "resolver" && !tiedTo.has(v)) tiedTo.set(v, pid); };
  for (const e of sorted) {
    const pid = namedPid(e);
    const owner = pid != null ? procByPid.get(pid) : undefined;
    const conn = netOf(e);
    if (!owner) { if (conn || e.file?.path) orphans.push(e); continue; }
    if (!aliveAt(owner.pid, tsMs(e.ts))) continue;   // impossible attribution — never show it
    if (conn) {
      tie(conn.domain, owner.pid); tie(conn.remote_ip, owner.pid);
      for (const ip of String(e.dns?.response ?? pickRaw(e.raw, ["crowdstrike.IP4Records", "dns.resolved_ip", "QueryResults"]) ?? "").split(/[;,\s]+/)) tie(ip, owner.pid);
    }
    if (conn && owner.network!.length < 8) {
      owner.network!.push(conn);
      ownedConns.add(connKey(conn.remote_ip, conn.remote_port, conn.domain));
      ownedConns.add(connKey(conn.remote_ip, conn.remote_port, undefined));
      if (conn.domain && conn.application !== "DNS") ownedTargets.add(conn.domain);
      if (conn.remote_ip !== "-" && conn.remote_ip !== "resolver") ownedTargets.add(conn.remote_ip);
    }
    // T3V-006: a load is a load. An image load (Sysmon 7) or driver load (Sysmon 6) names a file
    // the process mapped, never one it wrote; only a file-create row is a write.
    const fileEvent = !isLoadRow(e) && (/^file|registry_set$/.test(e.event_type ?? "") || /^(file|fs)_/.test(e.event_type ?? "")
      || (!isDetectionEvent(e) && !/load/i.test(e.event_type ?? "")));
    if (e.file?.path && owner.files!.length < 8 && fileEvent) {
      const action: EdrFileOp["action"] =
        e.event_type === "file_delete" ? "delete" : e.event_type === "file_rename" ? "rename"
        : e.event_type === "file_access" ? "read" : "write";
      owner.files!.push({ ts: hhmmss(e.ts), action, path: e.file.path });
    }
  }
  // R-06: a network-only case (drive-by miner, RDP brute force) still needs its traffic
  // visible — fall back to the payload, else the real app process, but only when that
  // process was alive at the time of the connection.
  // With a payload, ONLY the payload may take an unattributed connection (the C2 the
  // firewall saw after the beacon started); never a sibling that merely existed.
  const fallbackOwners = (payload ? [payload]
    : [...processes.filter(p => startMs.get(p.pid) != null && p.ppid !== 0), ...processes.filter(p => startMs.get(p.pid) != null)]);
  // T3V-005: with a payload, a perimeter line with no PID goes to the process the logs tie its
  // destination to (that process resolved or contacted it), else to the payload only when the line
  // is itself part of the alert picture (an ATT&CK-mapped or medium+ row with a real remote address).
  // Ordinary browsing (a low-severity proxy line with no address) stays unattributed: it never lands
  // on the payload, in netscan or among the Static Lab's candidate IOCs.
  const raised = (e: TelemetryEvent) => !!techniqueOf(e) || e.is_detection === true
    || e.severity === "medium" || e.severity === "high" || e.severity === "critical";
  const realRemote = (ip?: string) => !!ip && ip !== "-" && ip !== "resolver";
  for (const e of orphans) {
    const ms = tsMs(e.ts);
    const conn = netOf(e);
    const tiedPid = conn ? (tiedTo.get((conn.domain ?? "").toLowerCase()) ?? tiedTo.get(conn.remote_ip.toLowerCase())) : undefined;
    const tied = tiedPid != null ? procByPid.get(tiedPid) : undefined;
    const owner = tied && aliveAt(tied.pid, ms) ? tied
      : payload && conn && !(raised(e) && realRemote(conn.remote_ip)) ? undefined
      : fallbackOwners.find(p => aliveAt(p.pid, ms) && startMs.get(p.pid) != null);
    if (!owner) continue;
    if (conn) {
      const dup = ownedConns.has(connKey(conn.remote_ip, conn.remote_port, conn.domain))
        || ownedConns.has(connKey(conn.remote_ip, conn.remote_port, undefined))
        || (conn.domain && ownedTargets.has(conn.domain)) || ownedTargets.has(conn.remote_ip);
      if (!dup && owner.network!.length < 8) {
        owner.network!.push(conn);
        ownedConns.add(connKey(conn.remote_ip, conn.remote_port, conn.domain));
        if (conn.domain) ownedTargets.add(conn.domain);
        if (conn.remote_ip !== "-") ownedTargets.add(conn.remote_ip);
      }
    }
    if (e.file?.path && owner.files!.length < 8 && ENDPOINT_SOURCES.has(e.source) && !/load/i.test(e.event_type ?? "") && !isLoadRow(e)) {
      const action: EdrFileOp["action"] =
        e.event_type === "file_delete" ? "delete" : e.event_type === "file_rename" ? "rename"
        : e.event_type === "file_access" ? "read" : "write";
      owner.files!.push({ ts: hhmmss(e.ts), action, path: e.file.path });
    }
  }

  // ── Loaded modules and registry writes, per process (T3V-004) ──
  // The console's Modules and Registry tabs, the workbench's dlllist and the Static Lab read these:
  // a DLL is the image-load row's (Sysmon 7 ImageLoaded / Signed / Signature, an EDR image-load
  // record), a registry write is the registry row's (Sysmon 12/13/14, an EDR registry record, a
  // `reg add` command line), on the process the row names, at the row's time. A case is built from
  // the rows released so far, so nothing shows before it happened.
  const onHostEarly = (e: TelemetryEvent) => !e.hostname || e.hostname === hostName;
  const fileIsImageRow = (e: TelemetryEvent) => !!e.file && !!e.process?.name && fileIsImage(e.file, e.process.name);
  const byNameAt = (name: string | undefined, ms: number): EdrProcess | undefined => {
    if (!name) return undefined;
    const n = baseName(name).toLowerCase();
    return processes.filter(p => p.name.toLowerCase() === n && aliveAt(p.pid, ms))
      .sort((a, b) => (startMs.get(b.pid) ?? 0) - (startMs.get(a.pid) ?? 0))[0];
  };
  const actorOf = (e: TelemetryEvent, nameKeys: string[]): EdrProcess | undefined => {
    const ms = tsMs(e.ts);
    const pid = e.process?.pid ?? pidFromRaw(e.raw) ?? Number(pickRaw(e.raw, ["winlog.event_data.ProcessId", "process.pid"]) ?? NaN);
    const byPid = Number.isFinite(pid) ? procByPid.get(pid as number) : undefined;
    if (byPid && aliveAt(byPid.pid, ms)) return byPid;
    return byNameAt(e.process?.name ?? pickRaw(e.raw, nameKeys), ms);
  };
  const isImageLoad = (e: TelemetryEvent) => {
    const id = String(e.raw?.["winlog.event_id"] ?? e.raw?.["event.code"] ?? "");
    return (id === "7" && !!pickRaw(e.raw, ["winlog.event_data.ImageLoaded", "ImageLoaded"]))
      || /^(image_load|module_load|library_load)$/.test(e.event_type ?? "")
      || String(e.raw?.["ActionType"] ?? "") === "ImageLoaded"
      || (String(e.raw?.["event.category"] ?? "") === "library" && !!(e.file?.path || pickRaw(e.raw, ["winlog.event_data.ImageLoaded"])));
  };
  for (const e of sorted) {
    if (!isImageLoad(e)) continue;
    const path = pickRaw(e.raw, ["winlog.event_data.ImageLoaded", "ImageLoaded", "dll.path"]) ?? e.file?.path;
    const owner = path ? actorOf(e, ["winlog.event_data.Image", "Image", "InitiatingProcessFileName", "process.name"]) : undefined;
    if (!path || !owner) continue;
    const s = pickRaw(e.raw, ["winlog.event_data.Signed", "Signed"]);
    const st = signState(e.raw, "file") ?? signState(e.raw, "dll");
    const signed = s != null ? /^true$/i.test(s) : st ? st === "trusted" || st === "untrusted" : /^[a-z]:\\windows\\/i.test(path);
    const sig = pickRaw(e.raw, ["winlog.event_data.Signature", "Signature", "file.code_signature.subject_name", "dll.code_signature.subject_name"]);
    const mods = owner.modules ?? (owner.modules = []);
    if (mods.some(m => m.path.toLowerCase() === path.toLowerCase())) continue;
    mods.push({ path, signed, ...(signed && sig && sig !== "-" ? { signer: sig } : {}), loadedAt: hhmmss(e.ts),
      ...(epochOf(e.ts) !== undefined ? { loadedMs: epochOf(e.ts) } : {}) });
  }
  const REG_WRITER_KEYS = ["winlog.event_data.Image", "Image", "InitiatingProcessFileName", "process.name", "crowdstrike.FileName"];
  for (const e of sorted) {
    const raw = e.raw ?? {};
    const id = String(raw["winlog.event_id"] ?? "");
    const isReg = (e.event_type ?? "").startsWith("registry") || ["12", "13", "14"].includes(id)
      || pickRaw(raw, ["crowdstrike.event_simpleName"]) === "AsepValueUpdate";
    const regAdd = (e.process?.cmdline ?? "").match(/\breg(?:\.exe)?\s+add\s+(?:"([^"]+)"|(\S+))/i);
    if (!isReg && !regAdd) continue;
    let path: string | undefined, details: string | undefined;
    let action: NonNullable<EdrProcess["registry"]>[number]["action"] = "SetValue";
    if (isReg) {
      const target = pickRaw(raw, ["winlog.event_data.TargetObject", "TargetObject"]);
      const key = e.registry?.path ?? pickRaw(raw, ["registry.path", "RegistryKey"]);
      const name = e.registry?.key ?? pickRaw(raw, ["registry.value", "RegistryValueName"]);
      path = target ?? (key ? (name && !key.toLowerCase().endsWith(`\\${name.toLowerCase()}`) ? `${key}\\${name}` : key) : undefined);
      details = e.registry?.value ?? pickRaw(raw, ["winlog.event_data.Details", "Details", "registry.data.strings", "RegistryValueData"]);
      const et = `${pickRaw(raw, ["winlog.event_data.EventType", "ActionType"]) ?? ""} ${e.event_type ?? ""}`;
      action = /delete/i.test(et) ? "DeleteValue" : /createkey/i.test(et) ? "CreateKey" : "SetValue";
    } else if (regAdd) {
      const cl = e.process!.cmdline!;
      const name = argOf(cl, "/v");
      path = `${regAdd[1] ?? regAdd[2]}${name ? `\\${name}` : ""}`;
      details = argOf(cl, "/d");
    }
    const owner = path ? actorOf(e, REG_WRITER_KEYS) : undefined;
    if (!path || !owner) continue;
    const ops = owner.registry ?? (owner.registry = []);
    const ts = hhmmss(e.ts);
    if (ops.some(o => o.path.toLowerCase() === path!.toLowerCase() && o.ts === ts && o.action === action)) continue;
    ops.push({ ts, action, path, ...(details != null && action !== "DeleteValue" ? { details } : {}) });
  }

  // ── What the host's logs say about each file (T3V-002) ──
  // The hash, size and signature of a file as its own rows record them: a file write (file.*), an
  // image or driver load (ImageLoaded / Hashes / Signed / Signature), a process start (its image).
  // The Static Lab reads these, so a collected sample carries the logged identity; it synthesizes
  // only what no row carries. A copy with the same hash shares the signer and size the logs give it.
  const fileFacts: Record<string, EdrFileFact> = {};
  const fact = (path: string | undefined, f: Omit<EdrFileFact, "path">) => {
    if (!path || !/[\\/]/.test(path) || /^\w+:\/\//.test(path)) return;
    const k = path.toLowerCase();
    const cur = fileFacts[k] ?? (fileFacts[k] = { path });
    for (const [key, v] of Object.entries(f) as [keyof typeof f, unknown][]) {
      if (v !== undefined && v !== "" && (cur as unknown as Record<string, unknown>)[key] === undefined) (cur as unknown as Record<string, unknown>)[key] = v;
    }
  };
  const shaFrom = (v?: string) => v?.match(/SHA256=([a-f0-9]{64})/i)?.[1]?.toLowerCase() ?? (v && /^[a-f0-9]{64}$/i.test(v) ? v.toLowerCase() : undefined);
  const signedOf = (st: ReturnType<typeof signState>) => st ? st === "trusted" || st === "untrusted" : undefined;
  for (const e of sorted) {
    if (!ENDPOINT_SOURCES.has(e.source) || !onHostEarly(e)) continue;
    const raw = e.raw ?? {};
    const loaded = pickRaw(raw, ["winlog.event_data.ImageLoaded", "ImageLoaded"]);
    if (loaded) {
      const s = pickRaw(raw, ["winlog.event_data.Signed", "Signed"]);
      const signed = s != null ? /^true$/i.test(s) : undefined;
      const sig = pickRaw(raw, ["winlog.event_data.Signature", "Signature"]);
      fact(loaded, { sha256: shaFrom(pickRaw(raw, ["winlog.event_data.Hashes", "Hashes"])) ?? shaFrom(e.file?.sha256) ?? shaFrom(pickRaw(raw, ["file.hash.sha256"])),
        signed, signer: signed && sig && sig !== "-" ? sig : undefined });
    } else if (e.file?.path && !(e.process && fileIsImageRow(e))) {
      const size = e.file.size ?? Number(pickRaw(raw, ["file.size", "FileSize", "crowdstrike.Size"]) ?? NaN);
      const signed = signedOf(signState(raw, "file"));
      fact(e.file.path, { sha256: shaFrom(e.file.sha256) ?? shaFrom(pickRaw(raw, ["file.hash.sha256"])),
        size: Number.isFinite(size) && size > 0 ? size : undefined, signed,
        signer: signed ? pickRaw(raw, ["file.code_signature.subject_name", "file.pe.company", "winlog.event_data.Company", "Company"]) : undefined });
    }
    const p = e.process;
    if (p?.path && /[\\/]/.test(p.path)) {
      const sign = signState(raw, "process");
      const signed = signedOf(sign);
      const sha = shaFrom(p.hash?.sha256) ?? shaFrom(pickRaw(raw, ["process.hash.sha256"]));
      // A process row describes its own image; a detection row's file is the same image.
      const size = e.file?.path?.toLowerCase() === p.path.toLowerCase() ? e.file.size : undefined;
      fact(p.path, { sha256: sha, size, signed, signer: signed ? pickRaw(raw, ["process.code_signature.subject_name", "process.pe.company", "winlog.event_data.Company", "Company"]) : undefined });
    }
  }
  for (const p of processes) {
    if (!p.path || !/[\\/]/.test(p.path)) continue;
    fact(p.path, { sha256: p.sha256, signed: p.signed });
  }
  // Same bytes, same identity: fill a copy's missing hash-bound facts from its twin.
  const facts = Object.values(fileFacts);
  for (const f of facts) {
    if (!f.sha256) continue;
    for (const t of facts) {
      if (t === f || t.sha256 !== f.sha256) continue;
      if (f.size === undefined && t.size !== undefined) f.size = t.size;
      if (f.signed === undefined && t.signed !== undefined) f.signed = t.signed;
      if (f.signer === undefined && t.signer !== undefined && (f.signed ?? t.signed)) f.signer = t.signer;
    }
  }

  // ── Persistence (E-04) — from THIS case's own telemetry ──
  const { autoruns, persistence } = persistenceFrom(events, processes);

  // ── Timeline (chronological, capped) — endpoint view only ──
  // The perimeter's lines stay in the SIEM; the EDR timeline is what the host saw.
  // (A network-only case with no endpoint lines keeps them, so it is never empty.)
  const onHost = (e: TelemetryEvent) => !e.hostname || e.hostname === hostName;
  const endpointView = sorted.filter(e => !PERIMETER_SOURCES.has(e.source) && onHost(e));
  const viewed = endpointView.length ? endpointView : sorted;
  const TIMELINE_CAP = 30;
  const timelineRows = viewed.length <= TIMELINE_CAP ? viewed : (() => {
    const keep = new Set(viewed.filter(isDetectionEvent).slice(0, TIMELINE_CAP));
    for (const e of viewed) { if (keep.size >= TIMELINE_CAP) break; keep.add(e); }
    return viewed.filter(e => keep.has(e));
  })();
  const timeline: EdrTimelineEvent[] = timelineRows
    .map(e => ({
      at: hhmmss(e.ts),
      kind: timelineKind(e),
      pid: e.process?.pid ?? alertPid.get(e.id),
      text: describeEvent(e),
    }));

  const observedUntil = Math.max(0, ...events.map(e => tsMs(e.ts)));
  // T3V-024: a process the logs never show starting (explorer at logon, a background app, a
  // process first named by its connection or a file it wrote) started before the telemetry window:
  // the console shows its start as unknown ("-", like any ancestor known only from its child) and
  // keeps the first row that named it as firstSeenMs; the memory image prints a start before that
  // (processStartTimes). Decided after the payload, so which process is flagged does not move.
  for (const p of processes) {
    if (p.createdMs !== undefined || (p.pid === 4 && p.name === "System") || p.startedMs === undefined) continue;
    p.firstSeenMs = p.startedMs;
    p.firstSeenAt = p.startedAt;
    delete p.startedMs;
    p.startedAt = "-";
  }
  // ── Host header ── (isLinux computed once, above, so the OS label matches the tree)
  const host = {
    name: hostName,
    os: isMac ? "macOS 14 Sonoma" : isLinux ? "Linux" : server ? "Windows Server 2022" : "Windows 11 23H2",
    ip: hostOwnIp ?? "-",
    // The signed-in HUMAN — a service-launched shell running as SYSTEM is not who is logged on.
    user: mostCommon(procEvents.map(e => e.process?.user ?? e.user_email).filter(u => u && !SYSTEM_PRINCIPAL.test(u) && !/^(root|_\w+|daemon|nobody)$/i.test(u)))
      ?? mostCommon(procEvents.map(e => e.process?.user ?? e.user_email)) ?? "-",
  };

  const explanation = payload
    ? payload.verdict === "abused"
      ? `${payload.name} (pid ${payload.pid}) is the process to flag, but it is a legitimate, signed tool being ABUSED, not malware itself. The malice is in what it was made to do, the command line ${quoteCmd(payload.cmdline)}. Contain it and its parent chain, and in your report name the technique (living off the land), not the binary, as the threat: ${payload.name} is trusted and will run again.`
      : `${payload.name} (pid ${payload.pid}) is the payload of this attack: ${payload.signed ? "" : "an unsigned binary "}running ${quoteCmd(payload.cmdline)}${payload.sha256 && lookupHash(payload.sha256)?.malicious ? ", with a hash that matches a known-bad sample" : ""}${payload.originalFileName && payload.originalFileName.toLowerCase() !== payload.name.toLowerCase() ? `. Its PE original file name is ${payload.originalFileName}, so the on-disk name is a disguise` : ""}. It is the process in the chain that carried the malicious behavior; the parents above it are the delivery chain that launched it.`
    : story.benign
      ? "Nothing on this host is a payload. The detection fired on legitimate activity: correlate it with the change records, the account's normal behavior and the other sources, and resolve the case as benign rather than containing the host."
      : "No single payload process stood out: treat the highest-severity detection in the tree as the process to contain, and correlate it with the timeline.";

  return {
    id: "live",
    title: `${story.title}: live from the Dashboard`,
    summary: `This is the endpoint view of the attack running in your SOC Dashboard feed (${story.title}). Walk the process tree, confirm the payload, and contain the host.`,
    host,
    processes,
    detections,
    timeline,
    autoruns,
    persistence,
    ...(Object.keys(fileFacts).length ? { fileFacts } : {}),
    ...(Object.keys(knownPids).length ? { knownPids } : {}),
    ...(edrAgent ? { edrAgent } : {}),
    ...(sysmon ? { sysmon } : {}),
    ...(observedUntil > 0 ? { observedUntilMs: observedUntil } : {}),
    ...(story.iocTruth ? { iocTruth: story.iocTruth } : {}),
    answer: { pid: payload?.pid ?? -1, explanation },
  };
}

/**
 * Build the EDR investigations for a ready scenario — ONE per incident_id, fully
 * isolated (SPEC-edr-scenario-integration §6.1). Each incident that is endpoint-
 * investigable (edr / hybrid) and actually carries process telemetry becomes its
 * own EdrInvestigation whose id is the incident_id, so the console's case-switcher
 * shows them as separate cases with no cross-incident mixing. Identity/cloud-only
 * incidents (non_edr) and incidents with no process tree to walk are skipped.
 * `iocTruth` (the scenario's server-built IOC truth table) rides along on every case
 * so the console's hash lookup agrees with the threat-intel drawer.
 */
/** The EDR case id of a scenario event: its incident, split per host when the incident spans
 *  several endpoints (buildInvestigationsFromScenario). */
export function scenarioCaseId(incidentId: string, host: string): string {
  return `${incidentId}@${host}`;
}

export function buildInvestigationsFromScenario(
  bundle: { title?: string; events: TelemetryEvent[]; iocTruth?: IocTruth | null },
  opts: { benignIncidents?: ReadonlySet<string> } = {},
): EdrInvestigation[] {
  const byIncident = new Map<string, TelemetryEvent[]>();
  for (const e of bundle.events) {
    if (!e.incident_id) continue;
    const list = byIncident.get(e.incident_id) ?? [];
    list.push(e);
    byIncident.set(e.incident_id, list);
  }
  const out: EdrInvestigation[] = [];
  for (const [incidentId, events] of byIncident) {
    // The authored edr_scope on the detection wins; fall back to the classifier.
    const authored = events.find(e => e.edr_scope)?.edr_scope;
    const scope = authored ?? classifyScope(events);
    if (scope === "non_edr") continue;
    // One case per endpoint host: two hosts in one incident (a benign control on another
    // workstation, a lateral hop) must never share a process tree.
    const hosts = [...new Set(events.filter(e => ENDPOINT_SOURCES.has(e.source) && e.hostname).map(e => e.hostname as string))];
    const groups = hosts.length > 1
      ? hosts.map(h => ({ id: scenarioCaseId(incidentId, h), events: events.filter(e => e.hostname === h || !e.hostname) }))
      : [{ id: incidentId, events }];
    for (const g of groups) {
      const inv = buildInvestigationFromStory({ id: g.id, title: bundle.title ?? incidentId, events: g.events, iocTruth: bundle.iocTruth,
        benign: opts.benignIncidents?.has(incidentId) });
      if (!inv) continue; // no process tree to walk
      inv.id = g.id;
      inv.title = `${bundle.title ?? "Incident"}: endpoint view`;
      out.push(inv);
    }
  }
  return out;
}
