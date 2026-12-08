/**
 * Case image "second-svchost": a memory image from QuantumBank's Treasury
 * workstation WKS-QB-048 (Windows 10 22H2, x64), mounted read-only on the
 * analysis workstation at /cases/second-svchost. EVIDENCE ONLY: it ships to the
 * browser, so nothing here names an answer; the questions and answers live in
 * src/lib/missions/rooms/secondSvchost.ts.
 *
 * mem.raw is a small binary placeholder: its `records` (VolMemory, see
 * src/lib/machine/tools/vol.ts) hold what Volatility 3 parses out of a real
 * dump, and `vol` renders them as the real plugins do.
 *
 * The story in the data (UTC; Zurich is UTC+1 in November):
 *  - Wed 18 Nov 07:02 boot; c.baumann (Treasury) logs on at 07:05, opens Outlook,
 *    Excel, Edge and the market-data terminal (MDLink, whose .NET updater service
 *    always shows JIT memory to malfind).
 *  - 09:13:52 Word opens a macro document from Outlook's attachment cache.
 *  - 09:14:37 the macro starts rundll32 on a DLL it wrote under AppData; rundll32
 *    starts the real System32 svchost.exe in the user's session (09:14:39), writes
 *    a loader stub and a reflectively loaded DLL into it (two private RWX regions),
 *    and exits at 09:14:41. 09:14:55 a Run value relaunches the chain at logon.
 *  - The svchost beacons over TLS to 203.0.113.84:443 about every five minutes.
 *  - Thu 19 Nov 09:58 Windows Update starts on demand (a new, high-PID svchost that
 *    talks to 443: legitimate). 10:36 IT Security opens an elevated prompt in the
 *    user's session and runs WinPmem from a USB drive (10:38:44, image 10:41:27).
 */
import type { MachineFile, MachineImage } from "@/lib/machine/types";
import type { VolMemory, VolProc, VolVad, VolConn, VolService, VolKey } from "@/lib/machine/tools/vol";
import { latin1, sha256, md5 } from "@/lib/machine/bytes";

const BASE = "/cases/second-svchost";
const HOST = "WKS-QB-048";
const USER = "c.baumann";
const DOMAIN_SID = "S-1-5-21-2286371090-3964129427-1863420817";
const USER_SID = `${DOMAIN_SID}-2417`;
const ADMIN_SID = `${DOMAIN_SID}-1293`;
const LOCAL_IP = "10.100.1.48";

// ─── Seeded randomness and time ──────────────────────────────────────────────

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

/** "18 07:02:11" style shorthand -> ISO on 2026-11-DD. */
const T = (s: string) => {
  const [d, hms] = s.split(" ");
  return `2026-11-${d.padStart(2, "0")}T${hms}Z`;
};
const plus = (iso: string, secs: number) => new Date(Date.parse(iso) + secs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

const BOOT = T("18 07:02:11");
const LOGON = T("18 07:05:20");
const SYSTEM_TIME = T("19 10:41:27");

// ─── Processes ───────────────────────────────────────────────────────────────

type Tok = "system" | "local" | "net" | "user" | "admin";
interface P {
  pid: number; ppid: number; name: string; thr: number; sess: number | null; at: string; tok?: Tok;
  cmd?: string; path?: string; audit?: string; mods?: string; extra?: string[]; exit?: string; listed?: boolean; handles?: string;
}

const SYS32 = "C:\\WINDOWS\\system32";
const DEV = "\\Device\\HarddiskVolume3";
const OFFICE = "C:\\Program Files\\Microsoft Office\\Root\\Office16";
const EDGE = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const MDLINK = "C:\\Program Files\\Meridian Data\\MDLink";
const DOC_DIR = `C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ`;
const DOC = `${DOC_DIR}\\Q4 FX Hedging Limits.docm`;
const LOADER = `C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll`;
const C2 = "203.0.113.84";

/** svchost instances: [pid, args, token, services hosted, create offset (s after boot)]. */
const SVCHOSTS: [number, string, Tok, number][] = [
  [848, "-k DcomLaunch -p", "system", 5], [932, "-k RPCSS -p", "net", 6], [988, "-k DcomLaunch -p -s LSM", "system", 6],
  [1100, "-k netsvcs -p -s gpsvc", "system", 7], [1124, "-k LocalServiceNetworkRestricted -p -s lmhosts", "local", 7],
  [1176, "-k LocalServiceNoNetworkFirewall -p", "local", 7], [1204, "-k netsvcs -p -s Schedule", "system", 8],
  [1236, "-k netsvcs -p -s ProfSvc", "system", 8], [1264, "-k LocalService -p -s EventSystem", "local", 8],
  [1320, "-k LocalServiceNetworkRestricted -p -s EventLog", "local", 8], [1344, "-k netsvcs -p -s Themes", "system", 9],
  [1372, "-k NetworkService -p -s Dnscache", "net", 9], [1408, "-k netsvcs -p -s SENS", "system", 9],
  [1440, "-k LocalServiceNetworkRestricted -p -s Dhcp", "local", 9], [1488, "-k netsvcs -p -s UserManager", "system", 9],
  [1532, "-k LocalSystemNetworkRestricted -p -s NcbService", "system", 10], [1580, "-k NetworkService -p -s NlaSvc", "net", 10],
  [1612, "-k LocalService -p -s nsi", "local", 10], [1648, "-k netsvcs -p -s Winmgmt", "system", 10],
  [1700, "-k LocalServiceNoNetwork -p", "local", 11], [1756, "-k LocalSystemNetworkRestricted -p -s SysMain", "system", 11],
  [1808, "-k LocalService -p -s FontCache", "local", 11], [1860, "-k netsvcs -p -s ShellHWDetection", "system", 12],
  [1900, "-k LocalSystemNetworkRestricted -p -s TrkWks", "system", 12], [1956, "-k NetworkService -p -s CryptSvc", "net", 12],
  [2004, "-k LocalServiceNetworkRestricted -p -s WinHttpAutoProxySvc", "local", 13], [2168, "-k LocalService -s W32Time", "local", 13],
  [2232, "-k NetSvcs -p -s iphlpsvc", "system", 14], [2276, "-k LocalSystemNetworkRestricted -p -s TabletInputService", "system", 14],
  [2328, "-k NetworkService -p -s LanmanWorkstation", "net", 15], [2440, "-k LocalServiceNetworkRestricted -p -s wscsvc", "local", 15],
  [2496, "-k NetworkService -p -s DoSvc", "net", 16], [2552, "-k LocalService -p -s CDPSvc", "local", 16],
  [2608, "-k LocalSystemNetworkRestricted -p -s AudioEndpointBuilder", "system", 16], [2652, "-k LocalServiceNetworkRestricted -p -s Audiosrv", "local", 17],
  [2700, "-k netsvcs -p -s Appinfo", "system", 17], [2756, "-k appmodel -p -s StateRepository", "system", 18],
  [2904, "-k netsvcs -p -s UsoSvc", "system", 89], [2992, "-k LocalSystemNetworkRestricted -p -s PcaSvc", "system", 21],
  [3048, "-k LocalService -p -s DispBrokerDesktopSvc", "local", 22], [3236, "-k LocalServiceAndNoImpersonation -p -s SSDPSRV", "local", 34],
];

/** The service DLL each split svchost loads (the svcscan "Dll" column, as the loader names it). */
const SVC_DLL: Record<number, string[]> = {
  848: ["rpcss.dll", "umpnpmgr.dll", "umpo.dll", "bisrv.dll", "systemeventsbrokerserver.dll"], 932: ["rpcss.dll", "rpcepmap.dll"], 988: ["lsm.dll"],
  1100: ["gpsvc.dll"], 1124: ["lmhsvc.dll"], 1176: ["bfe.dll", "mpssvc.dll"], 1204: ["schedsvc.dll"], 1236: ["profsvc.dll"], 1264: ["es.dll"],
  1320: ["wevtsvc.dll"], 1344: ["themeservice.dll"], 1372: ["dnsrslvr.dll"], 1408: ["sens.dll"], 1440: ["dhcpcore.dll"], 1488: ["usermgr.dll"],
  1532: ["ncbservice.dll"], 1580: ["nlasvc.dll"], 1612: ["nsisvc.dll"], 1648: ["wmisvc.dll"], 1700: ["dps.dll"], 1756: ["sysmain.dll"],
  1808: ["fntcache.dll"], 1860: ["shsvcs.dll"], 1900: ["trkwks.dll"], 1956: ["cryptsvc.dll"], 2004: ["winhttp.dll"], 2168: ["w32time.dll"],
  2232: ["iphlpsvc.dll"], 2276: ["tabsvc.dll"], 2328: ["wkssvc.dll"], 2440: ["wscsvc.dll"], 2496: ["dosvc.dll"], 2552: ["cdpsvc.dll"],
  2608: ["audioendpointbuilder.dll"], 2652: ["audiosrv.dll"], 2700: ["appinfo.dll"], 2756: ["windows.staterepository.dll"], 2904: ["usosvc.dll"],
  2992: ["pcasvc.dll"], 3048: ["dispbroker.desktop.dll"], 3236: ["ssdpsrv.dll"], 4604: ["cdpusersvc.dll"], 4652: ["wpnuserservice.dll"], 9872: ["wuaueng.dll"],
};

function processes(): P[] {
  const at = (s: number) => plus(BOOT, s);
  const ps: P[] = [
    { pid: 4, ppid: 0, name: "System", thr: 236, sess: null, at: BOOT, tok: "system", audit: undefined, handles: "kernel" },
    { pid: 108, ppid: 4, name: "Registry", thr: 4, sess: null, at: plus(BOOT, -6), tok: "system", audit: "Registry", path: undefined, handles: "kernel" },
    { pid: 392, ppid: 4, name: "smss.exe", thr: 2, sess: null, at: BOOT, tok: "system", cmd: "\\SystemRoot\\System32\\smss.exe", path: "\\SystemRoot\\System32\\smss.exe", mods: "smss", handles: "sys" },
    { pid: 508, ppid: 496, name: "csrss.exe", thr: 12, sess: 0, at: at(5), tok: "system", cmd: "%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16", path: `${SYS32}\\csrss.exe`, mods: "csrss", handles: "sys" },
    { pid: 584, ppid: 496, name: "wininit.exe", thr: 1, sess: 0, at: at(5), tok: "system", cmd: "wininit.exe", path: `${SYS32}\\wininit.exe`, mods: "wininit", handles: "sys" },
    { pid: 596, ppid: 576, name: "csrss.exe", thr: 14, sess: 1, at: at(5), tok: "system", cmd: "%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16", path: `${SYS32}\\csrss.exe`, mods: "csrss", handles: "sys" },
    { pid: 676, ppid: 576, name: "winlogon.exe", thr: 5, sess: 1, at: at(5), tok: "system", cmd: "winlogon.exe", path: `${SYS32}\\winlogon.exe`, mods: "winlogon", handles: "sys" },
    { pid: 720, ppid: 584, name: "services.exe", thr: 8, sess: 0, at: at(6), tok: "system", cmd: `${SYS32}\\services.exe`, path: `${SYS32}\\services.exe`, mods: "services", handles: "sys" },
    { pid: 740, ppid: 584, name: "lsass.exe", thr: 10, sess: 0, at: at(6), tok: "system", cmd: `${SYS32}\\lsass.exe`, path: `${SYS32}\\lsass.exe`, mods: "lsass", handles: "sys" },
    { pid: 856, ppid: 584, name: "fontdrvhost.exe", thr: 5, sess: 0, at: at(6), tok: "local", cmd: "\"fontdrvhost.exe\"", path: `${SYS32}\\fontdrvhost.exe`, mods: "fontdrv", handles: "sys" },
    { pid: 864, ppid: 676, name: "fontdrvhost.exe", thr: 5, sess: 1, at: at(6), tok: "local", cmd: "\"fontdrvhost.exe\"", path: `${SYS32}\\fontdrvhost.exe`, mods: "fontdrv", handles: "sys" },
    { pid: 1012, ppid: 676, name: "dwm.exe", thr: 16, sess: 1, at: at(7), tok: "system", cmd: "\"dwm.exe\"", path: `${SYS32}\\dwm.exe`, mods: "dwm", handles: "sys" },
    { pid: 2140, ppid: 4, name: "MemCompression", thr: 34, sess: null, at: at(9), tok: "system", audit: "MemCompression", handles: "kernel" },
  ];
  for (const [pid, args, tok, dt] of SVCHOSTS) ps.push({ pid, ppid: 720, name: "svchost.exe", thr: 4 + (pid % 13), sess: 0, at: at(dt + 1), tok, cmd: `${SYS32}\\svchost.exe ${args}`, path: `${SYS32}\\svchost.exe`, mods: "svchost", extra: SVC_DLL[pid], handles: "svc" });
  ps.push(
    { pid: 2716, ppid: 720, name: "spoolsv.exe", thr: 11, sess: 0, at: at(11), tok: "system", cmd: "C:\\WINDOWS\\System32\\spoolsv.exe", path: "C:\\WINDOWS\\System32\\spoolsv.exe", mods: "spoolsv", handles: "sys" },
    { pid: 2788, ppid: 720, name: "CSFalconService.exe", thr: 41, sess: 0, at: at(11), tok: "system", cmd: "\"C:\\Program Files\\CrowdStrike\\CSFalconService.exe\"", path: "C:\\Program Files\\CrowdStrike\\CSFalconService.exe", mods: "falcon", handles: "sys" },
    { pid: 2836, ppid: 720, name: "OfficeClickToRun.exe", thr: 19, sess: 0, at: at(11), tok: "system", cmd: "\"C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe\" /service", path: "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe", mods: "c2r", handles: "sys" },
    { pid: 2868, ppid: 720, name: "RtkAudUService64.exe", thr: 6, sess: 0, at: at(11), tok: "system", cmd: "\"C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_8f3f7a0d1e2b0d53\\RtkAudUService64.exe\"", path: "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_8f3f7a0d1e2b0d53\\RtkAudUService64.exe", mods: "rtk", handles: "sys" },
    { pid: 2944, ppid: 720, name: "MsMpEng.exe", thr: 27, sess: 0, at: at(12), tok: "system", cmd: "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\MsMpEng.exe\"", path: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\MsMpEng.exe", mods: "mpeng", handles: "sys" },
    { pid: 3104, ppid: 720, name: "MDLinkUpdater.exe", thr: 14, sess: 0, at: at(13), tok: "system", cmd: `"${MDLINK}\\MDLinkUpdater.exe" -service`, path: `${MDLINK}\\MDLinkUpdater.exe`, mods: "dotnet", extra: ["mdlink.core.dll"], handles: "updater" },
    { pid: 3356, ppid: 2788, name: "CSFalconContainer.exe", thr: 22, sess: 0, at: at(14), tok: "system", cmd: "\"C:\\Program Files\\CrowdStrike\\CSFalconContainer.exe\"", path: "C:\\Program Files\\CrowdStrike\\CSFalconContainer.exe", mods: "falcon", handles: "sys" },
    { pid: 3540, ppid: 848, name: "WmiPrvSE.exe", thr: 9, sess: 0, at: at(20), tok: "net", cmd: `${SYS32}\\wbem\\wmiprvse.exe`, path: `${SYS32}\\wbem\\wmiprvse.exe`, mods: "wmiprvse", handles: "sys" },
    { pid: 4120, ppid: 720, name: "NisSrv.exe", thr: 4, sess: 0, at: at(25), tok: "local", cmd: "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\NisSrv.exe\"", path: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\NisSrv.exe", mods: "mpeng", handles: "sys" },
    { pid: 5040, ppid: 720, name: "SearchIndexer.exe", thr: 17, sess: 0, at: at(61), tok: "system", cmd: `${SYS32}\\SearchIndexer.exe /Embedding`, path: `${SYS32}\\SearchIndexer.exe`, mods: "search", handles: "sys" },
    { pid: 4472, ppid: 720, name: "SgrmBroker.exe", thr: 7, sess: 0, at: at(110), tok: "system", cmd: `${SYS32}\\SgrmBroker.exe`, path: `${SYS32}\\SgrmBroker.exe`, mods: "svc", handles: "sys" },
    { pid: 3988, ppid: 720, name: "SecurityHealthService.exe", thr: 8, sess: 0, at: at(167), tok: "system", cmd: `${SYS32}\\SecurityHealthService.exe`, path: `${SYS32}\\SecurityHealthService.exe`, mods: "svc", handles: "sys" },
    // c.baumann's logon (session 1)
    { pid: 4268, ppid: 676, name: "userinit.exe", thr: 0, sess: 1, at: LOGON, exit: plus(LOGON, 31), listed: false, tok: "user" },
    { pid: 4380, ppid: 1488, name: "sihost.exe", thr: 13, sess: 1, at: plus(LOGON, 1), tok: "user", cmd: "sihost.exe", path: `${SYS32}\\sihost.exe`, mods: "gui", handles: "user" },
    { pid: 4412, ppid: 1204, name: "taskhostw.exe", thr: 9, sess: 1, at: plus(LOGON, 1), tok: "user", cmd: "taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}", path: `${SYS32}\\taskhostw.exe`, mods: "gui", handles: "user" },
    { pid: 4316, ppid: 4268, name: "explorer.exe", thr: 84, sess: 1, at: plus(LOGON, 2), tok: "user", cmd: "C:\\WINDOWS\\Explorer.EXE", path: "C:\\WINDOWS\\Explorer.EXE", mods: "explorer", handles: "user" },
    { pid: 4508, ppid: 2276, name: "ctfmon.exe", thr: 10, sess: 1, at: plus(LOGON, 2), tok: "user", cmd: "\"ctfmon.exe\"", path: `${SYS32}\\ctfmon.exe`, mods: "gui", handles: "user" },
    { pid: 4604, ppid: 720, name: "svchost.exe", thr: 8, sess: 1, at: plus(LOGON, 4), tok: "user", cmd: `${SYS32}\\svchost.exe -k UnistackSvcGroup -s CDPUserSvc`, path: `${SYS32}\\svchost.exe`, mods: "svchost", extra: SVC_DLL[4604], handles: "svc" },
    { pid: 4652, ppid: 720, name: "svchost.exe", thr: 7, sess: 1, at: plus(LOGON, 4), tok: "user", cmd: `${SYS32}\\svchost.exe -k UnistackSvcGroup -s WpnUserService`, path: `${SYS32}\\svchost.exe`, mods: "svchost", extra: SVC_DLL[4652], handles: "svc" },
    { pid: 4720, ppid: 848, name: "StartMenuExperienceHost.exe", thr: 22, sess: 1, at: plus(LOGON, 4), tok: "user", cmd: "\"C:\\WINDOWS\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\\StartMenuExperienceHost.exe\" -ServerName:App.AppXywbrabmsek0gm3tkwpr5kwzbs55tkqay.mca", path: "C:\\WINDOWS\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\\StartMenuExperienceHost.exe", mods: "gui", handles: "user" },
    { pid: 4796, ppid: 848, name: "RuntimeBroker.exe", thr: 6, sess: 1, at: plus(LOGON, 5), tok: "user", cmd: "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding", path: "C:\\Windows\\System32\\RuntimeBroker.exe", mods: "gui", handles: "user" },
    { pid: 4880, ppid: 848, name: "SearchApp.exe", thr: 37, sess: 1, at: plus(LOGON, 6), tok: "user", cmd: "\"C:\\WINDOWS\\SystemApps\\Microsoft.Windows.Search_cw5n1h2txyewy\\SearchApp.exe\" -ServerName:CortanaUI.AppX8z9r6jm96hw4bsbneegw0kyxx296wr9t.mca", path: "C:\\WINDOWS\\SystemApps\\Microsoft.Windows.Search_cw5n1h2txyewy\\SearchApp.exe", mods: "gui", handles: "user" },
    { pid: 4944, ppid: 848, name: "RuntimeBroker.exe", thr: 4, sess: 1, at: plus(LOGON, 7), tok: "user", cmd: "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding", path: "C:\\Windows\\System32\\RuntimeBroker.exe", mods: "gui", handles: "user" },
    { pid: 5268, ppid: 848, name: "TextInputHost.exe", thr: 14, sess: 1, at: plus(LOGON, 11), tok: "user", cmd: "\"C:\\WINDOWS\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\TextInputHost.exe\" -ServerName:InputApp.AppX9jnwykgrccxc8by3hsrsh07r423xzvav.mca", path: "C:\\WINDOWS\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\TextInputHost.exe", mods: "gui", handles: "user" },
    { pid: 5320, ppid: 848, name: "ShellExperienceHost.exe", thr: 15, sess: 1, at: plus(LOGON, 11), tok: "user", cmd: "\"C:\\WINDOWS\\SystemApps\\ShellExperienceHost_cw5n1h2txyewy\\ShellExperienceHost.exe\" -ServerName:App.AppXtk181tbxbce2qsex02s8tw7hfxa9xb3t.mca", path: "C:\\WINDOWS\\SystemApps\\ShellExperienceHost_cw5n1h2txyewy\\ShellExperienceHost.exe", mods: "gui", handles: "user" },
    { pid: 5392, ppid: 848, name: "RuntimeBroker.exe", thr: 5, sess: 1, at: plus(LOGON, 13), tok: "user", cmd: "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding", path: "C:\\Windows\\System32\\RuntimeBroker.exe", mods: "gui", handles: "user" },
    { pid: 5460, ppid: 848, name: "smartscreen.exe", thr: 9, sess: 1, at: plus(LOGON, 16), tok: "user", cmd: "C:\\Windows\\System32\\smartscreen.exe -Embedding", path: "C:\\Windows\\System32\\smartscreen.exe", mods: "gui", handles: "user" },
    { pid: 5536, ppid: 4316, name: "SecurityHealthSystray.exe", thr: 3, sess: 1, at: plus(LOGON, 17), tok: "user", cmd: "\"C:\\Windows\\System32\\SecurityHealthSystray.exe\"", path: "C:\\Windows\\System32\\SecurityHealthSystray.exe", mods: "gui", handles: "user" },
    { pid: 5612, ppid: 4316, name: "OneDrive.exe", thr: 31, sess: 1, at: plus(LOGON, 18), tok: "user", cmd: `"C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background`, path: `C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe`, mods: "onedrive", handles: "user" },
    { pid: 5788, ppid: 848, name: "UserOOBEBroker.exe", thr: 3, sess: 1, at: plus(LOGON, 24), tok: "user", cmd: "C:\\Windows\\System32\\oobe\\UserOOBEBroker.exe -Embedding", path: "C:\\Windows\\System32\\oobe\\UserOOBEBroker.exe", mods: "gui", handles: "user" },
    { pid: 6024, ppid: 4316, name: "OUTLOOK.EXE", thr: 57, sess: 1, at: T("18 07:06:10"), tok: "user", cmd: `"${OFFICE}\\OUTLOOK.EXE" `, path: `${OFFICE}\\OUTLOOK.EXE`, mods: "office", extra: ["olmapi32.dll", "outlmime.dll"], handles: "user" },
    { pid: 5848, ppid: 4316, name: "MDLinkTerminal.exe", thr: 26, sess: 1, at: T("18 07:08:02"), tok: "user", cmd: `"${MDLINK}\\MDLinkTerminal.exe"`, path: `${MDLINK}\\MDLinkTerminal.exe`, mods: "dotnetgui", extra: ["mdlink.core.dll"], handles: "user" },
    { pid: 6236, ppid: 4316, name: "EXCEL.EXE", thr: 33, sess: 1, at: T("18 07:12:41"), tok: "user", cmd: `"${OFFICE}\\EXCEL.EXE" "C:\\Users\\${USER}\\OneDrive - QuantumBank\\Treasury\\Liquidity\\2026-11 Daily Liquidity.xlsx"`, path: `${OFFICE}\\EXCEL.EXE`, mods: "office", extra: ["excel.exe.dll"], handles: "user" },
    { pid: 6304, ppid: 4316, name: "msedge.exe", thr: 48, sess: 1, at: T("18 07:20:05"), tok: "user", cmd: `"${EDGE}" --no-startup-window --win-session-start`, path: EDGE, mods: "edge", handles: "user" },
    { pid: 6312, ppid: 6304, name: "msedge.exe", thr: 7, sess: 1, at: T("18 07:20:05"), tok: "user", cmd: `"${EDGE}" --type=crashpad-handler "--user-data-dir=C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\Edge\\User Data" /prefetch:4 --monitor-self-annotation=ptype=crashpad-handler --database=C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Crashpad --annotation=IsOfficialBuild=1 --annotation=channel= --annotation=chromium-version=142.0.7444.60 --annotation=exe=${EDGE} --annotation=plat=Win64 --annotation=prod=Edge --annotation=ver=142.0.3595.53 --initial-client-data=0x110,0x114,0x118,0xec,0x124,0x7ffd1a3e1b58,0x7ffd1a3e1b64,0x7ffd1a3e1b70`, path: EDGE, mods: "edgemin", handles: "user" },
    { pid: 6436, ppid: 6304, name: "msedge.exe", thr: 19, sess: 1, at: T("18 07:20:05"), tok: "user", cmd: `"${EDGE}" --type=gpu-process --string-annotations --gpu-preferences=UAAAAAAAAADgAAAEAAAAAAAAAAAAAAAAAABgAAEAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA --mojo-platform-channel-handle=2156 --field-trial-handle=1964,i,4410383377196018216,9821739187365124950,262144 /prefetch:2`, path: EDGE, mods: "edge", handles: "user" },
    { pid: 6448, ppid: 6304, name: "msedge.exe", thr: 14, sess: 1, at: T("18 07:20:05"), tok: "user", cmd: `"${EDGE}" --type=utility --utility-sub-type=network.mojom.NetworkService --lang=en-US --service-sandbox-type=none --string-annotations --mojo-platform-channel-handle=2408 --field-trial-handle=1964,i,4410383377196018216,9821739187365124950,262144 /prefetch:3`, path: EDGE, mods: "edge", handles: "user" },
    { pid: 6460, ppid: 6304, name: "msedge.exe", thr: 9, sess: 1, at: T("18 07:20:06"), tok: "user", cmd: `"${EDGE}" --type=utility --utility-sub-type=storage.mojom.StorageService --lang=en-US --service-sandbox-type=service --string-annotations --mojo-platform-channel-handle=2632 --field-trial-handle=1964,i,4410383377196018216,9821739187365124950,262144 /prefetch:8`, path: EDGE, mods: "edgemin", handles: "user" },
    { pid: 6612, ppid: 6304, name: "msedge.exe", thr: 18, sess: 1, at: T("18 07:20:09"), tok: "user", cmd: `"${EDGE}" --type=renderer --string-annotations --video-capture-use-gpu-memory-buffer --lang=en-US --js-flags=--ms-user-locale= --device-scale-factor=1 --num-raster-threads=4 --enable-main-frame-before-activation --renderer-client-id=7 --mojo-platform-channel-handle=3488 --field-trial-handle=1964,i,4410383377196018216,9821739187365124950,262144 /prefetch:1`, path: EDGE, mods: "edge", handles: "user" },
    { pid: 6680, ppid: 6304, name: "msedge.exe", thr: 16, sess: 1, at: T("19 08:44:51"), tok: "user", cmd: `"${EDGE}" --type=renderer --string-annotations --video-capture-use-gpu-memory-buffer --lang=en-US --js-flags=--ms-user-locale= --device-scale-factor=1 --num-raster-threads=4 --enable-main-frame-before-activation --renderer-client-id=31 --mojo-platform-channel-handle=5120 --field-trial-handle=1964,i,4410383377196018216,9821739187365124950,262144 /prefetch:1`, path: EDGE, mods: "edge", handles: "user" },
    // the document, and what came out of it
    { pid: 7368, ppid: 6024, name: "WINWORD.EXE", thr: 21, sess: 1, at: T("18 09:13:52"), tok: "user", cmd: `"${OFFICE}\\WINWORD.EXE" /n "${DOC}" /o ""`, path: `${OFFICE}\\WINWORD.EXE`, mods: "office", extra: ["wwlib.dll", "vbe7.dll"], handles: "winword" },
    { pid: 5732, ppid: 7368, name: "rundll32.exe", thr: 0, sess: 1, at: T("18 09:14:37"), exit: T("18 09:14:41"), listed: false, tok: "user" },
    { pid: 6904, ppid: 5732, name: "svchost.exe", thr: 9, sess: 1, at: T("18 09:14:39"), tok: "user", cmd: "C:\\Windows\\System32\\svchost.exe -k netsvcs -s UsoSyncSvc", path: "C:\\Windows\\System32\\svchost.exe", mods: "svchost", extra: ["ws2_32.dll", "mswsock.dll", "iphlpapi.dll", "nsi.dll", "dnsapi.dll", "rasadhlp.dll", "fwpuclnt.dll", "winhttp.dll", "webio.dll", "crypt32.dll", "msasn1.dll", "ncrypt.dll", "ntasn1.dll", "schannel.dll", "rsaenh.dll", "gpapi.dll", "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll"], handles: "netuser" },
    // day two
    { pid: 8740, ppid: 1204, name: "MicrosoftEdgeUpdate.exe", thr: 0, sess: 0, at: T("19 09:25:31"), exit: T("19 09:25:44"), tok: "system", cmd: undefined, path: undefined, mods: undefined },
    { pid: 7980, ppid: 5040, name: "SearchProtocolHost.exe", thr: 0, sess: 0, at: T("19 09:30:58"), exit: T("19 09:31:44"), listed: false, tok: "system" },
    { pid: 9872, ppid: 720, name: "svchost.exe", thr: 12, sess: 0, at: T("19 09:58:03"), tok: "system", cmd: `${SYS32}\\svchost.exe -k netsvcs -p -s wuauserv`, path: `${SYS32}\\svchost.exe`, mods: "svchost", extra: [...SVC_DLL[9872], "winhttp.dll", "webio.dll"], handles: "svc" },
    { pid: 9924, ppid: 848, name: "MoUsoCoreWorker.exe", thr: 11, sess: 0, at: T("19 09:58:05"), tok: "system", cmd: "C:\\Windows\\System32\\MoUsoCoreWorker.exe -Embedding", path: "C:\\Windows\\System32\\MoUsoCoreWorker.exe", mods: "svc", handles: "sys" },
    { pid: 8820, ppid: 848, name: "backgroundTaskHost.exe", thr: 0, sess: 1, at: T("19 10:05:12"), exit: T("19 10:05:44"), tok: "user", mods: undefined },
    { pid: 6388, ppid: 848, name: "WmiPrvSE.exe", thr: 7, sess: 0, at: T("19 10:12:40"), tok: "system", cmd: `${SYS32}\\wbem\\wmiprvse.exe`, path: `${SYS32}\\wbem\\wmiprvse.exe`, mods: "wmiprvse", handles: "sys" },
    { pid: 3196, ppid: 2608, name: "audiodg.exe", thr: 5, sess: 0, at: T("19 10:20:14"), tok: "local", cmd: `${SYS32}\\AUDIODG.EXE 0x4a4`, path: `${SYS32}\\AUDIODG.EXE`, mods: "svc", handles: "sys" },
    { pid: 5124, ppid: 5040, name: "SearchProtocolHost.exe", thr: 8, sess: 0, at: T("19 10:30:11"), tok: "system", cmd: "\"C:\\WINDOWS\\system32\\SearchProtocolHost.exe\" Global\\UsGthrFltPipeMssGthrPipe5_ Global\\UsGthrCtrlFltPipeMssGthrPipe5 1 -2147483646 \"Software\\Microsoft\\Windows Search\" \"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT; MS Search 4.0 Robot)\" \"C:\\ProgramData\\Microsoft\\Search\\Data\\Temp\\usgthrsvc\" \"DownLevelDaemon\" ", path: `${SYS32}\\SearchProtocolHost.exe`, mods: "svc", handles: "sys" },
    { pid: 5176, ppid: 5040, name: "SearchFilterHost.exe", thr: 5, sess: 0, at: T("19 10:30:11"), tok: "system", cmd: "\"C:\\WINDOWS\\system32\\SearchFilterHost.exe\" 0 820 824 832 8192 828 ", path: `${SYS32}\\SearchFilterHost.exe`, mods: "svc", handles: "sys" },
    // IT Security's acquisition, from an elevated prompt in the user's session
    { pid: 10248, ppid: 4316, name: "cmd.exe", thr: 1, sess: 1, at: T("19 10:36:02"), tok: "admin", cmd: "\"C:\\WINDOWS\\system32\\cmd.exe\" ", path: `${SYS32}\\cmd.exe`, mods: "cmd", handles: "user" },
    { pid: 10256, ppid: 10248, name: "conhost.exe", thr: 4, sess: 1, at: T("19 10:36:02"), tok: "admin", cmd: "\\??\\C:\\WINDOWS\\system32\\conhost.exe 0x4", path: `${SYS32}\\conhost.exe`, mods: "gui", handles: "user" },
    { pid: 6080, ppid: 848, name: "dllhost.exe", thr: 6, sess: 1, at: T("19 10:36:30"), tok: "user", cmd: `${SYS32}\\DllHost.exe /Processid:{973D20D7-562D-44B9-B70B-5A0F49CCDF3F}`, path: `${SYS32}\\DllHost.exe`, mods: "gui", handles: "user" },
    { pid: 10312, ppid: 10248, name: "winpmem_mini_x64_rc2.exe", thr: 3, sess: 1, at: T("19 10:38:44"), tok: "admin", cmd: "winpmem_mini_x64_rc2.exe E:\\IR-2026-1119\\WKS-QB-048.raw", path: "E:\\winpmem_mini_x64_rc2.exe", mods: "winpmem", handles: "user" },
  );
  return ps;
}

/** Where each image file sits on disk, for SeAuditProcessCreationInfo. */
function auditPath(p: P): string | undefined {
  if (p.audit) return p.audit;
  if (!p.path) return undefined;
  if (p.pid === 392) return `${DEV}\\Windows\\System32\\smss.exe`;
  if (p.path.startsWith("E:\\")) return `\\Device\\HarddiskVolume7\\${p.path.slice(3)}`;
  return DEV + p.path.slice(2).replace(/^\\WINDOWS\\system32/i, "\\Windows\\System32").replace(/^\\WINDOWS\\/i, "\\Windows\\").replace(/^\\Windows\\Explorer\.EXE$/, "\\Windows\\explorer.exe");
}

// ─── Modules ─────────────────────────────────────────────────────────────────

/** [key, BaseDllName, FullDllName, size] for the shared libraries (bases come from the boot's ASLR seed). */
const LIBS: [string, string, string, number][] = [
  ["ntdll.dll", "ntdll.dll", "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", 0x1f8000], ["kernel32.dll", "KERNEL32.DLL", "C:\\WINDOWS\\System32\\KERNEL32.DLL", 0xbf000],
  ["kernelbase.dll", "KERNELBASE.dll", "C:\\WINDOWS\\System32\\KERNELBASE.dll", 0x2f6000], ["msvcrt.dll", "msvcrt.dll", "C:\\WINDOWS\\System32\\msvcrt.dll", 0x9e000],
  ["sechost.dll", "sechost.dll", "C:\\WINDOWS\\System32\\sechost.dll", 0x9c000], ["rpcrt4.dll", "RPCRT4.dll", "C:\\WINDOWS\\System32\\RPCRT4.dll", 0x126000],
  ["combase.dll", "combase.dll", "C:\\WINDOWS\\System32\\combase.dll", 0x354000], ["ucrtbase.dll", "ucrtbase.dll", "C:\\WINDOWS\\System32\\ucrtbase.dll", 0x100000],
  ["bcryptprimitives.dll", "bcryptPrimitives.dll", "C:\\WINDOWS\\System32\\bcryptPrimitives.dll", 0x82000], ["advapi32.dll", "advapi32.dll", "C:\\WINDOWS\\System32\\advapi32.dll", 0xb0000],
  ["kernel.appcore.dll", "kernel.appcore.dll", "C:\\WINDOWS\\SYSTEM32\\kernel.appcore.dll", 0x12000], ["cryptbase.dll", "CRYPTBASE.DLL", "C:\\WINDOWS\\SYSTEM32\\CRYPTBASE.DLL", 0xc000],
  ["sspicli.dll", "SSPICLI.DLL", "C:\\WINDOWS\\SYSTEM32\\SSPICLI.DLL", 0x32000], ["bcrypt.dll", "bcrypt.dll", "C:\\WINDOWS\\System32\\bcrypt.dll", 0x27000],
  ["user32.dll", "USER32.dll", "C:\\WINDOWS\\System32\\USER32.dll", 0x1a0000], ["win32u.dll", "win32u.dll", "C:\\WINDOWS\\System32\\win32u.dll", 0x22000],
  ["gdi32.dll", "GDI32.dll", "C:\\WINDOWS\\System32\\GDI32.dll", 0x2b000], ["gdi32full.dll", "gdi32full.dll", "C:\\WINDOWS\\System32\\gdi32full.dll", 0x10f000],
  ["msvcp_win.dll", "msvcp_win.dll", "C:\\WINDOWS\\System32\\msvcp_win.dll", 0x9d000], ["imm32.dll", "IMM32.DLL", "C:\\WINDOWS\\System32\\IMM32.DLL", 0x30000],
  ["shell32.dll", "SHELL32.dll", "C:\\WINDOWS\\System32\\SHELL32.dll", 0x744000], ["shcore.dll", "SHCORE.dll", "C:\\WINDOWS\\System32\\SHCORE.dll", 0xad000],
  ["ole32.dll", "ole32.dll", "C:\\WINDOWS\\System32\\ole32.dll", 0x12a000], ["oleaut32.dll", "OLEAUT32.dll", "C:\\WINDOWS\\System32\\OLEAUT32.dll", 0xcd000],
  ["uxtheme.dll", "uxtheme.dll", "C:\\WINDOWS\\system32\\uxtheme.dll", 0x9e000], ["windows.storage.dll", "windows.storage.dll", "C:\\WINDOWS\\SYSTEM32\\windows.storage.dll", 0x79a000],
  ["wintypes.dll", "wintypes.dll", "C:\\WINDOWS\\SYSTEM32\\wintypes.dll", 0x158000], ["profapi.dll", "profapi.dll", "C:\\WINDOWS\\SYSTEM32\\profapi.dll", 0x1f000],
  ["powrprof.dll", "POWRPROF.dll", "C:\\WINDOWS\\SYSTEM32\\POWRPROF.dll", 0x4b000], ["umpdc.dll", "UMPDC.dll", "C:\\WINDOWS\\SYSTEM32\\UMPDC.dll", 0x12000],
  ["cfgmgr32.dll", "CFGMGR32.dll", "C:\\WINDOWS\\System32\\CFGMGR32.dll", 0x4e000], ["ws2_32.dll", "WS2_32.dll", "C:\\WINDOWS\\System32\\WS2_32.dll", 0x6b000],
  ["mswsock.dll", "mswsock.dll", "C:\\WINDOWS\\system32\\mswsock.dll", 0x6a000], ["iphlpapi.dll", "IPHLPAPI.DLL", "C:\\WINDOWS\\SYSTEM32\\IPHLPAPI.DLL", 0x3b000],
  ["nsi.dll", "NSI.dll", "C:\\WINDOWS\\System32\\NSI.dll", 0x8000], ["dnsapi.dll", "DNSAPI.dll", "C:\\WINDOWS\\SYSTEM32\\DNSAPI.dll", 0xcb000],
  ["rasadhlp.dll", "rasadhlp.dll", "C:\\Windows\\System32\\rasadhlp.dll", 0xa000], ["fwpuclnt.dll", "fwpuclnt.dll", "C:\\Windows\\System32\\fwpuclnt.dll", 0x82000],
  ["winhttp.dll", "WINHTTP.dll", "C:\\WINDOWS\\SYSTEM32\\WINHTTP.dll", 0x10a000], ["webio.dll", "webio.dll", "C:\\WINDOWS\\system32\\webio.dll", 0x99000],
  ["crypt32.dll", "CRYPT32.dll", "C:\\WINDOWS\\System32\\CRYPT32.dll", 0x16d000], ["msasn1.dll", "MSASN1.dll", "C:\\WINDOWS\\SYSTEM32\\MSASN1.dll", 0x12000],
  ["ncrypt.dll", "ncrypt.dll", "C:\\WINDOWS\\SYSTEM32\\ncrypt.dll", 0x2b000], ["ntasn1.dll", "NTASN1.dll", "C:\\WINDOWS\\SYSTEM32\\NTASN1.dll", 0x3c000],
  ["schannel.dll", "schannel.DLL", "C:\\WINDOWS\\system32\\schannel.DLL", 0x86000], ["rsaenh.dll", "rsaenh.dll", "C:\\WINDOWS\\system32\\rsaenh.dll", 0x34000],
  ["gpapi.dll", "gpapi.dll", "C:\\WINDOWS\\SYSTEM32\\gpapi.dll", 0x26000], ["wininet.dll", "WININET.dll", "C:\\WINDOWS\\SYSTEM32\\WININET.dll", 0x2b9000],
  ["urlmon.dll", "urlmon.dll", "C:\\WINDOWS\\SYSTEM32\\urlmon.dll", 0x1c9000], ["version.dll", "VERSION.dll", "C:\\WINDOWS\\SYSTEM32\\VERSION.dll", 0xa000],
  ["comctl32.dll", "COMCTL32.dll", "C:\\WINDOWS\\WinSxS\\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.19041.5794_none_60bcd33171f2783c\\COMCTL32.dll", 0x29a000],
  ["propsys.dll", "PROPSYS.dll", "C:\\WINDOWS\\SYSTEM32\\PROPSYS.dll", 0xf5000], ["dwmapi.dll", "dwmapi.dll", "C:\\WINDOWS\\SYSTEM32\\dwmapi.dll", 0x2f000],
  ["clbcatq.dll", "clbcatq.dll", "C:\\WINDOWS\\System32\\clbcatq.dll", 0xa9000], ["wldp.dll", "wldp.dll", "C:\\WINDOWS\\SYSTEM32\\wldp.dll", 0x2e000],
  ["textinputframework.dll", "TextInputFramework.dll", "C:\\WINDOWS\\SYSTEM32\\TextInputFramework.dll", 0x15b000], ["coremessaging.dll", "CoreMessaging.dll", "C:\\WINDOWS\\System32\\CoreMessaging.dll", 0x132000],
  ["wtsapi32.dll", "WTSAPI32.dll", "C:\\WINDOWS\\SYSTEM32\\WTSAPI32.dll", 0x14000], ["userenv.dll", "USERENV.dll", "C:\\WINDOWS\\SYSTEM32\\USERENV.dll", 0x2e000],
  ["netapi32.dll", "NETAPI32.dll", "C:\\WINDOWS\\SYSTEM32\\NETAPI32.dll", 0x1a000], ["wintrust.dll", "WINTRUST.dll", "C:\\WINDOWS\\System32\\WINTRUST.dll", 0x6c000],
  ["dhcpcsvc.dll", "dhcpcsvc.DLL", "C:\\WINDOWS\\SYSTEM32\\dhcpcsvc.DLL", 0x1d000], ["winsta.dll", "WINSTA.dll", "C:\\WINDOWS\\SYSTEM32\\WINSTA.dll", 0x5b000],
  // Wow-free platform pieces of the bigger apps
  ["d3d11.dll", "d3d11.dll", "C:\\WINDOWS\\SYSTEM32\\d3d11.dll", 0x263000], ["dxgi.dll", "dxgi.dll", "C:\\WINDOWS\\SYSTEM32\\dxgi.dll", 0xf3000],
  ["mso20win32client.dll", "Mso20Win32Client.dll", "C:\\Program Files\\Common Files\\Microsoft Shared\\Office16\\Mso20Win32Client.dll", 0x2c4000],
  ["mso.dll", "mso.dll", "C:\\Program Files\\Microsoft Office\\Root\\VFS\\ProgramFilesCommonX64\\Microsoft Shared\\Office16\\mso.dll", 0x2ac5000],
  ["mso30win32client.dll", "Mso30Win32Client.dll", "C:\\Program Files\\Common Files\\Microsoft Shared\\Office16\\Mso30Win32Client.dll", 0x1d1000],
  ["mso40uiwin32client.dll", "Mso40UIWin32Client.dll", "C:\\Program Files\\Common Files\\Microsoft Shared\\Office16\\Mso40UIWin32Client.dll", 0x7e5000],
  ["wwlib.dll", "wwlib.dll", `${OFFICE}\\WWLIB.DLL`, 0x2a8d000], ["vbe7.dll", "VBE7.DLL", "C:\\Program Files\\Microsoft Office\\Root\\VFS\\ProgramFilesCommonX64\\Microsoft Shared\\VBA\\VBA7.1\\VBE7.DLL", 0x2e3000],
  ["olmapi32.dll", "OLMAPI32.DLL", `${OFFICE}\\OLMAPI32.DLL`, 0x6ab000], ["outlmime.dll", "OUTLMIME.DLL", `${OFFICE}\\OUTLMIME.DLL`, 0x14e000],
  ["excel.exe.dll", "Excel.exe.dll", `${OFFICE}\\Excel.exe.dll`, 0x51000],
  ["mscoree.dll", "mscoree.dll", "C:\\WINDOWS\\SYSTEM32\\mscoree.dll", 0x66000], ["mscoreei.dll", "mscoreei.dll", "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscoreei.dll", 0x9d000],
  ["clr.dll", "clr.dll", "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll", 0xa0c000], ["clrjit.dll", "clrjit.dll", "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clrjit.dll", 0x17f000],
  ["vcruntime140_clr0400.dll", "VCRUNTIME140_CLR0400.dll", "C:\\WINDOWS\\SYSTEM32\\VCRUNTIME140_CLR0400.dll", 0x1a000], ["ucrtbase_clr0400.dll", "ucrtbase_clr0400.dll", "C:\\WINDOWS\\SYSTEM32\\ucrtbase_clr0400.dll", 0xd2000],
  ["mscorlib.ni.dll", "mscorlib.ni.dll", "C:\\WINDOWS\\assembly\\NativeImages_v4.0.30319_64\\mscorlib\\3c1b7d2a9e5f6a8c0d4e2b7f19a63c58\\mscorlib.ni.dll", 0x15b1000],
  ["system.ni.dll", "System.ni.dll", "C:\\WINDOWS\\assembly\\NativeImages_v4.0.30319_64\\System\\8b2e6f0c4a1d9e7f3b5c2a6d40e1f9b7\\System.ni.dll", 0xb2f000],
  ["system.core.ni.dll", "System.Core.ni.dll", "C:\\WINDOWS\\assembly\\NativeImages_v4.0.30319_64\\System.Core\\5f7a2c9e1b4d8a6c3e0f2b7d91a45c63\\System.Core.ni.dll", 0x6ad000],
  ["mdlink.core.dll", "MDLink.Core.dll", `${MDLINK}\\MDLink.Core.dll`, 0x1b4000],
  ["msedge.dll", "msedge.dll", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\142.0.3595.53\\msedge.dll", 0x10ab9000],
  ["msedge_elf.dll", "msedge_elf.dll", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\142.0.3595.53\\msedge_elf.dll", 0x1d5000],
  ["filesyncshell64.dll", "FileSyncShell64.dll", `C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\OneDrive\\25.201.1012.0002\\FileSyncShell64.dll`, 0x2c8000],
  ["loggingplatform.dll", "LoggingPlatform.dll", `C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\OneDrive\\25.201.1012.0002\\LoggingPlatform.dll`, 0x166000],
  ["csrsrv.dll", "CSRSRV.dll", "C:\\WINDOWS\\SYSTEM32\\CSRSRV.dll", 0x16000], ["basesrv.dll", "basesrv.DLL", "C:\\WINDOWS\\system32\\basesrv.DLL", 0x14000],
  ["winsrv.dll", "winsrv.DLL", "C:\\WINDOWS\\system32\\winsrv.DLL", 0x12000], ["sxssrv.dll", "sxssrv.DLL", "C:\\WINDOWS\\system32\\sxssrv.DLL", 0x11000],
  ["lsasrv.dll", "lsasrv.dll", "C:\\WINDOWS\\system32\\lsasrv.dll", 0x1b8000], ["samsrv.dll", "SAMSRV.DLL", "C:\\WINDOWS\\system32\\SAMSRV.DLL", 0x10e000],
  ["kerberos.dll", "kerberos.DLL", "C:\\WINDOWS\\system32\\kerberos.DLL", 0x113000], ["msv1_0.dll", "msv1_0.DLL", "C:\\WINDOWS\\system32\\msv1_0.DLL", 0x8f000],
  ["scesrv.dll", "scesrv.dll", "C:\\WINDOWS\\system32\\scesrv.dll", 0x10a000], ["scext.dll", "SCEXT.DLL", "C:\\WINDOWS\\system32\\SCEXT.DLL", 0x28000],
  ["dwmcore.dll", "dwmcore.dll", "C:\\WINDOWS\\system32\\dwmcore.dll", 0x38d000], ["udwm.dll", "uDWM.dll", "C:\\WINDOWS\\system32\\uDWM.dll", 0x181000],
  ["spoolss.dll", "spoolss.dll", "C:\\WINDOWS\\System32\\spoolss.dll", 0x45000], ["localspl.dll", "localspl.dll", "C:\\WINDOWS\\System32\\localspl.dll", 0x139000],
  ["wbemcomn.dll", "wbemcomn.dll", "C:\\WINDOWS\\SYSTEM32\\wbemcomn.dll", 0x86000], ["fastprox.dll", "fastprox.dll", "C:\\WINDOWS\\system32\\wbem\\fastprox.dll", 0x10a000],
  ["mpclient.dll", "MpClient.dll", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\MpClient.dll", 0x2f8000],
  ["mpsvc.dll", "mpsvc.dll", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\mpsvc.dll", 0xb4c000],
  ["mssrch.dll", "mssrch.dll", "C:\\WINDOWS\\system32\\mssrch.dll", 0x2f7000], ["tquery.dll", "tquery.DLL", "C:\\WINDOWS\\system32\\tquery.DLL", 0x23f000],
  ["windowscodecs.dll", "WindowsCodecs.dll", "C:\\WINDOWS\\SYSTEM32\\WindowsCodecs.dll", 0x1e6000], ["explorerframe.dll", "explorerframe.dll", "C:\\WINDOWS\\system32\\explorerframe.dll", 0x226000],
  ["twinapi.appcore.dll", "twinapi.appcore.dll", "C:\\WINDOWS\\system32\\twinapi.appcore.dll", 0x210000],
  ["c2r64.dll", "C2R64.dll", "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\C2R64.dll", 0x7e5000],
  ["rtkservice.dll", "RtkAudUService64.dll", "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_8f3f7a0d1e2b0d53\\RtkAudUService64.dll", 0x61000],
  ["csfalcon.dll", "CSFalconSensor.dll", "C:\\Program Files\\CrowdStrike\\CSFalconSensor.dll", 0x6ea000],
  ["ulib.dll", "ulib.dll", "C:\\WINDOWS\\System32\\ulib.dll", 0x34000], ["cmdext.dll", "cmdext.dll", "C:\\WINDOWS\\System32\\cmdext.dll", 0x11000],
];

/** Service DLLs loaded by svchost from the ServiceDll value: the loader keeps the registry's spelling, lower case. */
const SVC_LIBS: [string, number][] = [
  ["rpcss.dll", 0xd5000], ["umpnpmgr.dll", 0x64000], ["umpo.dll", 0x26000], ["bisrv.dll", 0x9a000], ["systemeventsbrokerserver.dll", 0x7d000], ["rpcepmap.dll", 0x14000],
  ["lsm.dll", 0x81000], ["gpsvc.dll", 0x16a000], ["lmhsvc.dll", 0xd000], ["bfe.dll", 0xb9000], ["mpssvc.dll", 0x14d000], ["schedsvc.dll", 0x10a000], ["profsvc.dll", 0x9e000],
  ["es.dll", 0x6c000], ["wevtsvc.dll", 0x1cd000], ["themeservice.dll", 0x6e000], ["dnsrslvr.dll", 0x31000], ["sens.dll", 0x15000], ["dhcpcore.dll", 0x6b000],
  ["usermgr.dll", 0x8c000], ["ncbservice.dll", 0x3c000], ["nlasvc.dll", 0x73000], ["nsisvc.dll", 0xc000], ["wmisvc.dll", 0x5b000], ["dps.dll", 0x48000], ["sysmain.dll", 0x14d000],
  ["fntcache.dll", 0x3fc000], ["shsvcs.dll", 0x51000], ["trkwks.dll", 0x35000], ["cryptsvc.dll", 0x1d000], ["w32time.dll", 0xa4000], ["iphlpsvc.dll", 0xc1000],
  ["tabsvc.dll", 0x28000], ["wkssvc.dll", 0x55000], ["wscsvc.dll", 0x5c000], ["dosvc.dll", 0x2d6000], ["cdpsvc.dll", 0x1e3000], ["audioendpointbuilder.dll", 0x7c000],
  ["audiosrv.dll", 0x183000], ["appinfo.dll", 0x2c000], ["windows.staterepository.dll", 0x2b6000], ["usosvc.dll", 0x128000], ["pcasvc.dll", 0x88000],
  ["dispbroker.desktop.dll", 0x9e000], ["ssdpsrv.dll", 0x2f000], ["cdpusersvc.dll", 0xa4000], ["wpnuserservice.dll", 0x6c000], ["wuaueng.dll", 0x2d3000],
];

const EXES: [string, string, number][] = [
  ["smss.exe", "\\SystemRoot\\System32\\smss.exe", 0x26000], ["csrss.exe", `${SYS32}\\csrss.exe`, 0x7000], ["wininit.exe", `${SYS32}\\wininit.exe`, 0x40000],
  ["winlogon.exe", `${SYS32}\\winlogon.exe`, 0xc5000], ["services.exe", `${SYS32}\\services.exe`, 0xb4000], ["lsass.exe", `${SYS32}\\lsass.exe`, 0x14000],
  ["fontdrvhost.exe", `${SYS32}\\fontdrvhost.exe`, 0x3e000], ["dwm.exe", `${SYS32}\\dwm.exe`, 0x1f000], ["svchost.exe", `${SYS32}\\svchost.exe`, 0x13000],
  ["spoolsv.exe", "C:\\WINDOWS\\System32\\spoolsv.exe", 0xc3000], ["csfalconservice.exe", "C:\\Program Files\\CrowdStrike\\CSFalconService.exe", 0x2e5000],
  ["csfalconcontainer.exe", "C:\\Program Files\\CrowdStrike\\CSFalconContainer.exe", 0x1c3000],
  ["officeclicktorun.exe", "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe", 0xa4c000],
  ["rtkaudservice64.exe", "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_8f3f7a0d1e2b0d53\\RtkAudUService64.exe", 0x1b6000],
  ["msmpeng.exe", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\MsMpEng.exe", 0x23000],
  ["nissrv.exe", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\NisSrv.exe", 0x5f000],
  ["mdlinkupdater.exe", `${MDLINK}\\MDLinkUpdater.exe`, 0x2c000], ["mdlinkterminal.exe", `${MDLINK}\\MDLinkTerminal.exe`, 0x4f6000],
  ["wmiprvse.exe", `${SYS32}\\wbem\\wmiprvse.exe`, 0x7c000], ["searchindexer.exe", `${SYS32}\\SearchIndexer.exe`, 0xe3000],
  ["sgrmbroker.exe", `${SYS32}\\SgrmBroker.exe`, 0x9c000], ["securityhealthservice.exe", `${SYS32}\\SecurityHealthService.exe`, 0xd5000],
  ["sihost.exe", `${SYS32}\\sihost.exe`, 0x23000], ["taskhostw.exe", `${SYS32}\\taskhostw.exe`, 0x1f000], ["explorer.exe", "C:\\WINDOWS\\Explorer.EXE", 0x4ad000],
  ["ctfmon.exe", `${SYS32}\\ctfmon.exe`, 0xb000], ["startmenuexperiencehost.exe", "C:\\WINDOWS\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\\StartMenuExperienceHost.exe", 0xfe000],
  ["runtimebroker.exe", "C:\\Windows\\System32\\RuntimeBroker.exe", 0x23000], ["searchapp.exe", "C:\\WINDOWS\\SystemApps\\Microsoft.Windows.Search_cw5n1h2txyewy\\SearchApp.exe", 0x2c3000],
  ["textinputhost.exe", "C:\\WINDOWS\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\TextInputHost.exe", 0x6c000],
  ["shellexperiencehost.exe", "C:\\WINDOWS\\SystemApps\\ShellExperienceHost_cw5n1h2txyewy\\ShellExperienceHost.exe", 0xb4000],
  ["smartscreen.exe", "C:\\Windows\\System32\\smartscreen.exe", 0x17e000], ["securityhealthsystray.exe", "C:\\Windows\\System32\\SecurityHealthSystray.exe", 0x15000],
  ["onedrive.exe", `C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe`, 0x2ad6000], ["userobebroker.exe", "C:\\Windows\\System32\\oobe\\UserOOBEBroker.exe", 0x16000],
  ["outlook.exe", `${OFFICE}\\OUTLOOK.EXE`, 0x2a86000], ["excel.exe", `${OFFICE}\\EXCEL.EXE`, 0x3fa6000], ["winword.exe", `${OFFICE}\\WINWORD.EXE`, 0x1b8000],
  ["msedge.exe", EDGE, 0x2f5000], ["moucorework.exe", "C:\\Windows\\System32\\MoUsoCoreWorker.exe", 0x10a000], ["audiodg.exe", `${SYS32}\\AUDIODG.EXE`, 0x75000],
  ["searchprotocolhost.exe", `${SYS32}\\SearchProtocolHost.exe`, 0x7b000], ["searchfilterhost.exe", `${SYS32}\\SearchFilterHost.exe`, 0x21000],
  ["cmd.exe", `${SYS32}\\cmd.exe`, 0x5f000], ["conhost.exe", `${SYS32}\\conhost.exe`, 0x94000], ["dllhost.exe", `${SYS32}\\DllHost.exe`, 0x8000],
  ["winpmem_mini_x64_rc2.exe", "E:\\winpmem_mini_x64_rc2.exe", 0x6c000],
];

const EXE_OF: Record<string, string> = {
  "SgrmBroker.exe": "sgrmbroker.exe", "SecurityHealthService.exe": "securityhealthservice.exe", "MoUsoCoreWorker.exe": "moucorework.exe", "audiodg.exe": "audiodg.exe",
  "SearchProtocolHost.exe": "searchprotocolhost.exe", "SearchFilterHost.exe": "searchfilterhost.exe", "RtkAudUService64.exe": "rtkaudservice64.exe",
  "UserOOBEBroker.exe": "userobebroker.exe",
};

const SETS: Record<string, string[]> = {};
const CORE = ["ntdll.dll", "kernel32.dll", "kernelbase.dll"];
const SVC = [...CORE, "msvcrt.dll", "sechost.dll", "rpcrt4.dll", "combase.dll", "ucrtbase.dll", "bcryptprimitives.dll", "advapi32.dll", "kernel.appcore.dll", "cryptbase.dll", "sspicli.dll", "bcrypt.dll"];
const GUI = [...SVC, "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", "imm32.dll", "shcore.dll", "ole32.dll", "oleaut32.dll", "uxtheme.dll", "windows.storage.dll", "wintypes.dll", "profapi.dll", "powrprof.dll", "umpdc.dll", "cfgmgr32.dll", "clbcatq.dll", "textinputframework.dll", "coremessaging.dll", "propsys.dll", "twinapi.appcore.dll"];
const NET = ["ws2_32.dll", "mswsock.dll", "iphlpapi.dll", "nsi.dll", "dnsapi.dll", "rasadhlp.dll", "fwpuclnt.dll", "winhttp.dll", "webio.dll", "crypt32.dll", "msasn1.dll", "ncrypt.dll", "ntasn1.dll", "schannel.dll", "rsaenh.dll"];
const DOTNET = ["mscoree.dll", "mscoreei.dll", "vcruntime140_clr0400.dll", "ucrtbase_clr0400.dll", "clr.dll", "mscorlib.ni.dll", "clrjit.dll", "system.ni.dll", "system.core.ni.dll"];

function buildSets(): void {
  const withExe = (exe: string, libs: string[]) => [`exe:${exe}`, ...libs];
  SETS.smss = withExe("smss.exe", ["ntdll.dll"]);
  SETS.csrss = withExe("csrss.exe", ["ntdll.dll", "csrsrv.dll", "basesrv.dll", "winsrv.dll", "kernel32.dll", "kernelbase.dll", "sxssrv.dll", "rpcrt4.dll", "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", "ucrtbase.dll"]);
  SETS.wininit = withExe("wininit.exe", [...SVC, "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", "profapi.dll", "userenv.dll"]);
  SETS.winlogon = withExe("winlogon.exe", [...SVC, "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", "profapi.dll", "userenv.dll", "winsta.dll", "wtsapi32.dll", "uxtheme.dll", "dwmapi.dll"]);
  SETS.services = withExe("services.exe", [...SVC, "userenv.dll", "profapi.dll", "wtsapi32.dll", "wintrust.dll", "crypt32.dll", "msasn1.dll"]);
  SETS.lsass = withExe("lsass.exe", [...SVC, "lsasrv.dll", "samsrv.dll", "kerberos.dll", "msv1_0.dll", "scesrv.dll", "scext.dll", "netapi32.dll", "crypt32.dll", "msasn1.dll", "ncrypt.dll", "ntasn1.dll", "rsaenh.dll", "ws2_32.dll", "dnsapi.dll"]);
  SETS.fontdrv = withExe("fontdrvhost.exe", [...CORE, "msvcp_win.dll", "ucrtbase.dll", "gdi32full.dll", "win32u.dll", "gdi32.dll"]);
  SETS.dwm = withExe("dwm.exe", [...GUI.slice(0, 22), "dwmcore.dll", "udwm.dll", "d3d11.dll", "dxgi.dll", "dwmapi.dll"]);
  SETS.svchost = withExe("svchost.exe", SVC);
  SETS.svc = SVC;
  SETS.spoolsv = withExe("spoolsv.exe", [...SVC, "spoolss.dll", "localspl.dll", "ws2_32.dll", "crypt32.dll", "msasn1.dll", "userenv.dll", "winsta.dll"]);
  SETS.falcon = [...SVC, "csfalcon.dll", ...NET, "wintrust.dll", "version.dll"];
  SETS.c2r = withExe("officeclicktorun.exe", [...SVC, "c2r64.dll", ...NET.slice(0, 9), "version.dll", "wintrust.dll"]);
  SETS.rtk = withExe("rtkaudservice64.exe", [...SVC, "rtkservice.dll", "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll"]);
  SETS.mpeng = [...SVC, "mpclient.dll", "mpsvc.dll", "wintrust.dll", "crypt32.dll", "msasn1.dll", "version.dll", "ws2_32.dll"];
  SETS.dotnet = withExe("mdlinkupdater.exe", [...SVC, ...DOTNET, "version.dll", "shell32.dll", "shcore.dll", "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", ...NET.slice(0, 10)]);
  SETS.dotnetgui = withExe("mdlinkterminal.exe", [...GUI, ...DOTNET, "version.dll", "comctl32.dll", "windowscodecs.dll", "dwmapi.dll", ...NET.slice(0, 10)]);
  SETS.wmiprvse = withExe("wmiprvse.exe", [...SVC, "wbemcomn.dll", "fastprox.dll", "ole32.dll", "oleaut32.dll", "ws2_32.dll"]);
  SETS.search = withExe("searchindexer.exe", [...SVC, "mssrch.dll", "tquery.dll", "ole32.dll", "oleaut32.dll", "propsys.dll", "windows.storage.dll", "shcore.dll", "profapi.dll"]);
  SETS.gui = GUI;
  SETS.explorer = withExe("explorer.exe", [...GUI, "shell32.dll", "explorerframe.dll", "comctl32.dll", "windowscodecs.dll", "dwmapi.dll", "wtsapi32.dll", "winsta.dll", "userenv.dll", "version.dll", "filesyncshell64.dll", "loggingplatform.dll"]);
  SETS.onedrive = withExe("onedrive.exe", [...GUI, "shell32.dll", ...NET, "wininet.dll", "urlmon.dll", "version.dll", "loggingplatform.dll"]);
  SETS.office = [...GUI, "shell32.dll", "comctl32.dll", "version.dll", ...NET, "wininet.dll", "urlmon.dll", "mso20win32client.dll", "mso30win32client.dll", "mso40uiwin32client.dll", "mso.dll", "windowscodecs.dll", "d3d11.dll", "dxgi.dll", "dwmapi.dll"];
  SETS.edge = withExe("msedge.exe", [...GUI.slice(0, 22), "msedge_elf.dll", "msedge.dll", ...NET.slice(0, 7), "version.dll", "d3d11.dll", "dxgi.dll", "dwmapi.dll"]);
  SETS.edgemin = withExe("msedge.exe", [...SVC, "msedge_elf.dll", "version.dll"]);
  SETS.cmd = withExe("cmd.exe", [...CORE, "msvcrt.dll", "ulib.dll", "cmdext.dll", "advapi32.dll", "sechost.dll", "rpcrt4.dll", "bcryptprimitives.dll", "kernel.appcore.dll"]);
  SETS.winpmem = withExe("winpmem_mini_x64_rc2.exe", [...CORE, "msvcrt.dll", "advapi32.dll", "sechost.dll", "rpcrt4.dll", "bcryptprimitives.dll", "version.dll"]);
}

function moduleCatalog(seed: number): Record<string, [string, string, number, number]> {
  const rnd = mulberry32(seed);
  const cat: Record<string, [string, string, number, number]> = {};
  // System DLL bases: one ASLR slide per boot, the same in every process.
  let next = 0x7ffd3a100000;
  for (const [key, base, full, size] of [...LIBS, ...SVC_LIBS.map(([k, s]) => [k, k, `c:\\windows\\system32\\${k}`, s] as [string, string, string, number])]) {
    const b = next + Math.floor(rnd() * 8) * 0x10000;
    next = b + Math.ceil(size / 0x10000) * 0x10000 + 0x10000;
    cat[key] = [base, full, b, size];
  }
  cat["wmisvc.dll"][1] = "c:\\windows\\system32\\wbem\\wmisvc.dll";
  cat["wmisvc.dll"][0] = "WMIsvc.dll";
  let exe = 0x7ff60a2e0000;
  for (const [key, full, size] of EXES) {
    const b = exe + Math.floor(rnd() * 64) * 0x10000;
    exe = b + Math.ceil(size / 0x10000) * 0x10000 + 0x200000;
    const base = full.split("\\").pop()!;
    cat[`exe:${key}`] = [key === "explorer.exe" ? "Explorer.EXE" : base, full, b, size];
  }
  return cat;
}

// ─── Tokens and handles ──────────────────────────────────────────────────────

const LOCAL_LOGON = "Local (Users with the ability to log in locally)";
const CONSOLE = "Console Logon (Users who are logged onto the physical console)";
const SID_SETS: Record<string, [string, string][]> = {
  system: [["S-1-5-18", "Local System"], ["S-1-5-32-544", "Administrators"], ["S-1-1-0", "Everyone"], ["S-1-5-11", "Authenticated Users"], ["S-1-16-16384", "System Mandatory Level"]],
  local: [["S-1-5-19", "NT Authority"], ["S-1-1-0", "Everyone"], ["S-1-5-32-545", "Users"], ["S-1-5-6", "Service"], ["S-1-2-1", CONSOLE], ["S-1-5-11", "Authenticated Users"], ["S-1-5-15", "This Organization"], ["S-1-2-0", LOCAL_LOGON], ["S-1-16-16384", "System Mandatory Level"]],
  net: [["S-1-5-20", "NT Authority"], ["S-1-1-0", "Everyone"], ["S-1-5-32-545", "Users"], ["S-1-5-6", "Service"], ["S-1-2-1", CONSOLE], ["S-1-5-11", "Authenticated Users"], ["S-1-5-15", "This Organization"], ["S-1-2-0", LOCAL_LOGON], ["S-1-16-16384", "System Mandatory Level"]],
  user: [["$USER", USER], [`${DOMAIN_SID}-513`, "Domain Users"], ["S-1-1-0", "Everyone"], ["S-1-5-32-545", "Users"], ["S-1-5-4", "Interactive"], ["S-1-2-1", CONSOLE], ["S-1-5-11", "Authenticated Users"], ["S-1-5-15", "This Organization"], [`${DOMAIN_SID}-3108`, ""], [`${DOMAIN_SID}-3127`, ""], ["S-1-5-5-0-418271", "Logon Session"], ["S-1-2-0", LOCAL_LOGON], ["S-1-18-1", "Authentication Authority Asserted Identity"], ["S-1-16-8192", "Medium Mandatory Level"]],
  admin: [["$USER", "adm.l.brunner"], [`${DOMAIN_SID}-513`, "Domain Users"], ["S-1-1-0", "Everyone"], ["S-1-5-32-544", "Administrators"], ["S-1-5-32-545", "Users"], ["S-1-5-4", "Interactive"], ["S-1-2-1", CONSOLE], ["S-1-5-11", "Authenticated Users"], ["S-1-5-15", "This Organization"], [`${DOMAIN_SID}-1145`, ""], ["S-1-5-5-0-1734012", "Logon Session"], ["S-1-2-0", LOCAL_LOGON], ["S-1-18-1", "Authentication Authority Asserted Identity"], ["S-1-16-12288", "High Mandatory Level"]],
};

const K = (s: string) => s.toUpperCase();
const USERKEY = (s: string) => `USER\\$USER\\${K(s)}`;
const HANDLE_SETS: Record<string, [string, number, string][]> = {
  kernel: [["Process", 0x1fffff, "System Pid 4"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\CONTROL\\SESSION MANAGER\\MEMORY MANAGEMENT\\PREFETCHPARAMETERS"], ["File", 0x12019f, "\\Device\\HarddiskVolume3\\pagefile.sys"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\SERVICES\\TCPIP\\PARAMETERS"], ["Event", 0x1f0003, "\\KernelObjects\\LowMemoryCondition"]],
  sys: [["Event", 0x1f0003, ""], ["Directory", 0x3, "\\KnownDlls"], ["File", 0x100020, "\\Device\\HarddiskVolume3\\Windows\\System32"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\CONTROL\\NLS\\SORTING\\VERSIONS"], ["ALPC Port", 0x1f0001, ""], ["Key", 0x1, "MACHINE\\SYSTEM\\CONTROLSET001\\CONTROL\\SESSION MANAGER"], ["Mutant", 0x1f0001, "SM0:$PID:304:WilStaging_02"], ["Semaphore", 0x1f0003, "SM0:$PID:304:WilStaging_02_p0"], ["IoCompletion", 0x1f0003, ""], ["TpWorkerFactory", 0xf00ff, ""], ["IRTimer", 0x100002, ""], ["WaitCompletionPacket", 0x1, ""], ["EtwRegistration", 0x804, ""], ["Key", 0x20019, "MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS"], ["Thread", 0x1fffff, "Tid $TID Pid $PID"]],
};
HANDLE_SETS.svc = [...HANDLE_SETS.sys, ["File", 0x100001, "\\Device\\KsecDD"], ["File", 0x100003, "\\Device\\CNG"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\SERVICES\\WINSOCK2\\PARAMETERS\\PROTOCOL_CATALOG9"], ["Section", 0x4, "__ComCatalogCache__"]];
HANDLE_SETS.user = [["Event", 0x1f0003, ""], ["Directory", 0x3, "\\KnownDlls"], ["File", 0x100020, "\\Device\\HarddiskVolume3\\Windows\\System32"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\CONTROL\\NLS\\SORTING\\VERSIONS"], ["ALPC Port", 0x1f0001, ""], ["Mutant", 0x1f0001, "SM0:$PID:304:WilStaging_02"], ["WindowStation", 0xf037f, "\\Sessions\\1\\Windows\\WindowStations\\WinSta0"], ["Desktop", 0xf01ff, "\\Default"], ["Key", 0x20019, USERKEY("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer")], ["Key", 0x20019, USERKEY("Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows")], ["Section", 0x4, "\\Sessions\\1\\BaseNamedObjects\\windows_shell_global_counters"], ["IoCompletion", 0x1f0003, ""], ["TpWorkerFactory", 0xf00ff, ""], ["EtwRegistration", 0x804, ""], ["Thread", 0x1fffff, "Tid $TID Pid $PID"]];
HANDLE_SETS.updater = [...HANDLE_SETS.sys, ["File", 0x100020, "\\Device\\HarddiskVolume3\\Program Files\\Meridian Data\\MDLink"], ["File", 0x120089, "\\Device\\HarddiskVolume3\\Program Files\\Meridian Data\\MDLink\\MDLinkUpdater.exe.config"], ["Section", 0x4, "Cor_Private_IPCBlock_v4_$PID"], ["Mutant", 0x1f0001, "Global\\MDLinkUpdater.SingleInstance"], ["File", 0x16019f, "\\Device\\Afd"], ["Key", 0x20019, "MACHINE\\SOFTWARE\\MICROSOFT\\.NETFRAMEWORK"]];
HANDLE_SETS.winword = [...HANDLE_SETS.user, ["File", 0x12019f, `\\Device\\HarddiskVolume3\\Users\\${USER}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\Q4 FX Hedging Limits.docm`], ["File", 0x12019f, `\\Device\\HarddiskVolume3\\Users\\${USER}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\~$ FX Hedging Limits.docm`], ["Key", 0xf003f, USERKEY("Software\\Microsoft\\Office\\16.0\\Word\\Security\\Trusted Documents\\TrustRecords")], ["Key", 0x20019, USERKEY("Software\\Microsoft\\Office\\16.0\\Common\\General")], ["File", 0x12019f, `\\Device\\HarddiskVolume3\\Users\\${USER}\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm`], ["Mutant", 0x1f0001, "Local\\10MU_ACB10_S-1-5-5-0-418271"], ["Section", 0x4, "Local\\VBE7_SharedData"]];
HANDLE_SETS.netuser = [
  ["Event", 0x1f0003, ""], ["Directory", 0x3, "\\KnownDlls"], ["File", 0x100020, `\\Device\\HarddiskVolume3\\Users\\${USER}\\AppData\\Local\\Microsoft\\DeviceSync`],
  ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\CONTROL\\NLS\\SORTING\\VERSIONS"], ["ALPC Port", 0x1f0001, ""], ["Mutant", 0x1f0001, "SM0:$PID:304:WilStaging_02"],
  ["Event", 0x1f0003, ""], ["WindowStation", 0xf037f, "\\Sessions\\1\\Windows\\WindowStations\\WinSta0"], ["Desktop", 0xf01ff, "\\Default"], ["IoCompletion", 0x1f0003, ""],
  ["TpWorkerFactory", 0xf00ff, ""], ["IRTimer", 0x100002, ""], ["WaitCompletionPacket", 0x1, ""], ["EtwRegistration", 0x804, ""], ["EtwRegistration", 0x804, ""],
  ["Key", 0x20019, "MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\SERVICES\\WINSOCK2\\PARAMETERS\\PROTOCOL_CATALOG9"],
  ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\SERVICES\\WINSOCK2\\PARAMETERS\\NAMESPACE_CATALOG5"], ["File", 0x16019f, "\\Device\\Afd"], ["File", 0x100003, "\\Device\\Nsi"],
  ["File", 0x100001, "\\Device\\KsecDD"], ["File", 0x100003, "\\Device\\CNG"], ["Key", 0x20019, USERKEY("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")],
  ["Key", 0x20019, USERKEY("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections")], ["Key", 0xf003f, USERKEY("Software\\Microsoft\\Windows\\CurrentVersion\\Run")],
  ["Key", 0x20019, "MACHINE\\SOFTWARE\\MICROSOFT\\CRYPTOGRAPHY\\DEFAULTS\\PROVIDER TYPES\\TYPE 024"], ["Key", 0x20019, "MACHINE\\SYSTEM\\CONTROLSET001\\CONTROL\\SECURITYPROVIDERS\\SCHANNEL"],
  ["Mutant", 0x1f0001, "Local\\{6C3E1A9F-2B47-4D8E-A51C-90F2E7B4D316}"], ["Event", 0x1f0003, "\\Sessions\\1\\BaseNamedObjects\\WinHttpProxyEvent$PID"],
  ["Section", 0x4, "\\Sessions\\1\\BaseNamedObjects\\windows_webcache_counters_{9B37EBCE-6FE8-4D4A-9B2D-3B5C0A3E9E2D}_S-1-5-21-2286371090-3964129427-1863420817-2417"],
  ["Thread", 0x1fffff, "Tid $TID Pid $PID"], ["Thread", 0x1fffff, "Tid $TID2 Pid $PID"], ["Token", 0x8, ""],
];

// ─── Memory regions malfind flags ────────────────────────────────────────────

const IMPLANT_DLL = 0x21f4a6b0000;
const IMPLANT_STUB = 0x21f4a650000;
const JIT_STUBS = 0x7ffc8a5b0000;
const JIT_CODE = 0x7ffc8a6c0000;

function hexOf(bytes: number[]): string { return bytes.map(b => b.toString(16).padStart(2, "0")).join(""); }
const le64 = (v: bigint) => Array.from({ length: 8 }, (_, i) => Number((v >> BigInt(8 * i)) & 0xffn));
const le32 = (v: number) => Array.from({ length: 4 }, (_, i) => (v >>> (8 * i)) & 0xff);
const hx = (n: number) => `0x${n.toString(16)}`;

function vads(): VolVad[] {
  // A: the reflectively loaded DLL: a PE image in private memory, starting with its DOS header.
  const mz = [0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, ...new Array(28).fill(0), 0xf8, 0x00, 0x00, 0x00];
  const A = IMPLANT_DLL;
  const mzDis: [number, string, string][] = [[A, "pop", "r10"], [A + 2, "nop", ""], [A + 3, "add", "byte ptr [rbx], al"], [A + 5, "add", "byte ptr [rax], al"], [A + 7, "add", "byte ptr [rax + rax], al"], [A + 0xa, "add", "byte ptr [rax], al"]];
  // B: a small loader stub: position-independent code that finds the PEB (gs:[0x60]) and walks the loaded-module list.
  const B = IMPLANT_STUB;
  const stub = [0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xec, 0x20, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
    0x48, 0x8b, 0x40, 0x18, 0x48, 0x8b, 0x78, 0x20, 0x48, 0x8b, 0x1f, 0x48, 0x8b, 0x77, 0x50, 0x48, 0x85, 0xf6, 0x74, 0x1c, 0x0f, 0xb7, 0x4f, 0x48,
    0xe8, ...le32(0x183), 0x3d, ...le32(0x3e1f7c92), 0x74, 0x0e, 0x48, 0x8b, 0x3f, 0xeb];
  const stubDis: [number, string, string][] = [
    [B, "mov", "qword ptr [rsp + 8], rbx"], [B + 0x5, "mov", "qword ptr [rsp + 0x10], rsi"], [B + 0xa, "push", "rdi"], [B + 0xb, "sub", "rsp, 0x20"],
    [B + 0xf, "mov", "rax, qword ptr gs:[0x60]"], [B + 0x18, "mov", "rax, qword ptr [rax + 0x18]"], [B + 0x1c, "mov", "rdi, qword ptr [rax + 0x20]"],
    [B + 0x20, "mov", "rbx, qword ptr [rdi]"], [B + 0x23, "mov", "rsi, qword ptr [rdi + 0x50]"], [B + 0x27, "test", "rsi, rsi"], [B + 0x2a, "je", hx(B + 0x48)],
    [B + 0x2c, "movzx", "ecx, word ptr [rdi + 0x48]"], [B + 0x30, "call", hx(B + 0x35 + 0x183)], [B + 0x35, "cmp", "eax, 0x3e1f7c92"], [B + 0x3a, "je", hx(B + 0x4a)],
    [B + 0x3c, "mov", "rdi, qword ptr [rdi]"],
  ];
  // C: the .NET updater's stub heap: precode thunks (movabs r10, MethodDesc; movabs rax, target; jmp rax).
  const C = JIT_STUBS;
  const md = [0x7ffc8a6e3f50n, 0x7ffc8a6e3f68n, 0x7ffc8a6e3f80n], tgt = [0x7ffcea0ba5d0n, 0x7ffcea0ba5d0n, 0x7ffcea0ba5d0n];
  const thunks: number[] = [];
  const thunkDis: [number, string, string][] = [];
  for (let k = 0; k < 3; k++) {
    const o = k * 22;
    thunks.push(0x49, 0xba, ...le64(md[k]), 0x48, 0xb8, ...le64(tgt[k]));
    thunkDis.push([C + o, "movabs", `r10, 0x${md[k].toString(16)}`], [C + o + 10, "movabs", `rax, 0x${tgt[k].toString(16)}`]);
    if (k < 2) { thunks.push(0xff, 0xe0); thunkDis.push([C + o + 20, "jmp", "rax"]); }
  }
  // D: the updater's JIT code heap: an ordinary compiled method (prologue, two calls, epilogue).
  const D = JIT_CODE;
  const rel1 = 0x5f928ac5;
  const jit = [0x55, 0x57, 0x56, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x6c, 0x24, 0x40, 0x48, 0x8b, 0xf1, 0x48, 0x8b, 0x0d, ...le32(0x1f5e3a), 0xe8, ...le32(rel1),
    0x48, 0x8b, 0xf8, 0x48, 0x8b, 0xce, 0x48, 0x8b, 0xd7, 0xff, 0x15, ...le32(0x1f612e), 0x85, 0xc0, 0x74, 0x0c, 0x48, 0x8b, 0xc7, 0x48, 0x83, 0xc4, 0x30, 0x5e, 0x5f, 0x5d, 0xc3, 0xcc, 0x33, 0xc0, 0x48, 0x83, 0xc4, 0x30];
  const jitDis: [number, string, string][] = [
    [D, "push", "rbp"], [D + 1, "push", "rdi"], [D + 2, "push", "rsi"], [D + 3, "sub", "rsp, 0x30"], [D + 7, "lea", "rbp, [rsp + 0x40]"], [D + 0xc, "mov", "rsi, rcx"],
    [D + 0xf, "mov", "rcx, qword ptr [rip + 0x1f5e3a]"], [D + 0x16, "call", hx(D + 0x1b + rel1)], [D + 0x1b, "mov", "rdi, rax"], [D + 0x1e, "mov", "rcx, rsi"],
    [D + 0x21, "mov", "rdx, rdi"], [D + 0x24, "call", "qword ptr [rip + 0x1f612e]"], [D + 0x2a, "test", "eax, eax"], [D + 0x2c, "je", hx(D + 0x3a)],
    [D + 0x2e, "mov", "rax, rdi"], [D + 0x31, "add", "rsp, 0x30"], [D + 0x35, "pop", "rsi"], [D + 0x36, "pop", "rdi"], [D + 0x37, "pop", "rbp"], [D + 0x38, "ret", ""],
    [D + 0x39, "int3", ""], [D + 0x3a, "xor", "eax, eax"], [D + 0x3c, "add", "rsp, 0x30"],
  ];
  for (const [name, bytes] of [["mz", mz], ["stub", stub], ["thunks", thunks], ["jit", jit]] as [string, number[]][]) {
    if (bytes.length !== 64) throw new Error(`malfind region ${name}: ${bytes.length} bytes, expected 64`);
  }
  return [
    { pid: 3104, start: JIT_STUBS, end: JIT_STUBS + 0xffff, tag: "VadS", protection: "PAGE_EXECUTE_READWRITE", commit: 3, priv: 1, bytes: hexOf(thunks), disasm: thunkDis },
    { pid: 3104, start: JIT_CODE, end: JIT_CODE + 0x1ffff, tag: "VadS", protection: "PAGE_EXECUTE_READWRITE", commit: 9, priv: 1, bytes: hexOf(jit), disasm: jitDis },
    { pid: 6904, start: IMPLANT_STUB, end: IMPLANT_STUB + 0xfff, tag: "VadS", protection: "PAGE_EXECUTE_READWRITE", commit: 1, priv: 1, bytes: hexOf(stub), disasm: stubDis },
    { pid: 6904, start: IMPLANT_DLL, end: IMPLANT_DLL + 0x3cfff, tag: "VadS", protection: "PAGE_EXECUTE_READWRITE", commit: 61, priv: 1, bytes: hexOf(mz), disasm: mzDis },
  ];
}

// ─── Network endpoints ───────────────────────────────────────────────────────

function network(rnd: () => number): VolConn[] {
  const off = () => 0xd3818a000000 + Math.floor(rnd() * 0x3fffff) * 0x10 + (rnd() < 0.5 ? 0x8 : 0) * 2;
  const L = (proto: string, addr: string, port: number, pid: number, at: string): VolConn => [off(), proto, addr, port, proto.startsWith("UDP") ? "*" : proto === "TCPv6" ? "::" : "0.0.0.0", 0, proto.startsWith("UDP") ? "" : "LISTENING", pid, at];
  const boot = (s: number) => plus(BOOT, s);
  const rows: VolConn[] = [
    L("TCPv4", "0.0.0.0", 135, 932, boot(7)), L("TCPv6", "::", 135, 932, boot(7)),
    L("TCPv4", "0.0.0.0", 445, 4, boot(16)), L("TCPv6", "::", 445, 4, boot(16)), L("TCPv4", LOCAL_IP, 139, 4, boot(19)),
    L("TCPv4", "0.0.0.0", 5040, 2552, boot(48)),
    L("TCPv4", "0.0.0.0", 7680, 2496, boot(212)), L("TCPv6", "::", 7680, 2496, boot(212)),
    L("TCPv4", "0.0.0.0", 49664, 740, boot(6)), L("TCPv6", "::", 49664, 740, boot(6)),
    L("TCPv4", "0.0.0.0", 49665, 584, boot(6)), L("TCPv6", "::", 49665, 584, boot(6)),
    L("TCPv4", "0.0.0.0", 49666, 1320, boot(9)), L("TCPv6", "::", 49666, 1320, boot(9)),
    L("TCPv4", "0.0.0.0", 49667, 1204, boot(10)), L("TCPv6", "::", 49667, 1204, boot(10)),
    L("TCPv4", "0.0.0.0", 49668, 2716, boot(13)), L("TCPv6", "::", 49668, 2716, boot(13)),
    L("TCPv4", "0.0.0.0", 49669, 720, boot(21)), L("TCPv6", "::", 49669, 720, boot(21)),
    L("UDPv4", "0.0.0.0", 123, 2168, boot(30)), L("UDPv6", "::", 123, 2168, boot(30)),
    L("UDPv4", "0.0.0.0", 5353, 1372, boot(19)), L("UDPv6", "::", 5353, 1372, boot(19)), L("UDPv4", "0.0.0.0", 5353, 6304, T("18 07:20:07")),
    L("UDPv4", "0.0.0.0", 5355, 1372, boot(19)), L("UDPv6", "::", 5355, 1372, boot(19)),
    L("UDPv4", LOCAL_IP, 137, 4, boot(19)), L("UDPv4", LOCAL_IP, 138, 4, boot(19)),
    L("UDPv4", "0.0.0.0", 5050, 2552, boot(48)), L("UDPv4", "127.0.0.1", 1900, 3236, boot(40)), L("UDPv4", LOCAL_IP, 1900, 3236, boot(40)),
    L("UDPv4", "127.0.0.1", 58731, 3236, boot(40)), L("UDPv4", "0.0.0.0", 500, 2232, boot(25)), L("UDPv4", "0.0.0.0", 4500, 2232, boot(25)),
    L("UDPv4", "0.0.0.0", 63322, 1372, T("19 10:40:58")),
  ];
  const E = (lport: number, raddr: string, rport: number, state: string, pid: number | null, at: string | null): VolConn => [off(), "TCPv4", LOCAL_IP, lport, raddr, rport, state, pid, at];
  rows.push(
    E(49712, "198.51.100.37", 443, "ESTABLISHED", 2788, boot(33)),
    E(49718, "198.51.100.38", 443, "ESTABLISHED", 3356, boot(41)),
    E(50133, "192.0.2.150", 443, "ESTABLISHED", 6024, T("19 10:31:12")),
    E(50140, "192.0.2.151", 443, "ESTABLISHED", 6024, T("19 10:33:48")),
    E(50122, "192.0.2.150", 443, "TIME_WAIT", null, null),
    E(49981, "198.51.100.120", 443, "ESTABLISHED", 5612, T("19 09:40:17")),
    E(50102, "192.0.2.88", 443, "ESTABLISHED", 6448, T("19 10:22:05")),
    E(50118, "198.51.100.66", 443, "ESTABLISHED", 6448, T("19 10:27:40")),
    E(50151, "198.51.100.9", 443, "SYN_SENT", 6448, T("19 10:41:20")),
    E(50149, "198.51.100.66", 443, "TIME_WAIT", null, null),
    E(49744, "198.51.100.212", 443, "ESTABLISHED", 5848, T("18 07:08:09")),
    E(50087, "198.51.100.214", 443, "CLOSE_WAIT", 3104, T("19 10:00:02")),
    E(50056, "198.51.100.50", 443, "ESTABLISHED", 4652, T("19 09:03:31")),
    E(50061, "192.0.2.200", 443, "ESTABLISHED", 9872, T("19 09:58:09")),
    E(50064, "192.0.2.201", 443, "CLOSED", 9872, T("19 09:58:12")),
    E(50071, "192.0.2.201", 443, "TIME_WAIT", null, null),
    E(49778, "10.100.0.10", 389, "ESTABLISHED", 740, T("19 06:12:44")),
    E(50145, "10.100.0.10", 135, "TIME_WAIT", null, null),
    E(50090, "10.100.0.21", 445, "ESTABLISHED", 4, T("19 10:02:51")),
    // the beacon: one live session and the last few that closed (about every five minutes)
    E(50104, C2, 443, "CLOSED", 6904, T("19 10:18:58")),
    E(50113, C2, 443, "CLOSED", 6904, T("19 10:23:57")),
    E(50126, C2, 443, "CLOSED", 6904, T("19 10:29:00")),
    E(50138, C2, 443, "CLOSED", 6904, T("19 10:34:01")),
    E(50147, C2, 443, "ESTABLISHED", 6904, T("19 10:39:04")),
  );
  return rows;
}

// ─── Services ────────────────────────────────────────────────────────────────

type Svc = [name: string, display: string, pid: number | null, start: string, type: string, imageReg: string | null, dll: string | null];
const AUTO = "SERVICE_AUTO_START", DEMAND = "SERVICE_DEMAND_START", DISABLED = "SERVICE_DISABLED", BOOTS = "SERVICE_BOOT_START", SYSS = "SERVICE_SYSTEM_START";
const SHARE = "SERVICE_WIN32_SHARE_PROCESS", OWN = "SERVICE_WIN32_OWN_PROCESS", KDRV = "SERVICE_KERNEL_DRIVER", FSDRV = "SERVICE_FILE_SYSTEM_DRIVER";
const SH = (k: string) => `%SystemRoot%\\system32\\svchost.exe ${k}`;

function serviceTable(): Svc[] {
  const s: Svc[] = [
    ["BrokerInfrastructure", "Background Tasks Infrastructure Service", 848, AUTO, SHARE, SH("-k DcomLaunch -p"), "%SystemRoot%\\System32\\bisrv.dll"],
    ["DcomLaunch", "DCOM Server Process Launcher", 848, AUTO, SHARE, SH("-k DcomLaunch -p"), "%SystemRoot%\\system32\\rpcss.dll"],
    ["PlugPlay", "Plug and Play", 848, DEMAND, SHARE, SH("-k DcomLaunch -p"), "%SystemRoot%\\system32\\umpnpmgr.dll"],
    ["Power", "Power", 848, AUTO, SHARE, SH("-k DcomLaunch -p"), "%SystemRoot%\\system32\\umpo.dll"],
    ["SystemEventsBroker", "System Events Broker", 848, AUTO, SHARE, SH("-k DcomLaunch -p"), "%SystemRoot%\\System32\\SystemEventsBrokerServer.dll"],
    ["RpcEptMapper", "RPC Endpoint Mapper", 932, AUTO, SHARE, SH("-k RPCSS -p"), "%SystemRoot%\\System32\\RpcEpMap.dll"],
    ["RpcSs", "Remote Procedure Call (RPC)", 932, AUTO, SHARE, SH("-k RPCSS -p"), "%SystemRoot%\\system32\\rpcss.dll"],
    ["LSM", "Local Session Manager", 988, AUTO, SHARE, SH("-k DcomLaunch -p"), "%SystemRoot%\\System32\\lsm.dll"],
    ["gpsvc", "Group Policy Client", 1100, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\gpsvc.dll"],
    ["lmhosts", "TCP/IP NetBIOS Helper", 1124, DEMAND, SHARE, SH("-k LocalServiceNetworkRestricted -p"), "%SystemRoot%\\System32\\lmhsvc.dll"],
    ["BFE", "Base Filtering Engine", 1176, AUTO, SHARE, SH("-k LocalServiceNoNetworkFirewall -p"), "%SystemRoot%\\System32\\bfe.dll"],
    ["mpssvc", "Windows Defender Firewall", 1176, AUTO, SHARE, SH("-k LocalServiceNoNetworkFirewall -p"), "%SystemRoot%\\system32\\mpssvc.dll"],
    ["Schedule", "Task Scheduler", 1204, AUTO, SHARE, SH("-k netsvcs -p"), "%systemroot%\\system32\\schedsvc.dll"],
    ["ProfSvc", "User Profile Service", 1236, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\system32\\profsvc.dll"],
    ["EventSystem", "COM+ Event System", 1264, AUTO, SHARE, SH("-k LocalService -p"), "%SystemRoot%\\system32\\es.dll"],
    ["EventLog", "Windows Event Log", 1320, AUTO, SHARE, SH("-k LocalServiceNetworkRestricted -p"), "%SystemRoot%\\System32\\wevtsvc.dll"],
    ["Themes", "Themes", 1344, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\system32\\themeservice.dll"],
    ["Dnscache", "DNS Client", 1372, AUTO, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\System32\\dnsrslvr.dll"],
    ["SENS", "System Event Notification Service", 1408, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\sens.dll"],
    ["Dhcp", "DHCP Client", 1440, AUTO, SHARE, SH("-k LocalServiceNetworkRestricted -p"), "%SystemRoot%\\system32\\dhcpcore.dll"],
    ["UserManager", "User Manager", 1488, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\usermgr.dll"],
    ["NcbService", "Network Connection Broker", 1532, DEMAND, SHARE, SH("-k LocalSystemNetworkRestricted -p"), "%SystemRoot%\\System32\\ncbservice.dll"],
    ["NlaSvc", "Network Location Awareness", 1580, AUTO, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\System32\\nlasvc.dll"],
    ["nsi", "Network Store Interface Service", 1612, AUTO, SHARE, SH("-k LocalService -p"), "%SystemRoot%\\system32\\nsisvc.dll"],
    ["Winmgmt", "Windows Management Instrumentation", 1648, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\system32\\wbem\\WMIsvc.dll"],
    ["DPS", "Diagnostic Policy Service", 1700, AUTO, SHARE, SH("-k LocalServiceNoNetwork -p"), "%SystemRoot%\\system32\\dps.dll"],
    ["SysMain", "SysMain", 1756, AUTO, SHARE, SH("-k LocalSystemNetworkRestricted -p"), "%SystemRoot%\\system32\\sysmain.dll"],
    ["FontCache", "Windows Font Cache Service", 1808, AUTO, SHARE, SH("-k LocalService -p"), "%SystemRoot%\\system32\\FntCache.dll"],
    ["ShellHWDetection", "Shell Hardware Detection", 1860, AUTO, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\shsvcs.dll"],
    ["TrkWks", "Distributed Link Tracking Client", 1900, AUTO, SHARE, SH("-k LocalSystemNetworkRestricted -p"), "%SystemRoot%\\System32\\trkwks.dll"],
    ["CryptSvc", "Cryptographic Services", 1956, AUTO, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\system32\\cryptsvc.dll"],
    ["WinHttpAutoProxySvc", "WinHTTP Web Proxy Auto-Discovery Service", 2004, DEMAND, SHARE, SH("-k LocalServiceNetworkRestricted -p"), "%SystemRoot%\\system32\\winhttp.dll"],
    ["W32Time", "Windows Time", 2168, DEMAND, SHARE, SH("-k LocalService"), "%systemroot%\\system32\\w32time.dll"],
    ["iphlpsvc", "IP Helper", 2232, AUTO, SHARE, SH("-k NetSvcs -p"), "%SystemRoot%\\System32\\iphlpsvc.dll"],
    ["TabletInputService", "Touch Keyboard and Handwriting Panel Service", 2276, DEMAND, SHARE, SH("-k LocalSystemNetworkRestricted -p"), "%SystemRoot%\\System32\\TabSvc.dll"],
    ["LanmanWorkstation", "Workstation", 2328, AUTO, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\System32\\wkssvc.dll"],
    ["wscsvc", "Security Center", 2440, AUTO, SHARE, SH("-k LocalServiceNetworkRestricted -p"), "%SystemRoot%\\System32\\wscsvc.dll"],
    ["DoSvc", "Delivery Optimization", 2496, AUTO, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\system32\\dosvc.dll"],
    ["CDPSvc", "Connected Devices Platform Service", 2552, AUTO, SHARE, SH("-k LocalService -p"), "%SystemRoot%\\System32\\CDPSvc.dll"],
    ["AudioEndpointBuilder", "Windows Audio Endpoint Builder", 2608, AUTO, SHARE, SH("-k LocalSystemNetworkRestricted -p"), "%SystemRoot%\\System32\\AudioEndpointBuilder.dll"],
    ["Audiosrv", "Windows Audio", 2652, AUTO, SHARE, SH("-k LocalServiceNetworkRestricted -p"), "%SystemRoot%\\System32\\Audiosrv.dll"],
    ["Appinfo", "Application Information", 2700, DEMAND, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\appinfo.dll"],
    ["StateRepository", "State Repository Service", 2756, DEMAND, SHARE, SH("-k appmodel -p"), "%windir%\\system32\\windows.staterepository.dll"],
    ["UsoSvc", "Update Orchestrator Service", 2904, AUTO, SHARE, SH("-k netsvcs -p"), "%systemroot%\\system32\\usosvc.dll"],
    ["PcaSvc", "Program Compatibility Assistant Service", 2992, AUTO, SHARE, SH("-k LocalSystemNetworkRestricted -p"), "%SystemRoot%\\System32\\pcasvc.dll"],
    ["DispBrokerDesktopSvc", "Display Policy Service", 3048, AUTO, SHARE, SH("-k LocalService -p"), "%SystemRoot%\\System32\\DispBroker.Desktop.dll"],
    ["SSDPSRV", "SSDP Discovery", 3236, DEMAND, SHARE, SH("-k LocalServiceAndNoImpersonation -p"), "%SystemRoot%\\System32\\ssdpsrv.dll"],
    ["CDPUserSvc_4c1f2", "Connected Devices Platform User Service_4c1f2", 4604, AUTO, SHARE, SH("-k UnistackSvcGroup"), "%SystemRoot%\\System32\\CDPUserSvc.dll"],
    ["WpnUserService_4c1f2", "Windows Push Notifications User Service_4c1f2", 4652, AUTO, SHARE, SH("-k UnistackSvcGroup"), "%SystemRoot%\\System32\\WpnUserService.dll"],
    ["wuauserv", "Windows Update", 9872, DEMAND, SHARE, SH("-k netsvcs -p"), "%systemroot%\\system32\\wuaueng.dll"],
    ["KeyIso", "CNG Key Isolation", 740, DEMAND, SHARE, "%SystemRoot%\\system32\\lsass.exe", "%SystemRoot%\\System32\\keyiso.dll"],
    ["SamSs", "Security Accounts Manager", 740, AUTO, SHARE, "%SystemRoot%\\system32\\lsass.exe", null],
    ["VaultSvc", "Credential Manager", 740, DEMAND, SHARE, "%SystemRoot%\\system32\\lsass.exe", "%SystemRoot%\\System32\\vaultsvc.dll"],
    ["Spooler", "Print Spooler", 2716, AUTO, OWN, "%SystemRoot%\\System32\\spoolsv.exe", null],
    ["CSFalconService", "CrowdStrike Falcon Sensor Service", 2788, AUTO, OWN, "\"C:\\Program Files\\CrowdStrike\\CSFalconService.exe\"", null],
    ["ClickToRunSvc", "Microsoft Office Click-to-Run Service", 2836, AUTO, OWN, "\"C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe\" /service", null],
    ["RtkAudioUniversalService", "Realtek Audio Universal Service", 2868, AUTO, OWN, "\"C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_8f3f7a0d1e2b0d53\\RtkAudUService64.exe\"", null],
    ["WinDefend", "Microsoft Defender Antivirus Service", 2944, AUTO, OWN, "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\MsMpEng.exe\"", null],
    ["MDLinkUpdate", "MDLink Update Service", 3104, AUTO, OWN, `"${MDLINK}\\MDLinkUpdater.exe" -service`, null],
    ["WdNisSvc", "Microsoft Defender Antivirus Network Inspection Service", 4120, DEMAND, OWN, "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25090.3009-0\\NisSrv.exe\"", null],
    ["WSearch", "Windows Search", 5040, AUTO, OWN, "%systemroot%\\system32\\SearchIndexer.exe /Embedding", null],
    ["SgrmBroker", "System Guard Runtime Monitor Broker", 4472, AUTO, OWN, "%SystemRoot%\\system32\\SgrmBroker.exe", null],
    ["SecurityHealthService", "Windows Security Service", 3988, DEMAND, OWN, "%SystemRoot%\\system32\\SecurityHealthService.exe", null],
    // installed, not running
    ["AppReadiness", "App Readiness", null, DEMAND, SHARE, SH("-k AppReadiness -p"), "%SystemRoot%\\system32\\AppReadiness.dll"],
    ["AppXSvc", "AppX Deployment Service (AppXSVC)", null, DEMAND, SHARE, SH("-k wsappx -p"), "%SystemRoot%\\system32\\appxdeploymentserver.dll"],
    ["BITS", "Background Intelligent Transfer Service", null, DEMAND, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\qmgr.dll"],
    ["defragsvc", "Optimize drives", null, DEMAND, OWN, SH("-k defragsvc"), "%SystemRoot%\\System32\\defragsvc.dll"],
    ["edgeupdate", "Microsoft Edge Update Service (edgeupdate)", null, AUTO, OWN, "\"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\" /svc", null],
    ["edgeupdatem", "Microsoft Edge Update Service (edgeupdatem)", null, DEMAND, OWN, "\"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\" /medsvc", null],
    ["Fax", "Fax", null, DEMAND, OWN, "%systemroot%\\system32\\fxssvc.exe", null],
    ["msiserver", "Windows Installer", null, DEMAND, OWN, "%systemroot%\\system32\\msiexec.exe /V", null],
    ["RemoteRegistry", "Remote Registry", null, DISABLED, SHARE, SH("-k localService -p"), "%SystemRoot%\\system32\\regsvc.dll"],
    ["seclogon", "Secondary Logon", null, DEMAND, SHARE, SH("-k netsvcs -p"), "%windir%\\system32\\seclogon.dll"],
    ["sppsvc", "Software Protection", null, AUTO, OWN, "%SystemRoot%\\system32\\sppsvc.exe", null],
    ["TermService", "Remote Desktop Services", null, DEMAND, SHARE, SH("-k NetworkService"), "%SystemRoot%\\System32\\termsrv.dll"],
    ["TrustedInstaller", "Windows Modules Installer", null, DEMAND, OWN, "%SystemRoot%\\servicing\\TrustedInstaller.exe", null],
    ["VSS", "Volume Shadow Copy", null, DEMAND, OWN, "%systemroot%\\system32\\vssvc.exe", null],
    ["WerSvc", "Windows Error Reporting Service", null, DEMAND, SHARE, SH("-k WerSvcGroup"), "%SystemRoot%\\System32\\WerSvc.dll"],
    ["WinRM", "Windows Remote Management (WS-Management)", null, DEMAND, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\system32\\WsmSvc.dll"],
    ["WebClient", "WebClient", null, DEMAND, SHARE, SH("-k LocalService -p"), "%SystemRoot%\\System32\\webclnt.dll"],
    ["wlidsvc", "Microsoft Account Sign-in Assistant", null, DEMAND, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\system32\\wlidsvc.dll"],
    ["MapsBroker", "Downloaded Maps Manager", null, DISABLED, SHARE, SH("-k NetworkService -p"), "%SystemRoot%\\System32\\moshost.dll"],
    ["lfsvc", "Geolocation Service", null, DISABLED, SHARE, SH("-k netsvcs -p"), "%SystemRoot%\\System32\\lfsvc.dll"],
    ["RetailDemo", "Retail Demo Service", null, DISABLED, SHARE, SH("-k rdxgroup"), "%SystemRoot%\\system32\\RDXService.dll"],
    ["WMPNetworkSvc", "Windows Media Player Network Sharing Service", null, DISABLED, OWN, "\"%PROGRAMFILES%\\Windows Media Player\\wmpnetwk.exe\"", null],
    ["diagnosticshub.standardcollector.service", "Microsoft (R) Diagnostics Hub Standard Collector Service", null, DEMAND, OWN, "%SystemRoot%\\system32\\DiagSvcs\\DiagnosticsHub.StandardCollector.Service.exe", null],
    ["vds", "Virtual Disk", null, DEMAND, OWN, "%SystemRoot%\\System32\\vds.exe", null],
    ["MDLinkCrashSvc", "MDLink Crash Reporter", null, DEMAND, OWN, `"${MDLINK}\\MDLinkCrashReporter.exe" -service`, null],
    // drivers
    ["ACPI", "Microsoft ACPI Driver", -1, BOOTS, KDRV, "System32\\drivers\\ACPI.sys", null],
    ["AFD", "Ancillary Function Driver for Winsock", -1, SYSS, KDRV, "\\SystemRoot\\system32\\drivers\\afd.sys", null],
    ["CSAgent", "CrowdStrike Falcon", -1, SYSS, KDRV, "System32\\drivers\\CrowdStrike\\csagent.sys", null],
    ["disk", "Disk Driver", -1, BOOTS, KDRV, "System32\\drivers\\disk.sys", null],
    ["mountmgr", "Mount Point Manager", -1, BOOTS, KDRV, "System32\\drivers\\mountmgr.sys", null],
    ["NetBT", "NetBT", -1, SYSS, KDRV, "System32\\DRIVERS\\netbt.sys", null],
    ["Ntfs", "Ntfs", -1, DEMAND, FSDRV, null, null],
    ["pci", "PCI Bus Driver", -1, BOOTS, KDRV, "System32\\drivers\\pci.sys", null],
    ["Tcpip", "TCP/IP Protocol Driver", -1, BOOTS, KDRV, "System32\\drivers\\tcpip.sys", null],
    ["volmgr", "Volume Manager Driver", -1, BOOTS, KDRV, "System32\\drivers\\volmgr.sys", null],
    ["WdFilter", "Microsoft Defender Antivirus Mini-Filter Driver", -1, BOOTS, FSDRV, "system32\\drivers\\wd\\WdFilter.sys", null],
    ["winpmem", "winpmem", -1, DEMAND, KDRV, "\\??\\C:\\Users\\ADM~1.BRU\\AppData\\Local\\Temp\\pmeA2F1.tmp", null],
  ];
  return s;
}

function services(rnd: () => number): VolService[] {
  const rows = serviceTable().sort((a, b) => a[0].toLowerCase().localeCompare(b[0].toLowerCase()));
  let order = 0, off = 0x1d6e2a0e000;
  return rows.map(([name, display, pid, start, type, reg, dll]) => {
    order += 1 + Math.floor(rnd() * 4);
    off += 0x80 + Math.floor(rnd() * 24) * 0x10;
    const driver = type === KDRV || type === FSDRV;
    const running = pid !== null;
    const binary = !running ? null : driver ? (type === FSDRV ? `\\FileSystem\\${name}` : `\\Driver\\${name}`) : (reg ?? "")
      .replace(/^%SystemRoot%|^%systemroot%|^%windir%/i, "C:\\WINDOWS").replace(/^C:\\WINDOWS\\system32\\svchost\.exe/i, "C:\\WINDOWS\\system32\\svchost.exe");
    return [off, order, driver || !running ? null : pid, start, running ? "SERVICE_RUNNING" : "SERVICE_STOPPED", type, name, display, binary, reg, dll] as VolService;
  });
}

// ─── Files ───────────────────────────────────────────────────────────────────

function fileObjects(rnd: () => number, cat: Record<string, [string, string, number, number]>): [number, string, number][] {
  const names = new Map<string, number>();
  const add = (p: string, size: number) => { if (!names.has(p)) names.set(p, size); };
  for (const [, full, , size] of Object.values(cat)) {
    if (!/^[A-Za-z]:\\/.test(full)) continue;
    if (full.startsWith("E:\\")) continue;
    add(full.slice(2).replace(/^\\WINDOWS\\SYSTEM32\\/i, "\\Windows\\System32\\").replace(/^\\WINDOWS\\/i, "\\Windows\\").replace(/^\\windows\\system32\\/, "\\Windows\\System32\\"), Math.max(4096, size - 0x1800 - Math.floor(rnd() * 0x800)));
  }
  const U = `\\Users\\${USER}`;
  const extra: [string, number][] = [
    ["\\Windows\\System32\\config\\SOFTWARE", 104595456], ["\\Windows\\System32\\config\\SYSTEM", 20447232], ["\\Windows\\System32\\config\\SAM", 65536],
    ["\\Windows\\System32\\config\\SECURITY", 65536], ["\\Windows\\System32\\config\\DEFAULT", 524288], ["\\Windows\\System32\\config\\SOFTWARE.LOG1", 1048576],
    [`${U}\\NTUSER.DAT`, 3145728], [`${U}\\ntuser.dat.LOG1`, 262144], [`${U}\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat`, 1835008],
    ["\\Windows\\ServiceProfiles\\LocalService\\NTUSER.DAT", 262144], ["\\Windows\\ServiceProfiles\\NetworkService\\NTUSER.DAT", 262144],
    ["\\Windows\\System32\\winevt\\Logs\\Security.evtx", 20975616], ["\\Windows\\System32\\winevt\\Logs\\System.evtx", 20975616], ["\\Windows\\System32\\winevt\\Logs\\Application.evtx", 20975616],
    ["\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-PowerShell%4Operational.evtx", 15798272], ["\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-TaskScheduler%4Operational.evtx", 1118208],
    ["\\Windows\\System32\\drivers\\etc\\hosts", 824], ["\\Windows\\System32\\en-US\\svchost.exe.mui", 3072], ["\\Windows\\System32\\en-US\\KernelBase.dll.mui", 337920],
    ["\\Windows\\System32\\rundll32.exe", 71680], ["\\Windows\\System32\\drivers\\CrowdStrike\\csagent.sys", 3284992], ["\\Windows\\System32\\LogFiles\\WMI\\RtBackup\\EtwRTDiagLog.etl", 1048576],
    ["\\pagefile.sys", 2550136832], ["\\swapfile.sys", 268435456], ["\\$Directory", 0], ["\\$Mft", 0], ["\\$LogFile", 0], ["\\Windows\\Fonts\\segoeui.ttf", 1033284], ["\\Windows\\Fonts\\consola.ttf", 459180],
    ["\\Windows\\Prefetch\\WINWORD.EXE-0B84F1E3.pf", 41216], ["\\Windows\\Prefetch\\RUNDLL32.EXE-3F4AC9E2.pf", 19904], ["\\Windows\\Prefetch\\OUTLOOK.EXE-A4D6C9F1.pf", 68404], ["\\Windows\\Prefetch\\MSEDGE.EXE-37D25F9A.pf", 85210],
    [`${U}\\AppData\\Local\\Microsoft\\Outlook\\${USER}@quantumbank.ch.ost`, 2117730304], [`${U}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\Q4 FX Hedging Limits.docm`, 48211],
    [`${U}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\~$ FX Hedging Limits.docm`, 162], [`${U}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ`, 0],
    [`${U}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\Nov_Settlement_Calendar.pdf`, 218734],
    [`${U}\\AppData\\Roaming\\Microsoft\\Templates\\Normal.dotm`, 20123], [`${U}\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll`, 218624], [`${U}\\AppData\\Local\\Microsoft\\DeviceSync`, 0],
    [`${U}\\OneDrive - QuantumBank\\Treasury\\Liquidity\\2026-11 Daily Liquidity.xlsx`, 1874211], [`${U}\\OneDrive - QuantumBank\\Treasury\\Hedging\\FX Forward Book Q4.xlsx`, 962318],
    [`${U}\\Downloads\\MDLink_Release_Notes_7.4.pdf`, 402113], [`${U}\\Desktop\\desktop.ini`, 282], [`${U}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe`, 3812424],
    [`${U}\\AppData\\Local\\Microsoft\\OneDrive\\25.201.1012.0002\\FileCoAuthLib64.dll`, 641096], [`${U}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History`, 3407872],
    [`${U}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Network\\Cookies`, 393216], [`${U}\\AppData\\Local\\Temp\\MDLink\\mdlink-20261119.log`, 772410],
    [`${U}\\AppData\\Local\\Microsoft\\Office\\16.0\\OfficeFileCache\\CentralTable.accdb`, 1052672], [`${U}\\AppData\\Local\\Microsoft\\Windows\\Explorer\\iconcache_32.db`, 1048576],
    [`${U}\\AppData\\Local\\Temp\\{F2A6C2C1-7E4A-4C3B-9D8E-1B2C3D4E5F60} - OProcSessId.dat`, 16], [`${U}\\AppData\\Roaming\\Microsoft\\Word\\STARTUP`, 0],
    ["\\Program Files\\Meridian Data\\MDLink\\MDLinkUpdater.exe.config", 2214], ["\\ProgramData\\Meridian Data\\MDLink\\updates\\MDLink.Core.7.4.2.nupkg", 1844512],
    ["\\ProgramData\\Microsoft\\Windows Defender\\Scans\\mpenginedb.db", 2240512], ["\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb", 33554432],
    ["\\IR-2026-1119\\WKS-QB-048.raw", 0], ["\\winpmem_mini_x64_rc2.exe", 440832],
  ];
  for (const [p, s] of extra) add(p, s);
  return [...names].map(([name, size]) => [0x1a2c0000 + Math.floor(rnd() * 0x3ffff) * 0x10 * 2 + Math.floor(rnd() * 0x200000) * 0x1000, name, size] as [number, string, number]);
}

// ─── Registry ────────────────────────────────────────────────────────────────

const HIVES: [number, string][] = [
  [0xb20c4a26f000, ""], [0xb20c4a28b000, "\\REGISTRY\\MACHINE\\SYSTEM"], [0xb20c4a2f8000, "\\REGISTRY\\MACHINE\\HARDWARE"],
  [0xb20c4b0e2000, "\\Device\\HarddiskVolume1\\EFI\\Microsoft\\Boot\\BCD"], [0xb20c4b1c6000, "\\SystemRoot\\System32\\Config\\DEFAULT"],
  [0xb20c4b1e1000, "\\SystemRoot\\System32\\Config\\SECURITY"], [0xb20c4b2a4000, "\\SystemRoot\\System32\\Config\\SOFTWARE"],
  [0xb20c4b3d2000, "\\SystemRoot\\System32\\Config\\SAM"], [0xb20c4c0f9000, "\\??\\C:\\Windows\\ServiceProfiles\\NetworkService\\NTUSER.DAT"],
  [0xb20c4c1a3000, "\\??\\C:\\Windows\\ServiceProfiles\\LocalService\\NTUSER.DAT"], [0xb20c4cd8e000, `\\??\\C:\\Users\\${USER}\\ntuser.dat`],
  [0xb20c4cd91000, `\\??\\C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat`],
];
const NTUSER = 0xb20c4cd8e000, SOFTWARE = 0xb20c4b2a4000, DEFAULT = 0xb20c4b1c6000;

function registry(): VolKey[] {
  const CV = "Software\\Microsoft\\Windows\\CurrentVersion";
  return [
    { hive: NTUSER, path: "", lw: T("19 10:36:31"), values: [], subkeys: [["AppEvents", "2025-03-04T08:12:40Z"], ["Console", "2025-03-04T08:12:40Z"], ["Control Panel", "2026-11-02T07:44:10Z"], ["Environment", "2025-03-04T08:13:02Z"], ["EUDC", "2025-03-04T08:12:41Z"], ["Keyboard Layout", "2025-03-04T08:12:40Z"], ["Network", "2026-10-28T06:58:13Z"], ["Printers", "2026-09-16T12:20:33Z"], ["Software", T("19 10:36:31")], ["System", "2025-03-04T08:12:40Z"], ["Volatile Environment", T("18 07:05:21")]] },
    { hive: NTUSER, path: CV, lw: T("19 09:40:16"), values: [], subkeys: [["Explorer", T("19 10:36:31")], ["Group Policy", T("18 07:05:24")], ["Internet Settings", T("19 08:44:52")], ["Policies", "2025-03-04T08:13:07Z"], ["Run", T("18 09:14:55")], ["RunOnce", "2026-10-02T15:21:09Z"], ["Search", T("18 07:05:31")], ["Shell Extensions", "2026-06-11T09:03:58Z"]] },
    { hive: NTUSER, path: `${CV}\\Run`, lw: T("18 09:14:55"), values: [
      ["OneDrive", "REG_SZ", `"C:\\Users\\${USER}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background`],
      ["MicrosoftEdgeAutoLaunch_6C1E7B5F8A2D4E9C0B3A1F7D2E8C4B6A", "REG_SZ", `"${EDGE}" --no-startup-window --win-session-start`],
      ["DeviceSyncHost", "REG_SZ", `C:\\Windows\\System32\\rundll32.exe "${LOADER}",InitSync`],
    ] },
    { hive: NTUSER, path: `${CV}\\RunOnce`, lw: "2026-10-02T15:21:09Z", values: [] },
    { hive: SOFTWARE, path: "", lw: "2026-11-12T03:14:52Z", values: [], subkeys: [["Classes", "2026-11-12T03:14:52Z"], ["Clients", "2025-03-04T07:58:19Z"], ["CrowdStrike", "2026-10-21T02:03:11Z"], ["DefaultUserEnvironment", "2019-12-07T09:14:52Z"], ["Intel", "2025-03-04T07:41:55Z"], ["Meridian Data", "2026-10-29T16:40:02Z"], ["Microsoft", "2026-11-12T03:14:51Z"], ["ODBC", "2025-03-04T07:59:20Z"], ["OEM", "2019-12-07T09:14:52Z"], ["Partner", "2019-12-07T09:14:52Z"], ["Policies", "2026-11-03T05:12:48Z"], ["RegisteredApplications", "2026-06-11T09:04:13Z"], ["Setup", "2025-03-04T07:44:02Z"], ["WOW6432Node", "2026-10-29T16:40:01Z"]] },
    { hive: SOFTWARE, path: "Microsoft\\Windows\\CurrentVersion\\Run", lw: "2026-09-14T11:02:37Z", values: [
      ["SecurityHealth", "REG_EXPAND_SZ", "%windir%\\system32\\SecurityHealthSystray.exe"],
      ["RtkAudUService", "REG_SZ", "\"C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\realtekservice.inf_amd64_8f3f7a0d1e2b0d53\\RtkAudUService64.exe\" -background"],
    ] },
    { hive: SOFTWARE, path: "Microsoft\\Windows\\CurrentVersion\\RunOnce", lw: "2026-11-12T03:20:44Z", values: [] },
    { hive: DEFAULT, path: `${CV}\\Run`, lw: "2019-12-07T09:15:07Z", values: [] },
  ];
}

// ─── The image ───────────────────────────────────────────────────────────────

const SEED = 0x5ec0d5c;

export function buildSecondSvchostMemory(): VolMemory {
  const rnd = mulberry32(SEED);
  buildSets();
  const cat = moduleCatalog(SEED ^ 0x3a7);
  // pslist walks ActiveProcessLinks: System first, then every process in the order it was created.
  const all = processes();
  const ps = [all[0], ...all.slice(1).sort((a, b) => Date.parse(a.at) - Date.parse(b.at))];
  const offs = new Set<number>();
  const procs: VolProc[] = ps.map(p => {
    let off: number;
    do { off = 0xd3818a000000 + (0x200000 + Math.floor(rnd() * 0x1ffff)) * 0x80 + [0x80, 0x0c0, 0x040][Math.floor(rnd() * 3)]; } while (offs.has(off));
    offs.add(off);
    const exeKey = EXE_OF[p.name];
    let mods = p.mods;
    if (mods === "svc" && exeKey) { SETS[`svc:${exeKey}`] = [`exe:${exeKey}`, ...SVC]; mods = `svc:${exeKey}`; }
    if (mods === "gui" && p.path) {
      const key = p.path.split("\\").pop()!.toLowerCase().replace("useroobebroker.exe", "userobebroker.exe");
      if (cat[`exe:${key}`]) { SETS[`gui:${key}`] = [`exe:${key}`, ...GUI]; mods = `gui:${key}`; }
    }
    if (mods === "mpeng") { const k = p.name.toLowerCase(); SETS[`mpeng:${k}`] = [`exe:${k}`, ...SETS.mpeng]; mods = `mpeng:${k}`; }
    if (mods === "falcon") { const k = p.name.toLowerCase(); SETS[`falcon:${k}`] = [`exe:${k}`, ...SETS.falcon]; mods = `falcon:${k}`; }
    if (mods === "office") { const k = p.name.toLowerCase(); SETS[`office:${k}`] = [`exe:${k}`, ...SETS.office]; mods = `office:${k}`; }
    const listed = p.listed !== false;
    const v: VolProc = {
      pid: p.pid, ppid: p.ppid, name: p.name, off, threads: p.thr, session: p.sess, create: p.at, listed,
      ...(p.exit ? { exit: p.exit } : {}),
      ...(listed && !p.exit && p.cmd ? { cmd: p.cmd } : {}),
      ...(listed && !p.exit && p.path ? { path: p.path } : {}),
      ...(auditPath(p) ? { audit: auditPath(p) } : {}),
      ...(listed && !p.exit && mods ? { mods } : {}),
      ...(listed && !p.exit && p.extra ? { extra: p.extra } : {}),
      ...(p.tok ? { sids: p.tok } : {}),
      ...(p.tok === "user" ? { user: USER_SID } : p.tok === "admin" ? { user: ADMIN_SID } : {}),
      ...(listed && !p.exit && p.handles ? { handles: p.handles } : {}),
    };
    return v;
  });
  // Handle sets are per process: each gets its own copy, with its own thread ids.
  const handleSets: Record<string, [string, number, string][]> = {};
  for (const p of procs) if (p.handles) {
    const k = `${p.handles}:${p.pid}`;
    const tid = p.pid + 4 + (p.pid % 7) * 4;
    handleSets[k] = HANDLE_SETS[p.handles].map(([t, a, n]) => [t, a, n.replace("$TID2", String(tid + 24)).replace("$TID", String(tid))] as [string, number, string]);
    p.handles = k;
  }
  const usedSets = new Set(procs.map(p => p.mods).filter(Boolean) as string[]);
  const modSets: Record<string, string[]> = {};
  for (const k of usedSets) modSets[k] = SETS[k];
  const sidSets: Record<string, [string, string][]> = SID_SETS;
  return {
    framework: "2.7.0",
    os: {
      kernelBase: 0xf8023a200000, dtb: 0x1ad000, kdvb: 0xf8023ae0f400, processors: 8, systemTime: SYSTEM_TIME, systemRoot: "C:\\WINDOWS",
      symbols: "file:///opt/volatility3/volatility3/symbols/windows/ntkrnlmp.pdb/7A4F2C9B1D3E4F5A8B6C0D2E1F3A5B7C-1.json.xz",
      peTimeDateStamp: "Mon Aug 19 04:31:56 2052",
    },
    procs, modules: cat, modSets, vads: vads(), net: network(rnd), services: services(rnd), files: fileObjects(rnd, cat),
    sidSets, handleSets, hives: HIVES, keys: registry(),
  };
}

const SIZE = 18253611008;

function placeholder(): string {
  // The first 4 KiB of physical memory: mostly zero, with the low-memory structures a raw dump starts with.
  const rnd = mulberry32(SEED ^ 0x91);
  let s = "";
  for (let i = 0; i < 4096; i++) s += String.fromCharCode(i < 1024 ? (i % 4 === 3 ? 0xf0 : Math.floor(rnd() * 256)) : rnd() < 0.08 ? Math.floor(rnd() * 256) : 0);
  return s;
}

export function buildSecondSvchost(): MachineImage {
  const mem = buildSecondSvchostMemory();
  const raw = placeholder();
  const bytes = latin1(raw);
  const sha = sha256(bytes), md = md5(bytes);
  const note = `QuantumBank Corp. - IT Security - Memory acquisition record
Case:        IR-2026-1119-03
Host:        ${HOST} (Treasury, Zurich HQ, 4th floor)   IP ${LOCAL_IP}
User:        QUANTUMBANK\\${USER} (logged on, session 1, screen locked on arrival)
OS:          Windows 10 Enterprise 22H2 (build 19045), x64, 16 GB RAM
Collected:   2026-11-19 10:38:44 UTC to 10:42:31 UTC, live, at the desk
By:          l.brunner (IT Security), elevated prompt with QUANTUMBANK\\adm.l.brunner
Tool:        WinPmem 4.0.rc1 (winpmem_mini_x64_rc2.exe), run from evidence USB
             drive E: (serial QB-IR-USB-07), raw output, driver loaded from %TEMP%
Command:     winpmem_mini_x64_rc2.exe E:\\IR-2026-1119\\WKS-QB-048.raw
Output:      WKS-QB-048.raw, copied to the evidence share as mem.raw
Size:        ${SIZE} bytes (physical address space including device holes)
SHA-256:     ${sha}
MD5:         ${md}
Network:     left connected during capture (decision: P. Meier, 10:30 UTC), host
             isolated in Falcon at 10:44 UTC, after the capture finished
Notes:       Before the capture the user unlocked the screen; nothing else was
             opened or closed. The acquisition itself appears in the image
             (cmd.exe, conhost.exe, winpmem_mini_x64_rc2.exe and its driver).
             All times UTC. Workstation clock NTP-synchronized to the domain.
`;
  const f = (content: string, o: Partial<MachineFile> = {}): MachineFile => ({ content, ...o });
  const files: Record<string, MachineFile> = {
    [`${BASE}/mem.raw`]: f(raw, { binary: true, records: mem, size: SIZE, magic: "data", owner: "l.brunner:ir", mode: "-r--r-----", mtime: "2026-11-19T10:42:31Z" }),
    [`${BASE}/acquisition.txt`]: f(note, { owner: "l.brunner:ir", mode: "-r--r-----", mtime: "2026-11-19T10:49:05Z" }),
    "/home/analyst/README": f("Scratch space for your own notes and output files: /tmp (it lasts while this room is open).\nThe case evidence is mounted read-only at /cases/second-svchost.\nVolatility 3 is installed as `vol`. Plugin output is long: pipe it into grep, or save it with > /tmp/name.txt.\n", { owner: "analyst", mtime: "2026-11-19T12:50:00Z" }),
  };
  return {
    id: "second-svchost",
    host: "casebench",
    user: "analyst",
    home: "/home/analyst",
    cwd: BASE,
    now: "2026-11-19T13:20:00Z",
    uid: 1000,
    groups: "1000(analyst),1002(ir)",
    kernel: "5.15.0-91-generic",
    tools: ["vol", "vol.py"],
    banner: [
      "CaseBench analysis workstation (Ubuntu 22.04 base, isolated from the network)",
      "Case SECOND SVCHOST: evidence mounted read-only at /cases/second-svchost",
      "Volatility 3 is installed as 'vol'. Scratch space: /tmp. Type 'help' for the tools.",
    ].join("\n"),
    dirs: {
      "/cases": { mtime: "2026-11-19T12:48:10Z", owner: "root:root", mode: "drwxr-xr-x" },
      [BASE]: { mtime: "2026-11-19T10:49:05Z", owner: "l.brunner:ir", mode: "dr-xr-x---" },
      "/tmp": { mtime: "2026-11-19T13:18:00Z", owner: "root:root", mode: "drwxrwxrwt" },
      "/home/analyst": { mtime: "2026-11-19T12:50:00Z", owner: "analyst:analyst", mode: "drwxr-x---" },
    },
    files,
  };
}

/** For tests: the anchors the generator built the story around. */
export const SECOND_SVCHOST_INTERNAL = { IMPLANT_DLL, IMPLANT_STUB, JIT_STUBS, JIT_CODE, C2, LOADER, DOC, USER_SID };
