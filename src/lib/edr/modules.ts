/**
 * Loaded modules (DLLs) of a process, as the EDR's image-load telemetry shows them
 * (Sysmon Event 7 ImageLoaded / Signed / Signature, Defender DeviceImageLoadEvents,
 * Sysinternals ListDLLs). Every user-mode Windows process loads the same core system
 * DLLs; what the process does adds more (a process that talks to the network loads the
 * socket and TLS stack, PowerShell loads the CLR and AMSI). The case's own suspicious
 * DLL is layered on top from the process's `modules` field.
 *
 * Nothing is labelled malicious. The tell the analyst has to find is an UNSIGNED module
 * loaded from a user-writable path (AppData/Temp), or a system DLL name loaded from the
 * application's own folder instead of System32 (DLL side-loading). Base addresses and
 * sizes are deterministic placeholders, never random (T3V-007): a DLL has ONE base and ONE
 * SizeOfImage per host (Windows relocates a DLL once per boot and maps it at the same address in
 * every process), inside the 64-bit user-mode range (below 0x7FFF'FFFFFFFF, 128 TB on Windows 8.1+:
 * https://learn.microsoft.com/en-us/windows/win32/memory/memory-limits-for-windows-releases),
 * 64 KB-aligned, with system DLLs in the 0x7FF8..0x7FFF high range and EXE images around 0x7FF6.
 * The list starts with the process's own image and follows the loader's order (ntdll, KERNEL32,
 * KERNELBASE, ...), as Volatility's windows.dlllist walks InLoadOrderModuleList
 * (volatility3/framework/plugins/windows/dlllist.py: `for entry in proc.load_order_modules()`).
 */
import type { EdrFileFact, EdrModule, EdrProcess } from "./investigations";
import { knownPublisher, UNKNOWN_PUBLISHER } from "./publisher";

function fnv(s: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  return h >>> 0;
}
const hex64 = (hi: number, lo: number) => `0x${hi.toString(16)}${(lo >>> 0).toString(16).padStart(8, "0")}`;
/** A DLL's base on this host: the 0x7FF8..0x7FFF high range, 64 KB aligned; the same in every process. */
function dllBase(host: string, path: string): string {
  const h = fnv(`${host.toLowerCase()}|${path.toLowerCase()}`);
  return hex64(0x7ff8 + (h % 8), (fnv(`${h}lo`) & 0xffff0000) >>> 0);
}
/** An EXE image's base (0x7FF6/0x7FF7 range, below the DLLs), the same for one image on one host. */
function exeBase(host: string, path: string): string {
  const h = fnv(`exe|${host.toLowerCase()}|${path.toLowerCase()}`);
  return hex64(0x7ff6 + (h % 2), (fnv(`${h}lo`) & 0xffff0000) >>> 0);
}
// SizeOfImage of the inbox DLLs, page aligned (deterministic placeholders in the real ballpark of a
// current Windows 11 build; one value per DLL, never per process).
const KNOWN_SIZE: Record<string, number> = {
  "ntdll.dll": 0x1f8000, "kernel32.dll": 0xc4000, "kernelbase.dll": 0x3a5000, "msvcrt.dll": 0xa7000, "ucrtbase.dll": 0x11b000,
  "rpcrt4.dll": 0x116000, "combase.dll": 0x388000, "sechost.dll": 0xa8000, "advapi32.dll": 0xb3000, "bcryptprimitives.dll": 0x83000,
  "user32.dll": 0x1ae000, "win32u.dll": 0x27000, "gdi32.dll": 0x2c000, "gdi32full.dll": 0x11a000, "shell32.dll": 0x76e000,
  "shcore.dll": 0xf4000, "shlwapi.dll": 0x5e000, "imm32.dll": 0x32000, "ws2_32.dll": 0x71000, "mswsock.dll": 0x6a000,
  "dnsapi.dll": 0xcc000, "iphlpapi.dll": 0x34000, "nsi.dll": 0xd000, "crypt32.dll": 0x17a000, "cryptsp.dll": 0x1c000,
  "rsaenh.dll": 0x34000, "wininet.dll": 0x484000, "winhttp.dll": 0x11b000, "schannel.dll": 0x95000, "ncrypt.dll": 0x2b000,
  "clr.dll": 0x9a4000, "clrjit.dll": 0x197000, "mscoreei.dll": 0x9e000, "mscoree.dll": 0x65000, "amsi.dll": 0x1a000,
  "system.management.automation.dll": 0x1f1a000, "lsasrv.dll": 0x1b4000, "samsrv.dll": 0x152000, "msv1_0.dll": 0x92000,
  "kerberos.dll": 0x13e000, "wdigest.dll": 0x3a000, "tspkg.dll": 0x1f000, "cloudap.dll": 0x84000, "negoexts.dll": 0x2f000,
  "pku2u.dll": 0x44000, "cryptdll.dll": 0x17000, "mpsvc.dll": 0x2c4000, "mpclient.dll": 0x1b6000, "mprtp.dll": 0x53000,
  "mpoav.dll": 0x7e000, "mpengine.dll": 0x1468000,
};
/** SizeOfImage of a module (hex): the known one, else a page-aligned placeholder fixed by its path. */
export function imageSize(path: string, fileSize?: number): string {
  const name = (path.split("\\").pop() ?? path).toLowerCase();
  const n = KNOWN_SIZE[name] ?? (fileSize ? Math.ceil((fileSize + 0x1000) / 0x1000) * 0x1000 : (0x10 + (fnv(path.toLowerCase()) % 0x900)) * 0x1000);
  return `0x${n.toString(16)}`;
}

const S32 = "C:\\Windows\\System32\\";
const MSWIN = "Microsoft Windows";
const NETFX = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\";

// The loader's order: ntdll, then KERNEL32 and KERNELBASE, then the rest.
const CORE = ["ntdll.dll", "KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "ucrtbase.dll", "RPCRT4.dll",
  "combase.dll", "sechost.dll", "ADVAPI32.dll", "bcryptPrimitives.dll"];
// Added by anything with a window / shell integration.
const UI = ["USER32.dll", "win32u.dll", "GDI32.dll", "gdi32full.dll", "SHELL32.dll", "SHCORE.dll", "shlwapi.dll", "IMM32.DLL"];
// Added by anything that owns a socket (T3V-009: a process with a connection always has WS2_32/mswsock).
const NET = ["WS2_32.dll", "mswsock.dll", "DNSAPI.dll", "IPHLPAPI.DLL", "NSI.dll", "CRYPT32.dll", "CRYPTSP.dll", "rsaenh.dll", "WININET.dll", "WINHTTP.dll", "SCHANNEL.DLL", "ncrypt.dll"];
// lsass.exe: the LSA server and its authentication packages.
const LSASS = ["lsasrv.dll", "SAMSRV.dll", "msv1_0.DLL", "kerberos.DLL", "wdigest.DLL", "tspkg.DLL", "cloudAP.DLL", "negoexts.DLL", "pku2u.DLL", "cryptdll.dll", "SCHANNEL.DLL", "ncrypt.dll", "WS2_32.dll", "mswsock.dll"];
// MsMpEng.exe (Defender antimalware service): its own platform DLLs next to the image.
const DEFENDER = ["MpSvc.dll", "MpClient.dll", "mprtp.dll", "MpOav.dll"];

const isNetworky = (p: EdrProcess) => (p.network?.length ?? 0) > 0
  || /powershell|pwsh|rundll32|regsvr32|curl|chrome|msedge|firefox|outlook|svchost|mshta|wscript|cscript|certutil|bitsadmin|mssense|csfalcon|sentinelagent/i.test(p.name);
const isUi = (p: EdrProcess) => !/^(svchost|services|lsass|smss|csrss|wininit|wmiprvse|conhost|msmpeng|mssense|spoolsv|searchindexer)\.exe$/i.test(p.name);
const isDotNet = (p: EdrProcess) => /powershell|pwsh/i.test(p.name) || (p.modules ?? []).some(m => /\\Microsoft\.NET\\|\\System\.[\w.]+\.dll$/i.test(m.path));

function systemPath(n: string): string {
  if (/^(clr|clrjit|mscoreei)\.dll$/i.test(n)) return `${NETFX}${n}`;
  if (/^System\.Management\.Automation\.dll$/i.test(n)) return `C:\\Windows\\Microsoft.Net\\assembly\\GAC_MSIL\\System.Management.Automation\\v4.0_3.0.0.0__31bf3856ad364e35\\${n}`;
  return `${S32}${n}`;
}

/** The normal DLLs a process of this kind has mapped, in loader order. */
function baselineModules(p: EdrProcess): EdrModule[] {
  const names: string[] = [...CORE];
  const add = (list: string[]) => { for (const n of list) if (!names.some(x => x.toLowerCase() === n.toLowerCase())) names.push(n); };
  const lname = p.name.toLowerCase();
  if (isUi(p)) add(UI);
  if (lname === "lsass.exe") add(LSASS);
  if (isNetworky(p)) add(NET);
  if (isDotNet(p)) add(["mscoree.dll", "mscoreei.dll", "clr.dll", "clrjit.dll", "System.Management.Automation.dll", "amsi.dll"]);
  const out: EdrModule[] = names.map(n => ({ path: systemPath(n), signed: true, signer: MSWIN, loadedAt: "-" }));
  if (lname === "msmpeng.exe" && /\\/.test(p.path)) {
    const dir = p.path.slice(0, p.path.lastIndexOf("\\") + 1);
    for (const n of DEFENDER) out.push({ path: `${dir}${n}`, signed: true, signer: "Microsoft Corporation", loadedAt: "-" });
  }
  return out;
}

export interface ModuleContext {
  /** The host the process runs on: a DLL's base is fixed per host (one boot), shared across processes. */
  host?: string;
  /** The case's file facts, for the image's and modules' logged size and signer. */
  fileFacts?: Record<string, EdrFileFact>;
  /** A Linux host: ELF processes have no PE modules to list (T3V-010). */
  linux?: boolean;
  /** T3V-028: the size the Static Lab gives a collected file (its logged size, else the lab's own
   *  stable value), so a module's SizeOfImage and the sample on disk tell one story. */
  sizeOf?: (path: string) => number | undefined;
}
export type ModuleRow = EdrModule & { _base: string; _size: string; _loadCount: number; _image?: boolean };

/**
 * Every module in the process right now, as the loader lists them: the process image, the normal
 * system set in load order, then the modules the case's rows show it loading (by load time).
 */
export function processModules(p: EdrProcess, ctx: ModuleContext = {}): ModuleRow[] {
  // T3V-010: no Windows DLLs in a Linux process (an ELF image, a /path, or a Linux host).
  if (ctx.linux || (p.path ?? "").startsWith("/")) return [];
  const host = ctx.host ?? "";
  const own = [...(p.modules ?? [])].sort((a, b) => (a.loadedMs ?? 0) - (b.loadedMs ?? 0));
  const ownPaths = new Set(own.map(m => m.path.toLowerCase()));
  const base = baselineModules(p).filter(m => !ownPaths.has(m.path.toLowerCase()));
  const fact = (path: string) => ctx.fileFacts?.[path.toLowerCase()];
  // A third-party file's size: the logs', else the lab's; inbox Windows DLLs keep their known images.
  const fileSize = (path: string) => fact(path)?.size ?? (/^[a-z]:\\windows\\/i.test(path) ? undefined : ctx.sizeOf?.(path));
  // A signed module always shows a publisher: the logged one, the well-known one of its install
  // folder, else sigcheck's "n/a" (never an empty name, never a guessed Microsoft).
  const pub = (m: EdrModule) => m.signed && !m.signer ? { ...m, signer: fact(m.path)?.signer ?? knownPublisher(m.path) ?? UNKNOWN_PUBLISHER } : m;
  const rows: ModuleRow[] = [];
  const hasImage = /[\\/]/.test(p.path ?? "") && /\.(exe|com|scr)$/i.test(p.path);
  if (hasImage) {
    rows.push({ ...pub({ path: p.path, signed: p.signed, loadedAt: "-" }), _base: exeBase(host, p.path), _size: imageSize(p.path, fileSize(p.path)), _loadCount: -1, _image: true });
  }
  // Statically linked DLLs read LoadCount -1 (0xffff cast to short, as Volatility prints
  // ObsoleteLoadCount); a DLL loaded at run time (a logged image load) a small positive count.
  for (const m of base) rows.push({ ...pub(m), _base: dllBase(host, m.path), _size: imageSize(m.path, fileSize(m.path)), _loadCount: -1 });
  for (const m of own) rows.push({ ...pub(m), _base: dllBase(host, m.path), _size: imageSize(m.path, fileSize(m.path)), _loadCount: 1 });
  return rows;
}

/** The same, formatted for ListDLLs-style text (used by the RTR `listdlls`/`modules` command). */
export function modulesText(p: EdrProcess, ctx: ModuleContext = {}): string {
  const rows = processModules(p, ctx);
  return [
    `${p.name} pid: ${p.pid}`,
    "Base                Size      Signed  Path",
    ...rows.map(r => `${r._base.padEnd(19)} ${r._size.padStart(9)}  ${(r.signed ? "Yes" : "NO ").padEnd(6)}  ${r.path}`),
  ].join("\n");
}
