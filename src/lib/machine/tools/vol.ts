/**
 * `vol`: Volatility 3 (the 2.7 command line) over a memory image's STRUCTURED
 * records. A case image ships a raw memory file as a small binary placeholder
 * whose `records` (VolMemory below) hold what Volatility's plugins would parse
 * out of the real dump: the EPROCESS list and the unlinked pool copies, PEB
 * command lines and loader lists, VADs flagged by malfind, TCP/UDP endpoints,
 * service records, FILE_OBJECTs, token SIDs, handle tables and registry hives.
 *
 * Every plugin is a pure function of those records and renders the way the real
 * CLI does: the banner on stdout, the progress line on stderr, and the table in
 * the chosen renderer (quick by default: tab-separated, a blank line under the
 * header, "*" depth markers in a tree; also pretty, csv, json, jsonl, none).
 */
import type { Ctx, Tool } from "../context";
import type { CmdResult } from "../types";

// ─── Records ─────────────────────────────────────────────────────────────────

export interface VolProc {
  pid: number;
  ppid: number;
  /** The executable's file name; ImageFileName is cut to 14 characters on output. */
  name: string;
  /** Virtual address of the EPROCESS (pslist, pstree, psscan). */
  off: number;
  threads: number;
  /** null: no session (System, Registry, smss, MemCompression). */
  session: number | null;
  wow64?: boolean;
  /** ISO UTC. */
  create: string;
  exit?: string;
  /** Linked in ActiveProcessLinks (pslist sees it). Unlinked/freed ones only psscan finds. */
  listed: boolean;
  /** PEB command line; absent: "Required memory at 0x20 is not valid (process exited?)". */
  cmd?: string;
  /** PEB ImagePathName. */
  path?: string;
  /** SeAuditProcessCreationInfo: the on-disk device path. */
  audit?: string;
  /** Module set key (VolMemory.modSets) plus extra module keys, in load order. */
  mods?: string;
  extra?: string[];
  /** Token SID profile key (VolMemory.sidSets); `user` replaces the profile's "$USER". */
  sids?: string;
  user?: string;
  /** Handle profile key (VolMemory.handleSets). */
  handles?: string;
}

export interface VolVad {
  pid: number;
  start: number;
  end: number;
  tag: string;
  protection: string;
  commit: number;
  priv: number;
  /** The first 64 bytes, as hex. */
  bytes: string;
  /** Capstone's x64 listing of those bytes: [address, mnemonic, operands]. */
  disasm: [number, string, string][];
}

/** [offset, proto, localAddr, localPort, foreignAddr, foreignPort, state, pid or null, created ISO or null] */
export type VolConn = [number, string, string, number, string, number, string, number | null, string | null];

/** [offset, order, pid or null, start, state, type, name, display, binary or null, binary (registry) or null, dll or null] */
export type VolService = [number, number, number | null, string, string, string, string, string, string | null, string | null, string | null];

export interface VolKey {
  /** Hive offset (VolMemory.hives). */
  hive: number;
  /** Key path inside the hive, e.g. "Software\\Microsoft\\Windows\\CurrentVersion\\Run". */
  path: string;
  /** Last write, ISO UTC. */
  lw: string;
  values: [name: string, type: string, data: string][];
  /** Sub-key names with their last write (ISO). */
  subkeys?: [name: string, lw: string][];
}

export interface VolMemory {
  framework: string;
  os: { kernelBase: number; dtb: number; symbols: string; kdvb: number; processors: number; systemTime: string; peTimeDateStamp: string; systemRoot: string };
  procs: VolProc[];
  /** Module key -> [BaseDllName, FullDllName, base, size]. */
  modules: Record<string, [string, string, number, number]>;
  modSets: Record<string, string[]>;
  vads: VolVad[];
  net: VolConn[];
  services: VolService[];
  /** [physical offset, name, size] */
  files: [number, string, number][];
  sidSets: Record<string, [string, string][]>;
  /** Handle profile -> [type, granted access, name]. */
  handleSets: Record<string, [string, number, string][]>;
  /** [offset, FileFullPath] */
  hives: [number, string][];
  keys: VolKey[];
}

// ─── Grid and renderers ──────────────────────────────────────────────────────

type Kind = "int" | "hex" | "str" | "dt" | "bool" | "bytes" | "disasm" | "multi";
/** null renders "N/A" (not applicable); undefined renders "-" (not available / unreadable). */
type Cell = string | number | boolean | null | undefined | [number, string, string][];
interface Col { name: string; kind: Kind }
interface Row { depth: number; cells: Cell[] }
interface Grid { cols: Col[]; rows: Row[] }

const col = (name: string, kind: Kind = "str"): Col => ({ name, kind });

/** strftime("%Y-%m-%d %H:%M:%S.%f %Z") on a UTC datetime, as the quick, pretty and csv renderers print it. */
function quickDt(iso: string): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}.000000 UTC`;
}

/** hex_bytes_as_text: eight bytes a line, a tab, then the printable ones (0x21-0x7e); a short last group is not printed. */
function hexdump(hex: string): string {
  const bytes = hex.match(/../g)?.map(h => parseInt(h, 16)) ?? [];
  let out = "";
  for (let i = 0; i + 8 <= bytes.length; i += 8) {
    const g = bytes.slice(i, i + 8);
    out += "\n" + g.map(b => b.toString(16).padStart(2, "0")).join(" ") + "\t" + g.map(b => (b > 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".")).join("");
  }
  return out;
}

/** Capstone through display_disassembly: "\n0x<address>:\t<mnemonic>\t<operands>" per instruction. */
const disasmText = (d: [number, string, string][]) => d.map(([a, m, o]) => `\n0x${a.toString(16)}:\t${m}\t${o}`).join("");

/** QuickTextRenderer._type_renderers (pretty uses the same ones). */
function quickCell(kind: Kind, v: Cell): string {
  // MultiTypeData (registry data) goes through quoted_optional: absent values print nothing, text is quoted.
  if (kind === "multi") return v === null || v === undefined ? "" : typeof v === "number" ? String(v) : `"${v}"`;
  if (v === null) return "N/A";
  if (v === undefined) return "-";
  switch (kind) {
    case "hex": return `0x${Number(v).toString(16)}`;
    case "dt": return quickDt(String(v));
    case "bool": return v ? "True" : "False";
    case "bytes": return hexdump(String(v));
    case "disasm": return disasmText(v as [number, string, string][]);
    default: return String(v);
  }
}

function renderQuick(g: Grid): string {
  let out = `\n${g.cols.map(c => c.name).join("\t")}\n`;
  for (const r of g.rows) {
    out += "\n" + "*".repeat(r.depth) + (r.depth ? " " : "") + g.cols.map((c, i) => quickCell(c.kind, r.cells[i])).join("\t");
  }
  return out + "\n";
}

/** PrettyTextRenderer.tab_stop: tabs to the next multiple of eight. */
function tabStop(line: string): string {
  let out = "";
  for (const ch of line) out += ch === "\t" ? " ".repeat(8 - (out.length % 8)) : ch;
  return out;
}

/** The pretty table (stdout). Its "Formatting..." line goes to stderr, see vol() below. */
function renderPretty(g: Grid): string {
  const cells = g.rows.map(r => g.cols.map((c, i) => quickCell(c.kind, r.cells[i]).split("\n")));
  const widths = g.cols.map((c, i) => Math.max(c.name.length, ...cells.map(r => Math.max(...r[i].map(s => tabStop(s).length)))));
  // The first column holds the tree depth: a node's path depth, which is 1 for a top-level row.
  const depthW = Math.max(0, ...g.rows.map(r => r.depth + 1));
  const line = (first: string, vals: string[]) => [first.padEnd(depthW), ...vals.map((v, i) => tabStop(v).padStart(widths[i]))].join(" | ") + "\n";
  let out = line("", g.cols.map(c => c.name));
  g.rows.forEach((r, k) => {
    const n = Math.max(...cells[k].map(x => x.length));
    for (let j = 0; j < n; j++) out += line((j === 0 ? "*" : " ").repeat(r.depth + 1), cells[k].map(x => x[j] ?? ""));
  });
  return out;
}

/** Python's csv module, QUOTE_MINIMAL with doubled quotes. */
function csvField(s: string): string {
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** CSVRenderer._type_renderers: the quick renderer's text, without the registry-data quotes. */
function csvCell(kind: Kind, v: Cell): string {
  if (v === null) return "N/A";
  if (v === undefined) return "-";
  return kind === "multi" ? String(v) : quickCell(kind, v);
}

function renderCsv(g: Grid): string {
  let out = ["TreeDepth", ...g.cols.map(c => c.name)].map(csvField).join(",") + "\n";
  for (const r of g.rows) out += [String(r.depth), ...g.cols.map((c, i) => csvCell(c.kind, r.cells[i]))].map(csvField).join(",") + "\n";
  return out + "\n";
}

type Json = string | number | boolean | null | Json[] | { [k: string]: Json };

/** JsonRenderer._type_renderers: hexdumps, disassembly and registry data are quoted text ("" when absent). */
function jsonCell(kind: Kind, v: Cell): Json {
  if (kind === "bytes" || kind === "disasm" || kind === "multi") return v === null || v === undefined ? "" : typeof v === "number" ? String(v) : `"${quickCell(kind === "multi" ? "str" : kind, v)}"`;
  if (v === null || v === undefined) return null;
  switch (kind) {
    case "hex": case "int": return Number(v);
    case "dt": return String(v).replace(/Z$/, "+00:00");
    case "bool": return !!v;
    default: return String(v);
  }
}

function jsonTree(g: Grid): { [k: string]: Json }[] {
  const roots: { [k: string]: Json }[] = [];
  const stack: { [k: string]: Json }[] = [];
  for (const r of g.rows) {
    const o: { [k: string]: Json } = {};
    g.cols.forEach((c, i) => { o[c.name] = jsonCell(c.kind, r.cells[i]); });
    o.__children = [];
    stack.length = r.depth;
    if (r.depth === 0 || !stack[r.depth - 1]) roots.push(o);
    else (stack[r.depth - 1].__children as Json[]).push(o);
    stack[r.depth] = o;
  }
  return roots;
}

/** Python's json.dumps: ensure_ascii, sorted keys, ", " and ": " separators, or indent with "," line ends. */
function pyJson(v: Json, indent: number | null, level = 0): string {
  if (v === null) return "null";
  if (typeof v === "string") return JSON.stringify(v).replace(/[\u007f-￿]/g, c => (c === "\u007f" ? c : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`));
  if (typeof v !== "object") return String(v);
  const pad = (n: number) => (indent === null ? "" : "\n" + " ".repeat(indent * n));
  const sep = indent === null ? ", " : ",";
  if (Array.isArray(v)) {
    if (!v.length) return "[]";
    return "[" + v.map(x => pad(level + 1) + pyJson(x, indent, level + 1)).join(sep) + pad(level) + "]";
  }
  const keys = Object.keys(v).sort();
  if (!keys.length) return "{}";
  return "{" + keys.map(k => pad(level + 1) + pyJson(k, indent) + ": " + pyJson(v[k], indent, level + 1)).join(sep) + pad(level) + "}";
}

/** Both JSON renderers start with a blank line; jsonl prints one top-level node (children nested) per line. */
const RENDERERS: Record<string, (g: Grid) => string> = {
  quick: renderQuick,
  pretty: renderPretty,
  csv: renderCsv,
  json: g => "\n" + pyJson(jsonTree(g), 2) + "\n",
  jsonl: g => "\n" + jsonTree(g).map(o => pyJson(o, null) + "\n").join(""),
  none: () => "",
};
/** Renderers with structured_output: the banner goes to stderr so stdout stays machine-readable. */
const STRUCTURED = new Set(["csv", "json", "jsonl"]);

// ─── Plugins ─────────────────────────────────────────────────────────────────

/** Every plugin Volatility 3 2.7.0 ships (volatility3/framework/plugins at tag v2.7.0), in the sorted order the CLI registers them.
 * A name typed on the command line is matched as a substring of these (volargparse.HelpfulSubparserAction). */
export const VOL_PLUGINS = [
  "banners.Banners", "configwriter.ConfigWriter", "frameworkinfo.FrameworkInfo", "isfinfo.IsfInfo", "layerwriter.LayerWriter", "linux.bash.Bash",
  "linux.capabilities.Capabilities", "linux.check_afinfo.Check_afinfo", "linux.check_creds.Check_creds", "linux.check_idt.Check_idt",
  "linux.check_modules.Check_modules", "linux.check_syscall.Check_syscall", "linux.elfs.Elfs", "linux.envars.Envars", "linux.iomem.IOMem",
  "linux.keyboard_notifiers.Keyboard_notifiers", "linux.kmsg.Kmsg", "linux.library_list.LibraryList", "linux.lsmod.Lsmod", "linux.lsof.Lsof",
  "linux.malfind.Malfind", "linux.mountinfo.MountInfo", "linux.proc.Maps", "linux.psaux.PsAux", "linux.pslist.PsList", "linux.psscan.PsScan",
  "linux.pstree.PsTree", "linux.sockstat.Sockstat", "linux.tty_check.tty_check", "linux.vmayarascan.VmaYaraScan", "mac.bash.Bash",
  "mac.check_syscall.Check_syscall", "mac.check_sysctl.Check_sysctl", "mac.check_trap_table.Check_trap_table", "mac.dmesg.Dmesg",
  "mac.ifconfig.Ifconfig", "mac.kauth_listeners.Kauth_listeners", "mac.kauth_scopes.Kauth_scopes", "mac.kevents.Kevents",
  "mac.list_files.List_Files", "mac.lsmod.Lsmod", "mac.lsof.Lsof", "mac.malfind.Malfind", "mac.mount.Mount", "mac.netstat.Netstat",
  "mac.proc_maps.Maps", "mac.psaux.Psaux", "mac.pslist.PsList", "mac.pstree.PsTree", "mac.socket_filters.Socket_filters", "mac.timers.Timers",
  "mac.trustedbsd.Trustedbsd", "mac.vfsevents.VFSevents", "timeliner.Timeliner", "windows.bigpools.BigPools", "windows.cachedump.Cachedump",
  "windows.callbacks.Callbacks", "windows.cmdline.CmdLine", "windows.crashinfo.Crashinfo", "windows.devicetree.DeviceTree",
  "windows.dlllist.DllList", "windows.driverirp.DriverIrp", "windows.drivermodule.DriverModule", "windows.driverscan.DriverScan",
  "windows.dumpfiles.DumpFiles", "windows.envars.Envars", "windows.filescan.FileScan", "windows.getservicesids.GetServiceSIDs",
  "windows.getsids.GetSIDs", "windows.handles.Handles", "windows.hashdump.Hashdump", "windows.iat.IAT", "windows.info.Info",
  "windows.joblinks.JobLinks", "windows.ldrmodules.LdrModules", "windows.lsadump.Lsadump", "windows.malfind.Malfind", "windows.mbrscan.MBRScan",
  "windows.memmap.Memmap", "windows.mftscan.ADS", "windows.mftscan.MFTScan", "windows.modscan.ModScan", "windows.modules.Modules",
  "windows.mutantscan.MutantScan", "windows.netscan.NetScan", "windows.netstat.NetStat", "windows.poolscanner.PoolScanner",
  "windows.privileges.Privs", "windows.pslist.PsList", "windows.psscan.PsScan", "windows.pstree.PsTree", "windows.registry.hivelist.HiveList",
  "windows.registry.hivescan.HiveScan", "windows.registry.printkey.PrintKey", "windows.registry.userassist.UserAssist", "windows.sessions.Sessions",
  "windows.skeleton_key_check.Skeleton_Key_Check", "windows.ssdt.SSDT", "windows.strings.Strings", "windows.svcscan.SvcScan",
  "windows.symlinkscan.SymlinkScan", "windows.thrdscan.ThrdScan", "windows.truecrypt.Passphrase", "windows.vadinfo.VadInfo",
  "windows.vadwalk.VadWalk", "windows.vadyarascan.VadYaraScan", "windows.verinfo.VerInfo", "windows.virtmap.VirtMap", "yarascan.YaraScan",
];

interface PluginArgs { pids: number[] | null; key: string | null; offset: number | null; recurse: boolean; physical: boolean }
type Plugin = (m: VolMemory, a: PluginArgs) => Grid | string;

const fileName = (p: VolProc) => p.name.slice(0, 14);
const byPid = (a: PluginArgs) => (pid: number) => !a.pids || a.pids.includes(pid);
const exitedMsg = "Required memory at 0x20 is not valid (process exited?)";

/** A stable pseudo-address for objects the records do not place (handle objects). */
function addr(seed: number, k: number, base: number): number {
  let h = 2166136261 ^ seed;
  h = Math.imul(h ^ k, 16777619) >>> 0;
  h = Math.imul(h ^ (h >>> 13), 2246822519) >>> 0;
  return base + (h % 0x7ffff) * 0x10 + 0x40 * (k % 3);
}

const PROC_COLS = [col("PID", "int"), col("PPID", "int"), col("ImageFileName"), col("Offset(V)", "hex"), col("Threads", "int"), col("Handles", "int"), col("SessionId", "int"), col("Wow64", "bool"), col("CreateTime", "dt"), col("ExitTime", "dt")];
const procCells = (p: VolProc): Cell[] => [p.pid, p.ppid, fileName(p), p.off, p.threads, undefined, p.session, !!p.wow64, p.create, p.exit ?? null];

/** Pool-scan order: physical placement, unrelated to PID or creation time. */
const scanOrder = (pid: number) => Math.imul(pid ^ 0x5bd1e995, 2654435761) >>> 0;

const listed = (m: VolMemory) => m.procs.filter(p => p.listed);

const info: Plugin = m => ({
  cols: [col("Variable"), col("Value")],
  rows: ([
    ["Kernel Base", `0x${m.os.kernelBase.toString(16)}`], ["DTB", `0x${m.os.dtb.toString(16)}`], ["Symbols", m.os.symbols], ["Is64Bit", "True"], ["IsPAE", "False"],
    ["layer_name", "0 WindowsIntel32e"], ["memory_layer", "1 FileLayer"], ["KdVersionBlock", `0x${m.os.kdvb.toString(16)}`], ["Major/Minor", "15.19041"], ["MachineType", "34404"],
    ["KeNumberProcessors", String(m.os.processors)], ["SystemTime", `${m.os.systemTime.slice(0, 10)} ${m.os.systemTime.slice(11, 19)}+00:00`], ["NtSystemRoot", m.os.systemRoot],
    ["NtProductType", "NtProductWinNt"], ["NtMajorVersion", "10"], ["NtMinorVersion", "0"], ["PE MajorOperatingSystemVersion", "10"], ["PE MinorOperatingSystemVersion", "0"],
    ["PE Machine", "34404"], ["PE TimeDateStamp", m.os.peTimeDateStamp],
  ] as [string, string][]).map(([k, v]) => ({ depth: 0, cells: [k, v] })),
});

const pslist: Plugin = (m, a) => ({
  cols: [...PROC_COLS, col("File output")],
  rows: listed(m).filter(p => byPid(a)(p.pid)).map(p => ({ depth: 0, cells: [...procCells(p), "Disabled"] })),
});

const psscan: Plugin = (m, a) => ({
  cols: [...PROC_COLS, col("File output")],
  rows: [...m.procs].sort((x, y) => scanOrder(x.pid) - scanOrder(y.pid)).filter(p => byPid(a)(p.pid)).map(p => ({ depth: 0, cells: [...procCells(p), "Disabled"] })),
});

const pstree: Plugin = (m, a) => {
  const ps = listed(m);
  const pids = new Set(ps.map(p => p.pid));
  const kids = new Map<number, VolProc[]>();
  for (const p of ps) if (pids.has(p.ppid) && p.ppid !== p.pid) { if (!kids.has(p.ppid)) kids.set(p.ppid, []); kids.get(p.ppid)!.push(p); }
  let keep: Set<number> | null = null;
  if (a.pids) {
    keep = new Set<number>();
    const byId = new Map(ps.map(p => [p.pid, p]));
    for (const pid of a.pids) {
      const down = (q: number) => { keep!.add(q); for (const k of kids.get(q) ?? []) down(k.pid); };
      if (!byId.has(pid)) continue;
      down(pid);
      for (let up = byId.get(pid)!; byId.has(up.ppid) && up.ppid !== up.pid; up = byId.get(up.ppid)!) keep.add(up.ppid);
    }
  }
  const rows: Row[] = [];
  const visit = (p: VolProc, depth: number) => {
    if (!keep || keep.has(p.pid)) rows.push({ depth, cells: [...procCells(p), p.audit ?? undefined, p.cmd ?? undefined, p.path ?? undefined] });
    for (const k of kids.get(p.pid) ?? []) visit(k, depth + 1);
  };
  for (const p of ps) if (!pids.has(p.ppid) || p.ppid === p.pid) visit(p, 0);
  return { cols: [...PROC_COLS, col("Audit"), col("Cmd"), col("Path")], rows };
};

const cmdline: Plugin = (m, a) => ({
  cols: [col("PID", "int"), col("Process"), col("Args")],
  rows: listed(m).filter(p => byPid(a)(p.pid)).map(p => ({ depth: 0, cells: [p.pid, fileName(p), p.cmd ?? exitedMsg] })),
});

const dlllist: Plugin = (m, a) => {
  const rows: Row[] = [];
  for (const p of listed(m).filter(q => byPid(a)(q.pid))) {
    const keys = [...(p.mods ? m.modSets[p.mods] ?? [] : []), ...(p.extra ?? [])];
    const t0 = Date.parse(p.create);
    keys.forEach((k, i) => {
      const mod = m.modules[k];
      if (!mod) return;
      const at = new Date(t0 + (i < 6 ? 0 : i < 18 ? 1000 : 2000 + (i % 3) * 1000)).toISOString().replace(/\.\d{3}Z$/, "Z");
      // The image's own entry carries the path the process was started with (the PEB's ImagePathName).
      const full = k.startsWith("exe:") && p.path ? p.path : mod[1];
      rows.push({ depth: 0, cells: [p.pid, fileName(p), mod[2], mod[3], mod[0], full, p.exit ? undefined : at, "Disabled"] });
    });
  }
  return { cols: [col("PID", "int"), col("Process"), col("Base", "hex"), col("Size", "hex"), col("Name"), col("Path"), col("LoadTime", "dt"), col("File output")], rows };
};

/** malfind's "refined criteria": the first two bytes of a region that set the Notes column. */
const MALFIND_NOTES: Record<string, string> = { "4d5a": "MZ header", "558b": "PE header", "5548": "Function prologue", "5589": "Function prologue" };

const malfind: Plugin = (m, a) => {
  const names = new Map(m.procs.map(p => [p.pid, fileName(p)]));
  // As in 2.7.0, Notes is set once per process and never reset between its regions: after a match,
  // the process's later regions keep the same note.
  const notes = new Map<number, string | null>();
  return {
    cols: [col("PID", "int"), col("Process"), col("Start VPN", "hex"), col("End VPN", "hex"), col("Tag"), col("Protection"), col("CommitCharge", "int"), col("PrivateMemory", "int"), col("File output"), col("Notes"), col("Hexdump", "bytes"), col("Disasm", "disasm")],
    rows: m.vads.filter(v => byPid(a)(v.pid)).map(v => {
      const note = MALFIND_NOTES[v.bytes.slice(0, 4).toLowerCase()] ?? notes.get(v.pid) ?? null;
      notes.set(v.pid, note);
      return { depth: 0, cells: [v.pid, names.get(v.pid) ?? "", v.start, v.end, v.tag, v.protection, v.commit, v.priv, "Disabled", note, v.bytes, v.disasm] };
    }),
  };
};

const netscan: Plugin = m => {
  const names = new Map(m.procs.map(p => [p.pid, fileName(p)]));
  return {
    cols: [col("Offset", "hex"), col("Proto"), col("LocalAddr"), col("LocalPort", "int"), col("ForeignAddr"), col("ForeignPort", "int"), col("State"), col("PID", "int"), col("Owner"), col("Created", "dt")],
    rows: [...m.net].sort((x, y) => x[0] - y[0]).map(c => ({
      depth: 0, cells: [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7] ?? undefined, c[7] === null ? undefined : names.get(c[7]) ?? undefined, c[8] ?? undefined],
    })),
  };
};

const svcscan: Plugin = m => ({
  cols: [col("Offset", "hex"), col("Order", "int"), col("PID", "int"), col("Start"), col("State"), col("Type"), col("Name"), col("Display"), col("Binary"), col("Binary (Registry)"), col("Dll")],
  rows: m.services.map(s => ({ depth: 0, cells: [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], s[10]] })),
});

const getsids: Plugin = (m, a) => {
  const rows: Row[] = [];
  for (const p of listed(m).filter(q => byPid(a)(q.pid))) {
    for (const [sid, name] of (p.sids ? m.sidSets[p.sids] ?? [] : [])) {
      const s = sid === "$USER" ? p.user ?? "" : sid;
      if (s) rows.push({ depth: 0, cells: [p.pid, fileName(p), s, name] });
    }
  }
  return { cols: [col("PID", "int"), col("Process"), col("SID"), col("Name")], rows };
};

const handles: Plugin = (m, a) => {
  const rows: Row[] = [];
  for (const p of listed(m).filter(q => byPid(a)(q.pid))) {
    const set = p.handles ? m.handleSets[p.handles] ?? [] : [];
    let hv = 4;
    set.forEach(([type, access, name], i) => {
      rows.push({ depth: 0, cells: [p.pid, fileName(p), addr(p.pid, i, 0xd3818a000000), hv, type, access, name.replace(/\$PID/g, String(p.pid)).replace(/\$USER/g, p.user ?? "")] });
      hv += 4 * (1 + ((p.pid + i * 7) % 5 === 0 ? 1 : 0) + (i % 11 === 10 ? 3 : 0));
    });
  }
  return { cols: [col("PID", "int"), col("Process"), col("Offset", "hex"), col("HandleValue", "hex"), col("Type"), col("GrantedAccess", "hex"), col("Name")], rows };
};

const filescan: Plugin = m => ({
  cols: [col("Offset", "hex"), col("Name"), col("Size", "int")],
  rows: [...m.files].sort((x, y) => x[0] - y[0]).map(f => ({ depth: 0, cells: [f[0], f[1], f[2]] })),
});

const hivelist: Plugin = (m, a) => ({
  cols: [col("Offset", "hex"), col("FileFullPath"), col("File output")],
  rows: m.hives.filter(h => a.offset === null || h[0] === a.offset).map(h => ({ depth: 0, cells: [h[0], h[1], "Disabled"] })),
});

const printkey: Plugin = (m, a) => {
  const rows: Row[] = [];
  const want = (a.key ?? "").replace(/^\\+|\\+$/g, "").toLowerCase();
  for (const [off, path] of m.hives) {
    if (a.offset !== null && off !== a.offset) continue;
    const emit = (k: VolKey, depth: number) => {
      const full = k.path ? `${path}\\${k.path}` : path;
      for (const [name, lw] of k.subkeys ?? []) {
        rows.push({ depth, cells: [lw, off, "Key", full, name, null, false] });
        if (a.recurse) {
          const childPath = (k.path ? `${k.path}\\${name}` : name).toLowerCase();
          const sub = m.keys.find(x => x.hive === off && x.path.toLowerCase() === childPath);
          if (sub) emit(sub, depth + 1);
        }
      }
      for (const [name, type, data] of k.values) rows.push({ depth, cells: [k.lw, off, type, full, name, data, false] });
    };
    // Paths are relative to the hive's root; with no --key, the root's own sub-keys.
    const k = m.keys.find(x => x.hive === off && x.path.toLowerCase() === want);
    if (k) emit(k, 0);
    // A hive without the key still gets a row: "?\<key>" with every other cell unreadable.
    else if (a.key !== null) rows.push({ depth: 0, cells: [undefined, off, "Key", `?\\${a.key}`, undefined, undefined, undefined] });
  }
  return { cols: [col("Last Write Time", "dt"), col("Hive Offset", "hex"), col("Type"), col("Key"), col("Name"), col("Data", "multi"), col("Volatile", "bool")], rows };
};

const IMPLEMENTED: Record<string, Plugin> = {
  "windows.info.Info": info, "windows.pslist.PsList": pslist, "windows.psscan.PsScan": psscan, "windows.pstree.PsTree": pstree,
  "windows.cmdline.CmdLine": cmdline, "windows.dlllist.DllList": dlllist, "windows.malfind.Malfind": malfind, "windows.netscan.NetScan": netscan,
  "windows.svcscan.SvcScan": svcscan, "windows.getsids.GetSIDs": getsids, "windows.handles.Handles": handles, "windows.filescan.FileScan": filescan,
  "windows.registry.hivelist.HiveList": hivelist, "windows.registry.printkey.PrintKey": printkey,
};

/** Plugin options each plugin accepts (beyond -h). */
const OPTIONS: Record<string, string[]> = {
  "windows.pslist.PsList": ["--pid", "--physical", "--dump"], "windows.psscan.PsScan": ["--pid", "--physical", "--dump"], "windows.pstree.PsTree": ["--pid", "--physical"],
  "windows.cmdline.CmdLine": ["--pid"], "windows.dlllist.DllList": ["--pid", "--dump"], "windows.malfind.Malfind": ["--pid", "--dump"],
  "windows.getsids.GetSIDs": ["--pid"], "windows.handles.Handles": ["--pid", "--offset"], "windows.netscan.NetScan": ["--include-corrupt"],
  "windows.registry.hivelist.HiveList": ["--filter", "--dump"], "windows.registry.printkey.PrintKey": ["--offset", "--key", "--recurse"],
  "windows.svcscan.SvcScan": [], "windows.filescan.FileScan": [], "windows.info.Info": [],
};

const USAGE = "usage: vol [-h] [-c CONFIG] [--parallelism [{processes,threads,off}]] [-e EXTEND] [-p PLUGIN_DIRS] [-s SYMBOL_DIRS] [-v] [-l LOG] [-o OUTPUT_DIR] [-q] [-r RENDERER] [-f FILE] [--write-config] [--save-config SAVE_CONFIG] [--clear-cache] [--cache-path CACHE_PATH] [--offline] [--filters FILTERS] [--single-location SINGLE_LOCATION] [--stackers [STACKERS ...]] [--single-swap-locations [SINGLE_SWAP_LOCATIONS ...]] plugin ...";

function globalHelp(): string {
  const plugins = VOL_PLUGINS.filter(p => p.startsWith("windows.") || !p.includes(".") || /^(banners|configwriter|frameworkinfo|isfinfo|layerwriter|timeliner|yarascan)\./.test(p));
  return `Volatility 3 Framework 2.7.0\n${USAGE}\n\nAn open-source memory forensics framework\n\noptions:\n  -h, --help            Show this help message and exit, for specific plugin options use 'vol <pluginname> --help'\n  -v, --verbosity       Increase output verbosity\n  -o OUTPUT_DIR, --output-dir OUTPUT_DIR\n                        Directory in which to output any generated files\n  -q, --quiet           Remove progress feedback\n  -r RENDERER, --renderer RENDERER\n                        Determines how to render the output (quick, none, csv, pretty, json, jsonl)\n  -f FILE, --file FILE  Shorthand for --single-location=file:// if single-location is not defined\n\nPlugins:\n  For plugin specific options, run 'vol <plugin> --help'\n\n  plugin\n${plugins.map(p => `    ${p}`).join("\n")}\n\nOn this workstation the plugins that read this case's image are:\n  ${Object.keys(IMPLEMENTED).join("\n  ")}\n`;
}

function pluginHelp(name: string): string {
  const short = name.split(".").slice(0, -1).join(".");
  const opts = OPTIONS[name] ?? [];
  const lines: string[] = ["  -h, --help            show this help message and exit"];
  if (opts.includes("--pid")) lines.push("  --pid [PID ...]       Process IDs to include (all other processes are excluded)");
  if (opts.includes("--physical")) lines.push("  --physical            Display physical offsets instead of virtual");
  if (opts.includes("--dump")) lines.push("  --dump                Extract listed items");
  if (opts.includes("--offset")) lines.push(name.includes("printkey") ? "  --offset OFFSET       Hive Offset" : "  --offset OFFSET       Process offset in the physical address space");
  if (opts.includes("--key")) lines.push("  --key KEY             Key to start from");
  if (opts.includes("--recurse")) lines.push("  --recurse             Recurses through keys");
  if (opts.includes("--include-corrupt")) lines.push("  --include-corrupt     Radically eases result validation. This will show partially overwritten data. WARNING: the results are likely to include garbage and/or corrupt data. Be cautious!");
  if (opts.includes("--filter")) lines.push("  --filter FILTER       String to filter hive names returned");
  return `Volatility 3 Framework 2.7.0\nusage: vol ${name} [-h]${opts.filter(o => o !== "--include-corrupt").map(o => o === "--pid" ? " [--pid [PID ...]]" : o === "--key" ? " [--key KEY]" : o === "--offset" ? " [--offset OFFSET]" : o === "--filter" ? " [--filter FILTER]" : ` [${o}]`).join("")}\n\noptions:\n${lines.join("\n")}\n`.replace("usage: vol " + name, `usage: vol ${short ? name : name}`);
}

const PROGRESS = "Progress:  100.00\t\tPDB scanning finished";

function argError(msg: string): CmdResult {
  return { out: "", err: `Volatility 3 Framework 2.7.0\n${USAGE}\nvol: error: ${msg}\n`, code: 2 };
}

/** CommandLine.process_unsatisfied_exceptions (printed to stdout), for a plugin whose kernel could not be built. */
function unsatisfied(plugin: string): string {
  const cls = plugin.split(".").pop();
  return `\nUnsatisfied requirement plugins.${cls}.kernel.layer_name: \nUnsatisfied requirement plugins.${cls}.kernel.symbol_table_name: \n\nA translation layer requirement was not fulfilled.  Please verify that:\n\tA file was provided to create this layer (by -f, --single-location or by config)\n\tThe file exists and is readable\n\tThe file is a valid memory image and was acquired cleanly\n\nA symbol table requirement was not fulfilled.  Please verify that:\n\tThe associated translation layer requirement was fulfilled\n\tYou have the correct symbol file for the requirement\n\tThe symbol file is under the correct directory or zip file\n\tThe symbol file is named appropriately or contains the correct banner\n\n`;
}

/** parser.exit(1, ...) after the unsatisfied report (stderr). */
function unableToValidate(plugin: string): string {
  const cls = plugin.split(".").pop();
  return `Unable to validate the plugin requirements: ['plugins.${cls}.kernel.layer_name', 'plugins.${cls}.kernel.symbol_table_name']\n`;
}

function memoryOf(ctx: Ctx, path: string): VolMemory | "missing" | "notmem" {
  const abs = ctx.resolve(path);
  const f = ctx.vfs.file(abs);
  if (!f) return "missing";
  const r = f.records as VolMemory | undefined;
  return r && typeof r === "object" && Array.isArray((r as VolMemory).procs) ? r : "notmem";
}

export const vol: Tool = (args, _stdin, ctx) => {
  let file: string | null = null, renderer = "quick", quiet = false, help = false;
  let i = 0;
  for (; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith("-")) break;
    const eq = a.indexOf("=");
    const [flag, inline] = a.startsWith("--") && eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined];
    const value = () => inline ?? args[++i];
    if (flag === "-h" || flag === "--help") help = true;
    else if (flag === "-f" || flag === "--file") { const v = value(); if (v === undefined) return argError("argument -f/--file: expected one argument"); file = v; }
    else if (flag === "-r" || flag === "--renderer") {
      const v = value();
      if (v === undefined) return argError("argument -r/--renderer: expected one argument");
      if (!(v in RENDERERS)) return argError(`argument -r/--renderer: invalid choice: '${v}' (choose from 'quick', 'none', 'csv', 'pretty', 'json', 'jsonl')`);
      renderer = v;
    }
    else if (flag === "-q" || flag === "--quiet") quiet = true;
    else if (/^-v+$/.test(flag) || flag === "--verbosity" || flag === "--offline" || flag === "--clear-cache") { /* accepted, no effect here */ }
    else if (flag === "--filters") {
      if (value() === undefined) return argError("argument --filters: expected one argument");
      return { out: "", err: "vol: --filters is not set up on this workstation. Pipe the table into grep or awk instead.\n", code: 1 };
    }
    else if (flag === "-o" || flag === "--output-dir" || flag === "-c" || flag === "--config" || flag === "-l" || flag === "--log" || flag === "-s" || flag === "--symbol-dirs" || flag === "-p" || flag === "--plugin-dirs") {
      if (value() === undefined) return argError(`argument ${flag}: expected one argument`);
    }
    else if (/^-[qv]+$/.test(flag)) { if (flag.includes("q")) quiet = true; }
    else return argError(`unrecognized arguments: ${a}`);
  }
  if (help && i >= args.length) return { out: globalHelp() };
  const typed = args[i];
  if (!typed) return argError("Please select a plugin to run");
  // Pure substring matching, as HelpfulSubparserAction does: exactly one plugin name must contain what was typed.
  const matches = VOL_PLUGINS.filter(p => p.includes(typed));
  const plugin = matches.length === 1 ? matches[0] : null;
  if (!plugin) {
    if (matches.length > 1) return argError(`argument plugin: plugin ${typed} matches multiple plugins (${matches.join(", ")})`);
    return argError(`argument plugin: invalid choice ${typed} (choose from ${VOL_PLUGINS.join(", ")})`);
  }
  const rest = args.slice(i + 1);
  if (help || rest.includes("-h") || rest.includes("--help")) {
    if (!IMPLEMENTED[plugin]) return { out: "", err: `vol: ${plugin} is not set up on this workstation. The plugins for this case: ${Object.keys(IMPLEMENTED).join(", ")}\n`, code: 1 };
    return { out: pluginHelp(plugin) };
  }
  if (!IMPLEMENTED[plugin]) {
    return { out: "", err: `Volatility 3 Framework 2.7.0\nvol: ${plugin} is not set up on this workstation. The plugins for this case: ${Object.keys(IMPLEMENTED).map(p => p.split(".").slice(0, -1).join(".")).join(", ")}\n`, code: 1 };
  }
  // Plugin options.
  const pa: PluginArgs = { pids: null, key: null, offset: null, recurse: false, physical: false };
  const allowed = OPTIONS[plugin] ?? [];
  for (let j = 0; j < rest.length; j++) {
    const a = rest[j];
    const eq = a.indexOf("=");
    const [flag, inline] = a.startsWith("--") && eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined];
    if (!flag.startsWith("-") || !allowed.includes(flag)) {
      if (flag === "-f" || flag === "--file" || flag === "-r" || flag === "-q") return argError(`unrecognized arguments: ${rest.slice(j).join(" ")} (global options such as ${flag} go before the plugin name)`);
      return argError(`unrecognized arguments: ${rest.slice(j).join(" ")}`);
    }
    if (flag === "--pid") {
      const vals: string[] = inline !== undefined ? [inline] : [];
      while (inline === undefined && j + 1 < rest.length && !rest[j + 1].startsWith("-")) vals.push(rest[++j]);
      const nums = vals.flatMap(v => v.split(",")).filter(Boolean);
      const bad = nums.find(v => !/^\d+$/.test(v));
      if (bad !== undefined) return argError(`argument --pid: invalid int value: '${bad}'`);
      pa.pids = [...(pa.pids ?? []), ...nums.map(Number)];
    } else if (flag === "--key") {
      const v = inline ?? rest[++j];
      if (v === undefined) return argError("argument --key: expected one argument");
      pa.key = v;
    } else if (flag === "--offset") {
      const v = inline ?? rest[++j];
      if (v === undefined || !/^(0x[0-9a-f]+|\d+)$/i.test(v)) return argError(`argument --offset: invalid int value: '${v ?? ""}'`);
      pa.offset = Number(v);
    } else if (flag === "--recurse") pa.recurse = true;
    else if (flag === "--physical") pa.physical = true;
    else if (flag === "--dump") return { out: "", err: "vol: --dump is switched off on this workstation: the evidence share is read-only and extracted binaries stay with the malware team. Read the tables instead.\n", code: 1 };
  }
  const banner = "Volatility 3 Framework 2.7.0\n";
  // The banner is stdout, except for the structured renderers (csv, json, jsonl), which send it to stderr.
  const toErr = STRUCTURED.has(renderer);
  // -f is checked before anything is read: a path that does not exist is a usage error.
  if (file && memoryOf(ctx, file) === "missing") return { out: toErr ? "" : banner, err: `${toErr ? banner : ""}${USAGE}\nvol: error: File does not exist: ${ctx.resolve(file)}\n`, code: 2 };
  const mem = file ? memoryOf(ctx, file) : "notmem";
  if (mem === "missing" || mem === "notmem") {
    // No image, or a file that is not one: the kernel cannot be built. The report is stdout, the last line stderr.
    const stacking = file && !quiet ? "Progress:  100.00\t\tStacking attempts finished" : "";
    if (ctx.tty) return { out: banner + stacking + unsatisfied(plugin) + unableToValidate(plugin), code: 1 };
    return { out: (toErr ? "" : banner) + unsatisfied(plugin), err: (toErr ? banner : "") + (stacking ? stacking + "\n" : "") + unableToValidate(plugin), code: 1 };
  }
  const grid = IMPLEMENTED[plugin](mem, pa);
  const body = typeof grid === "string" ? grid : RENDERERS[renderer](grid);
  // pretty writes "Formatting..." to stderr before its table.
  const formatting = renderer === "pretty" ? "Formatting...\n" : "";
  if (ctx.tty) {
    // On a terminal stdout and stderr interleave: banner, then the progress line, which ends in \r. A table
    // that starts with a new line leaves it in place; one that does not overwrites it; pretty's
    // "Formatting..." overwrites its first 13 characters and the rest of the progress text stays.
    const progress = quiet ? formatting : formatting ? PROGRESS.replace(/^.{13}/, "Formatting...") + "\n" : body.startsWith("\n") ? PROGRESS : "";
    return { out: banner + progress + body };
  }
  // Through a pipe or into a file, stdout carries the table, and the rest goes to the screen.
  return { out: (toErr ? "" : banner) + body, err: (toErr ? banner : "") + (quiet ? "" : PROGRESS + "\n") + formatting };
};
