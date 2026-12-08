/**
 * Tier-3 Forensic Workbench (MVP): forensic tool views generated from what really happened in the
 * team session on one host, up to the moment the evidence was collected.
 *
 * Principles (research/t3-manager/T3-forensic-simulation-design.md):
 * - Everything derives from the session: the host's own feed logs (re-timed to when the team saw
 *   them), turned into an endpoint picture by the same builder the EDR console uses, over the
 *   host's normal background (baseline processes, autostarts) so not every row is malicious.
 * - Time gate: a capture only contains what had happened BEFORE its snapshot time. A capture
 *   taken early does not see the attacker's later steps; take another one.
 * - Host state matters: a process killed through RTR before the capture is gone from memory;
 *   an isolated host's outbound sessions are closed.
 * - No answer key: the views never show a verdict or a "malicious" flag. The trainee reads raw
 *   tool output and decides.
 *
 * Column names follow the real tools (Volatility 3 windows.pslist / pstree / cmdline / netscan /
 * dlllist / malfind / registry.printkey / svcscan,
 * Velociraptor-style autoruns and Prefetch, Hayabusa-style event timeline). Values that are not
 * in the telemetry (memory offsets, thread and handle counts) are deterministic placeholders.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { EdrInvestigation, EdrModule, EdrProcess } from "@/lib/edr/investigations";
import { buildInvestigationFromStory, inventoryHostOs, isLoadRow, regTypeOf } from "@/lib/edr/fromLiveStory";
import { canonicalKey, SERVICE_DLL } from "@/lib/edr/registry";
import { hostProcesses, hostAutostarts, asepCategory, serviceTypeOf } from "@/lib/edr/rtr";
import { imageSize, processModules } from "@/lib/edr/modules";
import { connTransport, hostListeners, hostSockets, isDnsLookup, socketLocalPort } from "@/lib/edr/netstat";
import { isLinuxHost } from "@/lib/edr/hostBaseline";
import { hostKey } from "@/lib/team/format";
import { describeEvent as describeRow } from "@/lib/sim/describeEvent";

export type EvidenceKind = "memory" | "triage";
export const COLLECT_DELAY_S: Record<EvidenceKind, number> = { memory: 45, triage: 60 };
export const EVIDENCE_PREFIX: Record<EvidenceKind, string> = { memory: "MEM", triage: "TRI" };

export interface FeedRow { ev: TelemetryEvent; atMs: number }
export interface ToolTable {
  plugin: string;            // e.g. "windows.pslist"
  label: string;             // tab label
  command: string;           // the real command this view stands for
  columns: string[];
  rows: (string | number)[][];
  /** Opaque reference per row (cited by findings). */
  refs: string[];
  /** Session time of each row when known (for the timeline). */
  times: (number | null)[];
  /** What each row stands for (pid:/ip:/listen:/auto:/exe:/ev:), so a cited row can be checked after the shift. */
  keys: string[];
  notes: string[];
}
export interface EvidenceView { evidenceId: string; kind: EvidenceKind; host: string; snapshotMs: number; tables: ToolTable[]; empty?: string }

// ── small deterministic helpers ─────────────────────────────────────────────
function hash(s: string): number { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
const hex = (n: number, w = 4) => n.toString(16).padStart(w, "0");
const offset = (seed: string) => `0x${hex(0xb20c, 4)}${hex(hash(seed) >>> 0, 8)}`;
// A hive (_CMHIVE) sits page aligned in kernel paged pool.
const hiveOffset = (seed: string) => `0x${hex(0xb20c, 4)}${hex((hash(seed) & 0xfffff000) >>> 0, 8)}`;

/**
 * T3V-012: printkey's Key column is the hive's own name followed by the path inside the hive
 * (printkey.py key_iterator joins hive.get_name() and the node names; CMHIVE.get_name() takes
 * FileFullPath, else FileUserName, else HiveRootPath). HKLM\SOFTWARE is the SOFTWARE hive file,
 * HKLM\SYSTEM is \REGISTRY\MACHINE\SYSTEM with CurrentControlSet resolved to ControlSet001 (a
 * link, not a stored key), HKCU is the user's ntuser.dat and HKCU\Software\Classes his UsrClass.dat.
 * The exact hive name strings per Windows build are unverified in this run.
 */
export function volHivePath(canonical: string, profile: string): { hive: string; key: string } {
  const parts = canonical.split("\\");
  const root = parts[0].toUpperCase();
  const join = (hive: string, rest: string[]) => ({ hive, key: [hive, ...rest].join("\\") });
  if (root === "HKEY_LOCAL_MACHINE") {
    const h = (parts[1] ?? "").toUpperCase();
    const rest = parts.slice(2);
    if (h === "SYSTEM") return join("\\REGISTRY\\MACHINE\\SYSTEM", rest.map(s => /^currentcontrolset$/i.test(s) ? "ControlSet001" : s));
    if (h === "SOFTWARE" || h === "SAM" || h === "SECURITY") return join(`\\SystemRoot\\System32\\Config\\${h}`, rest);
    return join(`\\REGISTRY\\MACHINE\\${h}`, rest);
  }
  if (root === "HKEY_CURRENT_USER") {
    if (/^software$/i.test(parts[1] ?? "") && /^classes$/i.test(parts[2] ?? ""))
      return join(`\\??\\C:\\Users\\${profile}\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat`, parts.slice(3));
    return join(`\\??\\C:\\Users\\${profile}\\ntuser.dat`, parts.slice(1));
  }
  return { hive: root, key: canonical };
}
const isInternal = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0)/.test(ip);
// One clock for every view: the viewer's local time, like the rest of the room.
const hhmmss = (ms: number) => new Date(ms).toLocaleTimeString("en-GB", { hour12: false });
// Each tool prints an instant in its own real format (R1), all of them the same instant the feed shows (R4):
/** Volatility 3 renders a datetime in UTC with microseconds: "2026-11-09 10:04:56.000000 UTC". */
const volTime = (ms: number) => `${new Date(ms).toISOString().replace("T", " ").slice(0, 19)}.000000 UTC`;
/** Velociraptor's JSON / table timestamps are RFC 3339 UTC: "2026-11-09T10:04:56Z". */
const vqlTime = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;
/** Hayabusa's csv-timeline (default, no --UTC) prints local time with its offset: "2026-11-09 12:04:56.000 +02:00". */
function hayabusaTime(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  const off = -d.getTimezoneOffset();
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)} ${off < 0 ? "-" : "+"}${p(Math.floor(Math.abs(off) / 60))}:${p(Math.abs(off) % 60)}`;
}
/** An EDR time as an instant: its epoch when the case has one, else HH:MM:SS read on the same (local) clock on the snapshot's day. */
function clockToMs(clock: string | undefined, ms: number | undefined, snapshotMs: number): number | null {
  if (ms !== undefined && Number.isFinite(ms)) return ms;
  const m = clock?.match(/^(\d{2}):(\d{2}):(\d{2})/);
  if (!m) return null;
  const d = new Date(snapshotMs); d.setHours(+m[1], +m[2], +m[3], 0); return d.getTime();
}
const isServer = (host: string) => /(^|[-_])(srv|dc\d*|fs\d*|sql|db|exch|app)([-_\d]|$)/i.test(host);
const SYSTEM_NAMES = new Set(["system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "registry", "fontdrvhost.exe", "dwm.exe"]);

/**
 * The SessionId windows.pslist prints (T3V-020). Volatility 3 reads EPROCESS.Session and prints
 * N/A when it is null (System, Registry, smss, MemCompression have no session). Services and
 * other service-account processes run in session 0 (session 0 isolation since Vista); winlogon,
 * LogonUI, the session's csrss, dwm (DWM-n) and the user font driver host (UMFD-n) run in the
 * interactive session, as does everything the signed-in user starts.
 */
export function sessionIdOf(p: Pick<EdrProcess, "name" | "user">): number | "N/A" {
  const n = p.name.toLowerCase();
  if (/^(system|registry|smss\.exe|memcompression|memory compression)$/.test(n)) return "N/A";
  const u = (p.user ?? "").trim();
  const sess = /\\(?:DWM|UMFD)-(\d+)$/i.exec(u);
  if (sess) return Number(sess[1]);
  if (/^(winlogon\.exe|logonui\.exe)$/.test(n)) return 1;
  if (!u || /^(unknown|-|n\/a)$/i.test(u)) return SYSTEM_NAMES.has(n) && n !== "dwm.exe" ? 0 : 1;
  if (/^(nt authority\\)?(system|local ?service|network ?service)$/i.test(u) || /^localsystem$/i.test(u)) return 0;
  if (/^(nt service|iis apppool)\\/i.test(u)) return 0;
  return 1;
}

export interface HostState { isolatedAtMs: number | null; kills: { pid?: number; name?: string; atMs: number }[] }

/** The endpoint picture of `host` from its own logs up to `untilMs`. */
export function hostInvestigation(feed: FeedRow[], host: string, untilMs: number, sessionId: string): EdrInvestigation | null {
  const k = hostKey(host);
  const own = feed.filter(r => r.atMs <= untilMs && r.ev.hostname && hostKey(r.ev.hostname) === k).map(r => r.ev);
  if (!own.length) return null;
  // T3V-011: the session's EDR product runs on every endpoint, also on a host whose own rows came
  // from Sysmon or the Windows Security log only. Which product is installed is a fact of the
  // environment, read from any EDR row the session has released (only its vendor name is used).
  const sessionEdrVendors = [...new Set(feed.filter(r => r.ev.source === "edr").map(r => r.ev.vendor ?? ""))];
  return buildInvestigationFromStory({ id: `fw-${sessionId}-${k}`, title: host, events: own, iocTruth: null, sessionEdrVendors });
}

/** Build the tool views of one evidence item. */
export function buildEvidenceView(args: { feed: FeedRow[]; host: string; evidenceId: string; kind: EvidenceKind; snapshotMs: number; state: HostState; sessionId: string }): EvidenceView {
  const { feed, host, evidenceId, kind, snapshotMs, state, sessionId } = args;
  const base: EvidenceView = { evidenceId, kind, host, snapshotMs, tables: [] };
  const inv = hostInvestigation(feed, host, snapshotMs, sessionId);
  const hostRows = feed.filter(r => r.atMs <= snapshotMs && r.ev.hostname && hostKey(r.ev.hostname) === hostKey(host));
  if (kind === "memory") {
    if (!inv) return { ...base, empty: `No endpoint telemetry from ${host} before this capture: the memory image shows only the operating system.` };
    base.tables = memoryTables(inv, evidenceId, snapshotMs, state, hostRows);
  } else {
    base.tables = triageTables(inv, hostRows, host, evidenceId, snapshotMs);
  }
  return base;
}

// ── memory (Volatility 3) ───────────────────────────────────────────────────
function memoryTables(inv: EdrInvestigation, id: string, snapshotMs: number, state: HostState, hostRows: FeedRow[] = []): ToolTable[] {
  const killedBefore = state.kills.filter(k => k.atMs <= snapshotMs);
  const killedPids = new Set(killedBefore.map(k => k.pid).filter((x): x is number => typeof x === "number"));
  const procs = hostProcesses(inv, killedPids);
  const isolated = state.isolatedAtMs != null && state.isolatedAtMs <= snapshotMs;
  // T3V-010: a Linux image gets Volatility's Linux plugins, never Windows structures.
  if (isLinuxHost(inv.host)) return linuxMemoryTables(inv, procs, killedPids, isolated, id, snapshotMs, killedBefore.length);
  // Process start times: the instant of the process's first feed row (R4: the same instant the feed
  // and the EDR console show), else its HH:MM:SS read on the feed's clock on the snapshot's day.
  const procTime = (p: EdrProcess): number | null => clockToMs(p.startedAt, p.startedMs, snapshotMs);
  const created = (p: EdrProcess) => { const t = procTime(p); return t == null ? "N/A" : volTime(t); };
  const ref = (plugin: string, i: number) => `${id}/${plugin}#${i}`;
  const killNote = killedBefore.length ? [`${killedBefore.length} process${killedBefore.length > 1 ? "es were" : " was"} terminated through RTR before this capture (${killedBefore.map(k => k.name ?? `PID ${k.pid}`).join(", ")}): ${killedBefore.length > 1 ? "they are" : "it is"} no longer in memory.`] : [];

  const pslist: ToolTable = {
    plugin: "windows.pslist", label: "pslist", command: `vol -f ${id}.raw windows.pslist`,
    columns: ["PID", "PPID", "ImageFileName", "Offset(V)", "Threads", "Handles", "SessionId", "Wow64", "CreateTime", "ExitTime"],
    rows: procs.map(p => [p.pid, p.ppid, p.name, offset(`${id}:${p.pid}`), 2 + (hash(`t${p.pid}`) % 30), 40 + (hash(`h${p.pid}`) % 900), sessionIdOf(p), "False", created(p), "N/A"]),
    refs: procs.map((_, i) => ref("pslist", i)), times: procs.map(procTime), keys: procs.map(p => `pid:${p.pid}`), notes: killNote,
  };

  // pstree: depth-first by parent
  const byPid = new Map(procs.map(p => [p.pid, p]));
  const kids = new Map<number, EdrProcess[]>();
  for (const p of procs) { const parent = byPid.has(p.ppid) ? p.ppid : -1; if (!kids.has(parent)) kids.set(parent, []); kids.get(parent)!.push(p); }
  const tree: { p: EdrProcess; depth: number }[] = [];
  const walk = (pid: number, depth: number) => { for (const c of (kids.get(pid) ?? []).sort((a, b) => a.pid - b.pid)) { tree.push({ p: c, depth }); if (depth < 12) walk(c.pid, depth + 1); } };
  walk(-1, 0);
  const pstree: ToolTable = {
    plugin: "windows.pstree", label: "pstree", command: `vol -f ${id}.raw windows.pstree`,
    columns: ["PID", "PPID", "ImageFileName", "CreateTime"],
    rows: tree.map(({ p, depth }) => [p.pid, p.ppid, `${"*".repeat(depth + 1)} ${p.name}`, created(p)]),
    refs: tree.map((_, i) => ref("pstree", i)), times: tree.map(({ p }) => procTime(p)), keys: tree.map(({ p }) => `pid:${p.pid}`), notes: killNote,
  };

  const cmdline: ToolTable = {
    plugin: "windows.cmdline", label: "cmdline", command: `vol -f ${id}.raw windows.cmdline`,
    columns: ["PID", "Process", "Args"],
    rows: procs.map(p => [p.pid, p.name, p.cmdline || "Required memory at 0x... is not valid (process exited?)"]),
    refs: procs.map((_, i) => ref("cmdline", i)), times: procs.map(procTime), keys: procs.map(p => `pid:${p.pid}`), notes: [],
  };

  // A connection time: its instant, else a full timestamp, else HH:MM:SS on the feed's clock on the snapshot's day.
  const connTime = (ts?: string, atMs?: number): number | null => {
    if (!ts && atMs === undefined) return null;
    const full = ts ? Date.parse(ts) : NaN;
    if (atMs === undefined && !Number.isNaN(full)) return full;
    return clockToMs(ts, atMs, snapshotMs);
  };
  const conns: (string | number)[][] = []; const cRefs: string[] = []; const cTimes: (number | null)[] = []; const cKeys: string[] = [];
  const localIp = inv.host.ip || "10.0.0.10";
  let i = 0;
  // T3V-015/016: one socket model with RTR netstat: the same local port per socket, the same
  // listeners; a DNS lookup is the DNS Client's work, not a socket of the app; a UDP endpoint
  // prints "*" and 0 for its remote end and a blank state (netscan.py, UDP_ENDPOINT).
  const seenSock = new Set<string>();
  for (const p of procs) for (const n of p.network ?? []) {
    const proto = connTransport(n);
    if (proto === "icmp" || isDnsLookup(n)) continue;
    const sockKey = `${p.pid}|${proto}|${n.direction}|${n.remote_ip}|${n.remote_port}`;
    if (seenSock.has(sockKey)) continue;
    seenSock.add(sockKey);
    const port = socketLocalPort(inv.host.name, p.pid, n, false);
    const external = !isInternal(n.remote_ip);
    const at = connTime(n.ts, n.atMs);
    const created = at != null ? volTime(at) : "N/A";
    if (proto === "udp") {
      conns.push([offset(`${inv.host.name}:n:${sockKey}`), "UDPv4", "0.0.0.0", port, "*", 0, "", p.pid, p.name, created]);
    } else {
      const st = isolated && external ? "CLOSED" : "ESTABLISHED";
      const [lport, fport] = n.direction === "inbound" ? [n.remote_port, port] : [port, n.remote_port];
      conns.push([offset(`${inv.host.name}:n:${sockKey}`), "TCPv4", localIp, lport, n.remote_ip, fport, st, p.pid, p.name, created]);
    }
    cRefs.push(ref("netscan", i)); cTimes.push(at); cKeys.push(`ip:${n.remote_ip}|pid:${p.pid}`); i++;
  }
  for (const l of hostListeners(inv, procs, false)) {
    if (l.proto === "udp") conns.push([offset(`${inv.host.name}:l:udp:${l.lport}`), "UDPv4", l.local, l.lport, "*", 0, "", l.pid, l.name, "N/A"]);
    else conns.push([offset(`${inv.host.name}:l:${l.lport}`), "TCPv4", l.local, l.lport, "0.0.0.0", 0, "LISTENING", l.pid, l.name, "N/A"]);
    cRefs.push(ref("netscan", i)); cTimes.push(null); cKeys.push(`listen:${l.proto}:${l.lport}`); i++;
  }
  const netscan: ToolTable = {
    plugin: "windows.netscan", label: "netscan", command: `vol -f ${id}.raw windows.netscan`,
    columns: ["Offset", "Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "State", "PID", "Owner", "Created"],
    rows: conns, refs: cRefs, times: cTimes, keys: cKeys,
    notes: isolated ? [`The host was network-isolated at ${hhmmss(state.isolatedAtMs!)} (before this capture): outbound sessions show as CLOSED.`] : [],
  };
  return [pslist, pstree, cmdline, netscan, ...deepMemoryTables(inv, procs, id, snapshotMs, hostRows)];
}

// ── deeper memory views (Tal, 2026-12-04): DLLs, injected code, registry, services ─────────
// Each one is built from the same endpoint picture as pslist, so what it shows lines up with the
// host's logs: a DLL here is the Sysmon 7 / image-load row, a registry value is the registry_set
// row (same path, value and time), a service is the service install row. The normal background is
// always there too, so nothing stands out by being the only row.

/** Volatility's malfind prints the first bytes of the region; these are the ones that matter. */
const MZ_DUMP = "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00  MZ..............";
const SHELLCODE_DUMP = "fc 48 83 e4 f0 e8 c8 00 00 00 41 51 41 50 52 51  .H........AQAPRQ";
const JIT_DUMP = "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................";
const inMemoryLoader = (p: EdrProcess) => /powershell|pwsh/i.test(p.name) && /(-e(nc(odedcommand)?)?\s|frombase64string|reflection\.assembly|\biex\b|invoke-expression|downloadstring|virtualalloc)/i.test(p.cmdline);
const isDotNetHost = (p: EdrProcess) => /^(powershell|pwsh)\.exe$/i.test(p.name);

/** Modules the host's own logs say a process loaded: Sysmon 7 image loads, and the DLL a
 *  rundll32 / regsvr32 command line names. Keyed by PID, with the log's time. */
function loggedModules(hostRows: FeedRow[], procs: EdrProcess[]): Map<number, (EdrModule & { atMs: number })[]> {
  const out = new Map<number, (EdrModule & { atMs: number })[]>();
  const add = (pid: number, m: EdrModule & { atMs: number }) => {
    const l = out.get(pid) ?? []; if (!l.some(x => x.path.toLowerCase() === m.path.toLowerCase())) l.push(m); out.set(pid, l);
  };
  for (const { ev, atMs } of hostRows) {
    const raw = (ev.raw ?? {}) as Record<string, unknown>;
    if (String(raw["winlog.event_id"] ?? "") !== "7") continue;
    const loaded = String(raw["winlog.event_data.ImageLoaded"] ?? "");
    const pid = Number(ev.process?.pid ?? raw["winlog.event_data.ProcessId"]);
    if (!loaded || !Number.isFinite(pid)) continue;
    const signed = String(raw["winlog.event_data.Signed"] ?? "").toLowerCase() === "true";
    add(pid, { path: loaded, signed, signer: signed ? String(raw["winlog.event_data.Signature"] ?? "") || undefined : undefined, atMs });
  }
  for (const p of procs) {
    if (!/^(rundll32|regsvr32)\.exe$/i.test(p.name)) continue;
    const m = p.cmdline.match(/(?:rundll32|regsvr32)(?:\.exe)?"?\s+(?:\/s\s+)?"?([A-Za-z]:\\[^",]+)/i);
    if (!m) continue;
    const at = p.startedMs ?? null;
    const system = /^c:\\windows\\system32\\/i.test(m[1]);
    add(p.pid, { path: m[1].trim(), signed: system, signer: system ? "Microsoft Windows" : undefined, atMs: at ?? NaN });
  }
  return out;
}

/** When the host's logs show a registry value being written: the first row that names it. */
function registryWriteTime(hostRows: FeedRow[], name: string, data: string): number | null {
  const n = name.toLowerCase(), d = data.toLowerCase().slice(0, 40);
  for (const { ev, atMs } of hostRows) {
    const t = JSON.stringify(ev).toLowerCase();
    if ((/registry|asepvalueupdate/.test(t) || /(^|[^a-z])reg(\.exe)?\s+add\s/.test(t)) && (n !== "(default)" ? t.includes(n) : d && t.includes(d))) return atMs;
  }
  return null;
}

function deepMemoryTables(inv: EdrInvestigation, procs: EdrProcess[], id: string, snapshotMs: number, hostRows: FeedRow[] = []): ToolTable[] {
  // These are Windows structures (PE modules, VADs, registry hives, the service manager): a Linux
  // image gets none of them, rather than Windows rows that would also leave a lone suspicious hit.
  if (isLinuxHost(inv.host)) return [];
  const logged = loggedModules(hostRows, procs);
  const ref = (plugin: string, i: number) => `${id}/${plugin}#${i}`;
  const procTime = (p: EdrProcess): number | null => clockToMs(p.startedAt, p.startedMs, snapshotMs);

  // dlllist: every module of the user-mode processes (the kernel's own and the session managers skipped).
  const dRows: (string | number)[][] = []; const dKeys: string[] = []; const dTimes: (number | null)[] = [];
  for (const p of procs) {
    // Every process with a user-mode PEB is listed; the kernel's System and Registry processes have none.
    if (/^(system|registry|memcompression|memory compression)$/i.test(p.name)) continue;
    // The case already carries the image loads its rows name (T3V-004); a module is listed once, at
    // the feed instant of its row.
    const own = logged.get(p.pid) ?? [];
    const ownPaths = new Set(own.map(m => m.path.toLowerCase()));
    const withLogged: EdrProcess = own.length ? { ...p, modules: [...(p.modules ?? []).filter(m => !ownPaths.has(m.path.toLowerCase())), ...own.map(({ atMs, ...m }) => ({ ...m, loadedAt: Number.isFinite(atMs) ? `@${atMs}` : undefined }))] } : p;
    for (const m of processModules(withLogged, { host: inv.host.name, fileFacts: inv.fileFacts })) {
      const at = m.loadedAt?.startsWith("@") ? Number(m.loadedAt.slice(1)) : m.loadedMs !== undefined ? m.loadedMs : m.loadedAt && m.loadedAt !== "-" ? clockToMs(m.loadedAt, undefined, snapshotMs) : procTime(p);
      const name = m.path.split("\\").pop() ?? m.path;
      // T3V-008: Volatility 3's columns, Base and Size as hex, LoadCount, in load order (image first).
      dRows.push([p.pid, p.name, m._base, m._size, name, m.path, m._loadCount, at != null ? volTime(at) : "N/A", "Disabled"]);
      dKeys.push(`dll:${p.pid}|${m.path.toLowerCase()}`); dTimes.push(at);
    }
  }
  const dlllist: ToolTable = {
    plugin: "windows.dlllist", label: "dlllist", command: `vol -f ${id}.raw windows.dlllist`,
    columns: ["PID", "Process", "Base", "Size", "Name", "Path", "LoadCount", "LoadTime", "File output"],
    rows: dRows, refs: dRows.map((_, i) => ref("dlllist", i)), times: dTimes, keys: dKeys,
    notes: ["Look for a module loaded from a folder users can write to (AppData, Temp, ProgramData), or a Windows DLL name loaded from the program's own folder instead of System32."],
  };

  // malfind: private memory that is both writable and executable. A .NET host always has some
  // (the JIT compiler writes code there), so an empty-looking region is normal; a region that
  // starts with a PE header (MZ) or with shellcode is code someone put there.
  const injected = new Set(inv.detections.filter(d => /^T1055/i.test(d.technique)).map(d => d.pid));
  const mRows: (string | number)[][] = []; const mKeys: string[] = []; const mTimes: (number | null)[] = [];
  for (const p of procs) {
    const seed = `${id}:${p.pid}`;
    const regions: string[] = [];
    if (injected.has(p.pid)) regions.push(MZ_DUMP);
    if (inMemoryLoader(p)) regions.push(SHELLCODE_DUMP);
    if (isDotNetHost(p) || /^msmpeng\.exe$/i.test(p.name)) regions.push(JIT_DUMP);
    regions.forEach((dump, i) => {
      const start = 0x1f0000 + ((hash(`${seed}:${i}`) % 0x7000) << 12);
      const size = dump === JIT_DUMP ? 0x10000 : 0x3f000 + ((hash(`${seed}:s${i}`) % 8) << 12);
      mRows.push([p.pid, p.name, `0x${hex(start, 8)}`, `0x${hex(start + size - 1, 8)}`, "VadS", "PAGE_EXECUTE_READWRITE", 1 + (hash(`${seed}:c${i}`) % 60), 1, "Disabled", dump]);
      mKeys.push(`vad:${p.pid}|${i}`); mTimes.push(procTime(p));
    });
  }
  const malfind: ToolTable = {
    plugin: "windows.malfind", label: "malfind", command: `vol -f ${id}.raw windows.malfind`,
    columns: ["PID", "Process", "Start VPN", "End VPN", "Tag", "Protection", "CommitCharge", "PrivateMemory", "File output", "Hexdump"],
    rows: mRows, refs: mRows.map((_, i) => ref("malfind", i)), times: mTimes, keys: mKeys,
    notes: ["Writable and executable private memory. Read the first bytes: 4d 5a (MZ) is a whole program loaded into memory; fc 48 83 e4 f0 is the usual start of x64 shellcode; zeros are normal for .NET (JIT) and some security products."],
  };

  // registry.printkey: the Run keys every host has, plus every value this host's processes wrote.
  const auto = hostAutostarts(inv);
  type RegRow = { at: number | null; key: string; name: string; type: string; data: string };
  // Every value the host has (its normal Run entries and every value its logs show being written),
  // the written ones stamped with the time of their log.
  // T3V-012: one canonical spelling per key, so the baseline and the story's values meet in one key.
  const regs: RegRow[] = auto.runKeys.map(k => ({ at: k.malicious ? registryWriteTime(hostRows, k.name, k.data) : null, key: canonicalKey(k.key), name: k.name, type: k.type, data: k.data }));
  const seenReg = new Set(regs.map(g => `${g.key.toLowerCase()}|${g.name.toLowerCase()}`));
  for (const p of procs) for (const op of p.registry ?? []) {
    if (op.action === "DeleteValue") continue;
    const i = op.path.lastIndexOf("\\");
    const key = canonicalKey(i > 0 ? op.path.slice(0, i) : op.path);
    const name = op.action === "CreateKey" ? "(Default)" : i > 0 ? op.path.slice(i + 1) : "(Default)";
    if (seenReg.has(`${key.toLowerCase()}|${name.toLowerCase()}`)) continue;
    seenReg.add(`${key.toLowerCase()}|${name.toLowerCase()}`);
    const typed = regTypeOf({}, key, name, op.details ?? "");
    regs.push({ at: clockToMs(op.ts, undefined, snapshotMs), key, name, type: typed.type, data: typed.data });
  }
  regs.sort((a, b) => a.key.localeCompare(b.key) || (a.at ?? 0) - (b.at ?? 0));
  const boot = snapshotMs - 3 * 86_400_000 - (hash(`${inv.host.name}:boot`) % 86_400_000);
  // A registry value has no timestamp of its own: printkey prints the KEY's LastWriteTime on every
  // value row of that key, and a write to any value moves it (printkey.py key_iterator).
  const keyWrite = new Map<string, number>();
  for (const g of regs) if (g.at != null) keyWrite.set(g.key.toLowerCase(), Math.max(keyWrite.get(g.key.toLowerCase()) ?? 0, g.at));
  const profile = (inv.host.user.split("\\").pop() ?? "").split("@")[0] || "user";
  const hp = (k: string) => volHivePath(k, profile);
  // printkey shows REG_DWORD data as a number.
  const volData = (g: RegRow) => (g.type === "REG_DWORD" || g.type === "REG_QWORD") && /^0x[0-9a-f]+$/i.test(g.data) ? String(Number(g.data)) : g.data;
  const printkey: ToolTable = {
    plugin: "windows.registry.printkey", label: "registry", command: `vol -f ${id}.raw windows.registry.printkey --key "Microsoft\\Windows\\CurrentVersion\\Run"  (and every key written on this host)`,
    columns: ["Last Write Time", "Hive Offset", "Type", "Key", "Name", "Data", "Volatile"],
    rows: regs.map(g => [volTime(keyWrite.get(g.key.toLowerCase()) ?? boot), hiveOffset(`${inv.host.name}:hive:${hp(g.key).hive}`), g.type, hp(g.key).key, g.name, volData(g), "False"]),
    refs: regs.map((_, i) => ref("printkey", i)), times: regs.map(g => g.at), keys: regs.map(g => `reg:${g.key.toLowerCase()}|${g.name.toLowerCase()}`),
    notes: ["Times are UTC, as Volatility prints them. A registry value has no time of its own: every value row carries its key's Last Write Time, which moves when any value in the key is written."],
  };

  // svcscan: the services the service manager holds in memory.
  const svcs = auto.services;
  const svcscan: ToolTable = {
    plugin: "windows.svcscan", label: "svcscan", command: `vol -f ${id}.raw windows.svcscan`,
    // svcscan.py columns; a service record's PID and running Binary are N/A unless it runs, and a
    // driver's Binary is its driver object (\Driver\<name>), never a process (T3V-014).
    columns: ["Offset", "Order", "PID", "Start", "State", "Type", "Name", "Display", "Binary", "Binary (Registry)", "Dll"],
    rows: svcs.map((v, i) => {
      const t = serviceTypeOf(v);
      const running = v.state === "RUNNING";
      const bin = v.binPath.replace(/^"|"$/g, "").split(/\s+-|"\s/)[0].toLowerCase();
      const pid = running && !t.driver ? (procs.find(p => p.path && bin.endsWith(p.path.toLowerCase().split("\\").pop() ?? "#") && !/svchost/i.test(p.name))?.pid ?? "N/A") : "N/A";
      const start = `SERVICE_${/^(BOOT|SYSTEM|AUTO|DEMAND)_START$|^DISABLED$/.test(v.start) ? v.start : "DEMAND_START"}`;
      const runningBin = !running ? "N/A" : t.driver ? `\\Driver\\${v.name}` : v.binPath;
      return [offset(`${inv.host.name}:svc:${v.name}`), 100 + i * 7 + (hash(v.name) % 7), pid, start, running ? "SERVICE_RUNNING" : "SERVICE_STOPPED", t.vol, v.name, v.display, runningBin, v.binPath, SERVICE_DLL[v.name.toLowerCase()] ?? "N/A"];
    }),
    refs: svcs.map((_, i) => ref("svcscan", i)), times: svcs.map(() => null), keys: svcs.map(v => `svc:${v.name.toLowerCase()}`),
    notes: ["A service whose binary sits outside Windows and Program Files, or runs a script or an encoded command, deserves a second look."],
  };
  return [dlllist, malfind, printkey, svcscan, kernelModules(inv, procs, id, hostRows)];
}

// Kernel modules every Windows 10/11 host loads at boot, in load order (ntoskrnl first), plus the
// Defender filter and the session's EDR / Sysmon drivers. The EDR driver file names are
// well-known product names, unverified in this run.
const BOOT_MODULES = ["ntoskrnl.exe", "hal.dll", "kd.dll", "mcupdate_GenuineIntel.dll", "CLFS.SYS", "tm.sys", "PSHED.dll", "BOOTVID.dll",
  "FLTMGR.SYS", "msrpc.sys", "ksecdd.sys", "clipsp.sys", "cmimcext.sys", "werkernel.sys", "ntosext.sys", "CI.dll", "cng.sys",
  "Wdf01000.sys", "WDFLDR.SYS", "acpiex.sys", "ACPI.sys", "pci.sys", "volmgr.sys", "volmgrx.sys", "partmgr.sys", "disk.sys",
  "Ntfs.sys", "NETIO.SYS", "ndis.sys", "tcpip.sys", "fwpkclient.sys", "WdFilter.sys", "afd.sys", "http.sys", "srv2.sys"];
const EDR_DRIVER: [RegExp, string][] = [
  [/^mssense\.exe$/i, "MsSecFlt.sys"], [/^csfalconservice\.exe$/i, "CrowdStrike\\CSAgent.sys"],
  [/^sentinelagent\.exe$/i, "SentinelMonitor.sys"], [/^sedservice\.exe$/i, "SophosED.sys"],
];
/**
 * T3V-018: windows.modules (modules.py columns Offset, Base, Size, Name, Path, File output): the
 * loaded kernel modules in load order. A driver the host's logs show loading (a Sysmon 6 / EDR
 * driver-load row, the System process's module) joins the list from its load time, with the path
 * the loader records (\??\ for a file outside the system root).
 */
function kernelModules(inv: EdrInvestigation, procs: EdrProcess[], id: string, hostRows: FeedRow[]): ToolTable {
  const host = inv.host.name;
  const kbase = (name: string) => `0xfffff80${(hash(`${host}|k|${name}`) % 8).toString(16)}${hex((hash(`${host}|kb|${name}`) & 0xfffff000) >>> 0, 8)}`;
  type K = { name: string; path: string; size: string; at: number | null };
  const boot: K[] = BOOT_MODULES.map(n => ({ name: n, path: `\\SystemRoot\\system32\\${/\.sys$/i.test(n) && !/^(ntoskrnl|hal|kd)/i.test(n) ? "drivers\\" : ""}${n}`, size: imageSize(n), at: null }));
  const agent = inv.edrAgent ? EDR_DRIVER.find(([re]) => re.test(inv.edrAgent!.name))?.[1] : undefined;
  if (agent) boot.push({ name: agent.split("\\").pop()!, path: `\\SystemRoot\\system32\\drivers\\${agent}`, size: imageSize(agent), at: null });
  if (inv.sysmon) boot.push({ name: "SysmonDrv.sys", path: "\\SystemRoot\\SysmonDrv.sys", size: imageSize("SysmonDrv.sys"), at: null });
  const system = procs.find(p => p.pid === 4);
  const loaded: K[] = (system?.modules ?? [])
    .filter(m => /\.sys$/i.test(m.path))
    .sort((a, b) => (a.loadedMs ?? 0) - (b.loadedMs ?? 0))
    .map(m => ({
      name: m.path.split("\\").pop() ?? m.path,
      path: /^[a-z]:\\windows\\/i.test(m.path) ? m.path.replace(/^[a-z]:\\windows/i, "\\SystemRoot") : `\\??\\${m.path}`,
      size: imageSize(m.path, inv.fileFacts?.[m.path.toLowerCase()]?.size),
      at: m.loadedMs ?? null,
    }));
  // The host's own driver-load rows (Sysmon 6, an EDR driver-load record), in time order.
  for (const r of [...hostRows].sort((a, b) => a.atMs - b.atMs)) {
    if (!isLoadRow(r.ev)) continue;
    const raw = (r.ev.raw ?? {}) as Record<string, unknown>;
    const path = String(raw["winlog.event_data.ImageLoaded"] ?? raw["ImageLoaded"] ?? r.ev.file?.path ?? "");
    if (!/\.sys$/i.test(path) || loaded.some(l => l.name.toLowerCase() === (path.split("\\").pop() ?? "").toLowerCase())) continue;
    loaded.push({
      name: path.split("\\").pop() ?? path,
      path: /^[a-z]:\\windows\\/i.test(path) ? path.replace(/^[a-z]:\\windows/i, "\\SystemRoot") : `\\??\\${path}`,
      size: imageSize(path, inv.fileFacts?.[path.toLowerCase()]?.size ?? r.ev.file?.size),
      at: r.atMs,
    });
  }
  const all = [...boot, ...loaded.filter(l => !boot.some(b => b.name.toLowerCase() === l.name.toLowerCase()))];
  return {
    plugin: "windows.modules", label: "modules", command: `vol -f ${id}.raw windows.modules`,
    columns: ["Offset", "Base", "Size", "Name", "Path", "File output"],
    rows: all.map(k => [offset(`${host}:kldr:${k.name}`), kbase(k.name), k.size, k.name, k.path, "Disabled"]),
    refs: all.map((_, i) => `${id}/modules#${i}`), times: all.map(k => k.at), keys: all.map(k => `kmod:${k.name.toLowerCase()}`),
    notes: ["The kernel's loaded-module list in load order: the boot drivers first, then anything loaded later."],
  };
}

// ── Linux (T3V-010) ─────────────────────────────────────────────────────────
// Volatility 3 Linux plugins as they print (linux/pslist.py, psaux.py, sockstat.py, bash.py) and
// Velociraptor Linux artifacts for triage. No Prefetch, registry, EVTX or PE modules on Linux.
const LINUX_UIDS: Record<string, number> = { root: 0, daemon: 1, "www-data": 33, nobody: 65534, "systemd-resolve": 101, "systemd-network": 100, syslog: 104, messagebus: 102, sshd: 105 };
function linuxUid(user: string): number {
  const u = (user || "root").split(/[\\/@]/).filter(Boolean).pop()!.toLowerCase();
  return LINUX_UIDS[u] ?? 1000 + (hash(u) % 5);
}
function linuxMemoryTables(inv: EdrInvestigation, procs: EdrProcess[], killed: ReadonlySet<number>, isolated: boolean, id: string, snapshotMs: number, killedCount: number): ToolTable[] {
  const host = inv.host.name;
  const taskOff = (pid: number) => `0xffff888${(hash(`${host}|t|${pid}`) % 16).toString(16)}${hex((hash(`${host}|tl|${pid}`) & 0xffffffc0) >>> 0, 8)}`;
  const t = (p: EdrProcess) => clockToMs(p.startedAt, p.startedMs, snapshotMs);
  const comm = (p: EdrProcess) => p.name.replace(/^\[|\]$/g, "").slice(0, 15);   // TASK_COMM_LEN is 16 with the NUL
  const ref = (plugin: string, i: number) => `${id}/${plugin}#${i}`;
  const notes = killedCount ? [`${killedCount} process${killedCount > 1 ? "es were" : " was"} terminated through RTR before this capture: no longer in memory.`] : [];
  const pslist: ToolTable = {
    plugin: "linux.pslist", label: "pslist", command: `vol -f ${id}.lime linux.pslist`,
    columns: ["OFFSET (V)", "PID", "TID", "PPID", "COMM", "UID", "GID", "EUID", "EGID", "CREATION TIME", "File output"],
    rows: procs.map(p => { const uid = linuxUid(p.user); const c = t(p); return [taskOff(p.pid), p.pid, p.pid, p.ppid, comm(p), uid, uid, uid, uid, c != null ? volTime(c) : "N/A", "Disabled"]; }),
    refs: procs.map((_, i) => ref("pslist", i)), times: procs.map(t), keys: procs.map(p => `pid:${p.pid}`), notes,
  };
  const psaux: ToolTable = {
    plugin: "linux.psaux", label: "psaux", command: `vol -f ${id}.lime linux.psaux`,
    columns: ["PID", "PPID", "COMM", "ARGS"],
    rows: procs.map(p => [p.pid, p.ppid, comm(p), p.cmdline || p.path || p.name]),
    refs: procs.map((_, i) => ref("psaux", i)), times: procs.map(t), keys: procs.map(p => `pid:${p.pid}`), notes: [],
  };
  // One socket model with `netstat -tulpn` on the same host.
  const socks = hostSockets(inv, procs, killed, isolated, true);
  const sockstat: ToolTable = {
    plugin: "linux.sockstat", label: "sockstat", command: `vol -f ${id}.lime linux.sockstat`,
    columns: ["NetNS", "Process Name", "PID", "TID", "FD", "Sock Offset", "Family", "Type", "Proto", "Source Addr", "Source Port", "Destination Addr", "Destination Port", "State", "Filter"],
    rows: socks.map((s, i) => [4026531840, s.name.slice(0, 15), s.pid, s.pid, 3 + (hash(`${host}|fd|${s.pid}|${i}`) % 20), `0xffff888${(hash(`${host}|s|${i}`) % 16).toString(16)}${hex((hash(`${host}|so|${s.pid}|${s.lport}`) & 0xffffff00) >>> 0, 8)}`,
      "AF_INET", s.proto === "tcp" ? "STREAM" : "DGRAM", s.proto.toUpperCase(), s.local, String(s.lport), s.listen || s.proto === "udp" ? "0.0.0.0" : s.foreign, s.listen || s.proto === "udp" ? "0" : String(s.fport ?? 0),
      s.proto === "udp" ? "UNCONNECTED" : s.listen ? "LISTEN" : "ESTABLISHED", "-"]),
    refs: socks.map((_, i) => ref("sockstat", i)), times: socks.map(() => null), keys: socks.map(s => s.listen ? `listen:${s.proto}:${s.lport}` : `ip:${s.foreign}|pid:${s.pid}`),
    notes: isolated ? ["The host was network-isolated before this capture: its outbound connections are gone; local listeners remain."] : [],
  };
  // linux.bash reads the history of interactive bash processes in memory: the commands their
  // children ran, as the host's own process rows record them.
  const byPid = new Map(procs.map(p => [p.pid, p]));
  const hist = procs.filter(p => /^bash$/i.test(byPid.get(p.ppid)?.name ?? "") && t(p) != null).sort((a, b) => (t(a) ?? 0) - (t(b) ?? 0));
  const bash: ToolTable = {
    plugin: "linux.bash", label: "bash", command: `vol -f ${id}.lime linux.bash`,
    columns: ["PID", "Process", "CommandTime", "Command"],
    rows: hist.map(p => [p.ppid, "bash", volTime(t(p)!), p.cmdline || p.name]),
    refs: hist.map((_, i) => ref("bash", i)), times: hist.map(t), keys: hist.map(p => `pid:${p.pid}`),
    notes: hist.length ? [] : ["No interactive bash history in memory for this host."],
  };
  return [pslist, psaux, sockstat, bash];
}

function linuxTriageTables(inv: EdrInvestigation, hostRows: FeedRow[], host: string, id: string): ToolTable[] {
  const ref = (plugin: string, i: number) => `${id}/${plugin}#${i}`;
  const files = inv.processes.flatMap(p => (p.files ?? []).map(f => ({ path: f.path, p })));
  const wrote = (re: RegExp) => files.filter(f => re.test(f.path));
  // Crontab: the distribution's /etc/crontab plus any cron file the host's logs show being written.
  const cronRows: (string | number)[][] = [
    ["/etc/crontab", "17 * * * *", "root", "cd / && run-parts --report /etc/cron.hourly"],
    ["/etc/crontab", "25 6 * * *", "root", "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )"],
    ...wrote(/^\/(etc\/cron|var\/spool\/cron)/i).map(f => [f.path, "(file written; contents not in the collected logs)", f.p.user || "root", `written by ${f.p.name} (pid ${f.p.pid})`]),
  ];
  const units = ["ssh.service", "cron.service", "rsyslog.service", "systemd-journald.service", "systemd-resolved.service", "systemd-udevd.service"];
  if (inv.edrAgent && inv.edrAgent.stoppedMs == null) units.push(`${inv.edrAgent.service}.service`);
  const unitRows: (string | number)[][] = [
    ...units.map(u => [u, "loaded", "active", "running", "/lib/systemd/system/" + u]),
    ...wrote(/\/systemd\/system\/[^/]+\.(service|timer)$/i).map(f => [f.path.split("/").pop()!, "loaded", "(not collected)", "(not collected)", f.path]),
  ];
  const keyRows = wrote(/\/\.ssh\/authorized_keys2?$/i).map(f => [f.path, f.p.user || "-", `written by ${f.p.name} (pid ${f.p.pid})`]);
  const logRows = hostRows.filter(r => ["linux_audit", "syslog", "auth", "linux"].includes(String(r.ev.source))).sort((a, b) => a.atMs - b.atMs);
  return [
    { plugin: "linux.crontab", label: "Crontab", command: `velociraptor artifacts collect Linux.Sys.Crontab -- host ${host}`, columns: ["File", "Schedule", "User", "Command"],
      rows: cronRows, refs: cronRows.map((_, i) => ref("crontab", i)), times: cronRows.map(() => null), keys: cronRows.map(r => `cron:${r[0]}|${r[3]}`), notes: [] },
    { plugin: "linux.services", label: "systemd units", command: `velociraptor artifacts collect Linux.Sys.Services -- host ${host}`, columns: ["Unit", "Load", "Active", "Sub", "Path"],
      rows: unitRows, refs: unitRows.map((_, i) => ref("units", i)), times: unitRows.map(() => null), keys: unitRows.map(r => `unit:${r[0]}`), notes: [] },
    { plugin: "linux.authorized_keys", label: "authorized_keys", command: `velociraptor artifacts collect Linux.Ssh.AuthorizedKeys -- host ${host}`, columns: ["File", "Owner", "Change"],
      rows: keyRows, refs: keyRows.map((_, i) => ref("authkeys", i)), times: keyRows.map(() => null), keys: keyRows.map(r => `akeys:${r[0]}`),
      notes: keyRows.length ? [] : ["No authorized_keys file changed in this host's logs; key contents were not collected."] },
    { plugin: "linux.logs", label: "auth.log / audit", command: `velociraptor artifacts collect Linux.Syslog.SSHLogin,Linux.Events.Auditd -- host ${host}`, columns: ["Timestamp", "Source", "Type", "Details"],
      rows: logRows.map(r => [vqlTime(r.atMs), String(r.ev.source), String(r.ev.event_type ?? "event"), hayabusaDetails(r.ev).slice(0, 160)]),
      refs: logRows.map((_, i) => ref("linuxlogs", i)), times: logRows.map(r => r.atMs), keys: logRows.map(r => `ev:${r.ev.id ?? ""}`),
      notes: logRows.length ? [] : ["No auth.log or audit records from this host in the collection window."] },
  ];
}

// ── triage package (autoruns, Prefetch, event logs) ─────────────────────────
const EVENT_ID: Record<string, string> = {
  process_create: "4688", process_start: "4688", logon: "4624", auth_success: "4624", auth_failure: "4625", login_failed: "4625",
  service_install: "7045", scheduled_task: "4698", account_create: "4720", group_modify: "4728", privilege_escalation: "4672",
  audit_log_cleared: "1102", net_connection: "3", dns_query: "22", file_create: "11", registry_set: "13",
};
// Sysmon numbers its own events (1 process create, 3 network, 11 file create, 13 registry, 22 DNS).
const SYSMON_ID: Record<string, string> = { process_create: "1", process_start: "1", net_connection: "3", file_create: "11", registry_set: "13", dns_query: "22" };
function eventIdOf(e: TelemetryEvent): string {
  const raw = (e.raw ?? {}) as Record<string, unknown>;
  const v = raw.EventID ?? raw.event_id ?? raw["event.code"] ?? raw["winlog.event_id"] ?? raw["data.win.system.eventID"];
  if (v != null && String(v).trim()) return String(v);
  return (e.source === "sysmon" ? SYSMON_ID[String(e.event_type)] : EVENT_ID[String(e.event_type)]) ?? "-";
}
function channelOf(e: TelemetryEvent, id: string): string {
  if (e.source === "sysmon" || ["1", "3", "11", "13", "22"].includes(id)) return "Sysmon";
  if (["7045"].includes(id)) return "System";
  return "Security";
}

/** Hayabusa's level words (info, low, med, high, crit). */
function hayabusaLevel(sev?: string): string {
  return ({ critical: "crit", high: "high", medium: "med", low: "low" } as Record<string, string>)[String(sev ?? "").toLowerCase()] ?? "info";
}
/**
 * Hayabusa's Details column: the record's own fields ("Cmdline: … ¦ Proc: … ¦ PID: … ¦ User: …"), never
 * the story's narrative description, which can state the conclusion (R9).
 */
function hayabusaDetails(e: TelemetryEvent): string {
  const p = e.process;
  const parts: string[] = [];
  if (p?.cmdline) parts.push(`Cmdline: ${p.cmdline}`);
  if (p?.path || p?.name) parts.push(`Proc: ${p.path ?? p.name}`);
  if (p?.pid != null) parts.push(`PID: ${p.pid}`);
  if (p?.user || e.user_email) parts.push(`User: ${p?.user ?? e.user_email}`);
  if (p?.parent_name) parts.push(`ParentProc: ${p.parent_name}`);
  if (e.file?.path) parts.push(`Path: ${e.file.path}`);
  if (e.dns?.query) parts.push(`Query: ${e.dns.query}`);
  if (e.dst_ip) parts.push(`DstIP: ${e.dst_ip}${e.dst_port ? ` ¦ DstPort: ${e.dst_port}` : ""}`);
  if (e.registry?.path) parts.push(`TgtObj: ${e.registry.path}${e.registry.key ? `\\${e.registry.key}` : ""}`);
  if (parts.length) return parts.join(" ¦ ");
  return describeRow(e, { fieldsOnly: true, preferFields: true }) || String(e.event_type ?? "event").replace(/_/g, " ");
}

function triageTables(inv: EdrInvestigation | null, hostRows: FeedRow[], host: string, id: string, snapshotMs: number): ToolTable[] {
  const ref = (plugin: string, i: number) => `${id}/${plugin}#${i}`;
  const out: ToolTable[] = [];
  // T3V-010: a Linux host is triaged with Linux artifacts (cron, systemd, authorized_keys, auth/audit logs).
  if (inv && isLinuxHost(inv.host)) return linuxTriageTables(inv, hostRows, host, id);
  if (!inv && inventoryHostOs(host) === "linux")
    return [{ plugin: "none", label: "Nothing", command: "", columns: [], rows: [], refs: [], times: [], keys: [], notes: [`Nothing collected from ${host} before ${hhmmss(snapshotMs)}: no Linux logs or sensor records yet.`] }];
  if (inv) {
    const a = hostAutostarts(inv);
    const rows: (string | number)[][] = [
      // Launch points only: a policy or settings value is not an autostart (T3V-013).
      ...a.runKeys.flatMap(r => { const cat = asepCategory(r.key, r.name); return cat ? [[cat, r.name, canonicalKey(r.key), r.data]] : []; }),
      ...a.tasks.map(t => ["Scheduled task", t.name, `\\Microsoft\\Windows\\Tasks (${t.status})`, t.action ?? "(action not captured)"]),
      ...a.services.map(s => { const t = serviceTypeOf(s); return [t.driver ? "Driver" : "Service", s.name, [s.start, t.sc, s.account].filter(Boolean).join(" · "), s.binPath]; }),
      ...a.wmi.map(w => ["WMI subscription", w.filter, w.consumer, w.command]),
    ];
    out.push({ plugin: "autoruns", label: "Autoruns", command: `velociraptor artifacts collect Windows.Sys.StartupItems,Windows.System.TaskScheduler,Windows.System.Services,Windows.Persistence.PermanentWMIEvents -- host ${host}`,
      columns: ["Category", "Entry", "Location", "Image / Command"], rows, refs: rows.map((_, i) => ref("autoruns", i)), times: rows.map(() => null), keys: rows.map(r => `auto:${r[1]}|${r[3]}`), notes: [] });

    if (isServer(host)) {
      out.push({ plugin: "prefetch", label: "Prefetch", command: `velociraptor artifacts collect Windows.Forensics.Prefetch -- host ${host}`, columns: ["Executable", "PrefetchFile", "RunCount", "LastRunTime"], rows: [], refs: [], times: [], keys: [],
        notes: ["No Prefetch files: Prefetch is turned off by default on Windows Server. Use the event logs and memory instead."] });
    } else {
      const seen = new Map<string, { n: number; last: string; t: number | null }>();
      for (const p of [...inv.processes].sort((x, y) => x.startedAt.localeCompare(y.startedAt))) {
        const name = p.name.toUpperCase();
        if (SYSTEM_NAMES.has(p.name.toLowerCase())) continue;
        const cur = seen.get(name) ?? { n: 0, last: "N/A", t: null };
        cur.n++;
        const t = clockToMs(p.startedAt, p.startedMs, snapshotMs);
        if (t != null) cur.last = vqlTime(t);
        seen.set(name, cur);
      }
      const rows = [...seen.entries()].map(([name, v]) => [name, `${name}-${hex(hash(name), 8).toUpperCase()}.pf`, v.n, v.last]);
      out.push({ plugin: "prefetch", label: "Prefetch", command: `velociraptor artifacts collect Windows.Forensics.Prefetch -- host ${host}`, columns: ["Executable", "PrefetchFile", "RunCount", "LastRunTime"], rows, refs: rows.map((_, i) => ref("prefetch", i)), times: rows.map(() => null), keys: rows.map(r => `exe:${r[0]}`), notes: [] });
    }
  }
  // Event logs = what the host's EVTX holds: Windows logs and Sysmon. EDR telemetry lives in the EDR console, not here.
  const logRows = hostRows.filter(r => ["windows", "sysmon"].includes(String(r.ev.source))).sort((a, b) => a.atMs - b.atMs);
  const rows = logRows.map(r => { const eid = eventIdOf(r.ev); return [hayabusaTime(r.atMs), host, channelOf(r.ev, eid), eid, hayabusaLevel(r.ev.severity), hayabusaDetails(r.ev).slice(0, 160)]; });
  out.push({ plugin: "evtx", label: "Event logs", command: `hayabusa csv-timeline -d ./${id}/evtx -o ${id}-timeline.csv`, columns: ["Timestamp", "Computer", "Channel", "EventID", "Level", "Details"],
    rows, refs: rows.map((_, i) => ref("evtx", i)), times: logRows.map(r => r.atMs), keys: logRows.map(r => `ev:${r.ev.id ?? ""}`),
    notes: logRows.length ? [] : ["No Windows event logs from this host in the collection window."] });
  // Nothing from the host yet: no OS-specific artifact list (the OS is not known from an empty collection).
  if (!inv && !logRows.length) return [{ plugin: "none", label: "Nothing", command: "", columns: [], rows: [], refs: [], times: [], keys: [], notes: [`Nothing collected from ${host} before ${hhmmss(snapshotMs)}.`] }];
  return out;
}

// ── session helpers shared by the workbench (client) and the forensic review (server) ──
type SessionEv = { seq: number; type: string; actor_id: string | null; payload: unknown; occurred_at?: string | null };
const str = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");
const msOf = (e: SessionEv) => (e.occurred_at ? Date.parse(e.occurred_at) : NaN);

/** Hosts the team has put in play: escalated, elevated, scoped, isolated, asked to contain, or examined. */
export function forensicHosts(events: SessionEv[], feed: SessionEv[]): string[] {
  const hostOfEid = new Map(feed.map(f => [str((f.payload as { id?: unknown }).id), str((f.payload as { hostname?: unknown }).hostname)]));
  const out = new Map<string, string>();
  const add = (h: string) => { const k = hostKey(h); if (k && !out.has(k)) out.set(k, h); };
  for (const e of events) {
    const p = (e.payload ?? {}) as Record<string, unknown>;
    if (e.type === "escalation.requested") add(str(p.hostname) || str((p.snapshot as { hostname?: unknown } | undefined)?.hostname) || hostOfEid.get(str(p.event_id)) || "");
    else if (e.type === "elevation.requested") add(hostOfEid.get(str(p.event_id)) || "");
    else if (e.type === "containment.requested") add(str(p.target));
    else if (e.type === "edr.host_isolated" || e.type === "forensic.collected" || e.type === "forensic.finding") add(str(p.host));
    else if (e.type === "scope.set" || e.type === "scope.confirmed") for (const h of (Array.isArray(p.hosts) ? p.hosts : [])) add(str(h));
    // The Tier-3 scope register (0112): a host added there is a host in play.
    else if (e.type === "t3.scope.entity" && p.entity_kind !== "account" && p.state !== "removed") add(str(p.entity));
  }
  return [...out.values()].filter(h => !h.includes("@") && !/^\d+\.\d+\.\d+\.\d+$/.test(h));
}

export interface EvidenceItem { id: string; host: string; kind: EvidenceKind; at: number; readyAt: number; by: string | null }
/** Every evidence item collected in the session (anyone's), in order. */
export function evidenceItems(events: SessionEv[]): EvidenceItem[] {
  return events.filter(e => e.type === "forensic.collected").map(e => {
    const p = (e.payload ?? {}) as { host?: unknown; kind?: unknown; evidence_id?: unknown };
    const at = Number.isFinite(msOf(e)) ? msOf(e) : Date.now();
    const kind: EvidenceKind = p.kind === "triage" ? "triage" : "memory";
    return { id: str(p.evidence_id), host: str(p.host), kind, at, readyAt: at + COLLECT_DELAY_S[kind] * 1000, by: e.actor_id };
  });
}

/** A host's isolation and RTR kills as recorded in the session. */
export function hostStateOf(events: SessionEv[], host: string): HostState {
  const k = hostKey(host);
  let isolatedAtMs: number | null = null;
  for (const e of events) {
    if ((e.type === "edr.host_isolated" || e.type === "edr.host_released") && hostKey(str((e.payload as { host?: unknown }).host)) === k)
      isolatedAtMs = e.type === "edr.host_isolated" ? (Number.isFinite(msOf(e)) ? msOf(e) : null) : null;
  }
  const kills = events.filter(e => e.type === "rtr.action" && (e.payload as { action?: unknown }).action === "kill" && hostKey(str((e.payload as { host?: unknown }).host)) === k)
    .map(e => ({ pid: Number((e.payload as { pid?: unknown }).pid) || undefined, name: str((e.payload as { name?: unknown }).name) || undefined, atMs: Number.isFinite(msOf(e)) ? msOf(e) : 0 }));
  return { isolatedAtMs, kills };
}
