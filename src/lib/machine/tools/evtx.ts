/**
 * Windows event logs (.evtx) on the analysis workstation, and the tools that read them:
 *
 *   EvtxECmd   Eric Zimmerman's parser: one CSV row per event, with the "map" columns
 *              (MapDescription, UserName, RemoteHost, PayloadData1-6, ExecutableInfo)
 *              filled from the same per-event-ID maps the real tool ships with.
 *   chainsaw   WithSecure's hunter: `hunt` (Sigma rules through a mapping file, plus
 *              Chainsaw's own rules, as box tables or --json) and `search` (strings,
 *              regexes and tau expressions, as YAML or --json).
 *   hayabusa   Yamato Security's timeline builder: `csv-timeline` (one row per rule hit,
 *              with Level and the Details summary) and `eid-metrics`.
 *   evtx_dump  the evtx crate's dumper: records as XML, JSON or JSONL.
 *
 * An image stores each .evtx file's events structured (EvtxRecord[] on `records`);
 * the file's own bytes are a small placeholder (an "ElfFile" header), like a copy
 * whose chunks this workstation never needs to parse. Every tool is a pure function
 * of those records and of the rule files in the image (or the learner's own, in /tmp).
 *
 * Formats follow the real tools: EvtxECmd 1.5 (CSV columns and the 2023 maps),
 * Chainsaw v2 (table layout, `[+]` progress lines on stderr, the evtx crate's
 * rendering, where a GUID reads 3F6C8A12-5E91-... with no braces), Hayabusa v2
 * (standard profile, abbreviated channel and level names, ` ¦ ` separated Details).
 */
import type { Ctx, Tool } from "../context";
import type { MachineFile } from "../types";
import { parseOpts, has, last as lastOpt, all as allOpt, type Parsed } from "../opts";
import { parseSigma, matchSigma, type SigmaRule } from "@/lib/missions/sigma";
import { parseYaml, toPlain } from "@/lib/missions/sigma/yamlLite";
import { LK_FILE_ACCESS, LK_TICKET_ENC, LK_KDC_STATUS, LK_PREAUTH, LK_4771_STATUS, LK_4776_STATUS } from "./evtxLookups";

// ─── The record ──────────────────────────────────────────────────────────────

/** One event as an .evtx file holds it (System + EventData). */
export interface EvtxRecord {
  /** EventRecordID. */
  rid: number;
  /** TimeCreated SystemTime: ISO UTC with 7 fractional digits, e.g. 2026-11-19T10:04:37.5124410Z. */
  t: string;
  id: number;
  ver?: number;
  /** 0 LogAlways, 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose. */
  lvl: number;
  task?: number;
  op?: number;
  /** Keywords, hex. */
  kw: string;
  /** Provider Name. */
  prov: string;
  /** Provider Guid, "{...}". */
  guid?: string;
  ch: string;
  /** Execution ProcessID / ThreadID (the process that wrote the event). */
  pid: number;
  tid: number;
  comp: string;
  /** Security UserID (a SID), when the event carries one. */
  sid?: string;
  /** Correlation ActivityID, "{...}". */
  act?: string;
  /** EventData, in order: [Name, value]. */
  data: [string, string][];
}

const ms = (r: EvtxRecord) => Date.parse(r.t.slice(0, 23) + "Z");
const val = (r: EvtxRecord, k: string) => { for (const [n, v] of r.data) if (n === k) return v; return undefined; };
const LEVEL_NAME: Record<number, string> = { 0: "LogAlways", 1: "Critical", 2: "Error", 3: "Warning", 4: "Info", 5: "Verbose" };
const KW_NAME: Record<string, string> = {
  "0x8010000000000000": "Audit failure", "0x8020000000000000": "Audit success", "0x8000000000000010": "Time",
  "0x8000000000000080": "State", "0x8000000000000040": "Reboot", "0x8000000000000018": "Installation",
  "0x8000000000000014": "Download", "0x8080000000000000": "Audit success, classic", "0x8000000000000000": "Classic",
};

/** Fields the evtx crate renders as a GUID (upper case, no braces); EvtxECmd and Event Viewer keep {lower case}. */
const GUID_FIELDS = new Set(["ProcessGuid", "ParentProcessGuid", "LogonGuid", "SourceProcessGuid", "TargetProcessGuid", "SourceProcessGUID", "TargetProcessGUID"]);
const crateGuid = (v: string) => /^\{[0-9a-fA-F-]{36}\}$/.test(v) ? v.slice(1, -1).toUpperCase() : v;

// ─── EvtxECmd: maps and CSV ──────────────────────────────────────────────────

/** `lk`: the map's Lookups, by the field they apply to (EvtxECmd swaps a found value for its text, else "Unknown code (value)"). */
interface EvtxMap { desc: string; user?: string; remote?: string; p?: (string | undefined)[]; exe?: string; lk?: Record<string, Record<string, string>> }

const SYSMON = "Microsoft-Windows-Sysmon";
const SEC = "Microsoft-Windows-Security-Auditing";
const TS = "Microsoft-Windows-TaskScheduler";
const WD = "Microsoft-Windows-Windows Defender";
const PS = "Microsoft-Windows-PowerShell";
const PG = "ProcessID: {ProcessId}, ProcessGUID: {ProcessGuid}";

/** The EvtxECmd maps for the events this workstation's cases carry (EvtxECmd\Maps\*.map). */
const MAPS: Record<string, EvtxMap> = {
  [`${SYSMON}|1`]: { desc: "Process creation", user: "{User}", exe: "{CommandLine}", p: [PG, "RuleName: {RuleName}", "{Hashes}", "ParentProcess: {ParentImage}", "ParentProcessID: {ParentProcessId}, ParentProcessGUID: {ParentProcessGuid}", "ParentCommandLine: {ParentCommandLine}"] },
  [`${SYSMON}|3`]: { desc: "Network connection", user: "{User}", exe: "{Image}", p: [PG, "RuleName: {RuleName}", "SourceHostname: {SourceHostname}", "SourceIp: {SourceIp}", "DestinationHostname: {DestinationHostname}", "DestinationIp: {DestinationIp}"] },
  [`${SYSMON}|4`]: { desc: "Sysmon service state changed", p: ["Sysmon Version {Version}", "Status: {State}"] },
  [`${SYSMON}|7`]: { desc: "Image loaded", user: "{User}", exe: "{ImageLoaded}", p: [PG, "RuleName: {RuleName}", "{Hashes}", "Signed: {Signed}", "Image: {Image}"] },
  [`${SYSMON}|11`]: { desc: "FileCreate", user: "{User}", p: [PG, "RuleName: {RuleName}", "Image: {Image}", "TargetFilename: {TargetFilename}"] },
  [`${SYSMON}|13`]: { desc: "RegistryEvent (Value Set)", user: "{User}", p: [PG, "RuleName: {RuleName}", "Image: {Image}", "EventType: {EventType}", "TargetObject: {TargetObject}", "Details: {Details}"] },
  [`${SYSMON}|15`]: { desc: "FileCreateStreamHash", user: "{User}", p: [PG, "RuleName: {RuleName}", "Image: {Image}", "TargetFilename: {TargetFilename}", "Hash: {Hash}"] },
  [`${SYSMON}|22`]: { desc: "DNSEvent (DNS query)", user: "{User}", p: [PG, "RuleName: {RuleName}", "Image: {Image}", "QueryName: {QueryName}", "QueryStatus: {QueryStatus}", "QueryResults: {QueryResults}"] },
  [`${SEC}|4608`]: { desc: "Windows is starting up", p: [""] },
  [`${SEC}|4624`]: { desc: "Successful logon", user: "{SubjectDomainName}\\{SubjectUserName}", remote: "{WorkstationName} ({IpAddress})", exe: "{ProcessName}", p: ["Target: {TargetDomainName}\\{TargetUserName}", "LogonType {LogonType}", "LogonId: {TargetLogonId}", "AuthenticationPackageName: {AuthenticationPackageName}", "LogonProcessName: {LogonProcessName}"] },
  [`${SEC}|4625`]: { desc: "Failed logon", user: "{SubjectDomainName}\\{SubjectUserName}", remote: "{WorkstationName} ({IpAddress})", exe: "{ProcessName}", p: ["Target: {TargetDomainName}\\{TargetUserName}", "LogonType {LogonType}", "FailureReason1: {Status}", "FailureReason2: {SubStatus}"] },
  [`${SEC}|4634`]: { desc: "An account was logged off", p: ["Target: {TargetDomainName}\\{TargetUserName}", "LogonType {LogonType}", "LogonId: {TargetLogonId}"] },
  [`${SEC}|4647`]: { desc: "User initiated logoff", user: "Target: {TargetDomainName}\\{TargetUserName}", p: [undefined, undefined, "LogonId: {TargetLogonId}"] },
  [`${SEC}|4672`]: { desc: "Administrative logon", user: "{SubjectDomainName}\\{SubjectUserName} ({SubjectUserSid})", p: ["PrivilegeList: {PrivilegeList}", "LogonId: {SubjectLogonId}"] },
  [`${SEC}|4698`]: { desc: "Scheduled Task created", user: "{SubjectDomainName}\\{SubjectUserName}", p: ["TaskName: {TaskName}", "TaskContent: {TaskContent}"] },
  [`${SEC}|4699`]: { desc: "Scheduled Task deleted", user: "{SubjectDomainName}\\{SubjectUserName}", p: ["TaskName: {TaskName}", "TaskContent: {TaskContent}"] },
  [`${SEC}|4702`]: { desc: "A scheduled task was updated", user: "{SubjectDomainName}\\{SubjectUserName}", p: ["TaskName: {TaskName}", "TaskContentNew: {TaskContentNew}"] },
  [`${SEC}|4798`]: { desc: "A user's local group membership was enumerated", user: "{SubjectDomainName}\\{SubjectUserName} ({SubjectUserSid})", p: ["Target: {TargetDomainName}\\{TargetUserName} ({TargetSid})", "SubjectLogonId: {SubjectLogonId}", "CallerProcessName: {CallerProcessName}", "CallerProcessId: {CallerProcessId}"] },
  [`${SEC}|4800`]: { desc: "The workstation was locked", p: ["Target: {TargetDomainName}\\{TargetUserName}"] },
  [`${SEC}|4801`]: { desc: "The workstation was unlocked", p: ["Target: {TargetDomainName}\\{TargetUserName}"] },
  [`${SEC}|5379`]: { desc: "Credential Manager credentials were read", user: "{SubjectUserName}", exe: "{TargetName}", p: ["SID: {SubjectUserSid}", "Domain: {SubjectDomainName}", "LogonID: {SubjectLogonId}", "CountOfCredentialsReturned: {CountOfCredentialsReturned}", undefined, "ActivityID: {ActivityID}"] },
  [`${TS}|100`]: { desc: "Scheduled Task started", user: "Context: {UserContext}", p: ["Task: {TaskName}", "Instance Id: {InstanceId}"] },
  [`${TS}|102`]: { desc: "Scheduled Task completed", user: "Context: {UserContext}", p: ["Task: {TaskName}", "Instance Id: {InstanceId}"] },
  [`${TS}|106`]: { desc: "Scheduled Task created", user: "{UserContext}", p: ["Task: {TaskName}"] },
  [`${TS}|119`]: { desc: "Scheduled Task triggered on logon", user: "{UserName}", p: ["Task: {TaskName}", "Instance Id: {InstanceId}"] },
  [`${TS}|129`]: { desc: "Scheduled Task created", exe: "{Path}", p: ["Task: {TaskName}", "ProcessID: {ProcessID}"] },
  [`${TS}|140`]: { desc: "Scheduled Task updated", user: "{UserName}", p: ["Task: {TaskName}"] },
  [`${TS}|141`]: { desc: "Scheduled Task deleted", user: "{UserName}", p: ["Task: {TaskName}"] },
  [`${TS}|200`]: { desc: "Scheduled Task executed", exe: "{ActionName}", p: ["Task: {TaskName}", "Instance Id: {TaskInstanceId}"] },
  [`${TS}|201`]: { desc: "Scheduled Task completed", exe: "{ActionName}", p: ["Task: {TaskName}", "Instance Id: {TaskInstanceId}"] },
  [`${WD}|1000`]: { desc: "An antimalware scan started", user: "{Domain}\\{User}", p: ["Scan ID: {Scan ID}", "Scan type\\index: {Scan Type}\\{Scan Type Index}", "Scan parameters\\index: {Scan Parameters}\\{Scan Parameters Index}"] },
  [`${WD}|1001`]: { desc: "An antimalware scan finished", user: "{Domain}\\{User}", p: ["Scan ID: {Scan ID}", "Scan type\\index: {Scan Type}\\{Scan Type Index}", "Scan parameters\\index: {Scan Parameters}\\{Scan Parameters Index}", "Scan time={Scan Time Hours}:{Scan Time Minutes}:{Scan Time Seconds}"] },
  [`${WD}|1116`]: { desc: "Detection - The antimalware platform detected malware or other potentially unwanted software", user: "Detection User: {Detection User}", exe: "{Path}", p: ["Malware name: {Threat Name}", "Description: {Category Name} ({Severity Name})", "Detection Time: {Detection Time}", "Process (if real-time detection): {Process Name}", "Detection ID: {Detection ID}"] },
  [`${WD}|1117`]: { desc: "Detection - The antimalware platform performed an action to protect your system from malware or other potentially unwanted software", user: "Detection User: {Detection User}", exe: "{Path}", p: ["Malware name: {Threat Name}", "Description: {Category Name} ({Severity Name})", "Detection Time: {Detection Time}", "Process (if real-time detection): {Process Name}", "Detection ID: {Detection ID}"] },
  [`${WD}|1150`]: { desc: "Defender is up and running in a healthy state", p: ["Signature Version: {Security intelligence version}"] },
  [`${WD}|2000`]: { desc: "Update - The antimalware definitions updated successfully", user: "{Domain}\\{User}", p: ["Current: {Current Signature Version}", "Current: {Previous Signature Version}", "Product Version: {Product Version}"] },
  [`${WD}|5007`]: { desc: "The antimalware platform configuration changed", p: ["Old Value: {Old Value}", "New Value: {New Value}"] },
  [`${PS}|4104`]: { desc: "Contains contents of scripts run", p: ["Path: {Path}", "ScriptBlockText: {ScriptBlockText}"] },
  ["Service Control Manager|7036"]: { desc: "Service started or stopped", p: ["Name: {param1} | ", "Status: {param2}"] },
  ["Service Control Manager|7040"]: { desc: "Start type of a service has changed", exe: "{param4}", p: ["The start type of the {param1} was changed from {param2} to {param3}"] },
  // As shipped in EricZimmerman/evtx (evtx/Maps/Security_Microsoft-Windows-Security-Auditing_<id>.map), with their Lookups.
  [`${SEC}|4648`]: { desc: "A logon was attempted using explicit credentials", user: "{SubjectDomainName}\\{SubjectUserName}", remote: "{IpAddress}:{IpPort}", exe: "{ProcessName}", p: ["Target: {TargetDomainName}\\{TargetUserName}", "TargetServerName: {TargetServerName}", "PID: {ProcessId}", "TargetInfo: {TargetInfo}"] },
  [`${SEC}|4662`]: { desc: "Operation performed on an object", user: "{SubjectDomainName}\\{SubjectUserName}", p: ["ObjectServer: {ObjectServer}", "ObjectType: {ObjectType}", "ObjectName: {ObjectName}", "AccessList: {AccessList}", "AccessMask: {AccessMask}"], lk: { AccessList: LK_FILE_ACCESS, AccessMask: LK_FILE_ACCESS } },
  [`${SEC}|4768`]: { desc: "A Kerberos authentication ticket (TGT) was requested", remote: "{IpAddress}:{IpPort}", p: ["Target: {TargetDomainName}\\{TargetUserName}", "ServiceName: {ServiceName}", "ServiceSid: {ServiceSid}", "TicketEncryptionType: {TicketEncryptionType}", "Status: {Status}", "PreAuthType: {PreAuthType}"], lk: { TicketEncryptionType: LK_TICKET_ENC, Status: LK_KDC_STATUS, PreAuthType: LK_PREAUTH } },
  [`${SEC}|4769`]: { desc: "A Kerberos service ticket was requested", remote: "{IpAddress}:{IpPort}", p: ["Target: {TargetDomainName}\\{TargetUserName}", "ServiceName: {ServiceName}", "ServiceSid: {ServiceSid}", "TicketEncryptionType: {TicketEncryptionType}", "Status: {Status}"], lk: { TicketEncryptionType: LK_TICKET_ENC, Status: LK_KDC_STATUS } },
  [`${SEC}|4771`]: { desc: "Kerberos pre-authentication failed", remote: "{IpAddress}:{IpPort}", p: ["Target: {TargetUserName} ({TargetSid})", "ServiceName: {ServiceName}", "Status: {Status}", "PreAuthType: {PreAuthType}"], lk: { Status: LK_4771_STATUS, PreAuthType: LK_PREAUTH } },
  [`${SEC}|4776`]: { desc: "NTLM authentication request", p: ["Target: {TargetUserName}", "Workstation: {Workstation}", "Status: {Status}"], lk: { Status: LK_4776_STATUS } },
  [`${SEC}|5140`]: { desc: "A network share object was accessed", user: "{SubjectDomainName}\\{SubjectUserName}", remote: "{IpAddress}", p: ["Share: {ShareName} ({ShareLocalPath})", "Sid: {SubjectUserSid}", "AccessList: {AccessList}", "AccessMask: {AccessMask}"], lk: { AccessList: LK_FILE_ACCESS, AccessMask: LK_FILE_ACCESS } },
  ["Service Control Manager|7045"]: { desc: "A new service was installed in the system", exe: "{ImagePath}", p: ["Name: {ServiceName}", "StartType: {StartType}", "Account: {AccountName}"] },
  ["Microsoft-Windows-Kernel-General|12"]: { desc: "OS was started", p: ["StartTime: {StartTime}", "BootMode: {BootMode}"] },
  ["Microsoft-Windows-Kernel-General|13"]: { desc: "OS was shutdown", p: ["StopTime: {StopTime}", "BootMode: {BootMode}"] },
  ["EventLog|6005"]: { desc: "The Event log service was started", p: ["Computer: "] },
  ["EventLog|6006"]: { desc: "The Event log service was stopped", p: ["Computer: "] },
  ["EventLog|6013"]: { desc: "System uptime", p: ["The system uptime is {param5} seconds", "TimeZone: {param6}"] },
  ["User32|1074"]: { desc: "A user initiated a system restart", user: "{param7}", exe: "{param1}", p: ["Hostname: {param2}", "Reason: {param3}", "Type: {param5}", "Code: {param4}"] },
  ["Microsoft-Windows-Kernel-Power|42"]: { desc: "Sleep/wake events", p: ["Reason \"{Reason}\""] },
  ["Microsoft-Windows-Power-Troubleshooter|1"]: { desc: "Sleep/wake events", p: ["Sleep duration: {SleepTime}", "Wake source: {WakeSourceType}", "Wake source text {WakeSourceText}"] },
  ["Microsoft-Windows-Winlogon|7001"]: { desc: "User logon", p: ["UserSID: {UserSid}"] },
  ["Microsoft-Windows-Winlogon|7002"]: { desc: "User logoff", p: ["UserSID: {UserSid}"] },
  ["Microsoft-Windows-Time-Service|37"]: { desc: "Synchronizing system time from time service", p: ["ServerAddress: {TimeSource}", "ServerIP: "] },
};

function fill(tpl: string | undefined, r: EvtxRecord, lk?: Record<string, Record<string, string>>): string {
  if (tpl === undefined) return "";
  return tpl.replace(/\{([^{}]+)\}/g, (_m, k: string) => {
    const x = val(r, k);
    if (x === undefined || x === null) return "";
    const table = lk?.[k];
    return table ? table[x] ?? `Unknown code (${x})` : x;
  });
}

/** The EvtxECmd CSV columns, in the tool's order (1.5.x, without --rr). */
export const EVTXECMD_COLUMNS = [
  "RecordNumber", "EventRecordId", "TimeCreated", "EventId", "Level", "Provider", "Channel", "ProcessId", "ThreadId",
  "Computer", "ChunkNumber", "UserId", "MapDescription", "UserName", "RemoteHost", "PayloadData1", "PayloadData2",
  "PayloadData3", "PayloadData4", "PayloadData5", "PayloadData6", "ExecutableInfo", "HiddenRecord", "SourceFile",
  "Keywords", "ExtraDataOffset", "Payload",
] as const;

/** CsvHelper's rule: quote a field holding a comma, a quote, a line break or edge spaces; double inner quotes. */
function csvField(s: string): string {
  return /[",\r\n]|^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const jsonStr = (s: string) => JSON.stringify(s);
/**
 * The Payload column: the EventData element as JSON, the way EvtxECmd 1.5 writes it
 * (JsonConvert.SerializeXmlNode, Json.NET's default Formatting.None: no spaces).
 */
export function evtxecmdPayload(r: EvtxRecord): string {
  // An unnamed <Data> (classic events such as Directory Service 1644) serializes as a bare string, or null when empty.
  const items = r.data.map(([n, v]) => (n === "" ? (v === "" ? "null" : jsonStr(v)) : v === "" ? `{"@Name":${jsonStr(n)}}` : `{"@Name":${jsonStr(n)},"#text":${jsonStr(v)}}`));
  return `{"EventData":{"Data":[${items.join(",")}]}}`;
}

/** TimeCreated as EvtxECmd prints it (--dt default yyyy-MM-dd HH:mm:ss.fffffff, UTC). */
export const evtxecmdTime = (r: EvtxRecord) => r.t.replace("T", " ").replace(/Z$/, "");

/** One CSV row (no line end). `n` is EvtxECmd's own running record number within the file. */
export function evtxecmdRow(r: EvtxRecord, n: number, sourceFile: string, recordsPerChunk = 130): string {
  const m = MAPS[`${r.prov}|${r.id}`];
  const p = m?.p ?? [];
  const cells = [
    String(n), String(r.rid), evtxecmdTime(r), String(r.id), LEVEL_NAME[r.lvl] ?? String(r.lvl), r.prov, r.ch,
    String(r.pid), String(r.tid), r.comp, String(Math.floor((n - 1) / recordsPerChunk)), r.sid ?? "",
    m?.desc ?? "", fill(m?.user, r, m?.lk), fill(m?.remote, r, m?.lk),
    fill(p[0], r, m?.lk), fill(p[1], r, m?.lk), fill(p[2], r, m?.lk), fill(p[3], r, m?.lk), fill(p[4], r, m?.lk), fill(p[5], r, m?.lk),
    fill(m?.exe, r, m?.lk), "False", sourceFile, KW_NAME[r.kw] ?? r.kw, "0", evtxecmdPayload(r),
  ];
  return cells.map(csvField).join(",");
}

/** A whole EvtxECmd CSV over several files, in file order and record order (EvtxECmd does not sort). */
export function evtxecmdCsv(files: { sourceFile: string; records: EvtxRecord[] }[]): string {
  let out = "\ufeff" + EVTXECMD_COLUMNS.join(",") + "\r\n";
  for (const f of files) f.records.forEach((r, i) => { out += evtxecmdRow(r, i + 1, f.sourceFile) + "\r\n"; });
  return out;
}

// ─── Loading logs and rules from the workstation's filesystem ────────────────

interface LoadedLog { path: string; abs: string; records: EvtxRecord[]; size: number }

const isEvtx = (f: MachineFile | undefined): f is MachineFile & { records: EvtxRecord[] } =>
  !!f && Array.isArray(f.records) && (f.records.length === 0 || typeof (f.records[0] as EvtxRecord).rid === "number");

function walk(ctx: Ctx, abs: string, out: string[]) {
  if (ctx.vfs.isFile(abs)) { out.push(abs); return; }
  for (const c of [...ctx.vfs.list(abs)].sort()) walk(ctx, abs === "/" ? `/${c}` : `${abs}/${c}`, out);
}

/** Every .evtx under the operands (files or directories). */
function loadLogs(ctx: Ctx, cmd: string, operands: string[], ext = [".evtx"]): { logs: LoadedLog[]; err: string } {
  const logs: LoadedLog[] = [];
  let err = "";
  for (const op of operands) {
    const abs = ctx.resolve(op);
    if (!ctx.vfs.exists(abs)) { err += `[x] Specified event log path is invalid - ${op}\n`; continue; }
    const paths: string[] = [];
    walk(ctx, abs, paths);
    for (const p of paths) {
      if (!ext.some(e => p.toLowerCase().endsWith(e))) continue;
      const f = ctx.vfs.file(p);
      if (!isEvtx(f)) { err += `[!] failed to load ${p} - not an event log (${cmd} reads the .evtx files, not their exports)\n`; continue; }
      logs.push({ path: p, abs: p, records: f.records, size: f.size ?? f.content.length });
    }
  }
  return { logs, err };
}

function readText(ctx: Ctx, abs: string): string | null {
  const f = ctx.vfs.file(abs);
  if (!f || f.binary) return null;
  return f.content;
}

interface LoadedSigma { path: string; rule: SigmaRule; level: string; status: string; authors: string[] }

function loadSigma(ctx: Ctx, paths: string[]): { rules: LoadedSigma[]; failed: number; errors: string[] } {
  const rules: LoadedSigma[] = [];
  const errors: string[] = [];
  let failed = 0;
  for (const op of paths) {
    const abs = ctx.resolve(op);
    if (!ctx.vfs.exists(abs)) { errors.push(`Error: Unable to load rules from ${op}: No such file or directory`); continue; }
    const files: string[] = [];
    walk(ctx, abs, files);
    for (const f of files.filter(x => /\.ya?ml$/i.test(x))) {
      const text = readText(ctx, f);
      if (text === null) { failed++; continue; }
      const p = parseSigma(text);
      if (!p.ok) { failed++; continue; }
      rules.push({ path: f, rule: p.rule, level: p.rule.level ?? "informational", status: p.rule.status ?? "experimental", authors: p.rule.author ? [p.rule.author] : [] });
    }
  }
  return { rules, failed, errors };
}

// The fields a Sigma rule sees: EventData plus the System values rules filter on.
function sigmaEvent(r: EvtxRecord): Record<string, unknown> {
  const ev: Record<string, unknown> = {};
  for (const [n, v] of r.data) ev[n] = GUID_FIELDS.has(n) ? crateGuid(v) : v;
  ev.EventID = r.id;
  ev.Channel = r.ch;
  ev.Provider_Name = r.prov;
  ev.Computer = r.comp;
  return ev;
}

/** Chainsaw's mapping preconditions (mappings/sigma-event-logs-all.yml) and Hayabusa's logsource handling. */
function logsourceAccepts(logsource: Record<string, unknown>, r: EvtxRecord): boolean {
  const cat = String(logsource.category ?? "").toLowerCase();
  const svc = String(logsource.service ?? "").toLowerCase();
  const product = String(logsource.product ?? "windows").toLowerCase();
  if (product && product !== "windows") return false;
  const sys = (id: number | number[]) => r.prov === SYSMON && (Array.isArray(id) ? id.includes(r.id) : r.id === id);
  if (cat) {
    switch (cat) {
      case "process_creation": return sys(1) || (r.prov === SEC && r.id === 4688);
      case "network_connection": return sys(3);
      case "process_termination": return sys(5);
      case "driver_load": return sys(6);
      case "image_load": return sys(7);
      case "create_remote_thread": return sys(8);
      case "raw_access_thread": return sys(9);
      case "process_access": return sys(10);
      case "file_event": return sys(11);
      case "registry_add": case "registry_delete": return sys(12);
      case "registry_set": return sys(13);
      case "registry_rename": return sys(14);
      case "registry_event": return sys([12, 13, 14]);
      case "create_stream_hash": return sys(15);
      case "pipe_created": return sys([17, 18]);
      case "wmi_event": return sys([19, 20, 21]);
      case "dns_query": return sys(22);
      case "file_delete": return sys([23, 26]);
      case "ps_script": return r.prov === PS && r.id === 4104;
      case "ps_module": return r.prov === PS && r.id === 4103;
      default: return false;
    }
  }
  if (svc) {
    const ch: Record<string, string> = {
      security: "Security", system: "System", application: "Application", sysmon: "Microsoft-Windows-Sysmon/Operational",
      powershell: "Microsoft-Windows-PowerShell/Operational", taskscheduler: "Microsoft-Windows-TaskScheduler/Operational",
      windefend: "Microsoft-Windows-Windows Defender/Operational",
    };
    return ch[svc] === r.ch;
  }
  return true;
}

// ─── Time zones (November 2026 offsets) ──────────────────────────────────────

const ZONES: Record<string, number> = {
  UTC: 0, "Etc/UTC": 0, GMT: 0, "Europe/London": 0, "Asia/Jerusalem": 120, "Europe/Berlin": 60, "Europe/Paris": 60,
  "America/New_York": -300, "America/Chicago": -360, "America/Los_Angeles": -480, "Asia/Tokyo": 540,
};
const p2 = (n: number) => String(n).padStart(2, "0");
function shift(msv: number, offMin: number) {
  const d = new Date(msv + offMin * 60_000);
  return { d, date: `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}`, time: `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`, ms3: String(d.getUTCMilliseconds()).padStart(3, "0") };
}
const offStr = (m: number) => `${m < 0 ? "-" : "+"}${p2(Math.floor(Math.abs(m) / 60))}:${p2(Math.abs(m) % 60)}`;

function parseWhen(s: string | undefined): number | null | undefined {
  if (s === undefined) return undefined;
  const t = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : s.replace(" ", "T") + "Z");
  return Number.isFinite(t) ? t : null;
}

// ─── The evtx crate's view of a record (Chainsaw, Hayabusa, evtx_dump) ───────

function crateDoc(r: EvtxRecord): Record<string, unknown> {
  const ed: Record<string, unknown> = {};
  for (const [n, v] of r.data) if (n !== "") ed[n] = GUID_FIELDS.has(n) ? crateGuid(v) : /^\d{1,10}$/.test(v) && !/^0\d/.test(v) ? Number(v) : v;
  // Unnamed <Data> elements (classic events, e.g. Directory Service 1644): the evtx crate keeps them as one text array.
  const unnamed = r.data.filter(([n]) => n === "").map(([, v]) => v);
  if (unnamed.length) ed.Data = { "#text": unnamed.length === 1 ? unnamed[0] : unnamed };
  const system: Record<string, unknown> = {
    Provider_attributes: r.guid ? { Name: r.prov, Guid: crateGuid(r.guid) } : { Name: r.prov },
    EventID: r.id,
    Version: r.ver ?? 0,
    Level: r.lvl,
    Task: r.task ?? 0,
    Opcode: r.op ?? 0,
    Keywords: r.kw,
    TimeCreated_attributes: { SystemTime: r.t.replace(/(\.\d{6})\d?Z$/, "$1Z") },
    EventRecordID: r.rid,
    Correlation: r.act ? undefined : null,
    Correlation_attributes: r.act ? { ActivityID: crateGuid(r.act) } : undefined,
    Execution_attributes: { ProcessID: r.pid, ThreadID: r.tid },
    Channel: r.ch,
    Computer: r.comp,
    Security: r.sid ? undefined : null,
    Security_attributes: r.sid ? { UserID: r.sid } : undefined,
  };
  for (const k of Object.keys(system)) if (system[k] === undefined) delete system[k];
  // The order evtx 0.8 writes with separate attributes: Event_attributes, then Event.
  return { Event_attributes: { xmlns: "http://schemas.microsoft.com/win/2004/08/events/event" }, Event: { System: system, EventData: ed } };
}

/** serde_yaml-style dump: sorted keys, quoted where YAML would misread, block literals for multi-line text. */
function yamlScalar(v: unknown, indent: string): string {
  if (v === null) return "~";
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  const s = String(v);
  if (s.includes("\n")) return "|-\n" + s.replace(/\r/g, "").split("\n").map(l => indent + "  " + l).join("\n");
  const needs = s === "" || /^[-?:,[\]{}#&*!|>'"%@`\s]/.test(s) || /\s$/.test(s) || /: |\s#/.test(s)
    || /^(true|false|null|~|yes|no|on|off)$/i.test(s) || /^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$/.test(s) || /^\d{4}-\d\d-\d\d/.test(s) || /^0x[0-9a-f]+$/i.test(s);
  return needs ? JSON.stringify(s) : s;
}
export function yamlDump(obj: unknown, indent = ""): string {
  if (obj === null || typeof obj !== "object") return indent + yamlScalar(obj, indent) + "\n";
  let out = "";
  const keys = Object.keys(obj as Record<string, unknown>).sort();
  for (const k of keys) {
    const v = (obj as Record<string, unknown>)[k];
    const key = /^[#&*!|>'"%@`]/.test(k) ? JSON.stringify(k) : k;
    if (v !== null && typeof v === "object" && !Array.isArray(v)) out += `${indent}${key}:\n${yamlDump(v, indent + "  ")}`;
    else if (Array.isArray(v)) out += `${indent}${key}:\n` + v.map(x => `${indent}  - ${yamlScalar(x, indent + "  ")}\n`).join("");
    else out += `${indent}${k}: ${yamlScalar(v, indent)}\n`;
  }
  return out;
}

const timeOf = (r: EvtxRecord, off: number) => { const s = shift(ms(r), off); return `${s.date} ${s.time}`; };

// ─── Box tables (Chainsaw's and Hayabusa's prettytable/comfy-table look) ─────

function wrap(text: string, width: number): string[] {
  const out: string[] = [];
  for (const line of text.split("\n")) {
    if (line.length <= width) { out.push(line); continue; }
    // Words stay whole where they fit (titles); long unbroken values (paths, hashes) are cut.
    let rest = line;
    while (rest.length > width) {
      const sp = rest.lastIndexOf(" ", width);
      const cut = /^[^ ]* [^ ]/.test(rest) && sp > width / 3 ? sp : width;
      out.push(rest.slice(0, cut));
      rest = rest.slice(cut).replace(/^ /, "");
    }
    if (rest) out.push(rest);
  }
  return out;
}

export function boxTable(headers: string[], rows: string[][], maxWidth: number[], rowLines = true): string {
  const cells = rows.map(r => r.map((c, i) => wrap(c, maxWidth[i] ?? 40)));
  const w = headers.map((h, i) => Math.max(h.length, ...cells.map(r => Math.max(0, ...r[i].map(l => l.length)))));
  const line = (l: string, m: string, r: string) => l + w.map(x => "─".repeat(x + 2)).join(m) + r + "\n";
  const center = (s: string, x: number) => { const left = Math.floor((x - s.length) / 2); return " ".repeat(left) + s + " ".repeat(x - s.length - left); };
  let out = line("┌", "┬", "┐");
  out += "│" + headers.map((h, i) => ` ${center(h, w[i])} `).join("│") + "│\n";
  cells.forEach((r, ri) => {
    if (ri === 0 || rowLines) out += line("├", "┼", "┤");
    const h = Math.max(...r.map(c => c.length));
    for (let k = 0; k < h; k++) out += "│" + r.map((c, i) => ` ${(c[k] ?? "").padEnd(w[i])} `).join("│") + "│\n";
  });
  out += line("└", "┴", "┘");
  return out;
}

// ─── chainsaw ────────────────────────────────────────────────────────────────

const CHAINSAW_BANNER = [
  "",
  " ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗███████╗ █████╗ ██╗    ██╗",
  "██╔════╝██║  ██║██╔══██╗██║████╗  ██║██╔════╝██╔══██╗██║    ██║",
  "██║     ███████║███████║██║██╔██╗ ██║███████╗███████║██║ █╗ ██║",
  "██║     ██╔══██║██╔══██║██║██║╚██╗██║╚════██║██╔══██║██║███╗██║",
  "╚██████╗██║  ██║██║  ██║██║██║ ╚████║███████║██║  ██║╚███╔███╔╝",
  " ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝ ╚══╝╚══╝",
  "    By WithSecure Countercept (@FranticTyping, @AlexKornitzer)",
  "",
].join("\n") + "\n";

const CHAINSAW_HELP = `Rapidly work with Forensic Artefacts

Usage: chainsaw [OPTIONS] <COMMAND>

Commands:
  dump     Dump artefacts into a different format
  hunt     Hunt through artefacts using detection rules for threat detection
  lint     Lint provided rules to ensure that they load correctly
  search   Search through forensic artefacts for keywords or patterns
  help     Print this message or the help of the given subcommand(s)

Options:
      --no-banner                  Hide Chainsaw's banner
      --num-threads <NUM_THREADS>  Limit the thread number (default: num of CPUs)
  -v...                            Print verbose output
  -h, --help                       Print help
  -V, --version                    Print version

Examples:

    Hunt with Sigma and Chainsaw Rules:
        ./chainsaw hunt evtx_attack_samples/ -s sigma/ --mapping mappings/sigma-event-logs-all.yml -r rules/

    Search with Regex:
        ./chainsaw search mimikatz -i evtx_attack_samples/
`;

const HUNT_HELP = `Hunt through artefacts using detection rules for threat detection

Usage: chainsaw hunt [OPTIONS] [RULES] [PATH]...

Arguments:
  [RULES]    The path to a collection of rules to use for hunting
  [PATH]...  The paths containing artefacts to hunt through

Options:
  -m, --mapping <MAPPING>      A mapping file to tell Chainsaw how to use third-party rules
  -r, --rule <RULE>            A path containing additional rules to hunt with
  -s, --sigma <SIGMA>          A path containing Sigma rules to hunt with
      --csv                    Print the output in csv format (needs --output)
      --full                   Print the full values for the tabular output
      --json                   Print the output in json format
      --from <FROM>            The timestamp to hunt from. Drops any documents older than the value provided. (YYYY-MM-ddTHH:mm:SS)
      --to <TO>                The timestamp to hunt up to. Drops any documents newer than the value provided. (YYYY-MM-ddTHH:mm:SS)
      --level <LEVEL>          Restrict loaded rules to specified levels
      --status <STATUS>        Restrict loaded rules to specified statuses
      --local                  Output the timestamp using the local machine's timestamp
      --timezone <TIMEZONE>    Output the timestamp using the timezone provided
      --metadata               Display additional metadata in the tablar output
  -o, --output <OUTPUT>        A path to output results to
  -q                           Suppress informational output
      --skip-errors            Continue to hunt when an error is encountered
  -h, --help                   Print help
`;

const SEARCH_HELP = `Search through forensic artefacts for keywords or patterns

Usage: chainsaw search [OPTIONS] [PATTERN] [PATH]...

Arguments:
  [PATTERN]  A string or regular expression pattern to search for. Not used when -e or -t is specified
  [PATH]...  The paths containing files to load and hunt through

Options:
  -e, --regex <pattern>      A string or regular expression pattern to search for
  -t, --tau <tau>            Tau expressions to search with. e.g. 'Event.System.EventID: =4104'
  -i, --ignore-case          Ignore the case when searching patterns
      --from <FROM>          The timestamp to search from. Drops any documents older than the value provided. (YYYY-MM-ddTHH:mm:SS)
      --to <TO>              The timestamp to search up to. Drops any documents newer than the value provided. (YYYY-MM-ddTHH:mm:SS)
      --json                 Print the output in json format
      --jsonl                Print the output in jsonl format
      --local                Output the timestamp using the local machine's timestamp
      --timezone <TIMEZONE>  Output the timestamp using the timezone provided
  -o, --output <OUTPUT>      The path to output results to
  -q                         Suppress informational output
      --skip-errors          Continue to search when an error is encountered
  -h, --help                 Print help
`;

const fmtSize = (n: number) => n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MB` : `${(n / 1024).toFixed(1)} KB`;

/** A Chainsaw rule (its own format: group, fields, filter), the small subset the bundled rules use. */
interface ChainsawRule { title: string; group: string; level: string; status: string; authors: string[]; fields: { name: string; to: string }[]; filter: Record<string, unknown>; condition: string }

function loadChainsawRules(ctx: Ctx, paths: string[]): { rules: ChainsawRule[]; errors: string[] } {
  const rules: ChainsawRule[] = [];
  const errors: string[] = [];
  for (const op of paths) {
    const abs = ctx.resolve(op);
    if (!ctx.vfs.exists(abs)) { errors.push(`Error: Unable to load rules from ${op}: No such file or directory`); continue; }
    const files: string[] = [];
    walk(ctx, abs, files);
    for (const f of files.filter(x => /\.ya?ml$/i.test(x))) {
      const text = readText(ctx, f);
      if (!text) continue;
      try {
        const doc = toPlain(parseYaml(text)) as Record<string, unknown>;
        if (doc.kind !== "evtx" || typeof doc.group !== "string") continue;
        const filter = (doc.filter ?? {}) as Record<string, unknown>;
        rules.push({
          title: String(doc.title ?? "untitled"), group: doc.group, level: String(doc.level ?? "info"), status: String(doc.status ?? "stable"),
          authors: Array.isArray(doc.authors) ? doc.authors.map(String) : [],
          fields: Array.isArray(doc.fields) ? (doc.fields as Record<string, unknown>[]).map(x => ({ name: String(x.name), to: String(x.to) })) : [],
          filter, condition: String(filter.condition ?? Object.keys(filter)[0] ?? ""),
        });
      } catch { /* not a chainsaw rule */ }
    }
  }
  return { rules, errors };
}

function docGet(doc: Record<string, unknown>, path: string): unknown {
  // Event.EventData."Threat Name" style paths: quoted segments may hold dots or spaces.
  const parts = path.match(/"[^"]*"|[^.]+/g) ?? [];
  let cur: unknown = doc;
  for (const raw of parts) {
    const p = raw.replace(/^"|"$/g, "");
    if (cur === null || typeof cur !== "object") return undefined;
    const o = cur as Record<string, unknown>;
    cur = p in o ? o[p] : p === "Provider" && "Provider_attributes" in o ? (o.Provider_attributes as Record<string, unknown>).Name : undefined;
  }
  return cur;
}

function chainsawSelection(sel: Record<string, unknown>, doc: Record<string, unknown>): boolean {
  return Object.entries(sel).every(([k, want]) => {
    const got = docGet(doc, k);
    const opts = Array.isArray(want) ? want : [want];
    return opts.some(w => String(w) === String(got));
  });
}

function chainsawMatch(rule: ChainsawRule, doc: Record<string, unknown>): boolean {
  const ids = rule.condition.split(/\s+/);
  let result = false, op = "or", negate = false;
  for (const t of ids) {
    if (t === "and" || t === "or") { op = t; continue; }
    if (t === "not") { negate = true; continue; }
    const sel = rule.filter[t];
    let v = sel && typeof sel === "object" ? chainsawSelection(sel as Record<string, unknown>, doc) : false;
    if (negate) v = !v;
    negate = false;
    result = op === "and" ? result && v : result || v;
  }
  return result;
}

interface Hit { group: string; r: EvtxRecord; path: string; names: string[]; source: "sigma" | "chainsaw"; meta: { level: string; status: string; authors: string[] }[]; fields?: { name: string; to: string }[] }

function hunt(args: string[], ctx: Ctx): { out: string; err?: string; code?: number } {
  const p = parseOpts("chainsaw hunt", args, {
    flags: "qhV", values: "msro",
    long: { "mapping=": "m", "sigma=": "s", "rule=": "r", "output=": "o", csv: "C", full: "F", json: "J", jsonl: "L", "from=": "f", "to=": "t", "level=": "l", "status=": "S", local: "c", "timezone=": "z", metadata: "M", "skip-errors": "k", help: "h", "column-width=": "w", log: "G", "extension=": "x", "load-unknown": "u", "no-banner": "n" },
  });
  if (p.error) return { out: "", err: `error: ${p.error.replace(/^chainsaw hunt: /, "")}\n\nFor more information, try '--help'.\n`, code: 2 };
  if (has(p, "h")) return { out: HUNT_HELP };
  const sigmaPaths = allOpt(p, "s"), rulePaths = allOpt(p, "r"), mapping = lastOpt(p, "m");
  const operands = [...p.operands];
  // Without -s/-r, the first operand is the rules path (Chainsaw's positional RULES).
  if (!sigmaPaths.length && !rulePaths.length && operands.length > 1) rulePaths.push(operands.shift()!);
  if (!operands.length) return { out: "", err: "error: the following required arguments were not provided:\n  <PATH>...\n\nUsage: chainsaw hunt [OPTIONS] [RULES] [PATH]...\n\nFor more information, try '--help'.\n", code: 2 };
  if (sigmaPaths.length && !mapping) return { out: "", err: "[x] A mapping file must be specified when using sigma rules\n", code: 1 };
  if (mapping && !ctx.vfs.isFile(ctx.resolve(mapping))) return { out: "", err: `[x] Failed to load mapping file - ${mapping}: No such file or directory\n`, code: 1 };
  if (!sigmaPaths.length && !rulePaths.length) return { out: "", err: "[x] No rules were provided: give Sigma rules with -s (and --mapping) or Chainsaw rules with -r\n", code: 1 };
  const quiet = has(p, "q") || has(p, "J") || has(p, "L");
  const off = (() => { const z = lastOpt(p, "z"); return z ? ZONES[z] : 0; })();
  if (lastOpt(p, "z") && off === undefined) return { out: "", err: `[x] Unsupported timezone - ${lastOpt(p, "z")} (try UTC, Asia/Jerusalem, Europe/London, America/New_York)\n`, code: 1 };
  const from = parseWhen(lastOpt(p, "f")), to = parseWhen(lastOpt(p, "t"));
  if (from === null || to === null) return { out: "", err: "[x] Failed to parse the --from/--to timestamp (use YYYY-MM-ddTHH:mm:SS)\n", code: 1 };
  const levels = allOpt(p, "l").map(x => x.toLowerCase()), statuses = allOpt(p, "S").map(x => x.toLowerCase());

  let err = quiet || has(p, "n") ? "" : CHAINSAW_BANNER;
  const sig = loadSigma(ctx, sigmaPaths);
  const cs = loadChainsawRules(ctx, rulePaths);
  if (sig.errors.length || cs.errors.length) return { out: "", err: err + [...sig.errors, ...cs.errors].map(e => `[x] ${e}\n`).join(""), code: 1 };
  const keepLevel = (l: string) => !levels.length || levels.includes(l.toLowerCase()) || levels.includes(({ informational: "info", medium: "medium" } as Record<string, string>)[l] ?? "");
  const keepStatus = (s: string) => !statuses.length || statuses.includes(s.toLowerCase());
  const sigmaRules = sig.rules.filter(r => keepLevel(r.level) && keepStatus(r.status));
  const csRules = cs.rules.filter(r => keepLevel(r.level) && keepStatus(r.status));
  const loaded = sigmaRules.length + csRules.length, notLoaded = sig.failed + (sig.rules.length - sigmaRules.length) + (cs.rules.length - csRules.length);
  if (!quiet) err += `[+] Loading detection rules from: ${[...rulePaths, ...sigmaPaths].join(", ")}\n[+] Loaded ${loaded} detection rules${notLoaded ? ` (${notLoaded} not loaded)` : ""}\n`;
  const { logs, err: lerr } = loadLogs(ctx, "chainsaw", operands);
  if (lerr && !has(p, "k") && !logs.length) return { out: "", err: err + lerr, code: 1 };
  const total = logs.reduce((a, l) => a + l.size, 0);
  if (!quiet) err += `[+] Loading forensic artefacts from: ${operands.join(", ")} (extensions: .evtx)\n[+] Loaded ${logs.length} forensic artefacts (${fmtSize(total)})\n[+] Hunting: [========================================] ${logs.length}/${logs.length} -\n`;

  const hits = new Map<string, Hit>();
  for (const log of logs) {
    for (const r of log.records) {
      const t = ms(r);
      if ((from !== undefined && t < from) || (to !== undefined && t > to)) continue;
      const doc = crateDoc(r);
      const ev = sigmaEvent(r);
      for (const rule of csRules) {
        if (!chainsawMatch(rule, doc)) continue;
        const key = `${rule.group}|${log.path}|${r.rid}`;
        const h = hits.get(key) ?? { group: rule.group, r, path: log.path, names: [], source: "chainsaw" as const, meta: [], fields: rule.fields };
        h.names.push(rule.title); h.meta.push(rule); hits.set(key, h);
      }
      for (const s of sigmaRules) {
        if (!logsourceAccepts(s.rule.logsource, r)) continue;
        if (!matchSigma(s.rule, ev).matched) continue;
        const key = `Sigma|${log.path}|${r.rid}`;
        const h = hits.get(key) ?? { group: "Sigma", r, path: log.path, names: [], source: "sigma" as const, meta: [] };
        h.names.push(s.rule.title); h.meta.push(s); hits.set(key, h);
      }
    }
  }
  const list = [...hits.values()].sort((a, b) => ms(a.r) - ms(b.r) || a.r.rid - b.r.rid);
  const detections = list.reduce((a, h) => a + h.names.length, 0);
  const docs = new Set(list.map(h => `${h.path}|${h.r.rid}`)).size;

  if (has(p, "J") || has(p, "L")) {
    const objs = list.flatMap(h => h.names.map((name, i) => ({
      group: h.group, kind: "individual", document: { kind: "evtx", path: h.path, data: crateDoc(h.r) }, name,
      timestamp: shift(ms(h.r), off).date + "T" + shift(ms(h.r), off).time + "." + h.r.t.slice(20, 26) + offStr(off),
      authors: h.meta[i].authors, level: h.meta[i].level, source: h.source, status: h.meta[i].status,
    })));
    const out = has(p, "L") ? objs.map(o => JSON.stringify(o)).join("\n") + (objs.length ? "\n" : "") : JSON.stringify(objs, null, 2) + "\n";
    return emit(ctx, p, out, err);
  }

  const full = has(p, "F");
  const cw = Number(lastOpt(p, "w") ?? 0) || 0;
  const cap = (s: string) => (full || s.length <= 120 ? s : s.slice(0, 117) + "...");
  const groups = [...new Set(list.map(h => h.group))].sort((a, b) => (a === "Sigma" ? 1 : b === "Sigma" ? -1 : a.localeCompare(b)));
  let out = "";
  const csvFiles: Record<string, string> = {};
  for (const g of groups) {
    const rows = list.filter(h => h.group === g);
    let headers: string[], body: string[][], widths: number[];
    if (g === "Sigma") {
      headers = ["timestamp", "detections", "count", "Event.System.Provider", "Event ID", "Record ID", "Computer", "Event Data"];
      if (has(p, "M")) headers.splice(2, 0, "level");
      body = rows.map(h => {
        const ed = (crateDoc(h.r).Event as Record<string, unknown>).EventData as Record<string, unknown>;
        const capped: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(ed)) capped[k] = typeof v === "string" ? cap(v) : v;
        const row = [timeOf(h.r, off), h.names.map(n => `‣ ${n}`).join("\n"), "1", h.r.prov, String(h.r.id), String(h.r.rid), h.r.comp, "---\n" + yamlDump(capped).replace(/\n$/, "")];
        if (has(p, "M")) row.splice(2, 0, h.meta.map(m => m.level).join("\n"));
        return row;
      });
      widths = headers.map(hd => (hd === "Event Data" ? cw || 34 : hd === "detections" ? cw || 32 : hd === "Computer" ? 32 : 40));
    } else {
      const fields = rows[0].fields ?? [];
      headers = ["timestamp", "detections", ...fields.map(f => f.name)];
      body = rows.map(h => [timeOf(h.r, off), h.names.map(n => `‣ ${n}`).join("\n"), ...fields.map(f => { const v = docGet(crateDoc(h.r), f.to); return cap(v === undefined || v === null ? "" : String(v)); })]);
      widths = headers.map(hd => (hd === "timestamp" ? 19 : cw || 32));
    }
    if (has(p, "C")) {
      csvFiles[g.toLowerCase().replace(/\s+/g, "_") + ".csv"] = [headers, ...body].map(r => r.map(c => csvField(c)).join(",")).join("\n") + "\n";
      continue;
    }
    out += `\n[+] Group: ${g}\n` + boxTable(headers, body, widths);
  }
  if (has(p, "C")) {
    const dir = lastOpt(p, "o");
    if (!dir) return { out: "", err: err + "[x] --csv needs an --output path\n", code: 1 };
    const base = ctx.resolve(dir).replace(/\/+$/, "");
    for (const [name, text] of Object.entries(csvFiles)) {
      const target = ctx.vfs.isDir(base) ? `${base}/${name}` : `${base}.${name}`;
      const e = ctx.write(target, text, false);
      if (e) return { out: "", err: err + `[x] Unable to write ${target}: ${e}\n`, code: 1 };
      err += `[+] Created ${target}\n`;
    }
    out = "";
  }
  // Chainsaw prints this last line on stderr; here it follows the tables on stdout, as a terminal shows it.
  const tail = `${quiet ? "" : "\n"}[+] ${detections} Detections found on ${docs} documents\n`;
  if (has(p, "C") || lastOpt(p, "o")) err += tail; else out += tail;
  return emit(ctx, { ...p, list: has(p, "C") ? [] : p.list }, out, err);
}

function emit(ctx: Ctx, p: Parsed, out: string, err: string) {
  const target = lastOpt(p, "o");
  if (target && out) {
    const e = ctx.write(ctx.resolve(target), out, false);
    if (e) return { out: "", err: err + `[x] Unable to write ${target}: ${e}\n`, code: 1 };
    return { out: "", err: err + `[+] Writing results to output file: ${target}\n` };
  }
  return { out, err };
}

/** A tau expression, the forms Chainsaw's search documents: `Field: =4104`, `>`, `<`, `i<text>`, `*glob*`, exact. */
function tauTest(expr: string): ((doc: Record<string, unknown>) => boolean) | string {
  const m = /^\s*([^:]+?)\s*:\s*(.*?)\s*$/s.exec(expr);
  if (!m) return `invalid tau expression - ${expr}`;
  const [, field, rawIn] = m;
  let raw = rawIn.replace(/^'(.*)'$/s, "$1").replace(/^"(.*)"$/s, "$1");
  const get = (doc: Record<string, unknown>) => docGet(doc, field);
  const num = /^(>=|<=|=|>|<)\s*(-?\d+(?:\.\d+)?)$/.exec(raw);
  if (num) {
    const n = Number(num[2]);
    return doc => {
      const v = Number(get(doc));
      if (!Number.isFinite(v)) return false;
      return num[1] === "=" ? v === n : num[1] === ">" ? v > n : num[1] === "<" ? v < n : num[1] === ">=" ? v >= n : v <= n;
    };
  }
  let ci = false;
  if (/^i[^\s]/.test(raw) && (raw.length > 1)) { ci = true; raw = raw.slice(1); }
  const reSrc = "^" + raw.split("*").map(s => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$";
  const re = new RegExp(reSrc, ci ? "is" : "s");
  return doc => { const v = get(doc); return v !== undefined && v !== null && re.test(String(v)); };
}

function values(o: unknown, out: string[] = []): string[] {
  if (o === null || o === undefined) return out;
  if (typeof o !== "object") { out.push(String(o)); return out; }
  for (const v of Object.values(o as Record<string, unknown>)) values(v, out);
  return out;
}

function search(args: string[], ctx: Ctx): { out: string; err?: string; code?: number } {
  const p = parseOpts("chainsaw search", args, {
    flags: "iqh", values: "eto",
    long: { "regex=": "e", "tau=": "t", "ignore-case": "i", "from=": "f", "to=": "T", json: "J", jsonl: "L", local: "c", "timezone=": "z", "output=": "o", "skip-errors": "k", help: "h", "timestamp=": "s", "extension=": "x", "load-unknown": "u", "no-banner": "n" },
  });
  if (p.error) return { out: "", err: `error: ${p.error.replace(/^chainsaw search: /, "")}\n\nFor more information, try '--help'.\n`, code: 2 };
  if (has(p, "h")) return { out: SEARCH_HELP };
  const regexes = allOpt(p, "e"), taus = allOpt(p, "t");
  const operands = [...p.operands];
  const ci = has(p, "i");
  let pattern: string | undefined;
  if (!regexes.length && !taus.length) pattern = operands.shift();
  if (!operands.length) return { out: "", err: "error: the following required arguments were not provided:\n  <PATH>...\n\nUsage: chainsaw search [OPTIONS] [PATTERN] [PATH]...\n\nFor more information, try '--help'.\n", code: 2 };
  const tests: ((doc: Record<string, unknown>, flat: string[]) => boolean)[] = [];
  try {
    for (const e of regexes) { const re = new RegExp(e, ci ? "i" : ""); tests.push((_d, flat) => flat.some(v => re.test(v))); }
  } catch (e) { return { out: "", err: `[x] Invalid regex - ${(e as Error).message}\n`, code: 1 }; }
  if (pattern !== undefined) { const pat = ci ? pattern.toLowerCase() : pattern; tests.push((_d, flat) => flat.some(v => (ci ? v.toLowerCase() : v).includes(pat))); }
  for (const t of taus) {
    const fn = tauTest(t);
    if (typeof fn === "string") return { out: "", err: `[x] ${fn}\n`, code: 1 };
    tests.push(d => fn(d));
  }
  const quiet = has(p, "q") || has(p, "J") || has(p, "L");
  const off = (() => { const z = lastOpt(p, "z"); return z ? ZONES[z] ?? 0 : 0; })();
  const from = parseWhen(lastOpt(p, "f")), to = parseWhen(lastOpt(p, "T"));
  if (from === null || to === null) return { out: "", err: "[x] Failed to parse the --from/--to timestamp (use YYYY-MM-ddTHH:mm:SS)\n", code: 1 };
  let err = quiet || has(p, "n") ? "" : CHAINSAW_BANNER;
  const { logs, err: lerr } = loadLogs(ctx, "chainsaw", operands);
  if (lerr && !logs.length) return { out: "", err: err + lerr, code: 1 };
  const total = logs.reduce((a, l) => a + l.size, 0);
  if (!quiet) err += `[+] Loading forensic artefacts from: ${operands.join(", ")} (extensions: .evtx)\n[+] Loaded ${logs.length} forensic artefacts (${fmtSize(total)})\n[+] Searching forensic artefacts...\n`;
  const found: EvtxRecord[] = [];
  for (const log of logs) for (const r of log.records) {
    const t = ms(r);
    if ((from !== undefined && t < from) || (to !== undefined && t > to)) continue;
    const doc = crateDoc(r);
    const flat = values(doc);
    if (tests.every(fn => fn(doc, flat))) found.push(r);
  }
  // Chainsaw prints documents in the order it reads them; with --from/--to it sorts by time.
  if (from !== undefined || to !== undefined) found.sort((a, b) => ms(a) - ms(b));
  let out: string;
  if (has(p, "J")) out = JSON.stringify(found.map(crateDoc), null, 2) + "\n";
  else if (has(p, "L")) out = found.map(r => JSON.stringify(crateDoc(r))).join("\n") + (found.length ? "\n" : "");
  else out = found.map(r => "---\n" + yamlDump(crateDoc(r))).join("");
  void off;
  const tail = `[+] Found ${found.length} hits\n`;
  if (has(p, "J") || has(p, "L")) return emit(ctx, p, out, "");
  if (lastOpt(p, "o")) err += tail; else out += tail;
  return emit(ctx, p, out, err);
}

export const chainsaw: Tool = (args, _stdin, ctx) => {
  const [sub, ...rest] = args;
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") return { out: CHAINSAW_HELP };
  if (sub === "-V" || sub === "--version") return { out: "chainsaw 2.12.2\n" };
  if (sub === "hunt") return hunt(rest, ctx);
  if (sub === "search") return search(rest, ctx);
  if (sub === "lint") {
    const s = loadSigma(ctx, rest.filter(a => !a.startsWith("-")));
    return { out: "", err: `[+] Validated ${s.rules.length} detection rules out of ${s.rules.length + s.failed}\n` };
  }
  if (sub === "dump" || sub === "analyse") return { out: "", err: `[x] chainsaw ${sub}: not needed for this case: use 'chainsaw search' or 'evtx_dump' to read records\n`, code: 1 };
  return { out: "", err: `error: unrecognized subcommand '${sub}'\n\nUsage: chainsaw [OPTIONS] <COMMAND>\n\nFor more information, try '--help'.\n`, code: 2 };
};

// ─── hayabusa ────────────────────────────────────────────────────────────────

const CH_ABBR: Record<string, string> = {
  "Microsoft-Windows-Sysmon/Operational": "Sysmon", "Microsoft-Windows-TaskScheduler/Operational": "TaskSch", "Microsoft-Windows-PowerShell/Operational": "PwSh",
  "Microsoft-Windows-Windows Defender/Operational": "Defender", Security: "Sec", System: "Sys", Application: "App",
};
const LVL_ABBR: Record<string, string> = { critical: "crit", high: "high", medium: "med", low: "low", informational: "info" };
const LVL_ORDER = ["informational", "low", "medium", "high", "critical"];
/** Hayabusa's channel_eid_info titles where they differ from EvtxECmd's map descriptions. */
const EID_TITLES: Record<string, string> = {
  "Microsoft-Windows-PowerShell/Operational|40961": "PowerShell console is starting up",
  "Microsoft-Windows-PowerShell/Operational|40962": "PowerShell console is ready for user input",
  "Microsoft-Windows-PowerShell/Operational|53504": "PowerShell has started an IPC listening thread",
  "Microsoft-Windows-PowerShell/Operational|4104": "Script block logging",
  "Microsoft-Windows-TaskScheduler/Operational|129": "Created task process",
  "Microsoft-Windows-TaskScheduler/Operational|200": "Action started",
  "Microsoft-Windows-TaskScheduler/Operational|201": "Action completed",
  "Microsoft-Windows-TaskScheduler/Operational|106": "Task scheduled",
  "System|107": "System resumed from sleep",
  "System|1014": "DNS name resolution timeout",
  "System|16": "Registry hive access history cleared",
  "Security|4608": "Windows is starting up",
};

/** Hayabusa's default_details.txt for the events in these cases. */
const DETAILS: Record<string, string> = {
  [`${SYSMON}|1`]: "Cmdline: %CommandLine% ¦ Proc: %Image% ¦ User: %User% ¦ ParentCmdline: %ParentCommandLine% ¦ LID: %LogonId% ¦ LGUID: %LogonGuid% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid% ¦ ParentPID: %ParentProcessId% ¦ ParentPGUID: %ParentProcessGuid% ¦ Description: %Description% ¦ Product: %Product% ¦ Company: %Company% ¦ Hashes: %Hashes%",
  [`${SYSMON}|3`]: "Initiated: %Initiated% ¦ Proto: %Protocol% ¦ SrcIP: %SourceIp% ¦ SrcPort: %SourcePort% ¦ SrcHost: %SourceHostname% ¦ TgtIP: %DestinationIp% ¦ TgtPort: %DestinationPort% ¦ TgtHost: %DestinationHostname% ¦ User: %User% ¦ Proc: %Image% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid%",
  [`${SYSMON}|7`]: "Image: %ImageLoaded% ¦ Proc: %Image% ¦ Description: %Description% ¦ Product: %Product% ¦ Company: %Company% ¦ Signed: %Signed% ¦ Sig: %SignatureStatus% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid% ¦ Hash: %Hashes% ¦ OrigFilename: %OriginalFileName%",
  [`${SYSMON}|11`]: "Path: %TargetFilename% ¦ Proc: %Image% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid%",
  [`${SYSMON}|13`]: "EventType: %EventType% ¦ RegKey: %TargetObject% ¦ Details: %Details% ¦ Proc: %Image% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid% ¦ User: %User%",
  [`${SYSMON}|15`]: "Path: %TargetFilename% ¦ Proc: %Image% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid% ¦ Hash: %Hash%",
  [`${SYSMON}|22`]: "Query: %QueryName% ¦ Result: %QueryResults% ¦ Proc: %Image% ¦ PID: %ProcessId% ¦ PGUID: %ProcessGuid%",
  [`${SEC}|4624`]: "Type: %LogonType% ¦ TgtUser: %TargetUserName% ¦ SrcComp: %WorkstationName% ¦ SrcIP: %IpAddress% ¦ LID: %TargetLogonId%",
  [`${SEC}|4688`]: "Cmdline: %CommandLine% ¦ Proc: %NewProcessName% ¦ PID: %NewProcessId% ¦ User: %SubjectUserName% ¦ LID: %SubjectLogonId%",
  [`${SEC}|4698`]: "Name: %TaskName% ¦ Content: %TaskContent% ¦ User: %SubjectUserName% ¦ LID: %SubjectLogonId%",
  [`${SEC}|4702`]: "Name: %TaskName% ¦ Content: %TaskContentNew% ¦ User: %SubjectUserName% ¦ LID: %SubjectLogonId%",
  // The details lines of the TaskSch_106 and TaskSch_141 rules (hayabusa-rules, builtin/TaskScheduler_Op).
  [`${TS}|106`]: "Name: %TaskName% ¦ UserContext: %UserContext%",
  [`${TS}|141`]: "Name: %TaskName% ¦ User: %UserName%",
  [`${WD}|1116`]: "Threat: %Threat Name% ¦ Severity: %Severity Name% ¦ Type: %Category Name% ¦ User: %Detection User% ¦ Path: %Path% ¦ Proc: %Process Name%",
  [`${WD}|1117`]: "Threat: %Threat Name% ¦ Severity: %Severity Name% ¦ Type: %Category Name% ¦ User: %Detection User% ¦ Path: %Path% ¦ Proc: %Process Name% ¦ Action: %Action Name%",
  [`${PS}|4104`]: "ScriptBlock: %ScriptBlockText%",
};

/** Hayabusa turns line breaks and tabs in field values into spaces and drops the "%" wrapper. */
const flat1 = (s: string) => s.replace(/\r?\n/g, " ").replace(/\t/g, " ").replace(/\s{2,}/g, " ").trim();

function hayabusaDetails(r: EvtxRecord): { details: string; extra: string } {
  const tpl = DETAILS[`${r.prov}|${r.id}`];
  const used = new Set<string>();
  const v = (k: string) => { used.add(k); const x = val(r, k); return x === undefined || x === "" ? "-" : flat1(GUID_FIELDS.has(k) ? crateGuid(x) : x); };
  const details = tpl
    ? tpl.replace(/%([^%]+)%/g, (_m, k: string) => v(k))
    : r.data.length ? r.data.map(([k, x], i) => (k === "" ? `Data[${i + 1}]: ${x === "" ? "-" : flat1(x)}` : `${k}: ${v(k)}`)).join(" ¦ ") : "-";
  const rest = r.data.filter(([k]) => k !== "" && !used.has(k)).sort((a, b) => a[0].localeCompare(b[0]));
  return { details, extra: rest.length ? rest.map(([k, x]) => `${k}: ${x === "" ? "-" : flat1(GUID_FIELDS.has(k) ? crateGuid(x) : x)}`).join(" ¦ ") : "-" };
}

const HAYABUSA_HELP = `Hayabusa v3.6.0 - Dev Build
Yamato Security (https://github.com/Yamato-Security/hayabusa - @SecurityYamato)

Usage:
  hayabusa.exe <COMMAND> [OPTIONS]
  hayabusa.exe -h

Analysis Commands:
  eid-metrics          Print the number and percentage of events based on Event ID
  log-metrics          Print log file metrics (not available on this workstation)
  logon-summary        Print a summary of successful and failed logons (not available on this workstation)

DFIR Timeline Commands:
  csv-timeline         Save the timeline in CSV format
  json-timeline        Save the timeline in JSON/JSONL format

General Commands:
  help                 Print this message or the help of the given subcommand(s)
  list-profiles        List the output profiles

Examples:
  hayabusa csv-timeline -d ../logs -o timeline.csv -w
  hayabusa csv-timeline -d ../logs -m medium -w -U
`;

const CSV_TIMELINE_HELP = `Usage: hayabusa csv-timeline <INPUT> [OPTIONS]

Input:
  -d, --directory <DIR>           Directory of multiple .evtx files
  -f, --file <FILE>               File path to one .evtx file

Filtering:
  -m, --min-level <LEVEL>         Minimum level for rules to load (default: informational)
  -r, --rules <DIR/FILE>          Specify a custom rule directory or file (default: ./rules)
      --timeline-start <DATE>     Start time of the event logs to load (ex: "2026-11-19 10:00:00 +00:00")
      --timeline-end <DATE>       End time of the event logs to load (ex: "2026-11-19 12:00:00 +00:00")

Output:
  -o, --output <FILE>             Save the timeline in CSV format (ex: results.csv)
  -C, --clobber                   Overwrite files when saving
  -p, --profile <PROFILE>         Specify output profile (minimal, standard, verbose)

General Options:
  -w, --no-wizard                 Do not ask questions. Scan for all events and alerts
  -q, --quiet                     Quiet mode: do not display the launch banner
  -h, --help                      Show the help menu

Time Format:
  -U, --UTC                       Output time in UTC format (default: local time)
`;

const PROFILES: Record<string, string[]> = {
  minimal: ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "RecordID", "Details"],
  standard: ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "RecordID", "Details", "ExtraFieldInfo", "RuleID"],
  verbose: ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "MitreTactics", "MitreTags", "OtherTags", "RecordID", "Details", "ExtraFieldInfo", "RuleFile", "RuleID", "EvtxFile"],
};

const TACTIC_ABBR: Record<string, string> = {
  "attack.initial-access": "InitAccess", "attack.execution": "Exec", "attack.persistence": "Persis", "attack.privilege-escalation": "PrivEsc",
  "attack.stealth": "Stealth", "attack.defense-impairment": "DefImpair", "attack.credential-access": "CredAccess", "attack.discovery": "Disc",
  "attack.lateral-movement": "LatMov", "attack.collection": "Collect", "attack.command-and-control": "C2", "attack.exfiltration": "Exfil", "attack.impact": "Impact",
};

function hayabusa(args: string[], ctx: Ctx): { out: string; err?: string; code?: number } {
  const [sub, ...rest] = args;
  if (!sub || sub === "help" || sub === "-h" || sub === "--help") return { out: HAYABUSA_HELP };
  if (sub === "-V" || sub === "--version") return { out: "Hayabusa v3.6.0\n" };
  if (sub === "list-profiles") return { out: Object.entries(PROFILES).map(([k, v]) => `${k}: ${v.join(", ")}`).join("\n") + "\n" };
  if (!["csv-timeline", "json-timeline", "eid-metrics"].includes(sub)) {
    return { out: "", err: `error: unrecognized subcommand '${sub}'\n\nUsage: hayabusa.exe <COMMAND> [OPTIONS]\n\nFor more information, try '--help'.\n`, code: 2 };
  }
  const p = parseOpts(`hayabusa ${sub}`, rest, {
    flags: "CwqhUJL", values: "dfmrop",
    long: { "directory=": "d", "file=": "f", "min-level=": "m", "rules=": "r", "output=": "o", clobber: "C", "profile=": "p", "no-wizard": "w", quiet: "q", help: "h", UTC: "U", "timeline-start=": "s", "timeline-end=": "e", JSONL: "L", "no-summary": "N", "sort-events": "S" },
  });
  if (p.error) return { out: "", err: `error: ${p.error.replace(/^hayabusa [a-z-]+: /, "")}\n\nFor more information, try '--help'.\n`, code: 2 };
  if (has(p, "h")) return { out: sub === "eid-metrics" ? "Usage: hayabusa eid-metrics <INPUT> [OPTIONS]\n\n  -d, --directory <DIR>   Directory of multiple .evtx files\n  -f, --file <FILE>       File path to one .evtx file\n" : CSV_TIMELINE_HELP };
  const dir = lastOpt(p, "d"), file = lastOpt(p, "f");
  if (!dir && !file) return { out: "", err: "error: the following required arguments were not provided:\n  <--directory <DIR>|--file <FILE>>\n\nFor more information, try '--help'.\n", code: 2 };
  const { logs, err: lerr } = loadLogs(ctx, "hayabusa", [dir ?? file!]);
  if (!logs.length) return { out: "", err: lerr || `No .evtx files were found in ${dir ?? file}\n`, code: 1 };
  const all = logs.flatMap(l => l.records.map(r => ({ r, path: l.path })));
  const banner = has(p, "q") ? "" : "╦ ╦┌─┐┬ ┬┌─┐┌┐ ┬ ┬┌─┐┌─┐\n╠═╣├─┤└┬┘├─┤├┴┐│ │└─┐├─┤\n╩ ╩┴ ┴ ┴ ┴ ┴└─┘└─┘└─┘┴ ┴\n   by Yamato Security\n\n";

  if (sub === "eid-metrics") {
    const counts = new Map<string, { ch: string; id: number; n: number; title: string }>();
    for (const { r } of all) {
      const k = `${r.ch}|${r.id}`;
      const m = MAPS[`${r.prov}|${r.id}`];
      const c = counts.get(k) ?? { ch: CH_ABBR[r.ch] ?? r.ch, id: r.id, n: 0, title: EID_TITLES[`${r.ch}|${r.id}`] ?? m?.desc ?? "Unknown" };
      c.n++; counts.set(k, c);
    }
    const rows = [...counts.values()].sort((a, b) => b.n - a.n).map(c => [String(c.n), `${((c.n / all.length) * 100).toFixed(1)}%`, c.ch, String(c.id), c.title]);
    return { out: `Total Event Records: ${all.length}\n\n` + boxTable(["Total", "%", "Channel", "ID", "Event"], rows, [8, 7, 10, 6, 60], false), err: banner };
  }

  const minLevel = (lastOpt(p, "m") ?? "informational").toLowerCase();
  const minIx = LVL_ORDER.indexOf(minLevel === "info" ? "informational" : minLevel === "med" ? "medium" : minLevel === "crit" ? "critical" : minLevel);
  if (minIx < 0) return { out: "", err: `Invalid level: ${minLevel} (informational, low, medium, high, critical)\n`, code: 1 };
  const profile = lastOpt(p, "p") ?? "standard";
  const cols = PROFILES[profile];
  if (!cols) return { out: "", err: `Invalid profile: ${profile}. Run 'hayabusa list-profiles'.\n`, code: 1 };
  const rulesDir = lastOpt(p, "r") ?? "/opt/hayabusa/rules";
  const loaded = loadSigma(ctx, [rulesDir]);
  if (loaded.errors.length) return { out: "", err: `Rule directory not found: ${rulesDir}\n`, code: 1 };
  const rules = loaded.rules.filter(r => LVL_ORDER.indexOf(r.level) >= minIx);
  const start = parseWhen(lastOpt(p, "s")), end = parseWhen(lastOpt(p, "e"));
  const off = has(p, "U") ? 0 : 0; // the workstation's local time zone is UTC
  const rows: { t: number; rid: number; cells: Record<string, string>; level: string; title: string; comp: string; date: string }[] = [];
  let eventsWithHits = 0;
  for (const { r, path } of all) {
    const t = ms(r);
    if ((start && t < start) || (end && t > end)) continue;
    const ev = sigmaEvent(r);
    let hit = false;
    for (const s of rules) {
      if (!logsourceAccepts(s.rule.logsource, r)) continue;
      if (!matchSigma(s.rule, ev).matched) continue;
      hit = true;
      const sh = shift(t, off);
      const { details, extra } = hayabusaDetails(r);
      const tags = s.rule.tags;
      rows.push({
        t, rid: r.rid, level: s.level, title: s.rule.title, comp: r.comp, date: sh.date,
        cells: {
          Timestamp: `${sh.date} ${sh.time}.${sh.ms3} ${offStr(off)}`, RuleTitle: s.rule.title, Level: LVL_ABBR[s.level] ?? s.level, Computer: r.comp,
          Channel: CH_ABBR[r.ch] ?? r.ch, EventID: String(r.id), RecordID: String(r.rid), Details: details, ExtraFieldInfo: extra, RuleID: s.rule.id ?? "",
          MitreTactics: tags.filter(x => TACTIC_ABBR[x]).map(x => TACTIC_ABBR[x]).join(" ¦ "), MitreTags: tags.filter(x => /^attack\.t\d/.test(x)).map(x => x.slice(7).toUpperCase()).join(" ¦ "),
          OtherTags: tags.filter(x => !x.startsWith("attack.")).join(" ¦ "), RuleFile: s.path.split("/").pop() ?? "", EvtxFile: path,
        },
      });
    }
    if (hit) eventsWithHits++;
  }
  rows.sort((a, b) => a.t - b.t || a.rid - b.rid);
  const q = (s: string) => `"${s.replace(/"/g, '""')}"`;
  const lines = rows.map(rw => cols.map(c => (c === "EventID" || c === "RecordID" ? rw.cells[c] : q(rw.cells[c] ?? ""))).join(","));
  let out = "", err = banner + `Start time: ${shift(ctx.now.getTime(), off).date.replace(/-/g, "/")} ${shift(ctx.now.getTime(), off).time.slice(0, 5)}\n\nTotal event log files: ${logs.length}\nTotal file size: ${fmtSize(logs.reduce((a, l) => a + l.size, 0))}\n\nLoading detection rules. Please wait.\n\nLoaded rules: ${rules.length} (min level: ${LVL_ORDER[minIx]})\n\nScanning: [========================================] ${logs.length}/${logs.length}\n\n`;
  const target = lastOpt(p, "o");
  if (sub === "json-timeline") {
    const objs = rows.map(rw => Object.fromEntries(cols.map(c => [c, rw.cells[c] ?? ""])));
    const text = has(p, "L") ? objs.map(o => JSON.stringify(o)).join("\n") + "\n" : objs.map(o => JSON.stringify(o, null, 4)).join("\n") + "\n";
    if (target) { const e = writeOut(ctx, target, text, has(p, "C")); if (e) return { out: "", err: e, code: 1 }; }
    else out = text;
  } else if (target) {
    const e = writeOut(ctx, target, cols.join(",") + "\n" + lines.join("\n") + (lines.length ? "\n" : ""), has(p, "C"));
    if (e) return { out: "", err: e, code: 1 };
    err += `Saved file: ${target} (${fmtSize((cols.join(",") + lines.join("\n")).length)})\n\n`;
  } else {
    out = cols.join(" · ") + "\n" + rows.map(rw => cols.map(c => rw.cells[c] ?? "").join(" · ")).join("\n") + (rows.length ? "\n" : "");
  }
  // Results Summary
  const total = all.length;
  const uniq = (lvl: string) => new Set(rows.filter(r => r.level === lvl).map(r => r.title)).size;
  const cnt = (lvl: string) => rows.filter(r => r.level === lvl).length;
  const pct = (a: number, b: number) => (b ? ((a / b) * 100).toFixed(2) : "0.00") + "%";
  const allUniq = new Set(rows.map(r => r.title)).size;
  let sum = `Results Summary:\n\nEvents with hits / Total events: ${eventsWithHits} / ${total} (Data reduction: ${total - eventsWithHits} events (${pct(total - eventsWithHits, total)}))\n\n`;
  sum += `Total | Unique detections: ${rows.length} | ${allUniq}\n`;
  for (const l of [...LVL_ORDER].reverse()) sum += `Total | Unique ${l} detections: ${cnt(l)} (${pct(cnt(l), rows.length)}) | ${uniq(l)} (${pct(uniq(l), allUniq)})\n`;
  sum += "\nDates with most total detections:\n";
  sum += [...LVL_ORDER].reverse().map(l => {
    const by = new Map<string, number>();
    rows.filter(r => r.level === l).forEach(r => by.set(r.date, (by.get(r.date) ?? 0) + 1));
    const top = [...by].sort((a, b) => b[1] - a[1])[0];
    return `${l}: ${top ? `${top[0]} (${top[1]})` : "n/a"}`;
  }).join(", ") + "\n";
  for (const l of ["critical", "high", "medium"]) {
    const by = new Map<string, number>();
    rows.filter(r => r.level === l).forEach(r => by.set(r.title, (by.get(r.title) ?? 0) + 1));
    sum += `\nTop ${l} alerts:\n` + ([...by].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, n]) => `  ${k} (${n})`).join("\n") || "  n/a") + "\n";
  }
  return target ? { out, err: err + sum } : { out: out + (out ? "\n" : "") + sum, err };
}

function writeOut(ctx: Ctx, target: string, text: string, clobber: boolean): string | null {
  const abs = ctx.resolve(target);
  if (ctx.vfs.isFile(abs) && !clobber) return `The file ${target} already exists. Please specify a different filename or add the -C, --clobber option to overwrite.\n`;
  const e = ctx.write(abs, text, false);
  return e ? `Failed to write ${target}: ${e}\n` : null;
}

export const hayabusaTool: Tool = (args, _stdin, ctx) => hayabusa(args, ctx);

// ─── EvtxECmd ────────────────────────────────────────────────────────────────

const EVTXECMD_HELP = `Description:
  EvtxECmd version 1.5.2.0

  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/evtx

  Examples: EvtxECmd.exe -f "C:\\Temp\\Application.evtx" --csv "c:\\temp\\out" --csvf MyOutputFile.csv
            EvtxECmd.exe -f "C:\\Temp\\Application.evtx" --csv "c:\\temp\\out"
            EvtxECmd.exe -f "C:\\Temp\\Application.evtx" --json "c:\\temp\\jsonout"

            Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes

Usage:
  EvtxECmd [options]

Options:
  -f <f>           File to process. This or -d is required
  -d <d>           Directory to process that contains evtx files. This or -f is required
  --csv <csv>      Directory to save CSV formatted results to
  --csvf <csvf>    File name to save CSV formatted results to. When present, overrides default name
  --inc <inc>      List of Event IDs to process. All others are ignored. Overrides --exc Format is 4624,4625,5410
  --exc <exc>      List of Event IDs to IGNORE. All others are included. Format is 4624,4625,5410
  --maps <maps>    The path where event maps are located. Defaults to 'Maps' folder where program was executed
  --dt <dt>        The custom date/time format to use when displaying time stamps [default: yyyy-MM-dd HH:mm:ss.fffffff]
  -?, -h, --help   Show help and usage information
`;

const idList = (s: string | undefined) => (s ? new Set(s.split(",").flatMap(x => { const m = /^(\d+)-(\d+)$/.exec(x.trim()); if (m) { const out: number[] = []; for (let i = +m[1]; i <= +m[2]; i++) out.push(i); return out; } return [Number(x)]; })) : null);

export const evtxecmd: Tool = (args, _stdin, ctx) => {
  if (!args.length || args.some(a => ["-h", "--help", "-?"].includes(a))) return { out: EVTXECMD_HELP };
  const p = parseOpts("EvtxECmd", args.map(a => (a.startsWith("--") ? a : a)), { values: "fd", long: { "csv=": "c", "csvf=": "n", "inc=": "i", "exc=": "x", "maps=": "m", "dt=": "t", "json=": "j", "jsonf=": "J", "xml=": "X" } });
  if (p.error) return { out: "", err: `${p.error}\n\n${EVTXECMD_HELP}`, code: 1 };
  const f = lastOpt(p, "f"), d = lastOpt(p, "d"), csvDir = lastOpt(p, "c");
  if (!f && !d) return { out: "", err: "-f or -d is required. Exiting\n", code: 1 };
  if (lastOpt(p, "j") || lastOpt(p, "X")) return { out: "", err: "--json and --xml output are not enabled on this workstation: use --csv\n", code: 1 };
  if (!csvDir) return { out: "", err: "--csv is required on this workstation (where to save the results). Exiting\n", code: 1 };
  const csvAbs = ctx.resolve(csvDir).replace(/\/+$/, "");
  if (!csvAbs.startsWith("/tmp")) return { out: "", err: `Unable to open ${csvDir}! Read-only file system. Exiting!\n`, code: 1 };
  const { logs, err: lerr } = loadLogs(ctx, "EvtxECmd", [f ?? d!]);
  const inc = idList(lastOpt(p, "i")), exc = idList(lastOpt(p, "x"));
  const stamp = ctx.now.toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const name = lastOpt(p, "n") ?? `${stamp}_EvtxECmd_Output.csv`;
  const target = csvAbs === "/tmp" ? `/tmp/${name}` : `${csvAbs}_${name}`;
  let log = `EvtxECmd version 1.5.2.0\n\nAuthor: Eric Zimmerman (saericzimmerman@gmail.com)\nhttps://github.com/EricZimmerman/evtx\n\nCommand line: ${args.join(" ")}\n\nCSV output will be saved to ${target}\n\nMaps loaded: 448\n\n`;
  if (lerr) log += lerr;
  const files: { sourceFile: string; records: EvtxRecord[] }[] = [];
  for (const l of logs) {
    const kept = l.records.filter(r => (inc ? inc.has(r.id) : exc ? !exc.has(r.id) : true));
    files.push({ sourceFile: l.path, records: kept });
    const counts = new Map<number, number>();
    kept.forEach(r => counts.set(r.id, (counts.get(r.id) ?? 0) + 1));
    const times = l.records.map(ms).sort((a, b) => a - b);
    const iso7 = (x: number) => new Date(x).toISOString().replace("T", " ").replace("Z", "0000");
    log += `Processing ${l.path}...\nChunk count: ${Math.max(1, Math.ceil(l.records.length / 130))}, Iterating records...\n`
      + `Event log details\nFlags: None\nChunk count: ${Math.max(1, Math.ceil(l.records.length / 130))}\n`
      + (times.length ? `Earliest timestamp: ${iso7(times[0])}\nLatest timestamp:   ${iso7(times[times.length - 1])}\n` : "")
      + `Total event log records found: ${l.records.length.toLocaleString("en-US")}\n\nRecords included: ${kept.length.toLocaleString("en-US")} Errors: 0 Events dropped: ${(l.records.length - kept.length).toLocaleString("en-US")}\n\n`
      + `Metrics (including dropped events)\nEvent ID\tCount\n` + [...counts].sort((a, b) => a[0] - b[0]).map(([id, n]) => `${id}\t\t${n}`).join("\n") + "\n\n";
  }
  const e = ctx.write(target, evtxecmdCsv(files), false);
  if (e) return { out: "", err: `Unable to open ${target}! ${e}. Exiting!\n`, code: 1 };
  log += `Processed ${logs.length} file${logs.length === 1 ? "" : "s"} in 2.8412 seconds\n`;
  return { out: log };
};

// ─── evtx_dump ───────────────────────────────────────────────────────────────

const xmlEsc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function evtxXml(r: EvtxRecord): string {
  const g = r.guid ? ` Guid="${crateGuid(r.guid)}"` : "";
  return `<?xml version="1.0" encoding="utf-8"?>\n<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n  <System>\n    <Provider Name="${xmlEsc(r.prov)}"${g}>\n    </Provider>\n`
    + `    <EventID>${r.id}</EventID>\n    <Version>${r.ver ?? 0}</Version>\n    <Level>${r.lvl}</Level>\n    <Task>${r.task ?? 0}</Task>\n    <Opcode>${r.op ?? 0}</Opcode>\n    <Keywords>${r.kw}</Keywords>\n`
    + `    <TimeCreated SystemTime="${r.t.replace(/(\.\d{6})\d?Z$/, "$1Z")}">\n    </TimeCreated>\n    <EventRecordID>${r.rid}</EventRecordID>\n    <Correlation${r.act ? ` ActivityID="${crateGuid(r.act)}"` : ""}>\n    </Correlation>\n`
    + `    <Execution ProcessID="${r.pid}" ThreadID="${r.tid}">\n    </Execution>\n    <Channel>${xmlEsc(r.ch)}</Channel>\n    <Computer>${xmlEsc(r.comp)}</Computer>\n    <Security${r.sid ? ` UserID="${r.sid}"` : ""}>\n    </Security>\n  </System>\n`
    + `  <EventData>\n` + r.data.map(([n, v]) => n === "" ? `    <Data>${xmlEsc(v)}</Data>\n` : `    <Data Name="${xmlEsc(n)}">${xmlEsc(GUID_FIELDS.has(n) ? crateGuid(v) : v)}</Data>\n`).join("") + `  </EventData>\n</Event>`;
}

/** The evtx crate's default JSON shape: `X_attributes` folded into X as "#attributes" (first), a text value kept as "#text". */
export function nestAttributes(v: unknown): unknown {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return v;
  const o = v as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(o)) {
    if (k.endsWith("_attributes") && k.slice(0, -11) in o) continue;
    if (k.endsWith("_attributes")) { out[k.slice(0, -11)] = { "#attributes": x }; continue; }
    const attrs = o[`${k}_attributes`];
    if (attrs === undefined) { out[k] = nestAttributes(x); continue; }
    if (x === null || x === undefined) out[k] = { "#attributes": attrs };
    else if (typeof x === "object") out[k] = { "#attributes": attrs, ...(nestAttributes(x) as Record<string, unknown>) };
    else out[k] = { "#attributes": attrs, "#text": x };
  }
  return out;
}

export const evtxDump: Tool = (args, _stdin, ctx) => {
  const p = parseOpts("evtx_dump", args, { flags: "hV", values: "ot", long: { "format=": "o", help: "h", version: "V", "threads=": "t", "no-indent": "N", "dont-show-record-number": "D", "separate-json-attributes": "s" } });
  if (p.error) return { out: "", err: `error: ${p.error.replace(/^evtx_dump: /, "")}\n`, code: 2 };
  if (has(p, "V")) return { out: "evtx_dump 0.8.5\n" };
  if (has(p, "h") || !p.operands.length) return { out: "Utility to parse EVTX files\n\nUsage: evtx_dump [OPTIONS] <INPUT>\n\nArguments:\n  <INPUT>  \n\nOptions:\n  -o, --format <FORMAT>          Sets the output format [default: xml] [possible values: json, jsonl, xml]\n      --dont-show-record-number  When set, \"Record <id>\" will not be printed\n      --no-indent                When set, output will not be indented\n      --separate-json-attributes  If outputting JSON, XML Element's attributes will be stored in a separate object named '<ELEMENTNAME>_attributes', with <ELEMENTNAME> containing the value of the node\n  -h, --help                     Print help\n  -V, --version                  Print version\n" };
  const fmt = lastOpt(p, "o") ?? "xml";
  if (!["xml", "json", "jsonl"].includes(fmt)) return { out: "", err: `error: invalid value '${fmt}' for '--format <FORMAT>'\n  [possible values: json, jsonl, xml]\n`, code: 2 };
  const op = p.operands[0];
  const abs = ctx.resolve(op);
  if (ctx.vfs.isDir(abs)) return { out: "", err: `Error: ${op} is a directory: give one .evtx file\n`, code: 1 };
  const f = ctx.vfs.file(abs);
  if (!f) return { out: "", err: `Error: Failed to open file ${op}: No such file or directory (os error 2)\n`, code: 1 };
  if (!isEvtx(f)) return { out: "", err: `Error: Failed to parse ${op}: invalid EVTX file header magic, expected "ElfFile\\0"\n`, code: 1 };
  const showNo = !has(p, "D");
  // evtx_dump's default JSON nests attributes as "#attributes"; --separate-json-attributes gives X_attributes (Chainsaw's view).
  const doc = (r: EvtxRecord) => (has(p, "s") ? crateDoc(r) : nestAttributes(crateDoc(r)));
  let out = "";
  for (const r of f.records) {
    if (fmt === "xml") out += (showNo ? `Record ${r.rid}\n` : "") + evtxXml(r) + "\n";
    else if (fmt === "json") out += (showNo ? `Record ${r.rid}\n` : "") + JSON.stringify(doc(r), null, 2) + "\n";
    else out += JSON.stringify(doc(r)) + "\n";
  }
  return { out };
};

/** For tests and the case generator. */
export const EVTX_INTERNAL = { crateDoc, sigmaEvent, logsourceAccepts, hayabusaDetails, MAPS };
