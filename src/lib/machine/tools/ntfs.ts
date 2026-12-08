/**
 * NTFS metadata tools, the way Eric Zimmerman's tools print them (MFTECmd 2026.11.1 and
 * PECmd 2026.11.0, the versions on the workstation), over structured records on the image:
 *
 *   MFTECmd   -f $MFT --csv DIR       one CSV row per FILE record name (and per alternate data
 *                                     stream), in-use records first, then the free ones; the
 *                                     column set and order of MftRecordWriter, CRLF, a BOM.
 *             -f $MFT --de N[-S]      the full dump of one FILE record (its attributes).
 *             -f $MFT --dr            resident data saved as .bin files (Resident\<e>-<s>-<id>_<name>.bin).
 *             -f $J --csv DIR [-m $MFT]  one CSV row per USN record (JEntryOut, declaration order);
 *                                     ParentPath is empty unless -m gives the $MFT.
 *   PECmd     -f FILE.pf | -d DIR     a prefetch file's run count, last run times, volumes,
 *                                     directories and files referenced (-q: no details).
 *
 * The rules that matter for an investigation are the tool's own (from the MFTECmd source):
 *  - a free (deleted) record shows the sequence number NTFS already bumped when it freed it;
 *    its directory key is entry-(seq-1), so its children and its USN records still resolve.
 *  - the 0x30 ($FILE_NAME) columns are empty unless they differ from 0x10 (--at shows all).
 *  - SI<FN: the $SI created time is earlier than the $FN created time.
 *    uSecZeros: the $SI created or modified time has a zero millisecond part.
 *    Copied: the $SI modified time is earlier than the $SI created time.
 *  - ZoneIdContents is the Zone.Identifier stream's text (code page 1252), on the stream's row.
 */
import type { Ctx, Tool } from "../context";
import type { MachineFile } from "../types";
import { parseOpts, has, last as lastOpt } from "../opts";

// ─── Records ─────────────────────────────────────────────────────────────────

/** Timestamps as MFTECmd prints them (--dt default): "yyyy-MM-dd HH:mm:ss.fffffff", UTC. */
export type NtTime = string;
/** created, modified, record changed (MFT entry modified), last accessed. */
export type NtTimes = [NtTime, NtTime, NtTime, NtTime];

/** $STANDARD_INFORMATION / $FILE_NAME flag bits (StandardInfo.Flag). */
export const SI_FLAGS: [number, string][] = [
  [0x1, "ReadOnly"], [0x2, "Hidden"], [0x4, "System"], [0x8, "VolumeLabel"], [0x10, "Directory"], [0x20, "Archive"],
  [0x40, "Device"], [0x80, "Normal"], [0x100, "Temporary"], [0x200, "SparseFile"], [0x400, "ReparsePoint"], [0x800, "Compressed"],
  [0x1000, "Offline"], [0x2000, "NotContentIndexed"], [0x4000, "Encrypted"], [0x8000, "IntegrityStream"], [0x10000, "Virtual"],
  [0x20000, "NoScrubData"], [0x40000, "RecallOnOpen"], [0x80000, "Pinned"], [0x100000, "UnPinned"], [0x400000, "RecallOnDataAccess"],
  [0x10000000, "IsDirectory"], [0x20000000, "IsIndexView"],
];

/** USN_REASON_* bits, as the Usn library names them. */
export const USN_REASONS: [number, string][] = [
  [0x1, "DataOverwrite"], [0x2, "DataExtend"], [0x4, "DataTruncation"], [0x10, "NamedDataOverwrite"], [0x20, "NamedDataExtend"],
  [0x40, "NamedDataTruncation"], [0x100, "FileCreate"], [0x200, "FileDelete"], [0x400, "EaChange"], [0x800, "SecurityChange"],
  [0x1000, "RenameOldName"], [0x2000, "RenameNewName"], [0x4000, "IndexableChange"], [0x8000, "BasicInfoChange"],
  [0x10000, "HardLinkChange"], [0x20000, "CompressionChange"], [0x40000, "EncryptionChange"], [0x80000, "ObjectIdChange"],
  [0x100000, "ReparsePointChange"], [0x200000, "StreamChange"], [0x400000, "TransactedChange"], [0x800000, "IntegrityChange"],
  [0x80000000, "Close"],
];

/** USN record attribute bits (UsnEntry.FileAttributeFlag in the Usn library; it has no 0 member, so 0 prints "0"). */
export const FILE_ATTRS: [number, string][] = [
  [0x1, "ReadOnly"], [0x2, "Hidden"], [0x4, "System"], [0x8, "VolumeLabel"], [0x10, "Directory"], [0x20, "Archive"], [0x40, "Device"],
  [0x80, "Normal"], [0x100, "Temporary"], [0x200, "SparseFile"], [0x400, "ReparsePoint"], [0x800, "Compressed"], [0x1000, "Offline"],
  [0x2000, "NotContentIndexed"], [0x4000, "Encrypted"], [0x8000, "IntegrityStream"], [0x10000, "Virtual"], [0x20000, "NoScrubData"],
  [0x40000, "HasEa"], [0x10000000, "IsDirectory"], [0x20000000, "IsIndexView"],
];

/** A .NET [Flags] enum's ToString(): names in ascending value order, joined by `sep`; 0 is `zero`. */
export function flagNames(v: number, table: [number, string][], sep: string, zero = "None"): string {
  if (!v) return zero;
  const out: string[] = [];
  let rest = v >>> 0;
  for (const [bit, name] of table) if ((rest & bit) >>> 0 === bit) { out.push(name); rest = (rest & ~bit) >>> 0; }
  if (rest) return String(v >>> 0);
  return out.join(sep);
}

/** One alternate data stream (a named $DATA attribute). */
export interface MftAds {
  name: string;
  size: number;
  /** Resident content (latin1 bytes), e.g. a Zone.Identifier's text. */
  data?: string;
}

/** One FILE record. `seq` is the record's own sequence number (a free record shows the bumped value). */
export interface MftEntry {
  entry: number;
  seq: number;
  inUse: boolean;
  dir?: boolean;
  /** $FILE_NAME parent reference. */
  parent: number;
  parentSeq: number;
  /** The long ($FILE_NAME Windows or DosWindows) name. */
  name: string;
  /** The 8.3 name in its own $FILE_NAME (Dos), when the long name is not 8.3. */
  dos?: string;
  /** Logical size of the unnamed $DATA. */
  size: number;
  si: NtTimes;
  /** $FILE_NAME times; default = si. */
  fn?: NtTimes;
  /** $STANDARD_INFORMATION flags (SI_FLAGS bits). */
  flags: number;
  /** $SI update sequence number (the file's last USN). */
  usn: number;
  /** $LogFile sequence number in the FILE record header. */
  lsn: number;
  /** $SI security id (into $Secure:$SDS). */
  sec: number;
  /** Hard links (other $FILE_NAMEs); default 1. */
  links?: number;
  ads?: MftAds[];
  /** Resident unnamed $DATA (latin1 bytes). */
  res?: string;
  /** $OBJECT_ID (link tracking), as a GUID string. */
  oid?: string;
  /** Data runs of a non-resident $DATA: [cluster offset, clusters]. */
  runs?: [number, number][];
}

export interface MftImage {
  kind: "mft";
  entries: MftEntry[];
}

/** One USN_RECORD_V2 from $UsnJrnl:$J. */
export interface UsnRecord {
  name: string;
  entry: number;
  seq: number;
  parent: number;
  parentSeq: number;
  usn: number;
  time: NtTime;
  reasons: number;
  attrs: number;
  /** Offset of the record in the collected $J file. */
  offset: number;
}

export interface UsnImage {
  kind: "usn";
  records: UsnRecord[];
}

/** A Windows 10/11 prefetch file (format version 30, MAM-compressed on disk). */
export interface PrefetchImage {
  kind: "pf";
  exe: string;
  /** The hash in the file name, upper-case hex. */
  hash: string;
  /** Decompressed size (the header's file size). */
  size: number;
  runCount: number;
  /** Last run times, most recent first, at most 8 ("yyyy-MM-dd HH:mm:ss.fffffff"). */
  runs: NtTime[];
  /** The source file's own times (created, modified, accessed), as the collection preserved them. */
  created: NtTime;
  modified: NtTime;
  accessed: NtTime;
  volume: { device: string; serial: string; created: NtTime };
  dirs: string[];
  files: string[];
}

// ─── Shared helpers ──────────────────────────────────────────────────────────

const ROOT = 5;
const msZero = (t: NtTime) => /\.000\d{4}$/.test(t);
const hex = (n: number) => `0x${n.toString(16).toUpperCase()}`;
const key8 = (e: number, s: number) => `${e.toString(16).toUpperCase().padStart(8, "0")}-${s.toString(16).toUpperCase().padStart(8, "0")}`;
const extOf = (name: string) => { const dot = name.lastIndexOf("."); return dot > 0 || (dot === 0 && name.length > 1) ? name.slice(dot) : ""; };

/** Quote a CSV field the way the EZ tools' CSV writer must: a comma, a quote, a line break or an edge space. */
export function ezCsvField(s: string): string {
  return /[",\r\n]|^ | $/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
const row = (cells: (string | number | boolean | undefined | null)[]) =>
  cells.map(c => (c === undefined || c === null ? "" : typeof c === "boolean" ? (c ? "True" : "False") : ezCsvField(String(c)))).join(",");

/** The directory key a record is known by: a free record answers to entry-(seq-1) (ExtensionMethods.GetKey). */
const dirKey = (m: MftEntry) => key8(m.entry, m.inUse ? m.seq : m.seq - 1);

export class MftIndex {
  readonly byKey = new Map<string, MftEntry>();
  constructor(readonly entries: MftEntry[]) {
    for (const m of entries) if (!this.byKey.has(dirKey(m))) this.byKey.set(dirKey(m), m);
  }
  /** Mft.GetFullParentPath: walk the directory map up to the root (5-5), or say where it fell out. */
  parentPath(parent: number, parentSeq: number): string {
    return this.pathOfKey(key8(parent, parentSeq));
  }
  pathOfKey(start: string): string {
    const stack: string[] = [];
    let k = start;
    const seen = new Set<string>();
    for (;;) {
      const d = this.byKey.get(k);
      if (!d || seen.has(k)) break;
      seen.add(k);
      stack.push(d.entry === ROOT ? "." : d.name);
      if (k === key8(ROOT, ROOT)) break;
      k = key8(d.parent, d.parentSeq);
    }
    if (k !== key8(ROOT, ROOT)) stack.push(`.\\PathUnknown\\Directory with ID 0x${k}`);
    return stack.reverse().join("\\");
  }
  fullPath(m: MftEntry): string {
    return `${this.parentPath(m.parent, m.parentSeq)}\\${m.name}`;
  }
}

/** The $MFT CSV columns (MftRecordWriter: Leading, then ResidentData* with --ir, then Trailing). */
export const MFT_COLUMNS = [
  "EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath", "FileName",
  "Extension", "FileSize", "ReferenceCount", "ReparseTarget", "IsDirectory", "HasAds", "IsAds", "SI<FN", "uSecZeros",
  "Copied", "SiFlags", "NameType", "Created0x10", "Created0x30", "LastModified0x10", "LastModified0x30",
  "LastRecordChange0x10", "LastRecordChange0x30", "LastAccess0x10", "LastAccess0x30", "UpdateSequenceNumber",
  "LogfileSequenceNumber", "SecurityId", "ObjectIdFileDroid", "LoggedUtilStream", "ZoneIdContents", "SourceFile",
] as const;
const RESIDENT_COLUMNS = ["ResidentDataBase64", "ResidentDataHex", "ResidentDataASCII"];
const TRAILING_COLUMNS = ["ParseErrors", "ResidentDataDecoded"];

/** NameTypes of the long name: DosWindows when it is already a valid upper-case 8.3 name. */
export const nameType = (name: string) => (/^[A-Z0-9_$~!#%&'(){}^@`-]{1,8}(\.[A-Z0-9_$~!#%&'(){}^@`-]{1,3})?$/.test(name) ? "DosWindows" : "Windows");

function b64(s: string): string {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < s.length; i += 3) {
    const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
    const n = (a << 16) | ((b || 0) << 8) | (c || 0);
    out += A[(n >> 18) & 63] + A[(n >> 12) & 63] + (i + 1 < s.length ? A[(n >> 6) & 63] : "=") + (i + 2 < s.length ? A[n & 63] : "=");
  }
  return out;
}
const dashHex = (s: string) => [...s].map(c => c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")).join("-");
const asciiOf = (s: string) => [...s].map(c => (c.charCodeAt(0) < 0x80 ? c : "?")).join("");
const unicodeOf = (s: string) => { let o = ""; for (let i = 0; i + 1 < s.length; i += 2) o += String.fromCharCode(s.charCodeAt(i) | (s.charCodeAt(i + 1) << 8)); return o; };

/** ResidentDecoder.DecodeRecycleBinInfo for a version 2 $I file. */
function decodeRecycleInfo(data: string | undefined): string {
  if (!data || data.length < 28) return "";
  const u8 = (i: number) => data.charCodeAt(i);
  const u64 = (i: number) => { let v = 0; for (let k = 7; k >= 0; k--) v = v * 256 + u8(i + k); return v; };
  const version = u64(0), size = u64(8), ft = u64(16);
  const len = u8(24) | (u8(25) << 8) | (u8(26) << 16) | (u8(27) << 24);
  let path = "";
  for (let i = 0; i < len - 1 && 28 + 2 * i + 1 < data.length; i++) path += String.fromCharCode(u8(28 + 2 * i) | (u8(29 + 2 * i) << 8));
  const ms = ft / 10000 - 11644473600000;
  const ticks = String(Math.round(ft % 10000000)).padStart(7, "0");
  const when = new Date(Math.floor(ms / 1000) * 1000).toISOString().replace("T", " ").replace(/\.\d{3}Z$/, `.${ticks}`);
  return `Version: ${version} | Path: ${path} | Size: ${size} | Deleted: ${when}`;
}

export interface MftCsvOptions { at?: boolean; ir?: boolean; sn?: boolean }

/** The rows MFTECmd writes for one record: its long name (and with --sn its DOS name), then one per ADS. */
function mftRows(m: MftEntry, idx: MftIndex, source: string, o: MftCsvOptions): string[] {
  const fn = m.fn ?? m.si;
  const parentPath = idx.parentPath(m.parent, m.parentSeq);
  const differs = (i: number) => (o.at || fn[i] !== m.si[i] ? fn[i] : "");
  const created30 = differs(0);
  const stomped = !!created30 && m.si[0] < created30;
  const zeros = msZero(m.si[0]) || msZero(m.si[1]);
  const copied = m.si[1] < m.si[0];
  const names: [string, string][] = [[m.name, nameType(m.name)]];
  if (o.sn && m.dos) names.unshift([m.dos, "Dos"]);
  const out: string[] = [];
  for (const [nm, nt] of names) {
    const base = (fileName: string, ext: string, size: number, hasAds: boolean, isAds: boolean, zone: string, resident: [string, string, string] | null, decoded: string) => row([
      m.entry, m.seq, m.inUse, m.parent, m.parentSeq, parentPath, fileName, ext, size, m.links ?? 1, "",
      !!m.dir, hasAds, isAds, stomped, zeros, copied, flagNames(m.flags, SI_FLAGS, "|"), nt,
      m.si[0], created30, m.si[1], differs(1), m.si[2], differs(2), m.si[3], differs(3),
      m.usn, m.lsn, m.sec, m.oid ?? "", "", zone, source,
      ...(o.ir ? (resident ?? ["", "", ""]) : []),
      "", decoded,
    ]);
    const resident: [string, string, string] | null = o.ir && m.res !== undefined ? [b64(m.res), dashHex(m.res), asciiOf(m.res)] : null;
    const decoded = /^\$I/i.test(nm) && nm.length >= 8 ? decodeRecycleInfo(m.res) : "";
    out.push(base(nm, m.dir ? "" : extOf(nm), m.dir ? 0 : m.size, !!m.ads?.length, false, "", resident, decoded));
    for (const a of m.ads ?? []) {
      const zone = a.name === "Zone.Identifier" ? (a.data !== undefined ? a.data : "(Zone.Identifier data is non-resident)") : "";
      out.push(base(`${nm}:${a.name}`, extOf(a.name), a.size, false, true, zone, null, ""));
    }
  }
  return out;
}

/** A whole $MFT CSV: BOM, header, the in-use records in entry order, then the free ones. */
export function mftCsv(entries: MftEntry[], source: string, o: MftCsvOptions = {}): string {
  const idx = new MftIndex(entries);
  const header = [...MFT_COLUMNS, ...(o.ir ? RESIDENT_COLUMNS : []), ...TRAILING_COLUMNS].join(",");
  const lines = [header];
  const sorted = [...entries].sort((a, b) => a.entry - b.entry);
  for (const m of sorted.filter(x => x.inUse)) lines.push(...mftRows(m, idx, source, o));
  for (const m of sorted.filter(x => !x.inUse)) lines.push(...mftRows(m, idx, source, o));
  return "\ufeff" + lines.join("\r\n") + "\r\n";
}

/** The $J CSV columns (JEntryOut, in declaration order). */
export const USN_COLUMNS = ["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath", "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons", "FileAttributes", "OffsetToData", "SourceFile"] as const;

/**
 * ParentPath for each USN record when -m gives the $MFT (MFTECmd's UsnRewind.GetParentPaths): start from the
 * directories in the $MFT (a free one under its sequence minus one), walk the records newest first; a
 * RenameOldName gives the name and parent an entry had before that rename, and the newest record of an entry
 * the state does not know (deleted, its record reused) gives its name and parent then.
 */
export function rewindPaths(recs: UsnRecord[], idx: MftIndex): string[] {
  const K = (e: number, s: number) => key8(e, s & 0xffff);
  const ROOT_KEY = key8(ROOT, ROOT);
  const state = new Map<string, { name: string; parent: string }>();
  for (const m of idx.entries) {
    if (!m.dir) continue;
    state.set(K(m.entry, m.inUse ? m.seq : m.seq - 1), { name: m.name, parent: K(m.parent, m.parentSeq) });
  }
  const resolve = (parentKey: string) => {
    const names: string[] = [];
    const seen = new Set<string>();
    let k = parentKey;
    for (;;) {
      if (k === ROOT_KEY) { names.push("."); break; }
      const v = state.get(k);
      if (seen.has(k) || !v) {
        const known = idx.pathOfKey(k);
        names.push(known.includes("PathUnknown") ? `.\\PathUnknown\\Directory with ID 0x${k}` : known);
        break;
      }
      seen.add(k);
      names.push(v.name);
      k = v.parent;
    }
    return names.reverse().join("\\");
  };
  const paths = new Array<string>(recs.length);
  for (let i = recs.length - 1; i >= 0; i--) {
    const r = recs[i];
    const k = K(r.entry, r.seq), pk = K(r.parent, r.parentSeq);
    if (r.reasons & 0x1000) state.set(k, { name: r.name, parent: pk });
    else if (!state.has(k)) state.set(k, { name: r.name, parent: pk });
    paths[i] = resolve(pk);
  }
  return paths;
}

/** How many rewound paths differ from what the $MFT alone gives (the console's "N differ" count). */
export function rewindChanged(recs: UsnRecord[], idx: MftIndex, paths: string[]): number {
  return recs.reduce((n, r, i) => n + (idx.parentPath(r.parent, r.parentSeq) !== paths[i] ? 1 : 0), 0);
}

export function usnCsv(recs: UsnRecord[], source: string, idx: MftIndex | null, rewound?: string[]): string {
  const paths = idx ? (rewound ?? rewindPaths(recs, idx)) : null;
  const lines = [USN_COLUMNS.join(",")];
  recs.forEach((r, i) => lines.push(row([
    r.name, extOf(r.name), r.entry, r.seq, r.parent, r.parentSeq, paths ? paths[i] : "", r.usn, r.time,
    flagNames(r.reasons, USN_REASONS, "|", "0"), flagNames(r.attrs, FILE_ATTRS, "|", "0"), r.offset, source,
  ])));
  return "\ufeff" + lines.join("\r\n") + "\r\n";
}

// ─── --de: one FILE record in full ───────────────────────────────────────────

const pad8 = (n: number) => Math.ceil(n / 8) * 8;
/** Attribute ids in a record: what --de prints and what --dr names its files with. */
export const ATTR_NO = { si: 0, data: 1, fn: 2, dos: 3, oid: 4, ads: 5 } as const;

export function dumpRecord(m: MftEntry, keyShown: string): string {
  const L: string[] = [];
  const fn = m.fn ?? m.si;
  const flags = (m.inUse ? ["InUse"] : []).concat(m.dir ? ["IsDirectory"] : []);
  const recFlags = flags.length ? flags.join(", ") : "IsFree";
  const fnFlags = flagNames((m.flags & ~0x20000000) | (m.dir ? 0x10000000 : 0), SI_FLAGS, ", ");
  L.push(`Dumping details for file record with key ${keyShown}`, "");
  L.push(`Entry-seq #: ${hex(m.entry)}-${hex(m.seq)}, Offset: ${hex(m.entry * 1024)}, Flags: ${recFlags}, Log seq #: ${hex(m.lsn)}, Base Record entry-seq: 0x0-0x0`);
  const fix = ((m.lsn >> 3) & 0xff).toString(16).toUpperCase().padStart(2, "0");
  L.push(`Reference count: ${hex(m.inUse ? (m.links ?? 1) : 0)}, FixUp Data Expected: ${fix}-00, FixUp Data Actual: 00-00 | 00-00 (FixUp OK: True)`, "");
  const attr = (title: string, size: number, content: number, name: string, offset: number, resident: boolean, no: number) => {
    L.push(`**** ${title} ****`);
    L.push(`  Attribute #: ${hex(no)}, Size: ${hex(size)}, Content size: ${hex(content)}, Name size: ${hex(name.length)}, ContentOffset ${hex(offset)}. Resident: ${resident ? "True" : "False"}`);
    if (name) L.push(`  Name: ${name}`);
  };
  const times = (t: NtTimes) => {
    L.push(`  Created On:         ${t[0]}`, `  Modified On:        ${t[1]}`, `  Record Modified On: ${t[2]}`, `  Last Accessed On:   ${t[3]}`, "");
  };
  attr("STANDARD INFO", 0x60, 0x48, "", 0x18, true, 0);
  L.push(`  Flags: ${flagNames(m.flags, SI_FLAGS, ", ")}, Max Version: 0x0, Flags 2: None, Class Id: 0x0, Owner Id: 0x0, Security Id: ${hex(m.sec)}, Quota charged: 0x0, Update sequence #: ${hex(m.usn)}`, "");
  times(m.si);
  const fnAttr = (name: string, type: string, no: number) => {
    const content = 0x42 + name.length * 2;
    attr("FILE NAME", pad8(0x18 + content), content, "", 0x18, true, no);
    L.push("");
    L.push(`  File name: ${name}`);
    L.push(`  Flags: ${fnFlags}, Name Type: ${type}, Reparse Value: 0x0, Physical Size: 0x0, Logical Size: 0x0`);
    L.push(`  Parent Entry-seq #: ${hex(m.parent)}-${hex(m.parentSeq)}`, "");
    times(fn);
  };
  fnAttr(m.name, nameType(m.name), ATTR_NO.fn);
  if (m.dos) fnAttr(m.dos, "Dos", ATTR_NO.dos);
  if (m.oid) {
    attr("OBJECT ID", 0x28, 0x10, "", 0x18, true, ATTR_NO.oid);
    L.push("", `  Object Id:            ${m.oid}`, "");
  }
  if (m.dir) {
    attr("INDEX ROOT", 0x58, 0x38, "$I30", 0x20, true, ATTR_NO.data);
    L.push("", "  Indexed Attribute Type: FileName Entry Size: 0x1000 Number Cluster Blocks: 0x1 Collation Type: Filename Index entries count: 0x1", "  FileInfo Records Entries", "");
  } else {
    const dataAttr = (name: string, size: number, res: string | undefined, runs: [number, number][] | undefined, no: number) => {
      if (res !== undefined) {
        attr("DATA", pad8(0x18 + name.length * 2 + res.length), res.length, name, pad8(0x18 + name.length * 2), true, no);
        L.push("", "  Resident Data", "", `  Data: ${dashHex(res)}`, "", `    ASCII:   ${asciiOf(res)}`, `    UNICODE: ${unicodeOf(res)}`, "");
      } else {
        const clusters = Math.max(1, Math.ceil(size / 4096));
        attr("DATA", pad8(0x40 + name.length * 2 + 8), 0, name, 0x40, false, no);
        L.push("", "  Non-Resident Data");
        L.push(`  Starting Virtual Cluster #: 0x0, Ending Virtual Cluster #: ${hex(clusters - 1)}, Allocated Size: ${hex(clusters * 4096)}, Actual Size: ${hex(size)}, Initialized Size: ${hex(size)} `, "");
        L.push("  DataRuns Entries (Cluster offset -> # of clusters)");
        for (const [off, n] of runs ?? [[0x1a2b30 + (m.entry % 997) * 64, clusters]]) L.push(`  ${hex(off).padEnd(32)} ->      ${hex(n)}`);
        L.push("");
      }
    };
    dataAttr("", m.size, m.res, m.runs, ATTR_NO.data);
    (m.ads ?? []).forEach((a, i) => dataAttr(a.name, a.size, a.data, undefined, ATTR_NO.ads + i));
  }
  return L.join("\n") + "\n";
}

// ─── MFTECmd ─────────────────────────────────────────────────────────────────

const MFTECMD_VERSION = "2026.11.1";
const EZ_AUTHOR = "Author: Eric Zimmerman (saericzimmerman@gmail.com)";

const MFTECMD_HELP = `Description:
  MFTECmd version ${MFTECMD_VERSION}

  ${EZ_AUTHOR}
  https://github.com/EricZimmerman/MFTECmd

  Examples: MFTECmd.exe -f "C:\\Temp\\SomeMFT" --csv "c:\\temp\\out" --csvf MyOutputFile.csv
            MFTECmd.exe -f "C:\\Temp\\SomeMFT" --csv "c:\\temp\\out"
            MFTECmd.exe -f "C:\\Temp\\SomeMFT" --de 5-5
            MFTECmd.exe -f "c:\\temp\\SomeJ" -m "C:\\Temp\\SomeMFT" --csv "c:\\temp\\out"

Usage:
  MFTECmd [options]

Options:
  -f <f>          File to process ($MFT | $J | $LogFile | $Boot | $SDS | $I30). Required unless -d is used
  -m <m>          $MFT file to use when -f points to a $J file (gives each record its ParentPath)
  --mno           With -m, do not write CSV output for the $MFT given with -m
  --csv <csv>     Directory to save CSV formatted results to. Be sure to include the full path in double quotes. Required unless --de or --body is specified
  --csvf <csvf>   File name to save CSV formatted results to. When present, overrides default name
  --de <de>       Dump full details for $MFT entry/sequence #. Format is 'Entry' or 'Entry-Seq' as decimal or hex. Example: 5, 624-5 or 0x270-0x5.
  --dr            When true, dump resident files to dir specified by --csv or --json, in 'Resident' subdirectory. Files will be named '<EntryNumber>-<SequenceNumber>-<AttributeNumber>_<FileName>.bin'
  --sn            Include DOS file name types in $MFT output [default: False]
  --at            When true, include all timestamps from 0x30 attribute vs only when they differ from 0x10 in the $MFT [default: False]
  --ir            Include resident data in CSV or JSON output [default: False]
  --co            Save console output to <timestamp>_MFTECmd_<version>_ConsoleLog.txt in the output directory [default: True]
  --version       Show version information
  -?, -h, --help  Show help and usage information

On this workstation: --json, --body, --vss, --dd/--do, --fls and --dt are not enabled.
`;

type Loaded = { abs: string; f: MachineFile };
function loadFile(ctx: Ctx, op: string): Loaded | string {
  const abs = ctx.resolve(op);
  if (ctx.vfs.isDir(abs)) return `File ${op} not found. Exiting`;
  const f = ctx.vfs.file(abs);
  if (!f) return `File ${op} not found. Exiting`;
  return { abs, f };
}

type FileKind = "Mft" | "UsnJournal" | "LogFile" | "Boot" | "Sds" | "I30" | "Unknown";
function kindOf(f: MachineFile): FileKind {
  const r = f.records as { kind?: string } | undefined;
  if (r?.kind === "mft") return "Mft";
  if (r?.kind === "usn") return "UsnJournal";
  if (f.content.startsWith("RSTR")) return "LogFile";
  if (f.content.startsWith("FILE")) return "Mft";
  return "Unknown";
}

const stampOf = (ctx: Ctx) => ctx.now.toISOString().replace(/[-:T]/g, "").slice(0, 14);
const sizeStr = (n: number) => (n >= 1024 * 1024 * 1024 ? `${(n / 1024 ** 3).toFixed(1)}GB` : n >= 1024 * 1024 ? `${(n / 1024 ** 2).toFixed(1)}MB` : `${(n / 1024).toFixed(1)}KB`);
/** "seconds" values: deterministic, and different per file. */
const secs = (n: number, seed: number) => (0.0412 + ((n * 0.00031 + (seed % 97) * 0.0137) % 3.1)).toFixed(4);

/**
 * Where an output file lands. The workstation's /tmp has no sub-folders: `--csv /tmp` writes
 * /tmp/<name>; any other directory D under /tmp becomes the prefix D_<name> (as EvtxECmd does here).
 */
function outTarget(ctx: Ctx, dir: string, name: string): { path: string } | { err: string } {
  const abs = ctx.resolve(dir).replace(/\/+$/, "");
  if (abs !== "/tmp" && !abs.startsWith("/tmp/")) return { err: `Unable to write to ${dir}: the evidence is read-only. Use --csv /tmp. Exiting` };
  return { path: abs === "/tmp" ? `/tmp/${name}` : `${abs}_${name}` };
}

export const mftecmd: Tool = (args, _stdin, ctx) => {
  if (!args.length || args.some(a => ["-h", "--help", "-?"].includes(a))) return { out: MFTECMD_HELP };
  if (args.includes("--version")) return { out: `${MFTECMD_VERSION}\n` };
  const p = parseOpts("MFTECmd", args, {
    values: "fmd",
    long: { "csv=": "c", "csvf=": "n", "de=": "e", dr: "r", sn: "s", at: "a", ir: "i", mno: "M", "co=": "o", "json=": "J", "jsonf=": "J", "body=": "B", "bodyf=": "B", "bdl=": "B", vss: "V", "dd=": "D", "do=": "D", fls: "F", "dt=": "T", blf: "B", fl: "L", "cutoff=": "U", rs: "R", dedupe: "V", lowmem: "W", debug: "W", trace: "W", "re=": "X", "rm=": "X" },
  });
  if (p.error) return { out: "", err: `${p.error.replace(/^MFTECmd: /, "")}\n\n${MFTECMD_HELP}`, code: 1 };
  for (const [flag, name] of [["J", "--json"], ["B", "--body"], ["V", "--vss/--dedupe"], ["D", "--dd/--do"], ["F", "--fls"], ["T", "--dt"], ["L", "--fl"], ["U", "--cutoff"], ["R", "--rs"], ["X", "--re/--rm"]] as const) {
    if (has(p, flag)) return { out: "", err: `${name} is not enabled on this workstation: use --csv, --de or --dr. Exiting\n`, code: 1 };
  }
  if (has(p, "d") && !has(p, "f")) return { out: "", err: "-d is not enabled on this workstation: point -f at one file. Exiting\n", code: 1 };
  const f = lastOpt(p, "f");
  if (!f) return { out: "", err: "-f is required. Exiting\n", code: 1 };
  const csv = lastOpt(p, "c"), csvf = lastOpt(p, "n"), de = lastOpt(p, "e"), m = lastOpt(p, "m");
  const co = (lastOpt(p, "o") ?? "true").toLowerCase() !== "false";
  if (!csv && !de) return { out: "", err: "--csv or --de is required. Exiting\n", code: 1 };
  const loaded = loadFile(ctx, f);
  if (typeof loaded === "string") return { out: "", err: loaded + "\n", code: 1 };
  const stamp = stampOf(ctx);
  const lines: string[] = [`MFTECmd version ${MFTECMD_VERSION}`, "", EZ_AUTHOR, "https://github.com/EricZimmerman/MFTECmd", "", `Command line: ${args.join(" ")}`, ""];
  let consoleLog: string | null = null;
  if (co && csv) {
    const t = outTarget(ctx, csv, `${stamp}_MFTECmd_${MFTECMD_VERSION}_ConsoleLog.txt`);
    if ("path" in t) { consoleLog = t.path; lines.push(`Console log: ${t.path}`, ""); }
  }
  lines.push("Warning: Administrator privileges not found!", "");
  const kind = kindOf(loaded.f);
  if (kind === "Unknown") {
    lines.push(`Unable to determine file type for ${f}. Is it an $MFT, $J, $LogFile, $Boot, $SDS or $I30 file? Exiting`);
    return { out: lines.join("\n") + "\n", code: 1 };
  }
  lines.push(`File type: ${kind}`, "");
  const writes: [string, string][] = [];
  let code = 0;

  const doMft = (op: string, l: Loaded, write: boolean): MftIndex | null => {
    const img = l.f.records as MftImage;
    const idx = new MftIndex(img.entries);
    const n = img.entries.length;
    lines.push(`Processed ${op} in ${secs(n, op.length)} seconds`, "");
    const free = img.entries.filter(x => !x.inUse).length;
    lines.push(`${op}: FILE records found: ${(n - free).toLocaleString("en-US")} (Free records: ${free.toLocaleString("en-US")}) File size: ${sizeStr(l.f.size ?? n * 1024)}`);
    if (write && csv) {
      const name = csvf ?? `${stamp}_MFTECmd_$MFT_Output.csv`;
      const t = outTarget(ctx, csv, name);
      if ("err" in t) { lines.push(t.err); code = 1; return idx; }
      lines.push(`\tCSV output will be saved to ${t.path}`);
      writes.push([t.path, mftCsv(img.entries, op, { at: has(p, "a"), ir: has(p, "i"), sn: has(p, "s") })]);
      if (has(p, "r")) {
        const rdir = t.path.replace(/[^/]*$/, "") + "Resident";
        lines.push(`\tResident data will be saved to ${rdir}`);
        let n2 = 0;
        for (const e of img.entries) {
          if (e.dir) continue;
          const datas: [number, string | undefined][] = [[ATTR_NO.data, e.res], ...(e.ads ?? []).map((a, i) => [ATTR_NO.ads + i, a.data] as [number, string | undefined])];
          for (const [no, data] of datas) {
            if (data === undefined) continue;
            writes.push([`${rdir}_${e.entry}-${e.seq}-${no}_${e.name}.bin`, data]);
            n2++;
          }
        }
        if (!n2) lines.push("\tNo resident data found");
      }
    }
    lines.push("");
    return idx;
  };

  if (kind === "Mft") {
    const idx = doMft(f, loaded, true);
    if (de && idx) {
      const img = loaded.f.records as MftImage;
      const segs = de.split("-");
      const num = (s: string) => (de.startsWith("0x") ? parseInt(s.replace(/^0x/i, ""), 16) : /^\d+$/.test(s) ? parseInt(s, 10) : NaN);
      const entry = num(segs[0]);
      const seq = segs.length > 1 ? num(segs[1]) : undefined;
      if (segs.length > 2 || Number.isNaN(entry) || (seq !== undefined && Number.isNaN(seq))) {
        lines.push(`Could not parse ${de} to valid values. Exiting`);
        return finish(1);
      }
      const keyed = img.entries.map(x => ({ x, k: dirKey(x) }));
      const inUse = keyed.filter(({ x }) => x.inUse), free = keyed.filter(({ x }) => !x.inUse);
      const pick = (want: (k: string) => boolean) => { const a = inUse.filter(o => want(o.k)); return a.length ? a : free.filter(o => want(o.k)); };
      const hits = seq === undefined ? pick(k => k.startsWith(`${key8(entry, 0).slice(0, 8)}-`)) : pick(k => k === key8(entry, seq));
      if (hits.length === 1) {
        lines.push(dumpRecord(hits[0].x, hits[0].k).replace(/\n$/, ""));
      } else if (hits.length > 1) {
        lines.push("", "More than one FILE record found. Please specify one of the values below and try again!", "");
        for (const h of hits) lines.push(`${hex(h.x.entry)}-${hex(h.x.seq)}`);
        return finish(0);
      } else {
        if (seq === undefined) lines.push("", "Could not find FILE record with specified Entry #. Use the --csv option and verify", "");
        // Program.cs answers an Entry-Seq miss with the same warning as an Entry miss.
        else lines.push("", "Could not find FILE record with specified Entry #. Use the --csv option and verify", "");
        return finish(1);
      }
    }
    return finish(code);
  }

  if (kind === "UsnJournal") {
    if (!csv) { lines.push("--csv is required to process a $J file. Exiting"); return finish(1); }
    let idx: MftIndex | null = null;
    if (m) {
      const ml = loadFile(ctx, m);
      if (typeof ml === "string") { lines.push(ml.replace("File", "$MFT file")); return finish(1); }
      if (kindOf(ml.f) !== "Mft") { lines.push(`File ${m} is not an MFT file!! Verify path and try again. Exiting`); return finish(1); }
      idx = doMft(m, ml, !has(p, "M"));
    }
    const recs = (loaded.f.records as UsnImage).records;
    lines.push(`Processed ${f} in ${secs(recs.length, f.length + 3)} seconds`, "");
    lines.push(`Usn entries found in ${f}: ${recs.length.toLocaleString("en-US")}`);
    const rewound = idx ? rewindPaths(recs, idx) : undefined;
    if (idx && rewound) lines.push(`\tParent paths rewound through the journal in ${secs(recs.length, 7)} seconds. ${rewindChanged(recs, idx, rewound).toLocaleString("en-US")} differ from the $MFT alone (directories since deleted, reused, renamed or moved)`);
    const name = csvf ?? `${stamp}_MFTECmd_$J_Output.csv`;
    const t = outTarget(ctx, csv, name);
    if ("err" in t) { lines.push(t.err); return finish(1); }
    lines.push(`\tCSV output will be saved to ${t.path}`, "");
    writes.push([t.path, usnCsv(recs, f, idx, rewound)]);
    return finish(0);
  }

  lines.push(`${f}: parsing ${kind} files is not enabled on this workstation. The case notes summarise what it holds. Exiting`);
  return finish(1);

  function finish(c: number) {
    const out = lines.join("\n") + "\n";
    for (const [path, text] of writes) {
      const e = ctx.write(path, text, false);
      if (e) return { out: out + `Unable to write ${path}: ${e}. Exiting\n`, code: 1 };
    }
    if (consoleLog) ctx.write(consoleLog, out.split("\n").filter(l => l).map(l => `[${ctx.now.toISOString().slice(11, 23)} INF] ${l}`).join("\n") + "\n", false);
    return { out, code: c };
  }
};

// ─── PECmd ───────────────────────────────────────────────────────────────────

const PECMD_VERSION = "2026.11.0";
const PECMD_HELP = `Description:
  PECmd version ${PECMD_VERSION}

  ${EZ_AUTHOR}
  https://github.com/EricZimmerman/PECmd

  Examples: PECmd.exe -f "C:\\Temp\\CALC.EXE-3FBEF7FD.pf"
            PECmd.exe -f "C:\\Temp\\CALC.EXE-3FBEF7FD.pf" -q
            PECmd.exe -d "C:\\Temp" -k "system32, fonts"

Usage:
  PECmd [options]

Options:
  -f <f>          File to process. Either this or -d is required
  -d <d>          Directory to recursively process. Either this or -f is required
  -k <k>          Comma separated list of keywords to highlight in output. By default, 'temp' and 'tmp' are highlighted. Any additional keywords will be added to these
  -q              Do not dump full details about each file processed. Speeds up processing when using --json or --csv [default: False]
  --version       Show version information
  -?, -h, --help  Show help and usage information

On this workstation: --csv, --json, --html, --vss and -o are not enabled; read the console output.
`;

const pfTime = (t: NtTime) => t.slice(0, 19);

/** PECmd's DisplayFile for one parsed prefetch file. */
export function pecmdDisplay(pf: PrefetchImage, keywords: string[]): string {
  const L: string[] = [];
  L.push(`Created on: ${pfTime(pf.created)}`, `Modified on: ${pfTime(pf.modified)}`, `Last accessed on: ${pfTime(pf.accessed)}`, "");
  L.push(`Executable name: ${pf.exe}`, `Hash: ${pf.hash}`, `File size (bytes): ${pf.size.toLocaleString("en-US")}`, "Version: Windows 10 or Windows 11", "");
  L.push(`Run count: ${pf.runCount.toLocaleString("en-US")}`);
  L.push(pf.runs.length ? `Last run: ${pfTime(pf.runs[0])}` : "Last run: (none)");
  if (pf.runs.length > 1) L.push(`Other run times: ${pf.runs.slice(1).map(pfTime).join(", ")}`);
  L.push("", "Volume information:", "");
  L.push(`#0: Name: ${pf.volume.device} Serial: ${pf.volume.serial} Created: ${pfTime(pf.volume.created)} Directories: ${pf.dirs.length.toLocaleString("en-US")} File references: ${pf.files.length.toLocaleString("en-US")}`, "");
  L.push(`Directories referenced: ${pf.dirs.length.toLocaleString("en-US")}`, "");
  const i2 = (i: number) => String(i).padStart(2, "0");
  pf.dirs.forEach((d, i) => L.push(keywords.some(k => d.toLowerCase().includes(k)) ? `${i2(i)}: ${d} (Keyword True)` : `${i2(i)}: ${d}`));
  L.push("", `Files referenced: ${pf.files.length.toLocaleString("en-US")}`, "");
  pf.files.forEach((f, i) => {
    if (f.endsWith(pf.exe)) L.push(`${i2(i)}: ${f} (Executable: True) `);
    else if (keywords.some(k => f.toLowerCase().includes(k))) L.push(`${i2(i)}: ${f} (Keyword: True)`);
    else L.push(`${i2(i)}: ${f}`);
  });
  L.push("", "");
  return L.join("\n") + "\n";
}

const isPf = (f: MachineFile | undefined): f is MachineFile & { records: PrefetchImage } => !!f && (f.records as { kind?: string } | undefined)?.kind === "pf";

export const pecmd: Tool = (args, _stdin, ctx) => {
  if (!args.length || args.some(a => ["-h", "--help", "-?"].includes(a))) return { out: PECMD_HELP };
  if (args.includes("--version")) return { out: `${PECMD_VERSION}\n` };
  const p = parseOpts("PECmd", args, { flags: "q", values: "fdko", long: { "csv=": "C", "csvf=": "C", "json=": "C", "jsonf=": "C", "html=": "C", vss: "C", dedupe: "C", mp: "C", "dt=": "C", ads: "C", "co=": "c", debug: "W", trace: "W" } });
  if (p.error) return { out: "", err: `${p.error.replace(/^PECmd: /, "")}\n\n${PECMD_HELP}`, code: 1 };
  if (has(p, "C") || has(p, "o")) return { out: "", err: "That output option is not enabled on this workstation: read the console output (grep works on it). Exiting\n", code: 1 };
  const f = lastOpt(p, "f"), d = lastOpt(p, "d"), q = has(p, "q");
  if (!f && !d) return { out: "", err: "Either -f or -d is required. Exiting\n", code: 1 };
  const keywords = ["temp", "tmp"];
  for (const k of (lastOpt(p, "k") ?? "").toLowerCase().split(",").map(s => s.trim()).filter(Boolean)) if (!keywords.includes(k)) keywords.push(k);
  const L: string[] = [`PECmd version ${PECMD_VERSION}`, "", EZ_AUTHOR, "https://github.com/EricZimmerman/PECmd", "", `Command line: ${args.join(" ")}`, "", "Warning: Administrator privileges not found!", "", `Keywords: ${keywords.join(", ")}`, ""];
  const one = (op: string, abs: string): boolean => {
    const file = ctx.vfs.file(abs);
    if (!q) L.push(`Processing ${op}`, "");
    if (!isPf(file)) {
      L.push(`Error opening ${op}. Message: Invalid signature! Should be 'SCCA'`, "");
      return false;
    }
    if (!q) L.push(pecmdDisplay(file.records, keywords).replace(/\n$/, ""));
    const pf = file.records;
    L.push(`---------- Processed ${op} in ${(0.0041 + (pf.files.length * 0.000173 + pf.runCount * 0.0000137) % 0.09).toFixed(8)} seconds ----------`);
    if (d) L.push("");
    return true;
  };
  if (f) {
    const abs = ctx.resolve(f);
    if (!ctx.vfs.isFile(abs)) return { out: L.join("\n") + "\n", err: `File ${f} not found. Exiting\n`, code: 1 };
    const ok = one(f, abs);
    return { out: L.join("\n") + "\n", code: ok ? 0 : 1 };
  }
  const dabs = ctx.resolve(d!);
  if (!ctx.vfs.isDir(dabs)) return { out: L.join("\n") + "\n", err: `Directory ${d} not found. Exiting\n`, code: 1 };
  const files: string[] = [];
  const walk = (abs: string) => {
    for (const c of [...ctx.vfs.list(abs)].sort()) {
      const pth = abs === "/" ? `/${c}` : `${abs}/${c}`;
      if (ctx.vfs.isDir(pth)) walk(pth); else if (/\.pf$/i.test(c)) files.push(pth);
    }
  };
  walk(dabs);
  L.push(`Looking for prefetch files in ${d}`, "", "", `Found ${files.length.toLocaleString("en-US")} Prefetch files`, "");
  let ok = 0;
  const rel = (abs: string) => (d!.replace(/\/+$/, "") + abs.slice(dabs.length));
  for (const abs of files) if (one(rel(abs), abs)) ok++;
  L.push("", `Processed ${ok.toLocaleString("en-US")} out of ${files.length.toLocaleString("en-US")} files in ${(files.length * 0.0219 + 0.3127).toFixed(4)} seconds`, "");
  return { out: L.join("\n") + "\n", code: 0 };
};
