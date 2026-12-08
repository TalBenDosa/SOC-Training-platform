// MFTECmd and PECmd over a tiny hand-made volume: the CSV columns and their rules (free records,
// sequence numbers, 0x30 columns only when they differ, SI<FN, uSecZeros, Copied, ADS rows and
// ZoneIdContents), the --de dump, the $J CSV with and without -m, and PECmd's output.
import { describe, it, expect } from "vitest";
import { complete, createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import { flagNames, mftCsv, MFT_COLUMNS, SI_FLAGS, USN_COLUMNS, USN_REASONS, type MftEntry, type PrefetchImage, type UsnRecord } from "./ntfs";

const T = (s: string): [string, string, string, string] => [s, s, s, s];
const entries: MftEntry[] = [
  { entry: 5, seq: 5, inUse: true, dir: true, parent: 5, parentSeq: 5, name: ".", size: 0, si: T("2025-01-01 00:00:00.1234567"), flags: 6, usn: 0, lsn: 1, sec: 257 },
  { entry: 40, seq: 1, inUse: true, dir: true, parent: 5, parentSeq: 5, name: "Users", size: 0, si: T("2025-01-01 00:00:01.1234567"), flags: 0, usn: 0, lsn: 2, sec: 300 },
  { entry: 41, seq: 3, inUse: false, dir: true, parent: 40, parentSeq: 1, name: "Gone", size: 0, si: T("2026-01-02 10:00:00.5550000"), flags: 0, usn: 0, lsn: 3, sec: 300 },
  // A deleted file inside a deleted folder: its parent reference is 41-2 (the folder's seq before it was freed).
  { entry: 42, seq: 7, inUse: false, parent: 41, parentSeq: 2, name: "payload.dll", dos: "PAYLOA~1.DLL", size: 4096, si: ["2026-01-02 10:00:01.2000000", "2026-01-01 08:00:00.0000000", "2026-01-02 10:00:01.3000000", "2026-01-02 10:00:01.2500000"], fn: T("2026-01-02 10:00:01.2000000"), flags: 0x22, usn: 900, lsn: 4, sec: 301,
    ads: [{ name: "Zone.Identifier", size: 26, data: "[ZoneTransfer]\r\nZoneId=3\r\n" }] },
  // Timestomped: $SI created earlier than $FN created, whole seconds.
  { entry: 43, seq: 2, inUse: true, parent: 40, parentSeq: 1, name: "tool.exe", dos: "TOOL~1.EXE", size: 8192, si: ["2024-05-05 05:05:05.0000000", "2024-05-05 05:05:05.0000000", "2026-01-02 11:00:00.7000000", "2024-05-05 05:05:05.0000000"], fn: T("2026-01-02 10:00:02.1234567"), flags: 0x20, usn: 1000, lsn: 5, sec: 301 },
  { entry: 44, seq: 1, inUse: true, parent: 40, parentSeq: 1, name: "a, b.txt", size: 12, si: T("2026-01-02 12:00:00.4444444"), flags: 0x20, usn: 1100, lsn: 6, sec: 301, res: "hello world\n" },
];
const usn: UsnRecord[] = [
  { name: "Gone", entry: 41, seq: 2, parent: 40, parentSeq: 1, usn: 800, time: "2026-01-02 10:00:00.5550000", reasons: 0x100, attrs: 0x10, offset: 0 },
  { name: "payload.dll", entry: 42, seq: 6, parent: 41, parentSeq: 2, usn: 880, time: "2026-01-02 10:00:01.2000000", reasons: 0x102, attrs: 0x22, offset: 80 },
  { name: "tool.exe", entry: 43, seq: 2, parent: 40, parentSeq: 1, usn: 1000, time: "2026-01-02 11:00:00.7000000", reasons: 0x80008000, attrs: 0x20, offset: 200 },
  { name: "payload.dll", entry: 42, seq: 6, parent: 41, parentSeq: 2, usn: 1050, time: "2026-01-02 11:00:05.0000000", reasons: 0x80000200, attrs: 0x22, offset: 250 },
];
const pf: PrefetchImage = {
  kind: "pf", exe: "TOOL.EXE", hash: "0A1B2C3D", size: 5000, runCount: 3, runs: ["2026-01-03 09:00:00.1000000", "2026-01-02 11:00:10.0000000", "2026-01-02 10:00:05.0000000"],
  created: "2026-01-02 10:00:15.5000000", modified: "2026-01-03 09:00:10.2000000", accessed: "2026-01-04 00:00:00.0000000",
  volume: { device: "\\VOLUME{01d0000000000000-abcd1234}", serial: "ABCD1234", created: "2025-01-01 00:00:00.0000000" },
  dirs: ["\\VOLUME{01d0000000000000-abcd1234}\\USERS", "\\VOLUME{01d0000000000000-abcd1234}\\USERS\\TEMP"],
  files: ["\\VOLUME{01d0000000000000-abcd1234}\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\VOLUME{01d0000000000000-abcd1234}\\USERS\\TOOL.EXE", "\\VOLUME{01d0000000000000-abcd1234}\\USERS\\TEMP\\X.DAT"],
};

const image: MachineImage = {
  id: "t", host: "bench", user: "a", home: "/home/a", cwd: "/c", now: "2026-01-05T00:00:00Z", tools: ["MFTECmd", "PECmd"],
  dirs: { "/tmp": { mode: "drwxrwxrwt" } },
  files: {
    "/c/$MFT": { content: "FILE0", binary: true, records: { kind: "mft", entries } },
    "/c/$J": { content: "\0", binary: true, records: { kind: "usn", records: usn } },
    "/c/$LogFile": { content: "RSTR", binary: true },
    "/c/pf/TOOL.EXE-0A1B2C3D.pf": { content: "MAM\x04", binary: true, records: pf },
    "/c/pf/notes.txt": { content: "x\n" },
  },
};
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return { out: r.output, code: r.state.status }; };
const tmp = (p: string) => state.tmp[p];
const rows = (csv: string) => csv.replace(/^﻿/, "").split("\r\n").filter(Boolean);

describe("MFTECmd: the $MFT CSV", () => {
  it("has the tool's header and column order, BOM and CRLF", () => {
    const csv = mftCsv(entries, "x");
    expect(csv.startsWith("﻿EntryNumber,SequenceNumber,InUse,")).toBe(true);
    expect(rows(csv)[0].split(",")).toEqual([...MFT_COLUMNS, "ParseErrors", "ResidentDataDecoded"]);
    expect(MFT_COLUMNS).toHaveLength(34);
    expect(mftCsv(entries, "x", { ir: true }).split("\r\n")[0]).toContain("SourceFile,ResidentDataBase64,ResidentDataHex,ResidentDataASCII,ParseErrors,ResidentDataDecoded");
  });

  it("writes in-use records first, then free ones; a free record resolves its parent through entry-(seq-1)", () => {
    const { out, code } = sh("MFTECmd -f '$MFT' --csv /tmp --csvf m.csv");
    expect(code).toBe(0);
    expect(out).toContain("File type: Mft");
    expect(out).toContain("$MFT: FILE records found: 4 (Free records: 2)");
    expect(out).toContain("\tCSV output will be saved to /tmp/m.csv");
    const r = rows(tmp("/tmp/m.csv")).slice(1).map(l => l.split(",")[0]);
    expect(r.slice(0, 4)).toEqual(["5", "40", "43", "44"]);
    const payload = rows(tmp("/tmp/m.csv")).find(l => l.startsWith("42,7,False,41,2,"))!;
    expect(payload).toContain(",.\\Users\\Gone,payload.dll,.dll,4096,1,,False,True,False,False,True,True,Hidden|Archive,Windows,");
  });

  it("0x30 columns only when they differ; SI<FN, uSecZeros and Copied follow the tool's rules", () => {
    const tool = rows(tmp("/tmp/m.csv")).find(l => l.startsWith("43,"))!.split(",");
    const col = (n: string) => tool[MFT_COLUMNS.indexOf(n as (typeof MFT_COLUMNS)[number])];
    expect([col("SI<FN"), col("uSecZeros"), col("Copied")]).toEqual(["True", "True", "False"]);
    expect([col("Created0x10"), col("Created0x30")]).toEqual(["2024-05-05 05:05:05.0000000", "2026-01-02 10:00:02.1234567"]);
    const plain = rows(tmp("/tmp/m.csv")).find(l => l.startsWith("40,"))!.split(",");
    expect(plain[MFT_COLUMNS.indexOf("Created0x30")]).toBe("");
    expect(sh("MFTECmd -f '$MFT' --csv /tmp --csvf at.csv --at").code).toBe(0);
    expect(rows(tmp("/tmp/at.csv")).find(l => l.startsWith("40,"))!.split(",")[MFT_COLUMNS.indexOf("Created0x30")]).toBe("2025-01-01 00:00:01.1234567");
  });

  it("an ADS gets its own row with ZoneIdContents (multi-line, quoted); a comma in a name is quoted", () => {
    const csv = tmp("/tmp/m.csv");
    expect(csv).toContain('payload.dll:Zone.Identifier,.Identifier,26,1,,False,False,True,');
    expect(csv).toContain('"[ZoneTransfer]\r\nZoneId=3\r\n"');
    expect(csv).toContain(',"a, b.txt",.txt,12,');
    expect(sh("grep -c Zone.Identifier /tmp/m.csv").out.trim()).toBe("1");
  });

  it("--de dumps a record: a single entry finds the free one, its key is entry-(seq-1); bad values are reported", () => {
    const { out } = sh("MFTECmd -f '$MFT' --de 42");
    expect(out).toContain("Dumping details for file record with key 0000002A-00000006");
    expect(out).toContain("Entry-seq #: 0x2A-0x7, Offset: 0xA800, Flags: IsFree");
    expect(out).toContain("**** STANDARD INFO ****");
    expect(out).toContain("  Flags: Hidden, Archive, Max Version: 0x0");
    expect(out).toContain("  File name: PAYLOA~1.DLL");
    expect(out).toContain("  Name: Zone.Identifier");
    expect(out).toContain("  Data: 5B-5A-6F-6E-65");
    expect(out).toContain("  Parent Entry-seq #: 0x29-0x2");
    expect(sh("MFTECmd -f '$MFT' --de 0x2B-0x2").out).toContain("  Created On:         2024-05-05 05:05:05.0000000");
    expect(sh("MFTECmd -f '$MFT' --de 99").out).toContain("Could not find FILE record with specified Entry #");
    expect(sh("MFTECmd -f '$MFT' --de 43-9").out).toContain("Could not find FILE record with specified Entry #");
  });

  it("--dr saves resident data, which xxd reads", () => {
    sh("MFTECmd -f '$MFT' --csv /tmp --csvf m2.csv --dr");
    expect(tmp("/tmp/Resident_44-1-1_a, b.txt.bin")).toBe("hello world\n");
    expect(sh("xxd '/tmp/Resident_42-7-5_payload.dll.bin'").out).toContain("5b5a 6f6e 6554 7261 6e73 6665 725d 0d0a  [ZoneTransfer]..");
  });

  it("unquoted $MFT is a shell variable: the word disappears and the command line breaks", () => {
    const { out, code } = sh("MFTECmd -f $MFT --csv /tmp");
    expect(code).toBe(1);
    expect(out).toContain("required");
  });
});

describe("MFTECmd: the $J CSV", () => {
  it("has JEntryOut's columns; reasons and attributes are flag names joined by |", () => {
    const { out } = sh("MFTECmd -f '$J' --csv /tmp --csvf j.csv");
    expect(out).toContain("File type: UsnJournal");
    expect(out).toContain("Usn entries found in $J: 4");
    const r = rows(tmp("/tmp/j.csv"));
    expect(r[0]).toBe(USN_COLUMNS.join(","));
    expect(r[2]).toBe("payload.dll,.dll,42,6,41,2,,880,2026-01-02 10:00:01.2000000,DataExtend|FileCreate,Hidden|Archive,80,$J");
    expect(r[3]).toContain(",BasicInfoChange|Close,Archive,");
    expect(r[4]).toContain(",FileDelete|Close,Hidden|Archive,");
  });

  it("-m gives each record its ParentPath, and writes the $MFT CSV unless --mno", () => {
    sh("MFTECmd -f '$J' -m '$MFT' --mno --csv /tmp --csvf j2.csv");
    expect(rows(tmp("/tmp/j2.csv"))[2].split(",")[6]).toBe(".\\Users\\Gone");
    expect(Object.keys(state.tmp).filter(k => k.endsWith("_MFTECmd_$MFT_Output.csv"))).toEqual([]);
    const { out } = sh("MFTECmd -f '$J' -m '$MFT' --csv /tmp --csvf j3.csv");
    expect(out).toContain("Parent paths rewound through the journal");
  });

  it("flag names follow .NET's ascending order", () => {
    expect(flagNames(0x80000102, USN_REASONS, "|")).toBe("DataExtend|FileCreate|Close");
    expect(flagNames(0x22, SI_FLAGS, "|")).toBe("Hidden|Archive");
    expect(flagNames(0, SI_FLAGS, "|")).toBe("None");
  });

  it("$LogFile is recognised but not parsed here; options it lacks say so", () => {
    expect(sh("MFTECmd -f '$LogFile' --csv /tmp").out).toContain("File type: LogFile");
    expect(sh("MFTECmd -f '$MFT' --json /tmp").code).toBe(1);
    expect(sh("MFTECmd -f '$MFT' --csv /home/a").out).toContain("Use --csv /tmp");
  });
});

describe("PECmd", () => {
  it("prints the file's details the way PECmd does", () => {
    const { out, code } = sh("PECmd -f pf/TOOL.EXE-0A1B2C3D.pf");
    expect(code).toBe(0);
    const l = out.split("\n");
    expect(l.slice(0, 4)).toEqual(["PECmd version 2026.11.0", "", "Author: Eric Zimmerman (saericzimmerman@gmail.com)", "https://github.com/EricZimmerman/PECmd"]);
    expect(out).toContain("Keywords: temp, tmp");
    expect(out).toContain("Created on: 2026-01-02 10:00:15\nModified on: 2026-01-03 09:00:10\n");
    expect(out).toContain("Hash: 0A1B2C3D\nFile size (bytes): 5,000\nVersion: Windows 10 or Windows 11");
    expect(out).toContain("Run count: 3\nLast run: 2026-01-03 09:00:00\nOther run times: 2026-01-02 11:00:10, 2026-01-02 10:00:05");
    expect(out).toContain("#0: Name: \\VOLUME{01d0000000000000-abcd1234} Serial: ABCD1234 Created: 2025-01-01 00:00:00 Directories: 2 File references: 3");
    expect(out).toContain("01: \\VOLUME{01d0000000000000-abcd1234}\\USERS\\TEMP (Keyword True)");
    expect(out).toContain("01: \\VOLUME{01d0000000000000-abcd1234}\\USERS\\TOOL.EXE (Executable: True) ");
    expect(out).toContain("02: \\VOLUME{01d0000000000000-abcd1234}\\USERS\\TEMP\\X.DAT (Keyword: True)");
    expect(out).toMatch(/---------- Processed pf\/TOOL\.EXE-0A1B2C3D\.pf in 0\.\d{8} seconds ----------/);
  });

  it("-d walks a folder; -q keeps one line per file; -k adds keywords", () => {
    const { out } = sh("PECmd -d pf -q -k users");
    expect(out).toContain("Keywords: temp, tmp, users");
    expect(out).toContain("Found 1 Prefetch files");
    expect(out).not.toContain("Run count");
    expect(out).toContain("Processed 1 out of 1 files in");
    expect(sh("PECmd -f pf/notes.txt").code).toBe(1);
    expect(sh("PECmd -d pf --csv /tmp").code).toBe(1);
  });
});

describe("the shell completes $ names inside single quotes", () => {
  it("quotes a single $ candidate and keeps an open quote for a folder", () => {
    expect(complete("MFTECmd -f $M", state).line).toBe("MFTECmd -f '$MFT' ");
    expect(complete("MFTECmd -f '$L", state).line).toBe("MFTECmd -f '$LogFile' ");
    expect(complete("cat pf/T", state).line).toBe("cat pf/TOOL.EXE-0A1B2C3D.pf ");
  });
});
