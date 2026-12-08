// The Downloads Folder case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (the $MFT and the USN journal come from one
//    simulated volume: sequence numbers, $SI update sequence numbers and parent references agree;
//    prefetch times match their files' records);
//  - the commands a learner would run (MFTECmd, PECmd, grep, awk, cut) produce exactly the answers
//    the missions accept, and the traps are what the wrong reading gives;
//  - the image is fictional and inert (.example attacker domains, no em dashes, no answers in names).
import { describe, it, expect } from "vitest";
import { buildDownloadsFolder, DOWNLOADS_FOLDER_INTERNAL as I } from "./downloadsFolder";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import type { MftEntry, PrefetchImage, UsnRecord } from "@/lib/machine/tools/ntfs";
import { DOWNLOADS_FOLDER_M1, DOWNLOADS_FOLDER_M2, DOWNLOADS_FOLDER_M3, DOWNLOADS_FOLDER_M4, DOWNLOADS_FOLDER_M5, DF } from "../rooms/downloadsFolder";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildDownloadsFolder();
const MFT = "'FIN-LT-114/C/$MFT'";
const J = "'FIN-LT-114/C/$Extend/$UsnJrnl%3A$J'";
const PF = "FIN-LT-114/C/Windows/Prefetch";
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const entries = (image.files[`${I.C}/$MFT`].records as { entries: MftEntry[] }).entries;
const usn = (image.files[`${I.C}/$Extend/$UsnJrnl%3A$J`].records as { records: UsnRecord[] }).records;
const pfs = Object.entries(image.files).filter(([p]) => p.endsWith(".pf")).map(([p, f]) => ({ p, pf: f.records as PrefetchImage }));
const byEntry = new Map(entries.map(e => [e.entry, e]));
const firstLine = (s: string) => s.split("\n")[0];

sh(`MFTECmd -f ${MFT} --csv /tmp --csvf mft.csv`);
sh(`MFTECmd -f ${J} -m ${MFT} --mno --csv /tmp --csvf usn.csv`);

describe("downloads-folder image: realism and consistency", () => {
  it("is registered, deterministic and opts into its tools", () => {
    expect(machineIds()).toContain("downloads-folder");
    expect(JSON.stringify(getMachine("downloads-folder"))).toBe(JSON.stringify(buildDownloadsFolder()));
    expect(image.tools).toEqual(["MFTECmd", "PECmd"]);
    expect(JSON.stringify(image).length).toBeLessThan(2_500_000);
  });

  it("has a lived-in volume: thousands of records and journal entries, dozens of prefetch files", () => {
    expect(entries.length).toBeGreaterThan(1500);
    expect(usn.length).toBeGreaterThan(3000);
    expect(pfs.length).toBeGreaterThan(50);
    expect(usn.filter(r => r.reasons & 0x200).length).toBeGreaterThan(300); // deletions are normal
  });

  it("the journal is in USN and time order, and each USN is the previous one plus the record length", () => {
    for (let i = 1; i < usn.length; i++) {
      expect(usn[i].time >= usn[i - 1].time).toBe(true);
      expect(usn[i].usn).toBe(usn[i - 1].usn + Math.ceil((0x3c + usn[i - 1].name.length * 2) / 8) * 8);
    }
  });

  it("journal and MFT agree: a live file's last record carries its current seq and $SI USN; a freed one is one sequence behind", () => {
    const bad: string[] = [];
    const last = new Map<number, UsnRecord>();
    for (const r of usn) last.set(r.entry, r);
    for (const [entry, r] of last) {
      const m = byEntry.get(entry);
      if (!m) { bad.push(`missing ${entry}`); continue; }
      if (m.inUse && r.reasons & 0x200) bad.push(`deleted but in use ${entry}`);
      if (m.inUse && r.seq !== m.seq) bad.push(`seq ${entry}`);
      if (!m.inUse && (r.reasons & 0x200) && r.seq !== m.seq - 1) bad.push(`free seq ${entry}`);
      if (m.inUse && m.usn !== r.usn) bad.push(`usn ${entry}`);
    }
    expect(bad.slice(0, 5)).toEqual([]);
    // Every parent a record names resolves (live parents by their seq, free ones by seq-1).
    const keys = new Set(entries.map(e => `${e.entry}-${e.inUse ? e.seq : e.seq - 1}`));
    expect(entries.filter(e => e.entry !== 5 && !keys.has(`${e.parent}-${e.parentSeq}`)).map(e => e.name)).toEqual([]);
  });

  it("prefetch files match their MFT records and their runs fit the story", () => {
    for (const { p, pf } of pfs) {
      const name = p.split("/").pop()!;
      const m = entries.find(e => e.name === name && e.inUse)!;
      expect(m, name).toBeDefined();
      expect(pf.created).toBe(m.si[0]);
      expect(pf.modified).toBe(m.si[1]);
      expect(pf.runs.length).toBeLessThanOrEqual(8);
      expect(pf.runs.every(r => r > pf.created.replace(/^(\d{4}).*/, "$1") && r < "2026-11-24 10:10")).toBe(true);
      expect(name).toBe(`${pf.exe}-${pf.hash}.pf`);
    }
  });

  it("is fictional and inert: .example attacker domains, no em dashes, no answers in names", () => {
    const blob = JSON.stringify(image);
    expect(blob).toContain("haldenfreight-billing.example");
    expect(blob).not.toMatch(/haldenfreight-billing\.(com|net|io|co)/);
    const ips = [...blob.matchAll(/(?<![\d./])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]).filter(ip => ip.split(".").every(o => +o <= 255));
    expect(ips).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(Object.keys(image.files).join("\n")).not.toMatch(/malware|malicious|attacker|implant|c2|beacon|backdoor|timestomp|payload/i);
    expect(blob).not.toMatch(/timestomp|malicious|attacker/i);
  });
});

describe("downloads-folder: the learner's commands give the missions' answers", () => {
  it("m1: the archive's row, its size, and the Zone.Identifier text (multi-line, in the stream's row)", () => {
    const rows = sh("grep -i 'haldenfreight.zip' /tmp/mft.csv | cut -d, -f1-9,14").split("\n");
    expect(rows).toContain("381245,8,False,380412,1,.\\Users\\m.kovac\\Downloads,INV-20931_HaldenFreight.zip,.zip,274318,False");
    expect(rows).toContain("381245,8,False,380412,1,.\\Users\\m.kovac\\Downloads,INV-20931_HaldenFreight.zip:Zone.Identifier,.Identifier,196,True");
    const zone = sh("grep -A3 'zip:Zone.Identifier' /tmp/mft.csv");
    expect(zone).toContain(`HostUrl=${DF.hostUrl}`);
    expect(zone).toContain("ReferrerUrl=https://haldenfreight-billing.example/portal/invoices/INV-20931?src=mail");
    expect(firstLine(zone)).toMatch(/"\[ZoneTransfer\]\r?$/);
    expect(sh(`MFTECmd -f ${MFT} --de 381245`)).toContain("HostUrl=https://dl.haldenfreight-billing.example/files/INV-20931_HaldenFreight.zip");
    expect(sh("grep -i 'unconfirmed 412873' /tmp/usn.csv | cut -d, -f10")).toContain("RenameOldName");
    expect(field(DOWNLOADS_FOLDER_M1, "zip", "size").accept).toEqual([DF.zipSize]);
    expect(DF.zipEntry).toBe(String(I.PIN.zip));
  });

  it("m2: the folder's children in the journal; the DLL's entry, its journal and MFT sequence numbers, its flags", () => {
    const kids = sh("grep ',381262,' /tmp/usn.csv | cut -d, -f1,3,4,9,10,11 | grep -v Close").split("\n");
    expect(kids).toContain("INV-20931 Statement.pdf.lnk,381263,2,2026-11-18 09:40:58.6427539,FileCreate,Archive");
    expect(kids.some(l => l.startsWith("HFStmtView.dll,381264,6,2026-11-18 09:40:58.") && l.endsWith(",FileCreate,Hidden|Archive"))).toBe(true);
    expect(sh("grep -i hfstmt /tmp/mft.csv | cut -d, -f1-3,7,9,18 | head -1")).toBe("381264,7,False,HFStmtView.dll,538112,Hidden|Archive");
    // The shortcut's entry now belongs to a Chrome cache file, one sequence later.
    const reused = sh("grep '^381263,' /tmp/mft.csv | cut -d, -f1,2,7");
    expect(reused).toMatch(/^381263,[34],f_[0-9a-f]{6}$/);
    expect(sh("grep -c 'INV-20931 Statement' /tmp/mft.csv")).toBe("0");
    expect(sh("grep -c 'Statement.pdf.lnk' /tmp/usn.csv").trim()).toBe("9");
    // Extracted files carry a Mark of the Web that points at the archive, not at the internet.
    expect(sh("grep -A2 'dll:Zone.Identifier' /tmp/mft.csv")).toContain("ReferrerUrl=C:\\Users\\m.kovac\\Downloads\\INV-20931_HaldenFreight.zip");
  });

  it("m3: the rundll32 prefetch that loaded the DLL; the dropped program and its runs", () => {
    const which = sh(`PECmd -d ${PF} | grep -i -e '^Processing' -e hfstmtview | grep -B1 -i hfstmtview`);
    expect(which).toContain(`Processing ${PF}/RUNDLL32.EXE-4C9A1F27.pf`);
    expect(sh(`ls ${PF} | grep -c -i rundll32`)).toBe("4");
    const run = sh(`PECmd -f ${PF}/RUNDLL32.EXE-4C9A1F27.pf | grep -e 'Created on' -e 'Run count' -e 'Last run'`);
    expect(run).toBe("Created on: 2026-11-18 09:41:32\nRun count: 1\nLast run: 2026-11-18 09:41:22");
    expect(sh(`PECmd -f ${PF}/RUNDLL32.EXE-4C9A1F27.pf | grep -v SYSTEM32`)).toContain("\\USERS\\M.KOVAC\\APPDATA\\LOCAL\\MICROSOFT\\ONEDRIVE\\ONEDRIVEUPDATECORE.EXE");
    const drop = sh(`PECmd -f ${PF}/ONEDRIVEUPDATECORE.EXE-1F7B2C90.pf | grep -e 'Run count' -e 'run'`);
    expect(drop).toContain("Run count: 5\nLast run: 2026-11-24 08:02:");
    expect(drop).toContain("Other run times: 2026-11-23 08:12:32, 2026-11-20 07:59:39, 2026-11-19 08:07:10, 2026-11-18 09:41:33");
    expect(sh(`PECmd -f ${PF}/RUNDLL32.EXE-A52F0B9E.pf | grep 'Last run'`)).toContain("2026-11-18 11:04:");
    expect(field(DOWNLOADS_FOLDER_M3, "run", "first").accept).toEqual([DF.firstRun]);
  });

  it("m4: four deletions in one burst with no Recycle Bin step; the timestomp in three sources", () => {
    const del = sh("grep FileDelete /tmp/usn.csv | grep -i -e halden -e hfstmt -e statement | cut -d, -f1,3,4,9,10").split("\n").filter(Boolean);
    expect(del.map(l => l.split(",")[0])).toEqual(["INV-20931 Statement.pdf.lnk", "HFStmtView.dll", "INV-20931_HaldenFreight", "INV-20931_HaldenFreight.zip"]);
    expect(del.every(l => l.includes(",2026-11-18 10:02:51.") && l.endsWith(",FileDelete|Close"))).toBe(true);
    expect(sh("grep -i teamssetup /tmp/usn.csv | cut -d, -f10 | sort -u")).toContain("RenameOldName");
    expect(sh("grep 'RQ2K7LM' /tmp/usn.csv | cut -d, -f7 | sort -u")).toContain("$Recycle.Bin");
    const sifn = sh("awk -F, '$15==\"True\"' /tmp/mft.csv | cut -d, -f7").split("\n").filter(Boolean);
    expect(sifn).toContain(DF.drop);
    expect(sifn.length).toBeGreaterThan(3); // servicing noise too
    const row = sh("grep -i '^381271,' /tmp/mft.csv | cut -d, -f7,15,16,17,20,21,24").trim();
    expect(row).toBe("OneDriveUpdateCore.exe,True,True,False,2025-06-14 03:12:45.0000000,2026-11-18 09:41:29.6312345,2026-11-18 09:58:47.2214503");
    const j = sh("grep -i onedriveupdatecore.exe, /tmp/usn.csv | cut -d, -f9,10");
    expect(j).toContain("2026-11-18 09:41:29.6312345,FileCreate");
    expect(j).toContain("2026-11-18 09:58:47.2214503,BasicInfoChange");
    // The only other BasicInfoChange records in the week are explained: extraction and OneDrive's sync.
    const bic = sh("grep 'BasicInfoChange|Close' /tmp/usn.csv | cut -d, -f1").split("\n").filter(Boolean);
    expect(bic.filter(n => !/^INV-|^HFStmtView\.dll$|^OneDriveUpdateCore\.exe$/.test(n))).toEqual([]);
    // uSecZeros alone is not proof: the extracted DLL and OneDrive's invoices have it too.
    expect(sh("awk -F, '$16==\"True\" && $15==\"False\"' /tmp/mft.csv | cut -d, -f7 | grep -c -e HFStmtView -e '^INV-'").trim()).not.toBe("0");
  });

  it("grading: traps coach the classic wrong answers; formats are forgiving", () => {
    const say = (g: ReturnType<typeof gradeMissionStep>, id: string) => (g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === id)?.say ?? "" : "");
    const g1 = gradeMissionStep(DOWNLOADS_FOLDER_M1, 0, { values: { name: DF.zip, size: "196", host: "https://haldenfreight-billing.example/portal/invoices/INV-20931?src=mail", referrer: DF.referrer } }, 1, 0);
    expect(say(g1, "size")).toMatch(/Zone\.Identifier/);
    expect(say(g1, "host")).toMatch(/ReferrerUrl/);
    const ok1 = gradeMissionStep(DOWNLOADS_FOLDER_M1, 0, { values: { name: DF.zip, size: "274,318", host: "hxxps://dl[.]haldenfreight-billing[.]example/files/INV-20931_HaldenFreight.zip", referrer: DF.referrer } }, 1, 0);
    expect(ok1.ok && ok1.correct).toBe(true);
    const g2 = gradeMissionStep(DOWNLOADS_FOLDER_M2, 0, { values: { lnk: "f_001a64", dll: DF.dll, entry: DF.dllEntry, seq: "7", hide: "The Hidden attribute (SiFlags Hidden)" } }, 1, 0);
    expect(say(g2, "seq")).toMatch(/freed/);
    const ok3 = gradeMissionStep(DOWNLOADS_FOLDER_M3, 0, { values: { pf: DF.runPf, count: "1", first: "09:41" } }, 1, 0);
    expect(ok3.ok && ok3.correct).toBe(true);
    const ok3b = gradeMissionStep(DOWNLOADS_FOLDER_M3, 1, { values: { program: "C:\\Users\\m.kovac\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveUpdateCore.exe", runs: "Started at every logon since 18 November (5 runs, the last on 24 November)", last: "2026-11-24 08:02" } }, 1, 0);
    expect(ok3b.ok && ok3b.correct).toBe(true);
    const ok4 = gradeMissionStep(DOWNLOADS_FOLDER_M4, 1, { values: { file: DF.drop, claimed: "2025-06-14 03:12:45", real: "2026-11-18 09:41:29", changed: "09:58" } }, 1, 0);
    expect(ok4.ok && ok4.correct).toBe(true);
    const g4 = gradeMissionStep(DOWNLOADS_FOLDER_M4, 0, { values: { when: "09:58:47", how: "Deleted outright: FileDelete|Close with no rename into $Recycle.Bin" } }, 1, 0);
    expect(say(g4, "when")).toMatch(/timestomp/);
    const g5 = gradeMissionStep(DOWNLOADS_FOLDER_M5, 0, { values: { dl: "09:38", ex: "2026-11-18 09:40", reuse: "2026-11-18 10:02" } }, 1, 0);
    expect(say(g5, "reuse")).toMatch(/deletion/);
    const ok5 = gradeMissionStep(DOWNLOADS_FOLDER_M5, 0, { values: { dl: "2026-11-18 09:38:12", ex: "09:40:58", reuse: "10:14" } }, 1, 0);
    expect(ok5.ok && ok5.correct).toBe(true);
  });
});
