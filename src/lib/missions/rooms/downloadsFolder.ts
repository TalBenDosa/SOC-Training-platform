/**
 * Room "downloads-folder": a Windows file-system case on the analysis workstation
 * (src/lib/machine), over the NTFS metadata KAPE collected from NexaCorp's finance laptop
 * FIN-LT-114 (image "downloads-folder", src/lib/missions/machines/downloadsFolder.ts),
 * worked with MFTECmd (the $MFT and the USN journal), PECmd (prefetch) and text tools.
 *
 *   m1  the download: the ZIP, its size, the Mark of the Web               (fields)
 *   m2  what came out of it: the shortcut, the hidden DLL, entry and seq   (fields)
 *   m3  what ran: the rundll32 prefetch, first execution; the dropped program (fields, fields)
 *   m4  the cleanup: the deletions; the timestomp and the real times        (fields, fields)
 *   m5  ATT&CK and the finding                                              (fields, report)
 *
 * Every answer below was read off the image with the workstation's own tools;
 * downloadsFolder.case.test.ts runs those commands and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Priya Raman, Incident Response Lead, NexaCorp";
const MACHINE = "downloads-folder";
const MFT = "'FIN-LT-114/C/$MFT'";
const J = "'FIN-LT-114/C/$Extend/$UsnJrnl%3A$J'";
const PF = "FIN-LT-114/C/Windows/Prefetch";
const PARSE_MFT = `MFTECmd -f ${MFT} --csv /tmp --csvf mft.csv`;
const PARSE_J = `MFTECmd -f ${J} -m ${MFT} --mno --csv /tmp --csvf usn.csv`;

/** Values read off the image. */
export const DF = {
  zip: "INV-20931_HaldenFreight.zip",
  zipSize: "274318",
  zipEntry: "381245",
  hostUrl: "https://dl.haldenfreight-billing.example/files/INV-20931_HaldenFreight.zip",
  referrer: "haldenfreight-billing.example",
  lnk: "INV-20931 Statement.pdf.lnk",
  dll: "HFStmtView.dll",
  dllEntry: "381264",
  dllUsnSeq: "6",
  dllMftSeq: "7",
  runPf: "RUNDLL32.EXE-4C9A1F27.pf",
  firstRun: "2026-11-18 09:41:22",
  drop: "OneDriveUpdateCore.exe",
  dropRuns: "5",
  dropLastRun: "2026-11-24 08:02",
  realCreated: "2026-11-18 09:41:29",
  fakeCreated: "2025-06-14 03:12:45",
  stompedAt: "2026-11-18 09:58:47",
  deletedAt: "2026-11-18 10:02:51",
};

// ─── M1. The download ─────────────────────────────────────────────────────────

export const DOWNLOADS_FOLDER_M1: MissionTask = {
  type: "mission",
  id: "downloads-folder-m1",
  heading: "The Download: A ZIP and Its Mark of the Web",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Priya has FIN-LT-114's NTFS metadata on your workstation. \"Martina remembers an invoice from Halden Freight last week that would not open. Her Downloads folder is empty today, so start from the Master File Table: deleted files keep their records until NTFS needs the space. I want the file, its exact size, and where the browser said it came from.\"",
  objective: "Name the downloaded archive, its size, and the URL and page recorded in its Zone.Identifier stream.",
  steps: [
    {
      kind: "fields", id: "zip", xp: 40,
      prompt: "Which **archive** was downloaded on Wednesday 18 November, what is its **size in bytes**, what **HostUrl** did the browser record for it, and which **domain** served the page that linked to it?",
      fields: [
        {
          id: "name", label: "Archive file name", format: "text", accept: [DF.zip],
          coach: "The $MFT CSV has one row per file name. A deleted file's row says InUse False and keeps its name, its parent folder and its size.",
          traps: [
            { value: "Unconfirmed 412873.crdownload", say: "That is the name Chrome gave the file while it was still downloading. The USN journal shows it renamed two seconds later; the record now carries the final name." },
            { value: "INV-20931_HaldenFreight", say: "That is the folder Explorer's Extract All made from the archive, not the archive itself." },
            { value: "INV-20931_HaldenFreight.zip.lnk", say: "That shortcut in Recent is what Windows wrote when Martina opened the archive. It points at the archive; it is not the download." },
          ],
        },
        {
          id: "size", label: "Archive size (bytes)", format: "int", accept: [DF.zipSize],
          coach: "FileSize on the archive's own row (IsAds False).",
          traps: [
            { value: "196", say: "196 is the size of the Zone.Identifier stream, on the row whose FileName ends in :Zone.Identifier (IsAds True). The archive's own row has its real size." },
            { value: "538112", say: "That is the DLL that came out of the archive, not the archive." },
          ],
        },
        {
          id: "host", label: "HostUrl", format: "url", accept: [DF.hostUrl],
          coach: "Read the Zone.Identifier stream of the archive itself: ZoneIdContents on its :Zone.Identifier row, or the resident data in `--de`.",
          traps: [
            { value: "https://haldenfreight-billing.example/portal/invoices/INV-20931?src=mail", say: "That is ReferrerUrl: the page Martina was on. HostUrl is the address the file itself came from." },
            { value: "C:\\Users\\m.kovac\\Downloads\\INV-20931_HaldenFreight.zip", say: "That ReferrerUrl is on the files Explorer extracted: Windows copies the Mark of the Web onto them and points it at the archive. The archive's own stream holds the original HostUrl." },
          ],
        },
        {
          id: "referrer", label: "Domain of the page that linked to it", format: "domain", accept: [DF.referrer],
          coach: "The host part of ReferrerUrl.",
          traps: [{ value: "dl.haldenfreight-billing.example", say: "That host is in HostUrl, where the file came from. The page that linked to it is ReferrerUrl's host." }],
        },
      ],
      hint: "Parse the $MFT to CSV, then look for the archive's alternate data stream. The Zone.Identifier text spans several lines inside one CSV field, so one grep line will not show all of it.",
      where: `\`${PARSE_MFT}\`, then \`grep -i halden /tmp/mft.csv | cut -d, -f1-9\` for the rows and \`grep -A3 'zip:Zone.Identifier' /tmp/mft.csv\` for the stream. The README explains why $MFT has to be quoted.`,
      try: ["cat README.txt", PARSE_MFT, "grep -c ':Zone.Identifier' /tmp/mft.csv"],
      worked: "```\n$ grep -i 'haldenfreight.zip' /tmp/mft.csv | cut -d, -f1-9,14\n381245,8,False,380412,1,.\\Users\\m.kovac\\Downloads,INV-20931_HaldenFreight.zip,.zip,274318,False\n381245,8,False,380412,1,.\\Users\\m.kovac\\Downloads,INV-20931_HaldenFreight.zip:Zone.Identifier,.Identifier,196,True\n$ grep -A3 'zip:Zone.Identifier' /tmp/mft.csv\n...,\"[ZoneTransfer]\nZoneId=3\nReferrerUrl=https://haldenfreight-billing.example/portal/invoices/INV-20931?src=mail\nHostUrl=https://dl.haldenfreight-billing.example/files/INV-20931_HaldenFreight.zip\n\",FIN-LT-114/C/$MFT,,\n```\nThe archive is **INV-20931_HaldenFreight.zip**, **274318** bytes, record 381245, now free (InUse False). Its stream says ZoneId=3 (Internet), HostUrl **https://dl.haldenfreight-billing.example/files/INV-20931_HaldenFreight.zip**, linked from a page on **haldenfreight-billing.example** (`src=mail`: she came from an email link). `MFTECmd --de 381245` shows the same text as resident data inside the record.",
      debrief: "A deleted file's record keeps everything the CSV shows until NTFS reuses the entry, including its streams. The Zone.Identifier is resident (inside the 1 KB record), so the Mark of the Web outlived the file. The lookalike is in the name: the supplier's real portal is not a hyphenated 'billing' domain. Block both hosts and hunt for them across the fleet's proxy logs.",
    },
  ],
};

// ─── M2. What came out of it ─────────────────────────────────────────────────

const HIDE = ["The Hidden attribute (SiFlags Hidden)", "A .dat extension", "An alternate data stream", "A sparse file", "The System attribute alone"];

export const DOWNLOADS_FOLDER_M2: MissionTask = {
  type: "mission",
  id: "downloads-folder-m2",
  heading: "What Came Out of the Archive",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Martina says the ZIP held a PDF, she double-clicked it, and nothing opened,\" Priya says. \"A PDF that opens nothing is rarely a PDF. The folder Explorer extracted is gone, so name what was in it from the records and the journal. One of those records has already been taken over by something else, so do not trust a single source.\"",
  objective: "Name the shortcut and the DLL that came out of the archive, the DLL's MFT entry and sequence numbers, and what kept it out of sight.",
  steps: [
    {
      kind: "fields", id: "extracted", xp: 45,
      prompt: "Explorer extracted the archive into a folder at 09:40:58. What was the **shortcut** called, what was the **DLL** called, what is the DLL's **MFT entry number**, which **sequence number** do its USN records carry, and what hid it from Martina?",
      fields: [
        {
          id: "lnk", label: "Shortcut file name", format: "text", accept: [DF.lnk],
          coach: "The shortcut's record has been reused, so its name survives only in the USN journal. Filter the journal on the extracted folder's entry number as ParentEntryNumber.",
          traps: [
            { value: "INV-20931_HaldenFreight.zip.lnk", say: "That shortcut lives in Recent: Windows wrote it when Martina opened the archive. The one in the extracted folder had another name." },
            { value: "INV-20931_HaldenFreight.lnk", say: "Also in Recent: Windows recorded the extracted folder being opened. Look inside the folder itself." },
            { value: "f_001a64", say: "That is the Chrome cache file that took over the shortcut's entry (381263) at 10:14. The MFT row shows the new owner; the journal still has the old one." },
          ],
        },
        {
          id: "dll", label: "DLL file name", format: "text", accept: [DF.dll],
          coach: "The DLL's record still exists (InUse False) in the extracted folder.",
          traps: [{ value: "OneDriveUpdateCore.exe", say: "That program was written later, by the DLL, into the OneDrive folder. The question asks what came out of the archive." }],
        },
        {
          id: "entry", label: "DLL MFT entry number", format: "int", accept: [DF.dllEntry],
          coach: "EntryNumber on the DLL's row.",
          traps: [
            { value: "381263", say: "381263 was the shortcut's entry (now a reused Chrome cache record)." },
            { value: "381262", say: "381262 is the extracted folder, the DLL's parent (ParentEntryNumber)." },
            { value: "381245", say: "381245 is the archive." },
          ],
        },
        {
          id: "seq", label: "Sequence number in the DLL's USN records", format: "int", accept: [DF.dllUsnSeq],
          coach: "SequenceNumber in the journal's rows for the DLL, not in its MFT row.",
          traps: [{ value: DF.dllMftSeq, say: "7 is what the MFT row shows today: NTFS added one to the sequence number when it freed the record. Every journal record written while the DLL existed says 6." }],
        },
        {
          id: "hide", label: "What hid the DLL", format: "choice", options: HIDE, accept: [HIDE[0]],
          coach: "SiFlags on the DLL's row, and FileAttributes in its journal records.",
          traps: [{ value: HIDE[2], say: "The DLL does have a stream (Zone.Identifier), but that is the Mark of the Web, not a hiding place. Its flags say what kept it out of Explorer's default view." }],
        },
      ],
      hint: "The archive's folder has its own MFT entry. Every file created inside it carries that entry as its ParentEntryNumber, in the MFT and in the journal.",
      where: `\`${PARSE_J}\` (with -m the journal rows get their ParentPath), then \`grep ',381262,' /tmp/usn.csv | cut -d, -f1,3,4,9,10,11\`. For the DLL's row in the MFT: \`grep -i hfstmt /tmp/mft.csv | cut -d, -f1-9,18\`.`,
      try: [PARSE_J, "grep -c FileCreate /tmp/usn.csv", "grep -i 'INV-20931' /tmp/usn.csv | cut -d, -f1,3,4,9,10 | head -30"],
      worked: "```\n$ grep ',381262,' /tmp/usn.csv | cut -d, -f1,3,4,9,10,11 | grep -v Close$\nINV-20931 Statement.pdf.lnk,381263,2,2026-11-18 09:40:58.6427539,FileCreate,Archive\nHFStmtView.dll,381264,6,2026-11-18 09:40:58.6697539,FileCreate,Hidden|Archive\n...\n$ grep -i hfstmt /tmp/mft.csv | cut -d, -f1-3,7,9,18 | head -1\n381264,7,False,HFStmtView.dll,538112,Hidden|Archive\n```\nThe folder held **INV-20931 Statement.pdf.lnk** (entry 381263, sequence 2) and **HFStmtView.dll**, entry **381264**, written to the journal with sequence **6**; its MFT record now says 7 because NTFS bumped it when the record was freed. SiFlags **Hidden|Archive**: with Explorer's default view Martina saw only the shortcut, whose name ends in .pdf with .lnk hidden. Entry 381263 now belongs to a Chrome cache file created at 10:14:08, so only the journal remembers the shortcut.",
      debrief: "Entry plus sequence is a file's real identity in NTFS. Read the journal with the sequence it recorded (6), and expect a freed record to show one more (7); a reused entry shows a different name under the next sequence. When the MFT and the journal disagree on a name, both are right about different moments.",
    },
  ],
};

// ─── M3. What ran ────────────────────────────────────────────────────────────

const DROP_ROLE = ["Started at every logon since 18 November (5 runs, the last on 24 November)", "Ran once, on 18 November, and never again", "Never ran: it was only written to disk", "Runs every 10 minutes as a scheduled task"];

export const DOWNLOADS_FOLDER_M3: MissionTask = {
  type: "mission",
  id: "downloads-folder-m3",
  heading: "What Ran: Prefetch Remembers",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The shortcut is a launcher, so something ran,\" Priya says. \"There is no EDR timeline on this laptop, but Windows keeps its own record of every program it starts: Prefetch. Find the run that loaded the DLL, when it happened, and what it left running.\"",
  objective: "Find the prefetch file that proves the DLL was executed, the first execution time in UTC, and the program the DLL dropped and started.",
  steps: [
    {
      kind: "fields", id: "run", xp: 40,
      prompt: "Which **prefetch file** recorded the DLL being loaded, how many times did that program run (**run count**), and when did it run (**UTC**)?",
      fields: [
        {
          id: "pf", label: "Prefetch file name", format: "text", accept: [DF.runPf],
          coach: "Several prefetch files share an executable name. For rundll32, the hash in the file name also covers the command line, so each DLL it hosts gets its own file. Search the Files referenced lists for the DLL.",
          traps: [
            { value: "RUNDLL32.EXE-A52F0B9E.pf", say: "That rundll32 also ran on 18 November, at 11:04, for an AppX deployment library. Its files referenced do not include the DLL from Downloads." },
            { value: "RUNDLL32.EXE-7E1C40F3.pf", say: "That rundll32 runs after every boot (EDP utilities). Read which files each one referenced." },
            { value: "RUNDLL32.EXE-2B8A1D3C.pf", say: "That one opens Control Panel applets (inetcpl.cpl). It never touched the Downloads folder." },
            { value: "ONEDRIVEUPDATECORE.EXE-1F7B2C90.pf", say: "That is the program the DLL dropped, which ran next. The question asks for the run that loaded the DLL." },
          ],
        },
        {
          id: "count", label: "Run count", format: "int", accept: ["1"],
          coach: "PECmd's Run count line for that file.",
          traps: [{ value: "5", say: "5 is the dropped program's run count. The DLL's host ran once." }],
        },
        {
          id: "first", label: "First execution (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: [DF.firstRun], tolerance: 0,
          coach: "With a run count of 1, Last run is also the first run.",
          traps: [
            { value: "09:40:58", say: "09:40:58 is the extraction. Nothing ran until the shortcut was opened." },
            { value: "09:38:12", say: "09:38:12 is the download starting." },
            { value: "11:04", say: "11:04 is another rundll32 (A52F0B9E), unrelated." },
          ],
        },
      ],
      hint: "Windows 10 and 11 compress prefetch files, so grep on a .pf finds nothing. PECmd decompresses and lists each file's run count, last eight run times and the files it touched in its first seconds.",
      where: `\`PECmd -d ${PF} -q\` lists them; \`PECmd -d ${PF} | grep -i -e 'Processing' -e hfstmtview\` shows which one referenced the DLL; then \`PECmd -f ${PF}/<that file>\`.`,
      try: [`ls ${PF} | grep -i rundll32`, `PECmd -d ${PF} | grep -i -e '^Processing' -e hfstmtview`],
      worked: "```\n$ PECmd -d " + PF + " | grep -i -e '^Processing' -e hfstmtview | grep -B1 -i hfstmtview\nProcessing " + PF + "/RUNDLL32.EXE-4C9A1F27.pf\n18: \\VOLUME{01db8cef56886882-6a3e2f1c}\\USERS\\M.KOVAC\\DOWNLOADS\\INV-20931_HALDENFREIGHT\\HFSTMTVIEW.DLL\n$ PECmd -f " + PF + "/RUNDLL32.EXE-4C9A1F27.pf | grep -e 'Created on' -e 'Run count' -e 'Last run'\nCreated on: 2026-11-18 09:41:32\nRun count: 1\nLast run: 2026-11-18 09:41:22\n```\n**RUNDLL32.EXE-4C9A1F27.pf**, run count **1**, run at **2026-11-18 09:41:22 UTC**, 24 seconds after the extraction. Its files referenced include HFSTMTVIEW.DLL in the extracted folder and, a few entries later, ONEDRIVEUPDATECORE.EXE in the OneDrive folder.",
      debrief: "A prefetch file proves execution, not just presence: Windows only writes it when a program starts. For hosting programs (rundll32, dllhost, mmc) the hash includes the command line, which is why one rundll32 run of one DLL got a file of its own. And the file is created about ten seconds after the start, so read Last run, not Created on.",
    },
    {
      kind: "fields", id: "dropped", xp: 35,
      prompt: "The DLL wrote a program and started it. Which **program** is it, and what does its own prefetch file say about how it has run since?",
      fields: [
        {
          id: "program", label: "Program the DLL dropped", format: "text", accept: [DF.drop, "re:^c:\\\\users\\\\m\\.kovac\\\\appdata\\\\local\\\\microsoft\\\\onedrive\\\\onedriveupdatecore\\.exe$", "re:^\\\\volume\\{[0-9a-f-]+\\}\\\\users\\\\m\\.kovac\\\\appdata\\\\local\\\\microsoft\\\\onedrive\\\\onedriveupdatecore\\.exe$"],
          coach: "It is in the rundll32 run's Files referenced, and it has a prefetch file of its own.",
          traps: [
            { value: "OneDriveStandaloneUpdater.exe", say: "That is the genuine OneDrive updater in the same folder: its prefetch file goes back to March 2025, and its record has not changed this month." },
            { value: "OneDrive.exe", say: "The real OneDrive client. Nothing in the rundll32 run touched it." },
          ],
        },
        {
          id: "runs", label: "How it has run since", format: "choice", options: DROP_ROLE, accept: [DROP_ROLE[0]],
          coach: "Run count and the run times in its prefetch file, compared with the logon times.",
          traps: [{ value: DROP_ROLE[1], say: "The first run is 09:41:33 on 18 November, but the run count is 5 and the other run times fall a minute after each morning's logon." }],
        },
        {
          id: "last", label: "Its latest run (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: [DF.dropLastRun], tolerance: 0,
          coach: "Last run in its prefetch file.",
          traps: [{ value: "09:41", say: "09:41 on 18 November is its first run. Last run is the most recent." }],
        },
      ],
      hint: "Prefetch files are named after the program. Once you have the dropped program's name from the rundll32 run's file list, its own .pf file tells you how often it has started since.",
      where: `\`PECmd -f ${PF}/RUNDLL32.EXE-4C9A1F27.pf | grep -v SYSTEM32\` shows the files that are not Windows', then \`PECmd -f ${PF}/<the program's .pf>\`.`,
      try: [`PECmd -f ${PF}/RUNDLL32.EXE-4C9A1F27.pf | grep -v SYSTEM32`],
      worked: "```\n$ PECmd -f " + PF + "/ONEDRIVEUPDATECORE.EXE-1F7B2C90.pf | grep -e 'Run count' -e 'run'\nRun count: 5\nLast run: 2026-11-24 08:02:03\nOther run times: 2026-11-23 08:12:32, 2026-11-20 07:59:39, 2026-11-19 08:07:10, 2026-11-18 09:41:33\n```\n**OneDriveUpdateCore.exe** in C:\\Users\\m.kovac\\AppData\\Local\\Microsoft\\OneDrive, first run at 09:41:33 on 18 November, then about a minute after every morning's logon: **5 runs**, the latest at **2026-11-24 08:02 UTC**, minutes before the collection. Something starts it at logon (a Run key or a startup entry: the registry is not in this collection, so name it as the next thing to collect).",
      debrief: "Prefetch gives you a program's start history even when the program's own file lies about its dates. Runs that follow every logon by a minute are persistence; the mechanism lives in the registry, which is the next collection to ask for. Note also that this program has no Zone.Identifier stream: it was written by code on the laptop, not downloaded.",
    },
  ],
};

// ─── M4. The cleanup and the timestomp ───────────────────────────────────────

const HOW = ["Deleted outright: FileDelete|Close with no rename into $Recycle.Bin", "Moved to the Recycle Bin: RenameOldName, then RenameNewName as $R...", "Overwritten: DataOverwrite, then DataTruncation", "Not deleted: the files were only hidden"];

export const DOWNLOADS_FOLDER_M4: MissionTask = {
  type: "mission",
  id: "downloads-folder-m4",
  heading: "The Cleanup: Deleted Files and a Borrowed Date",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Twenty minutes after it ran, someone tidied up,\" Priya says. \"The download and its folder are gone, and the program it left behind claims to be as old as the real OneDrive updater beside it. The journal does not care what the file claims. Give me when the files went, how, and the program's real birth date.\"",
  objective: "Time the deletion from the USN journal and say how it was done, then prove the timestomp and give the dropped program's real creation time.",
  steps: [
    {
      kind: "fields", id: "deleted", xp: 35,
      prompt: "When (**UTC**) were the archive, the folder, the shortcut and the DLL deleted, and **how**?",
      fields: [
        {
          id: "when", label: "Deletion time (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: [DF.deletedAt], tolerance: 0,
          coach: "The journal's FileDelete records for those four entries.",
          traps: [
            { value: "09:58:47", say: "09:58:47 is the BasicInfoChange on the dropped program (the timestomp), four minutes earlier." },
            { value: "2026-11-18 09:58:47", say: "09:58:47 is the BasicInfoChange on the dropped program (the timestomp), four minutes earlier." },
            { value: "10:14", say: "10:14:08 is when Chrome's cache reused the shortcut's entry: a creation, not the deletion." },
            { value: "2026-11-17 14:03", say: "That is Teams' installer going to the Recycle Bin the day before, a normal user deletion." },
          ],
        },
        {
          id: "how", label: "How they were deleted", format: "choice", options: HOW, accept: [HOW[0]],
          coach: "Compare the four files' journal records with how TeamsSetup_c_w_.exe left Downloads on 17 November.",
          traps: [{ value: HOW[1], say: "That is how the Teams installer went: renamed into $Recycle.Bin as $RQ2K7LM.exe with a $I file beside it. These four have a single FileDelete|Close each, and nothing appears in the Recycle Bin." }],
        },
      ],
      hint: "A deletion is one journal record with FileDelete in UpdateReasons. A deletion to the Recycle Bin is not a deletion at all, but a rename into $Recycle.Bin.",
      where: "`grep FileDelete /tmp/usn.csv | grep -i -e halden -e hfstmt -e 'statement' | cut -d, -f1,3,4,9,10`, and for comparison `grep -i teamssetup /tmp/usn.csv | cut -d, -f1,7,9,10`.",
      try: ["grep -c FileDelete /tmp/usn.csv", "grep FileDelete /tmp/usn.csv | cut -d, -f1 | sed 's/[0-9a-f]\\{6\\}$//' | sort | uniq -c | sort -nr | head"],
      worked: "```\n$ grep FileDelete /tmp/usn.csv | grep -i -e halden -e hfstmt -e statement | cut -d, -f1,3,4,9,10\nINV-20931 Statement.pdf.lnk,381263,2,2026-11-18 10:02:51.4021189,FileDelete|Close\nHFStmtView.dll,381264,6,2026-11-18 10:02:51.4097720,FileDelete|Close\nINV-20931_HaldenFreight,381262,4,2026-11-18 10:02:51.4132290,FileDelete|Close\nINV-20931_HaldenFreight.zip,381245,7,2026-11-18 10:02:51.4205531,FileDelete|Close\n```\nAll four at **2026-11-18 10:02:51 UTC**, within 19 milliseconds: the folder's contents first, then the folder, then the archive, which is the order a scripted recursive delete uses. Each has one **FileDelete|Close** and no rename into $Recycle.Bin, unlike Teams' installer on 17 November (RenameOldName, then RenameNewName as $RQ2K7LM.exe in the Recycle Bin, with $IQ2K7LM.exe beside it).",
      debrief: "Hundreds of FileDelete records in a week are normal: Chrome evicts cache files, Office removes its owner and temp files, Windows Update cleans its downloads. What makes these four stand out is their names, their 19-millisecond spacing and the bypassed Recycle Bin. A rename into $Recycle.Bin is how people usually delete; a bare FileDelete, four files in one burst, is how scripts and Shift+Delete do it.",
    },
    {
      kind: "fields", id: "stomp", xp: 45,
      prompt: "One dropped program's dates were changed. Which **file**, what does its **$SI creation time** claim, what is its **real creation time** (UTC), and **when** were the dates changed?",
      fields: [
        {
          id: "file", label: "Timestomped file", format: "text", accept: [DF.drop],
          coach: "Rows where SI<FN is True. Then judge each: who writes such files, where, and does the journal show a BasicInfoChange nobody explains?",
          traps: [
            { value: "mpengine.dll", say: "Windows servicing sets the creation time of component files to their build date: SI<FN with ordinary sub-seconds, in WinSxS, written by TiWorker on the 12th. Expected." },
            { value: "HFStmtView.dll", say: "The DLL shows uSecZeros and Copied because Explorer set its modified time from the ZIP (ZIP times have two-second resolution). Its $SI created time is the extraction moment, not earlier than $FN." },
          ],
        },
        {
          id: "claimed", label: "Creation time it claims ($SI, Created0x10)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: [DF.fakeCreated], tolerance: 0,
          coach: "Created0x10 on its row.",
        },
        {
          id: "real", label: "Real creation time (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: [DF.realCreated], tolerance: 0,
          coach: "Created0x30 (the $FILE_NAME time), and the journal's FileCreate for the same entry agree.",
          traps: [
            { value: "2025-06-14 03:12:45", say: "That is the $SI claim, the time the question's second field asks for. The real creation is in $FILE_NAME (Created0x30) and in the journal's FileCreate." },
            { value: "09:58:47", say: "09:58:47 is when the $SI times were rewritten (LastRecordChange0x10, BasicInfoChange), not when the file was made." },
          ],
        },
        {
          id: "changed", label: "When its dates were changed (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: [DF.stompedAt], tolerance: 0,
          coach: "Changing times is itself a change: the journal writes BasicInfoChange at that moment, and a tool that sets only created, modified and accessed (as SetFileTime does) leaves LastRecordChange0x10 at that moment too.",
          traps: [{ value: "10:02:51", say: "10:02:51 is the deletion of the download, four minutes later." }],
        },
      ],
      hint: "MFTECmd compares $STANDARD_INFORMATION with $FILE_NAME for you: SI<FN when the $SI creation time is earlier, uSecZeros when a time has no sub-second part. Neither alone proves anything; together, on an executable in a user profile, with a journal record to match, they do.",
      where: "`awk -F, '$15==\"True\"' /tmp/mft.csv | cut -d, -f1,6,7,15,16,20,21,24` lists the SI<FN rows; `grep -i onedriveupdatecore /tmp/usn.csv | cut -d, -f1,3,4,9,10` gives the journal's view of the one that matters.",
      try: ["awk -F, '$15==\"True\"' /tmp/mft.csv | cut -d, -f7,15,16,17,20,21"],
      worked: "```\n$ awk -F, '$15==\"True\"' /tmp/mft.csv | cut -d, -f1,7,15,16,20,21,24\n301033,mpengine.dll,True,False,2026-10-30 21:44:06.5050965,2026-11-12 03:02:17.4673593,...\n...\n381271,OneDriveUpdateCore.exe,True,True,2025-06-14 03:12:45.0000000,2026-11-18 09:41:29.6312345,2026-11-18 09:58:47.2214503\n$ grep -i onedriveupdatecore /tmp/usn.csv | cut -d, -f1,3,4,9,10 | grep -v pf\nOneDriveUpdateCore.exe,381271,3,2026-11-18 09:41:29.6312345,FileCreate\n...\nOneDriveUpdateCore.exe,381271,3,2026-11-18 09:58:47.2214503,BasicInfoChange\n```\n**OneDriveUpdateCore.exe** claims **2025-06-14 03:12:45.0000000** ($SI), the real updater's install second without its fraction. Its $FILE_NAME and the journal's FileCreate say **2026-11-18 09:41:29 UTC**, and LastRecordChange0x10 and a BasicInfoChange record say the dates were rewritten at **2026-11-18 09:58:47 UTC**.",
      debrief: "A script that sets CreationTime, LastWriteTime and LastAccessTime goes through SetFileTime: three $SI times change, the record-change time moves to now, and $FILE_NAME is untouched. Stronger tools call NtSetInformationFile and set the record-change time too, and some move the file twice so $FILE_NAME copies the fake times; the journal still writes BasicInfoChange (and the renames) at the real moment. Here: SI<FN gives the lie, uSecZeros the tool (whole seconds), LastRecordChange0x10 and BasicInfoChange the time, and prefetch a first run seventeen months after the claimed birth.",
    },
  ],
};

// ─── M5. ATT&CK and the finding ──────────────────────────────────────────────

export const DOWNLOADS_FOLDER_M5: MissionTask = {
  type: "mission",
  id: "downloads-folder-m5",
  heading: "The Timeline and the Finding",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Good,\" Priya says. \"Put it in order, map it and write it up. Payments Operations wants to know by noon whether Martina's laptop can stay on the network while she releases this week's payment run.\"",
  objective: "Build the timeline, then write the finding with its ATT&CK (v19) techniques.",
  steps: [
    {
      kind: "fields", id: "timeline", xp: 30,
      prompt: "1. Build the case timeline from the journal, the MFT and prefetch, in UTC.\n2. Enter the three times the earlier tasks did not ask for: the download landing under its final name, the extraction, and the reuse of the shortcut's MFT entry.",
      fields: [
        {
          id: "dl", label: "ZIP renamed from .crdownload to its final name (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-18 09:38"],
          coach: "Chrome writes a temporary file first. Find the rename to the ZIP's name in the journal.",
        },
        {
          id: "ex", label: "Archive extracted (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-18 09:40"],
          coach: "The first FileCreate inside the extracted folder.",
        },
        {
          id: "reuse", label: "Shortcut's MFT entry reused (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-18 10:14"],
          coach: "After the cleanup, a new file takes the shortcut's entry with a higher sequence number.",
          traps: [{ value: "2026-11-18 10:02", say: "That is the deletion. The reuse comes later, when a cache file takes the freed entry." }],
        },
      ],
      hint: "Sort every record you have used by time. The journal has the download rename and the extraction; the reuse is a new name on an old entry number.",
      where: "The USN journal output for the renames and creates, filtered to the archive, its folder and the shortcut's entry number.",
      worked: "09:38:12 the .crdownload is renamed to the ZIP; 09:40:58 extraction; 09:41:22 rundll32 runs the DLL; 09:41:29 OneDriveUpdateCore.exe written, started 09:41:33; 09:58:47 its $SI dates changed; 10:02:51 the delivery is deleted; 10:14:08 a Chrome cache file reuses the shortcut's entry.",
      debrief: "Twenty-four minutes from download to cleanup, and the only thing left on disk is the dropped program with a false date. The timeline is what shows the date is false: a file cannot be created in June 2025 by a DLL that ran in November 2026.",
    },
    {
      kind: "report", id: "finding", xp: 70,
      prompt: "The finding for Payments Operations and the incident record, one slot at a time. Short sentences; every claim from the evidence.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Verdict, host, what ran",
          checks: [
            { label: "States the verdict (true positive)", anyOf: ["true positive"] },
            { label: "Names the archive or the DLL", anyOf: ["INV-20931_HaldenFreight.zip", "HFStmtView.dll", "HFStmtView"] },
            { label: "Names the dropped program", anyOf: ["OneDriveUpdateCore"] },
          ],
          forbidden: [{ pattern: "re:(?<!not a )\\bfalse positive\\b", say: "A DLL run by rundll32, a dropped program that starts at every logon, a timestomp and a cleanup: nothing supports a false positive." }],
        },
        {
          id: "how", label: "How it got in and ran", maxWords: 60, placeholder: "Link, download, shortcut, first run",
          checks: [
            { label: "Names the download host or URL", anyOf: ["haldenfreight-billing.example"] },
            { label: "Says a shortcut ran rundll32", anyOf: ["rundll32", "shortcut", ".lnk", "lnk"] },
            { label: "Gives the first execution time", anyOf: ["09:41"] },
          ],
        },
        {
          id: "hide", label: "How it hid", maxWords: 60, placeholder: "Timestomp, deletion, times",
          checks: [
            { label: "Mentions the timestomp", anyOf: ["timestomp", "timestamp", "$SI", "SI<FN", "2025-06-14"] },
            { label: "Gives the real creation or the change time", anyOf: ["09:41:29", "09:58:47"] },
            { label: "Mentions the deletion at 10:02:51", anyOf: ["10:02:51", "deleted", "deletion"] },
          ],
        },
        {
          id: "attack", label: "Techniques (ATT&CK v19 IDs, one per behavior)", maxWords: 60, placeholder: "Opening the shortcut T..., rundll32 T..., hidden DLL T..., timestomp T..., deletion T...",
          checks: [
            { label: "Opening the shortcut: User Execution, Malicious File", anyOf: ["T1204.002"] },
            { label: "rundll32 running the DLL", anyOf: ["T1218.011"] },
            { label: "The DLL's Hidden attribute", anyOf: ["T1564.001"] },
            { label: "The $SI date change", anyOf: ["T1070.006"] },
            { label: "Deleting the delivery files", anyOf: ["T1070.004"] },
          ],
          forbidden: [{ pattern: "re:T1485", say: "T1485 (Data Destruction) is destroying data to hurt availability. Removing your own tools is Indicator Removal: File Deletion." }],
        },
        {
          id: "evidence", label: "Evidence (cite the sources)", maxWords: 60, placeholder: "Which artifact proves which part",
          checks: [
            { label: "Cites the $MFT", anyOf: ["$MFT", "MFT"] },
            { label: "Cites the USN journal", anyOf: ["USN", "$J", "UsnJrnl", "journal"] },
            { label: "Cites prefetch", anyOf: ["prefetch", ".pf", "PECmd"] },
          ],
        },
        {
          id: "actions", label: "Recommended actions", maxWords: 70, placeholder: "Contain, collect, eradicate, protect the payment run",
          checks: [
            { label: "Isolates the laptop", anyOf: ["isolate", "contain", "network quarantine"] },
            { label: "Collects the registry to find the autostart", anyOf: ["registry", "run key", "ntuser", "autostart", "autorun"] },
            { label: "Blocks the lookalike infrastructure", anyOf: ["block"] },
            { label: "Protects the payment run or the user's credentials", anyOf: ["payment", "password", "credential", "reset", "rotate", "revoke"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "True positive: on FIN-LT-114 the archive INV-20931_HaldenFreight.zip delivered HFStmtView.dll, which dropped OneDriveUpdateCore.exe.",
          how: "An emailed link to haldenfreight-billing.example; the ZIP held a .pdf.lnk shortcut that ran rundll32 with the hidden DLL at 09:41:22 UTC on 18 November.",
          hide: "The dropped program was timestomped to 2025-06-14 at 09:58:47; it was really created at 09:41:29. The download was deleted at 10:02:51.",
          attack: "T1204.002 opening the .pdf.lnk, T1218.011 rundll32 running the DLL, T1564.001 the hidden DLL, T1070.006 the timestomp, T1070.004 the deletion; around them T1566.002 for the link and T1036.005 for the OneDrive name.",
          evidence: "$MFT (records, SI<FN, Zone.Identifier), the USN journal ($J) for creates, renames, BasicInfoChange and FileDelete, and prefetch via PECmd.",
          actions: "Isolate FIN-LT-114, collect the registry to find the autostart, block both lookalike hosts, hold the payment run for second approval, and reset Martina's credentials.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts, not for length.",
      where: "Everything is in your earlier answers: the archive and its URL, the shortcut and the DLL, the rundll32 run, the dropped program and its prefetch, the timestomp and the deletion.",
      worked: "What: True positive: INV-20931_HaldenFreight.zip delivered HFStmtView.dll, which dropped OneDriveUpdateCore.exe on FIN-LT-114.\nHow: Email link to haldenfreight-billing.example; a .pdf.lnk ran rundll32 with the hidden DLL at 09:41:22 UTC, 18 Nov.\nHide: $SI timestomped to 2025-06-14 at 09:58:47 (real creation 09:41:29); download, folder, shortcut and DLL deleted at 10:02:51.\nTechniques: T1204.002, T1218.011, T1564.001, T1070.006, T1070.004 (with T1566.002 and T1036.005 around them).\nEvidence: $MFT, USN journal, prefetch (PECmd).\nActions: Isolate, collect the registry and find the autostart, block the hosts, hold the payment run, reset credentials, hunt the hosts and the file name fleet-wide.",
      debrief: "Mapping inside the finding, one ID per behavior, is what detection engineering reads: T1070.006 means watch $SI changes on executables, T1070.004 means watch deletions in Downloads right after an execution. The program has started at every logon for six days on a laptop that releases supplier payments. Isolation and a hold on payments released from this machine come before eradication; the registry collection tells you how it starts, and a fleet hunt for the lookalike host tells you who else clicked.",
    },
  ],
};

export const DOWNLOADS_FOLDER_MISSIONS = { m1: DOWNLOADS_FOLDER_M1, m2: DOWNLOADS_FOLDER_M2, m3: DOWNLOADS_FOLDER_M3, m4: DOWNLOADS_FOLDER_M4, m5: DOWNLOADS_FOLDER_M5 };
