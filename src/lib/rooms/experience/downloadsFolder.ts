import type { RoomExperience } from "./types";

// "Operation Downloads Folder" for the "downloads-folder" room: an NTFS metadata case on the
// analysis workstation (src/lib/machine) with MFTECmd and PECmd (tools/ntfs.ts), over the KAPE
// collection from NexaCorp's finance laptop FIN-LT-114 (image "downloads-folder",
// src/lib/missions/machines/downloadsFolder.ts). Station task ids must match the room's task order.
//
// TASK ORDER: r1 (case letter), r2 (MFT, $SI/$FN, ADS, MFTECmd), q1 | m1 (the download) |
// r3 (USN journal), q2 | m2 (what came out) | r4 (prefetch, PECmd, timestomp method), mt1, m3 (what ran) |
// m4 (cleanup and timestomp) | m5 (ATT&CK, the finding), o1 (timeline: boss).
//
// Signature: records that disagree. Every lab is field work on NTFS output from ANOTHER host
// (Brookfield Partners' BRK-LT-07), never the case's entries, names or times: a KAPE log, an
// MFTECmd --de dump, a CSV worksheet of flags, a journal excerpt, a download's records to put in
// order, a PECmd file, and a "timestomp or not" worksheet. Missions are the graded practice on the
// bench. Scene: its own island campus config (facilitydownloadsfolder). No films.

const OTHER = "BRK-LT-07";
const V = "\\VOLUME{01dab3c2d41f7e20-6a1f02bc}";

export const DOWNLOADS_FOLDER: RoomExperience = {
  roomId: "downloads-folder",
  codename: "Operation Downloads Folder",
  theme: "downloadsfolder",
  handler: { name: "Priya Raman", role: "Incident Response Lead, NexaCorp Financial" },
  briefing: [
    "NexaCorp Financial, London. Accounts Payable releases the supplier payments, and one of its laptops has stopped talking to the EDR.",
    "A clerk opened an invoice ZIP from a portal that looked like a supplier's. Nothing appeared. Since then, the laptop calls out every morning.",
    "Her Downloads folder is empty now. NTFS remembers anyway: the Master File Table, the change journal and Prefetch are on your bench.",
    "Recover what was deleted, prove what ran, and find the file that lies about its age.",
  ],
  mission: "On your analysis workstation: parse the $MFT and the USN journal with MFTECmd, recover the ZIP and its Mark of the Web from a deleted record, name what came out of the archive, prove the run with PECmd, time the cleanup, catch the timestomp with $SI against $FN, then write the finding.",
  estimate: "~110 min",
  look: { primary: "#93c5fd", secondary: "#fbbf24", warn: "#fb7185" },
  scene: "facilitydownloadsfolder",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter and the MFT",
      topic: "The laptop and what is known · FILE records, entry and sequence · $SI and $FN · alternate data streams and the Mark of the Web · MFTECmd's columns",
      tagline: "Read the letter, learn the table",
      building: "reception",
      taskIds: ["downloads-folder-r1", "downloads-folder-r2", "downloads-folder-q1"],
    },
    {
      id: "download",
      label: "The Download",
      topic: "A deleted record · the archive's size · Zone.Identifier: HostUrl and ReferrerUrl",
      tagline: "What came in, and from where?",
      building: "archive",
      taskIds: ["downloads-folder-m1"],
    },
    {
      id: "journal",
      label: "The Change Journal",
      topic: "$UsnJrnl:$J · update reasons · download, extraction, save and delete patterns · joining on entry and sequence",
      tagline: "Read the logbook",
      building: "lab",
      taskIds: ["downloads-folder-r3", "downloads-folder-q2"],
    },
    {
      id: "extracted",
      label: "What Came Out",
      topic: "A shortcut whose entry was reused · what sat beside it · sequence numbers in two sources",
      tagline: "What was in the box?",
      building: "vault",
      taskIds: ["downloads-folder-m2"],
    },
    {
      id: "prefetch",
      label: "Prefetch Remembers",
      topic: "Prefetch and PECmd · hosting programs and their hashes · first run · files referenced · the timestomp method",
      tagline: "What ran, and when?",
      building: "control",
      taskIds: ["downloads-folder-r4", "downloads-folder-mt1", "downloads-folder-m3"],
    },
    {
      id: "cleanup",
      label: "A Borrowed Date",
      topic: "FileDelete versus the Recycle Bin · SI<FN and uSecZeros · BasicInfoChange · the real creation time",
      tagline: "Who tidied up, and what did they miss?",
      building: "factory",
      taskIds: ["downloads-folder-m4"],
    },
    {
      id: "finding",
      label: "The Finding",
      topic: "ATT&CK mapping · the written finding · the timeline",
      tagline: "Can the payment run go ahead?",
      building: "ticket",
      taskIds: ["downloads-folder-m5", "downloads-folder-o1"],
      boss: true,
    },
  ],
  briefings: {
    "downloads-folder-r1": [
      {
        kind: "reader",
        title: "What the Collection Holds",
        hints: ["Look at the deferred-file lines: locked NTFS files are copied in a second pass, and the copied name may differ from the original.", "Read the journal's copy line closely for the character used in place of the colon, and find the count of deferred files."],
        teaches: "Reading a KAPE collection log to know exactly what was collected, how, and what is missing before you parse anything. It practices the case letter's evidence handling. On the job a collection without the $UsnJrnl or with Volume Shadow Copies off changes which questions you can answer.",
        primer: {
          title: "What a KAPE log tells you",
          points: [
            "**Command line:** --tsource (the drive collected), --tdest (where it went), --target (which artifact sets), --vss (shadow copies included or not).",
            "**Deferred files** such as $MFT and $UsnJrnl:$J are locked by Windows and copied in a second pass. Check they were copied.",
            "**Counts and errors:** files found and copied, and anything that failed.",
            "What was not targeted was not collected. Note it before you draw conclusions.",
          ],
          example: {
            label: "One line from a collection at a clinic",
            lines: [
              "--target EventLogs --vss false: event logs only, no shadow copies.",
              "So nothing in this set can show a file's older versions or its MFT record.",
            ],
          },
        },
        prompt: `Before you parse anything, check what was collected and how. This is the KAPE console log from Brookfield Partners' ${OTHER}, collected the same way as the case laptop.`,
        source: `KAPE console output · ${OTHER} · E:\\Cases\\BRK-0311`,
        lines: [
          "KAPE version 1.3.0.2, Author: Eric Zimmerman, Contact: https://www.kroll.com/kape (kape@kroll.com)",
          "KAPE directory: C:\\Tools\\KAPE",
          "Command line: --tsource C: --tdest E:\\Cases\\BRK-0311\\BRK-LT-07 --target FileSystem,Prefetch --vss false",
          "System info: Machine name: BRK-LT-07, 64-bit: True, User: ir-svc OS: Windows10 (10.0.26100)",
          "Using Target operations",
          "Found 5 targets. Expanding targets to file list...",
          "Found 213 files in 0.904 seconds. Beginning copy...",
          "  Deferring 'C:\\$MFT' due to UnauthorizedAccessException...",
          "  Deferring 'C:\\$LogFile' due to UnauthorizedAccessException...",
          "  Deferring 'C:\\$Extend\\$UsnJrnl:$J' due to UnauthorizedAccessException...",
          "  Deferring 'C:\\$Boot' due to UnauthorizedAccessException...",
          "Deferred file count: 4. Copying locked files...",
          "  Copied deferred file 'C:\\$MFT' to 'E:\\Cases\\BRK-0311\\BRK-LT-07\\C\\$MFT'. Hashing source file...",
          "  Copied deferred file 'C:\\$LogFile' to 'E:\\Cases\\BRK-0311\\BRK-LT-07\\C\\$LogFile'. Hashing source file...",
          "  Copied deferred file 'C:\\$Extend\\$UsnJrnl:$J' to 'E:\\Cases\\BRK-0311\\BRK-LT-07\\C\\$Extend\\$UsnJrnl%3A$J'. Hashing source file...",
          "  Copied deferred file 'C:\\$Boot' to 'E:\\Cases\\BRK-0311\\BRK-LT-07\\C\\$Boot'. Hashing source file...",
          "Copied 213 (Deduplicated: 0) out of 213 files in 11.3071 seconds. See '*_CopyLog.csv' in the VHDX, VHD, or Target destination directory for complete list of files copied",
          "Total execution time: 11.9318 seconds",
        ],
        notes: {
          2: "The targets: FileSystem (the NTFS metadata files) and Prefetch. --vss false: no volume shadow copies.",
          3: "The host, the account KAPE ran as, and the Windows build (10.0.26100 is Windows 11 24H2).",
          6: "Prefetch folders on Windows 10 and 11 hold up to about 1024 .pf files; with the metadata files that gives a few hundred files.",
          7: "Windows holds $MFT open, so a normal copy fails; KAPE defers it and copies it from the raw volume.",
          11: "Four locked files: the ones that only a raw read can copy.",
          16: "Every file copied; the copy log lists each with its hashes.",
        },
        objectives: [
          { id: "j", type: "line", task: "Tap the line that copied the USN journal.", hint: "The journal is the $J stream of $UsnJrnl, in $Extend.", answer: [14], why: "C:\\$Extend\\$UsnJrnl:$J is a named stream; KAPE copies it from the raw volume and writes the colon as %3A, because a colon cannot appear in a file name. On the bench, that file is what you pass to MFTECmd -f." },
          { id: "colon", type: "value", task: "Type what KAPE wrote in place of the colon in the journal's file name.", hint: "Compare the source and destination paths of the $J line.", answer: ["%3A"], why: "%3A is the URL-encoding of a colon. Expect it in every KAPE collection, and quote the name on a Linux shell because of the $ signs." },
          { id: "locked", type: "count", task: "How many files did KAPE have to copy from the raw volume?", hint: "Count the deferred copies.", answer: 4, match: "Copied deferred file", why: "Four: $MFT, $LogFile, $J and $Boot. NTFS keeps its own metadata files open, so collection tools read them from the volume directly; a tool that cannot do that cannot collect them at all." },
        ],
        lesson: "Read the collection log first: which targets ran, what was locked, and how the names were changed on the way. The $J stream arrives as $UsnJrnl%3A$J, and every metadata file name starts with $, so quote it on the bench.",
        fieldNote: "The copy log (*_CopyLog.csv) records source path, destination, size and SHA-1 of every file. Note the $MFT's hash in your case notes before you parse it.",
      },
    ],
    "downloads-folder-r2": [
      {
        kind: "reader",
        title: "One Record, Two Clocks",
        hints: ["Find the FILE NAME block: its Created On is set by the file system when the file is created.", "In STANDARD INFO, the Record Modified On time cannot be set by SetFileTime, so it marks when the other dates were rewritten. Count seven-zero fractions across both blocks."],
        primer: {
          title: "Where each time in the record comes from",
          points: [
            "**STANDARD INFO ($SI):** the times Explorer shows. Programs can set Created, Modified and Accessed through SetFileTime.",
            "**Record Modified On** in $SI cannot be set that way, so it often shows when someone changed the other three.",
            "**FILE NAME ($FN):** times the file system wrote when the file was created, renamed or moved.",
            "Seven digits after the second: real activity fills them; a typed-in date leaves .0000000.",
          ],
          example: {
            label: "One record from a florist's laptop",
            lines: [
              "$SI Created 2022-05-01 09:00:00.0000000, Record Modified 2026-01-20 10:41:07.3310042.",
              "$FN Created 2026-01-20 10:40:55.9012334: the file arrived in January 2026, and its $SI dates were rewritten twelve seconds later.",
            ],
          },
        },
        teaches: "Reading one MFTECmd record's $STANDARD_INFORMATION and $FILE_NAME times side by side. It practices the reading's $SI against $FN section and the record-modified time. On the job this record is where a forged date first shows.",
        prompt: `MFTECmd --de on ${OTHER}'s entry 88412, trimmed to the parts that matter. Read it the way you would read the case's records.`,
        source: `MFTECmd -f 'C/$MFT' --de 88412 · ${OTHER}`,
        lines: [
          "Dumping details for file record with key 0001595C-00000005",
          "Entry-seq #: 0x1595C-0x5, Offset: 0x5657000, Flags: InUse, Log seq #: 0x2F8A11C0D4, Base Record entry-seq: 0x0-0x0",
          "**** STANDARD INFO ****",
          "  Flags: Archive, Max Version: 0x0, Flags 2: None, Class Id: 0x0, Owner Id: 0x0, Security Id: 0xA33, Quota charged: 0x0, Update sequence #: 0x7C01A2B8",
          "  Created On:         2023-02-07 11:20:00.0000000",
          "  Modified On:        2023-02-07 11:20:00.0000000",
          "  Record Modified On: 2026-03-11 14:07:52.5503318",
          "  Last Accessed On:   2023-02-07 11:20:00.0000000",
          "**** FILE NAME ****",
          "  File name: helper.exe",
          "  Parent Entry-seq #: 0x15946-0x2",
          "  Created On:         2026-03-11 14:07:31.1840226",
          "  Modified On:        2026-03-11 14:07:31.1840226",
          "  Record Modified On: 2026-03-11 14:07:31.1840226",
          "  Last Accessed On:   2026-03-11 14:07:31.1840226",
          "**** DATA ****",
          "  Non-Resident Data",
          "  Starting Virtual Cluster #: 0x0, Ending Virtual Cluster #: 0x64, Allocated Size: 0x65000, Actual Size: 0x64C00, Initialized Size: 0x64C00",
        ],
        notes: {
          0: "The key MFTECmd looked the record up by: entry 0x1595C (88412), sequence 5, in hex.",
          1: "In use: the file exists. A deleted file would say IsFree and show its sequence plus one.",
          3: "The $SI attribute's flags, its security id and the USN of the file's latest journal record.",
          4: "$SI created: a whole second, exactly, in 2023.",
          9: "The long name; the 8.3 name has its own FILE NAME attribute (trimmed here).",
          10: "The parent folder's entry and sequence (0x15946 = 88390).",
          17: "0x64C00 bytes = 412,672: the file's size.",
        },
        objectives: [
          { id: "born", type: "line", task: "Tap the line that gives the file's real creation time.", hint: "Which attribute can a program not set with SetFileTime?", answer: [11], why: "$FILE_NAME's Created On is written by the kernel when the file is made: 2026-03-11 14:07:31. The $SI created time claims 2023, which is what Explorer shows." },
          { id: "moment", type: "value", task: "Type the time (hh:mm:ss) the $SI dates were rewritten.", hint: "One $SI time was not set back.", answer: ["14:07:52"], why: "The $SI record-changed time moves to now whenever the record changes, and the script only set the other three. Twenty-one seconds after the file was made, its dates were set back; the journal's BasicInfoChange will carry the same moment." },
          { id: "zeros", type: "count", task: "How many timestamps in this dump have a zero sub-second part?", hint: "Look for .0000000.", answer: 3, match: "\\.0000000", why: "Three: the $SI created, modified and accessed times, all set to the same whole second. That is MFTECmd's uSecZeros, the fingerprint of a date typed as text." },
        ],
        lesson: "$SI is a claim; $FILE_NAME is a witness. When $SI created is earlier than $FN created, with whole-second values and a record-changed time that stayed in the present, a program set the dates.",
        fieldNote: "--de works on deleted records too: give it the entry number alone and MFTECmd finds the free record (its key uses the sequence before the deletion).",
      },
      {
        kind: "worksheet",
        title: "Flags Are Questions",
        hints: ["Read the FileSize and IsAds columns together: a stream row and its file are separate rows with separate sizes.", "For each flagged file, look at its folder before judging. A system servicing folder, an archive tool and a program that set a date each leave different flag patterns."],
        teaches: "Treating MFTECmd's SI<FN, uSecZeros and Copied flags as questions to answer, not verdicts. It practices the reading's flags and their innocent causes: Windows servicing, copies, coarse clocks. On the job a flag that is not checked against the folder and the journal leads to a false timestomp claim.",
        primer: {
          title: "Each flag has innocent causes",
          points: [
            "**SI<FN:** $SI Created earlier than $FN Created. Timestomping does it, and so do Windows servicing and some copy tools.",
            "**uSecZeros:** the fraction of a second is all zeros. Typed-in dates do it, and so do FAT32 media and some archives.",
            "**Copied:** $SI Created later than $SI Modified, the usual mark of a copied file.",
            "Check the folder, the journal and Prefetch before you call anything a timestomp.",
          ],
          example: {
            label: "One row from a design studio",
            lines: [
              "logo_final.png in a OneDrive folder: Copied and uSecZeros true, journal shows a sync client writing it.",
              "Flags explained by the sync tool: not a timestomp.",
            ],
          },
        },
        prompt: `Five rows from ${OTHER}'s MFT CSV, cut to the columns that matter. Decide what each set of flags means before you call anything a timestomp.`,
        caption: "cut -d, -f1,3,6,7,9,14,15,16,17,20,21,22 /tmp/mft.csv (selected rows, sorted by Created0x10)",
        columns: ["Entry", "InUse", "ParentPath", "FileName", "FileSize", "IsAds", "SI<FN", "uSecZeros", "Copied", "Created0x10", "Created0x30", "LastModified0x10"],
        rows: [
          ["88412", "True", ".\\Users\\j.osei\\AppData\\Local\\Vendor", "helper.exe", "412672", "False", "True", "True", "False", "2023-02-07 11:20:00.0000000", "2026-03-11 14:07:31.1840226", "2023-02-07 11:20:00.0000000"],
          ["301447", "True", ".\\Windows\\WinSxS\\amd64_microsoft-windows-crypt32_31bf3856ad364e35_10.0.26100.6012_none_7f0b3a", "crypt32.dll", "1702400", "False", "True", "False", "False", "2026-02-20 06:11:42.7310932", "2026-03-04 03:01:12.0918473", "2026-02-20 06:11:42.7310932"],
          ["51220", "False", ".\\Users\\j.osei\\Downloads", "report.zip", "88112", "False", "False", "False", "False", "2026-03-09 15:02:11.4031122", "", "2026-03-09 15:02:12.9876110"],
          ["51220", "False", ".\\Users\\j.osei\\Downloads", "report.zip:Zone.Identifier", "214", "True", "False", "False", "False", "2026-03-09 15:02:11.4031122", "", "2026-03-09 15:02:12.9876110"],
          ["51227", "False", ".\\Users\\j.osei\\Downloads\\report", "report.docx", "61210", "False", "False", "True", "True", "2026-03-09 15:03:40.2219801", "", "2026-03-08 17:44:06.0000000"],
        ],
        questions: [
          { id: "size", q: "How many bytes is report.zip itself?", hint: "Two rows share the entry; one is a stream.", answer: ["88112"], why: "88112, on the row with IsAds False. 214 is the Zone.Identifier stream's size, on its own row." },
          { id: "stomp", q: "Which file's dates were set by a program? (file name)", hint: "SI<FN and uSecZeros together, outside Windows' own folders.", answer: ["helper.exe"], why: "helper.exe: $SI created in 2023 but $FN created in 2026, in whole seconds, in a user's AppData. crypt32.dll is SI<FN too, but in WinSxS with ordinary sub-seconds: servicing sets component dates." },
          { id: "zip", q: "report.docx is uSecZeros and Copied. What made it? (one word: the activity)", hint: "Look at its folder: Downloads\\report.", answer: ["extraction", "extracted", "unzipping", "unzip", "extract"], why: "Extraction from report.zip: a new file (created 15:03:40) given the archive's stored modified time (two-second DOS precision). Innocent on its own." },
        ],
        fieldNote: "Filter first (awk -F, '$15==\"True\"'), then judge each row by its folder, its writer and its journal records. A flag is where the question starts.",
      },
    ],
    "downloads-folder-r3": [
      {
        kind: "sequence",
        title: "A Download, Record by Record",
        hints: ["Start with the temporary download file: it is created and written before anything else happens.", "The rename pair comes next, old name then new name, then the stream that marks where it came from, and the delete is last."],
        teaches: "Ordering the change journal records one browser download writes: create, write, rename, Mark of the Web, delete. It practices the reading's USN reason codes. On the job this sequence proves a file arrived by browser download, even after it is gone.",
        primer: {
          title: "How a browser download looks in $J",
          points: [
            "The browser creates a temporary file (.crdownload in Chrome and Edge): FileCreate, then DataExtend as it writes.",
            "On completion it is renamed: RenameOldName for the temporary name, RenameNewName for the real one. Same entry number throughout.",
            "The Zone.Identifier stream is added: NamedDataExtend and StreamChange. That is the Mark of the Web.",
            "A later FileDelete ends the record's life.",
          ],
          example: {
            label: "One download at a law firm",
            lines: [
              "Unconfirmed 7731.crdownload FileCreate, then DataExtend, then RenameOldName.",
              "contract.docx RenameNewName, then NamedDataExtend|StreamChange: downloaded, then marked from the internet.",
            ],
          },
        },
        prompt: `${OTHER}'s journal for one download, shuffled. Tap the records in the order NTFS wrote them.`,
        items: [
          { id: "ads", text: "report.zip · NamedDataExtend|StreamChange|Close" },
          { id: "new", text: "report.zip · RenameNewName" },
          { id: "create", text: "Unconfirmed 50117.crdownload · FileCreate" },
          { id: "del", text: "report.zip · FileDelete|Close" },
          { id: "data", text: "Unconfirmed 50117.crdownload · DataExtend|FileCreate|Close" },
          { id: "old", text: "Unconfirmed 50117.crdownload · RenameOldName" },
        ],
        order: ["create", "data", "old", "new", "ads", "del"],
        doneNote: "Create and write under a temporary name, rename to the real name, add the Mark of the Web, and much later the delete. One entry and sequence throughout: the names change, the file does not.",
      },
      {
        kind: "reader",
        title: "Recycled or Gone?",
        hints: ["Look at the ParentPath column: a file moved into $Recycle.Bin is renamed there, it is not deleted.", "A file deleted outright shows a FileDelete record in its original folder. Count FileDelete in the Reasons column across the whole excerpt."],
        teaches: "Telling a file sent to the Recycle Bin from one deleted outright, from journal records alone. It practices the reading's Recycle Bin and FileDelete records. On the job this tells you whether a deleted file can still be recovered and whether the user chose to delete it.",
        primer: {
          title: "Two ways to leave a folder",
          points: [
            "**Recycle Bin:** a rename, not a delete. The same entry moves into $Recycle.Bin\\<SID> with a $R name, and a new $I file records the original path and deletion time.",
            "**Deleted outright** (Shift+Delete, or a program): FileDelete|Close on the original entry, with no $R or $I files.",
            "The SID in the Recycle Bin path names the user who recycled it.",
          ],
          example: {
            label: "Two files at an estate agent",
            lines: [
              "brochure.pdf RenameOldName, then $RA1B2C3.pdf RenameNewName in $Recycle.Bin: recycled, recoverable.",
              "tool.exe FileDelete|Close in Downloads: deleted outright.",
            ],
          },
        },
        prompt: `An excerpt of ${OTHER}'s journal CSV (cut to Name, Entry, Seq, ParentPath, Timestamp, Reasons). Two files left Downloads on the same afternoon. Work out how each one went.`,
        source: `cut -d, -f1,3,4,7,9,10 /tmp/usn.csv · ${OTHER}`,
        header: ["Name,EntryNumber,SequenceNumber,ParentPath,UpdateTimestamp,UpdateReasons"],
        lines: [
          "invoice_0311.pdf,51302,3,.\\Users\\j.osei\\Downloads,2026-03-10 16:20:04.1180221,RenameOldName",
          "$RH31KQ2.pdf,51302,3,.\\$Recycle.Bin\\S-1-5-21-1844237615-1108231190-3215512077-1104,2026-03-10 16:20:04.1181203,RenameNewName",
          "$RH31KQ2.pdf,51302,3,.\\$Recycle.Bin\\S-1-5-21-1844237615-1108231190-3215512077-1104,2026-03-10 16:20:04.1188003,RenameNewName|Close",
          "$IH31KQ2.pdf,51340,1,.\\$Recycle.Bin\\S-1-5-21-1844237615-1108231190-3215512077-1104,2026-03-10 16:20:04.1203317,FileCreate",
          "$IH31KQ2.pdf,51340,1,.\\$Recycle.Bin\\S-1-5-21-1844237615-1108231190-3215512077-1104,2026-03-10 16:20:04.1219951,DataExtend|FileCreate|Close",
          "setup_tool.exe,51288,6,.\\Users\\j.osei\\Downloads,2026-03-10 16:31:55.7702318,FileDelete|Close",
          "f_002a19,51341,1,.\\Users\\j.osei\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\Cache_Data,2026-03-10 16:32:10.0441870,FileDelete|Close",
        ],
        notes: {
          0: "The old name and the old folder: the first half of a rename.",
          3: "A new $I file: Explorer stores the original path, size and deletion time here.",
          4: "The $I file's content is written and closed.",
          6: "Chrome's cache evicting an entry: normal, constant, and a FileDelete like any other.",
        },
        objectives: [
          { id: "bin", type: "line", task: "Tap the record that shows a file arriving in the Recycle Bin.", hint: "The second half of a rename, into $Recycle.Bin.", answer: [1, 2], why: "RenameNewName under $Recycle.Bin\\<SID> as $R plus six characters: the file still exists, renamed. The $I file beside it (51340) records where it came from." },
          { id: "gone", type: "value", task: "Type the name of the file that was deleted outright.", hint: "A single FileDelete|Close, with no rename.", answer: ["setup_tool.exe"], why: "setup_tool.exe has one FileDelete|Close in Downloads and nothing in the Recycle Bin: Shift+Delete, del, Remove-Item or a program. Its MFT record will say InUse False with sequence 7." },
          { id: "dels", type: "count", task: "How many FileDelete records are in the excerpt?", hint: "Count the lines with FileDelete.", answer: 2, match: "FileDelete", why: "Two: setup_tool.exe and a Chrome cache file. A count of deletions means nothing by itself; their names and folders decide." },
        ],
        lesson: "The Recycle Bin is a rename into $Recycle.Bin with a $I companion; a permanent delete is one FileDelete|Close. Users mostly do the first; scripts and Shift+Delete do the second.",
        fieldNote: "MFTECmd decodes $I files in the ResidentDataDecoded column (Version, Path, Size, Deleted), so the MFT CSV alone tells you where every recycled file came from.",
      },
    ],
    "downloads-folder-r4": [
      {
        kind: "reader",
        title: "One Prefetch File, Read Line by Line",
        hints: ["The Last run line gives the run time; the .pf file's own Created time is about ten seconds later.", "In the loaded-files list, skip the Windows folders and look for paths under a user profile, including the line PECmd marks with a keyword."],
        teaches: "Reading PECmd output for the run time, the run count and the files the program touched in its first seconds. It practices the reading's Prefetch section. On the job the loaded-files list often names the DLL or dropped file that the process tree never showed.",
        primer: {
          title: "What PECmd shows",
          points: [
            "**Executable name and hash:** the hash in the .pf name comes from the program's path, so one program in two folders gives two .pf files.",
            "**Run count** and **Last run** (plus up to seven earlier run times on Windows 8 and later).",
            "**Files loaded:** every file the program touched in its first ten seconds or so, with full volume paths.",
            "The .pf file's own Created time is about ten seconds after the first run.",
          ],
          example: {
            label: "One prefetch file from a school laptop",
            lines: [
              "REGSVR32.EXE, run count 1, last run 11:04:10.",
              "Files loaded include \\USERS\\M.TAN\\APPDATA\\LOCAL\\TEMP\\UPD.DLL: the DLL it registered.",
            ],
          },
        },
        prompt: `PECmd on one of ${OTHER}'s prefetch files, trimmed. Find the run, the count and what it touched.`,
        source: `PECmd -f C/Windows/Prefetch/RUNDLL32.EXE-9E41D2C7.pf · ${OTHER}`,
        lines: [
          "Created on: 2026-03-10 09:12:58",
          "Modified on: 2026-03-10 09:12:58",
          "Executable name: RUNDLL32.EXE",
          "Hash: 9E41D2C7",
          "Version: Windows 10 or Windows 11",
          "Run count: 1",
          "Last run: 2026-03-10 09:12:48",
          `00: ${V}\\WINDOWS\\SYSTEM32\\NTDLL.DLL`,
          `01: ${V}\\WINDOWS\\SYSTEM32\\RUNDLL32.EXE (Executable: True) `,
          `02: ${V}\\WINDOWS\\SYSTEM32\\KERNEL32.DLL`,
          `14: ${V}\\USERS\\J.OSEI\\APPDATA\\LOCAL\\TEMP\\RPT\\VIEWER.DLL (Keyword: True)`,
          `15: ${V}\\WINDOWS\\SYSTEM32\\WINHTTP.DLL`,
          `16: ${V}\\USERS\\J.OSEI\\APPDATA\\ROAMING\\VENDOR\\SYNCSVC.EXE`,
        ],
        notes: {
          0: "The .pf file's own creation: about ten seconds after the run that created it.",
          3: "For rundll32 the hash covers the command line, so this file belongs to one hosted DLL.",
          7: "Every process loads ntdll first.",
          8: "The executable itself, marked by PECmd.",
          11: "The HTTP client library: the hosted code talks to the network.",
        },
        objectives: [
          { id: "run", type: "line", task: "Tap the line that gives the time rundll32 ran.", hint: "Not the file's own times.", answer: [6], why: "Last run: 09:12:48. With a run count of 1, that is the first and only run. Created on (09:12:58) is the .pf being written ten seconds later." },
          { id: "dll", type: "value", task: "Type the file name of the DLL it hosted.", hint: "A DLL outside Windows' folders, highlighted by a keyword.", answer: ["VIEWER.DLL"], why: "VIEWER.DLL in AppData\\Local\\Temp\\RPT, highlighted because the path contains temp. rundll32 loads Windows DLLs all day; a DLL from a user's Temp folder is the lead." },
          { id: "drop", type: "line", task: "Tap the line that shows a program the run wrote or touched outside Windows' folders.", hint: "An .exe in a user's profile.", answer: [12], why: "SYNCSVC.EXE in AppData\\Roaming\\Vendor, referenced in the first seconds of the run: the next file to look up in the MFT, the journal and its own prefetch file." },
        ],
        lesson: "Run count and Last run are the facts; Created on is ten seconds late; Files referenced shows what the program reached for as it started, which is where droppers give themselves away.",
        fieldNote: "PECmd -d Prefetch | grep -i -e '^Processing' -e name finds which .pf mentions a file, across the whole folder at once.",
      },
      {
        kind: "worksheet",
        title: "Timestomp or Not?",
        hints: ["For each file, check all three sources: the MFT flags, the journal around its creation, and Prefetch.", "A timestomp shows a BasicInfoChange some minutes after the FileCreate on a program that ran. A document whose change comes milliseconds after creation was dated by the program that wrote it."],
        teaches: "Deciding which flagged file was really timestomped by making three sources agree: MFT flags, the journal and Prefetch. It practices the reading's method for spotting a timestomp. On the job one flag alone is never enough to claim a forged date in a report.",
        primer: {
          title: "Three sources must agree",
          points: [
            "**MFT:** SI<FN, often with uSecZeros.",
            "**Journal:** a BasicInfoChange some time after the FileCreate, when the dates were rewritten.",
            "**Execution:** Prefetch or another execution artifact showing it ran around the real creation time.",
            "Innocent flags come with an innocent writer: Windows servicing, a sync client, an installer.",
          ],
          example: {
            label: "One file at a travel agency",
            lines: [
              "agent.exe: SI<FN and uSecZeros; journal FileCreate 14:02, BasicInfoChange 14:20; Prefetch first run 14:03.",
              "All three agree: timestomped at 14:20, really created at 14:02.",
            ],
          },
        },
        prompt: `Four of ${OTHER}'s files with flags set, and what the other sources say about each. Decide which one was timestomped.`,
        caption: "MFT flags, the file's location, and its journal records",
        columns: ["File", "Folder", "MFT flags", "Journal around its creation", "Prefetch"],
        rows: [
          ["Q1_close.xlsx", "OneDrive - Brookfield\\Finance", "uSecZeros, Copied", "FileCreate, DataExtend, then BasicInfoChange 40 ms later", "none (a document)"],
          ["crypt32.dll", "Windows\\WinSxS\\amd64_...", "SI<FN", "FileCreate by the servicing stack during the March update", "none (a library)"],
          ["syncsvc.exe", "AppData\\Roaming\\Vendor", "SI<FN, uSecZeros", "FileCreate 2026-03-10 09:12:53; BasicInfoChange 2026-03-10 09:31:07", "first run 2026-03-10 09:12:55, four runs since"],
          ["setup_tool.exe", "Downloads", "none", "FileCreate, rename from .crdownload, Zone.Identifier, later FileDelete", "first run 2026-03-10 16:02:31"],
        ],
        questions: [
          { id: "which", q: "Which file was timestomped?", hint: "Three sources must agree.", answer: ["syncsvc.exe"], why: "syncsvc.exe: SI<FN with whole seconds, a BasicInfoChange eighteen minutes after a FileCreate with no data change, in a user's profile, and a first run within two seconds of its real creation. Its claimed date cannot be true." },
          { id: "when", q: "When (hh:mm:ss) were its dates changed?", hint: "The journal records the moment of a time change.", answer: ["09:31:07"], why: "BasicInfoChange at 09:31:07 is the moment the $SI times were set, whatever they were set to; LastRecordChange0x10 should show the same time." },
          { id: "sync", q: "Why is Q1_close.xlsx innocent? (the program that set its time)", hint: "Look at its folder.", answer: ["OneDrive", "sync", "sync client", "the sync client"], why: "OneDrive writes a synced file, then sets its modified time from the cloud copy (whole seconds): uSecZeros and Copied, with BasicInfoChange moments after creation, in the synced folder." },
        ],
        fieldNote: "Write the timestomp up with all three sources: the MFT flags and $FN time, the journal's FileCreate and BasicInfoChange, and prefetch's first run. Any one of them alone has an innocent explanation.",
      },
    ],
  },
};
