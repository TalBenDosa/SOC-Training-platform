/**
 * Learning Rooms -- Batch 81
 *
 * Rooms in this batch:
 *  1. downloads-folder -- The Downloads Folder: Deleted Files and a Borrowed Date in NTFS Metadata
 *
 * A Windows file-system case on the analysis workstation (src/lib/machine): NexaCorp's finance
 * laptop FIN-LT-114 (image "downloads-folder", src/lib/missions/machines/downloadsFolder.ts),
 * its $MFT, USN journal ($J), $LogFile notes and Prefetch, worked with MFTECmd, PECmd and text
 * tools. The learner types what the evidence shows; the server grades it (missions in
 * src/lib/missions/rooms/downloadsFolder.ts).
 *
 * LOG RULES: every artefact is in its tool's native output; readings use another host
 * (BRK-LT-07 at Brookfield Partners, a fictional firm) and other names, never the case's.
 */
import { DOWNLOADS_FOLDER_M1, DOWNLOADS_FOLDER_M2, DOWNLOADS_FOLDER_M3, DOWNLOADS_FOLDER_M4, DOWNLOADS_FOLDER_M5 } from "@/lib/missions/rooms/downloadsFolder";

export const roomsBatch81 = [
  {
    id: "downloads-folder",
    title: "The Downloads Folder: Deleted Files and a Borrowed Date in NTFS Metadata",
    description: "Work a Windows case from file-system metadata alone: a finance clerk opened an invoice ZIP from a lookalike portal, something ran, and then the files vanished. Parse the $MFT and the USN journal with MFTECmd and prefetch with PECmd, recover the download and its Mark of the Web from a deleted record, name a shortcut whose record was reused, prove execution, time the cleanup and catch a timestomp by comparing $STANDARD_INFORMATION with $FILE_NAME.",
    difficulty: "advanced" as const,
    category: "Forensics",
    estimatedMinutes: 110,
    xp: 460,
    icon: "🗂️",
    prerequisites: ["digital-forensics-basics", "quiet-installer"],
    tasks: [
      {
        type: "reading" as const,
        id: "downloads-folder-r1",
        heading: "The Case Letter",
        content: `**What this room is.** A Windows investigation worked from NTFS file-system metadata: the Master File Table, the USN change journal and Prefetch, read with Eric Zimmerman's MFTECmd and PECmd on an analysis workstation.
By the end you will be able to take a KAPE collection from a laptop with no EDR timeline and prove, record by record, what was downloaded, what came out of it, what ran, what was deleted, and which file lies about its age.

**From:** Priya Raman, Incident Response Lead, NexaCorp Financial Ltd.
**To:** you
**Case:** IR-2611-0418, FIN-LT-114

Morning. I need your hands on this one before noon.

**The host.** FIN-LT-114 is a Windows 11 laptop in Accounts Payable, used by Martina Kovac. Accounts Payable releases supplier payments, so this laptop matters more than its price suggests. Its Defender for Endpoint sensor stopped reporting on 15 November after a failed platform update, so there is no EDR timeline. What we have is what NTFS kept.

**What we know.**
- Monday 23 November: the perimeter firewall flagged FIN-LT-114 for HTTPS sessions to a domain registered on 9 November, starting on the 18th, every morning soon after logon.
- Martina remembers an email from "Halden Freight" (a real supplier) on Wednesday the 18th with a link to an invoice portal. The invoice came as a ZIP; she opened what looked like a PDF inside and nothing appeared. Her Downloads folder is empty today, and she says she did not empty it.
- Tuesday 24 November, 10:09 UTC: Joel Achterberg (IR) ran KAPE on the laptop through the remote-management agent and collected the $MFT, the $LogFile, the USN journal and the Prefetch folder. The laptop is still on the network.

**What I need from you, in this order.**
1. The download: the file, its exact size, and where the browser said it came from.
2. What came out of it, even though it is gone.
3. What ran, and when it first ran (UTC).
4. When the files were deleted and how, and whether anything left behind lies about its dates.
5. ATT&CK, and a finding Payments Operations can act on.

**The evidence** is mounted read-only at /cases/downloads-folder. Start with README.txt. In short:
- FIN-LT-114/C/$MFT: the Master File Table.
- FIN-LT-114/C/$Extend/$UsnJrnl%3A$J: the USN journal's $J stream (KAPE writes the colon as %3A).
- FIN-LT-114/C/Windows/Prefetch/: the prefetch files.
- FIN-LT-114/C/$LogFile and notes/LogFile_notes.txt: Joel's note on what the $LogFile covers.

**Time.** NTFS stores UTC and the tools print UTC. London is on UTC in November, so local and UTC agree here; answer in UTC anyway.

**Rules of the house.** Work on the copy; scratch files go to /tmp. Do not browse to anything you find. And on this workstation's shell, a name that starts with $ must be quoted: \`'FIN-LT-114/C/$MFT'\`, or the shell reads \`$MFT\` as an empty variable.`,
      },
      {
        type: "reading" as const,
        id: "downloads-folder-r2",
        heading: "Your Tools, Part 1: The MFT, $SI and $FN, Alternate Data Streams and MFTECmd",
        content: `**What this reading covers.** How NTFS records every file in the Master File Table (MFT), the attributes inside a record (the two sets of timestamps, the names, the data and the alternate data streams), and how MFTECmd turns the whole table into a CSV, column by column.
After it you will be able to find any file, live or deleted, in an MFT CSV, read its two sets of timestamps without mixing them up, and pull the Mark of the Web out of a record. The examples use another host, BRK-LT-07, and other names.

### The MFT: one record per file

NTFS (New Technology File System) keeps a table of every file and folder on the volume in a file called $MFT. Each row is a **FILE record**, normally 1024 bytes, that starts with the signature \`FILE\`. Think of a library's card catalog: one card per book, cards in numbered slots. The slot number is the **entry number**; when a card is thrown away and the slot reused for a new book, the card gets a new edition number, the **sequence number**. Entry and sequence together (written 51220-4) are a file's identity: a reference to 51220-3 no longer points at the file that lives in 51220-4.

The first sixteen entries are reserved for NTFS: 0 $MFT, 1 $MFTMirr, 2 $LogFile, 3 $Volume, 4 $AttrDef, 5 the root folder (shown as \`.\`), 6 $Bitmap, 7 $Boot, 8 $BadClus, 9 $Secure, 10 $UpCase, 11 $Extend (which holds $UsnJrnl, $ObjId, $Quota and $Reparse); 12 to 15 are kept free for future use.

**Deleting a file does not erase its record.** NTFS clears the record's in-use flag, adds one to its sequence number and marks the entry free in $Bitmap. Every attribute stays readable until a new file is given that entry. On a busy laptop that can be minutes or months.

### Attributes inside a record

| Type | Attribute | What it holds |
|---|---|---|
| 0x10 | $STANDARD_INFORMATION ($SI) | four timestamps, the DOS attributes (Hidden, System, Archive...), a security id, the file's last USN |
| 0x30 | $FILE_NAME ($FN) | the name, the parent folder's entry and sequence, and four more timestamps; one per name (a long Win32 name and a short 8.3 DOS name can both exist) |
| 0x40 | $OBJECT_ID | a GUID the link-tracking service gives a file that a shortcut points at |
| 0x80 | $DATA | the content: unnamed for the file itself, named for an alternate data stream |
| 0x90, 0xA0 | $INDEX_ROOT, $INDEX_ALLOCATION | a folder's index of its children ($I30) |

Small data (up to about 700 bytes) is **resident**: it sits inside the record itself. Larger data is **non-resident**: the record holds data runs, the cluster ranges where the content lives on disk. A Zone.Identifier stream is a few hundred bytes, so it is almost always resident, and survives in the record after the file is deleted.

### Two sets of timestamps: $SI and $FN

Both attributes carry four times, often called MACB: **M**odified (content written), **A**ccessed, **C**hanged (the MFT record itself changed) and **B**orn (created). They are stored as Windows FILETIMEs: 100-nanosecond ticks since 1601, in UTC, which is why tools print seven decimal places.

| Event | $SI | $FN |
|---|---|---|
| File created | all four = now | all four = now |
| Content written | M, C (and A if last-access updates are on) | unchanged |
| Renamed, or moved within the volume | C | copied from $SI at that moment |
| Copied to a new file | B = now, M kept from the source | all four = now |
| Extracted from a ZIP by Explorer | B = now, M = the archive's stored time | all four = now |
| A program sets the times (SetFileTime, PowerShell's \`.CreationTime\`) | whatever it asks for; C = now | unchanged |

The rule to remember: **$SI is what Explorer shows and what any program with write access can set; $FN is written by the kernel when the file is created, renamed or moved.** When the two disagree, ask which event in the table explains it. Last-access updates are often disabled (\`fsutil behavior query disablelastaccess\`), so do not build a case on A.

Explorer's extraction also applies the DOS attributes stored for each file in the ZIP (read-only, Hidden), so an archive can deliver a file that is already Hidden: SiFlags shows \`Hidden|Archive\`, and Explorer's default view does not list it.

### Alternate data streams and the Mark of the Web

A named $DATA attribute is an **alternate data stream** (ADS): \`helper.zip:Zone.Identifier\`. A browser that saves a file from the internet writes one called Zone.Identifier, the **Mark of the Web** (MOTW), which Windows checks before opening the file:

\`\`\`
[ZoneTransfer]
ZoneId=3
ReferrerUrl=https://portal.vendor.example/get
HostUrl=https://cdn.vendor.example/helper.zip
\`\`\`

- **ZoneId**: 0 Local Machine, 1 Local Intranet, 2 Trusted Sites, 3 Internet, 4 Restricted Sites.
- **HostUrl**: the address the file itself came from. **ReferrerUrl**: the page the user was on.
- Outlook writes only \`ZoneId=3\` on saved attachments.
- **Explorer propagates it.** Files extracted from an archive that carries MOTW get their own Zone.Identifier with \`ZoneId=3\` and \`ReferrerUrl=\` the archive's local path, not the original URL. The original HostUrl lives only on the archive's stream. Some third-party extractors do not propagate it at all, which is why attackers like them.
- A file written by a program on the machine (not downloaded) has no Zone.Identifier.

### MFTECmd: the whole table as CSV

\`\`\`
MFTECmd -f '/cases/brk/C/$MFT' --csv /tmp --csvf mft.csv     # every record, one row per name and stream
MFTECmd -f '/cases/brk/C/$MFT' --de 51220                     # one record in full, attribute by attribute
MFTECmd -f '/cases/brk/C/$MFT' --csv /tmp --csvf mft.csv --dr # also save resident data as .bin files
\`\`\`

\`--at\` fills every 0x30 column (by default they are empty unless they differ from 0x10), \`--sn\` adds rows for 8.3 names, \`--ir\` adds the resident data as columns. The console prints \`FILE records found: N (Free records: M)\`: in-use and deleted records. On this workstation the output goes to /tmp (sub-folders are not available: \`--csv /tmp\`, and name the file with \`--csvf\`).

The CSV's columns, in order:

| Columns | Hold |
|---|---|
| EntryNumber, SequenceNumber, InUse | the record's identity; a deleted record says InUse False and shows the sequence NTFS already bumped |
| ParentEntryNumber, ParentSequenceNumber, ParentPath, FileName, Extension | where it lives; ParentPath starts with \`.\` for the volume root |
| FileSize, ReferenceCount, ReparseTarget, IsDirectory | size of the unnamed $DATA (or of the stream, on an ADS row), hard links, junction target |
| HasAds, IsAds | a file with streams has HasAds True; each stream gets its own row, \`name:stream\`, with IsAds True |
| SI<FN, uSecZeros, Copied | MFTECmd's three timestamp flags (below) |
| SiFlags, NameType | $SI attributes joined with \`|\` (\`Hidden|Archive\`); Windows, Dos, DosWindows or Posix |
| Created0x10, Created0x30, LastModified0x10/0x30, LastRecordChange0x10/0x30, LastAccess0x10/0x30 | 0x10 = $SI, 0x30 = $FN |
| UpdateSequenceNumber, LogfileSequenceNumber, SecurityId, ObjectIdFileDroid, LoggedUtilStream | the file's last USN, the record's $LogFile LSN, links into $Secure and $ObjId |
| ZoneIdContents | the Zone.Identifier text, on the stream's row |
| SourceFile, ParseErrors, ResidentDataDecoded | which $MFT, damage found, and decoded Recycle Bin \`$I\` files |

**The three flags.** **SI<FN** is True when Created0x10 is earlier than Created0x30. **uSecZeros** is True when the $SI created or modified time has a zero millisecond part (\`.000xxxx\`). **Copied** is True when the $SI modified time is earlier than the $SI created time. Each one has innocent causes, listed in Part 3.

### Reading the CSV with text tools

\`\`\`
$ grep -i 'helper' /tmp/mft.csv | cut -d, -f1-9,14
88412,5,True,88390,2,.\\Users\\j.osei\\AppData\\Local\\Vendor,helper.exe,.exe,412672,False
$ awk -F, '$15=="True"' /tmp/mft.csv | cut -d, -f7,20,21    # SI<FN rows: name, Created0x10, Created0x30
\`\`\`

- **ZoneIdContents spans several lines.** The stream's text has its own line breaks, kept inside one quoted CSV field, so \`grep 'Zone.Identifier'\` shows only the first line. Use \`grep -A3\`, or \`--de\` on the entry.
- **Names with commas are quoted**, which shifts \`cut -d,\` fields on that row only. Check odd rows with \`--de\`.
- **Rows end with CRLF**, and the file starts with a byte-order mark: anchor on \`^88412,\` rather than on the end of a line.
- **Free records come after all the in-use ones**, so a deleted file appears far down the file, away from its old neighbors.

### Why this matters in an investigation

- **The question it answers:** when did this file really arrive, and where did it come from?
- **Where it shows in evidence:** MFTECmd's Created0x10 against Created0x30, the SI<FN and uSecZeros flags, and the Zone.Identifier stream with ZoneId, HostUrl and ReferrerUrl.
- **What you do next:** take the entry number into the change journal, and the HostUrl into the proxy logs.
- **Classic pitfall:** trusting the date Explorer shows, which is the $SI date a timestomp rewrites; or reading a missing Zone.Identifier as proof the file never came from the internet, when not every tool writes or keeps it.`,
        image: {
          src: "/lesson-images/ntfs/mft-record-attributes.svg",
          alt: "One 1024-byte MFT FILE record from host BRK-LT-07, attribute by attribute: the header with entry 88412, sequence 5 and the InUse flag; STANDARD_INFORMATION with created, modified and accessed times of 2023-02-07 11:20:00.0000000 but a record-changed time of 2026-03-11; FILE_NAME with all four times on 2026-03-11 and the parent reference; the unnamed DATA attribute with its data run; and a resident Zone.Identifier stream with ZoneId, ReferrerUrl and HostUrl. On the right, the MFTECmd columns each part becomes, including the SI<FN, uSecZeros and Copied flags and the separate row for the stream.",
          caption: "One record, two sets of timestamps: $SI is what programs can set, $FN is what the kernel wrote.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On BRK-LT-07, a row shows `IsAds True`, `FileName report.zip:Zone.Identifier` and `FileSize 214`. What is 214?",
          options: [
            "The size of report.zip in bytes",
            "The size of the Zone.Identifier stream's text in bytes",
            "The number of clusters report.zip occupies",
            "The length of the HostUrl",
          ],
          answer: 1,
          explanation: "MFTECmd writes one row per alternate data stream, and on that row FileSize is the stream's own size; the archive's size is on its main row (IsAds False). Clusters appear only in the data runs of `--de`, never in FileSize. The HostUrl is one line inside the stream, so it is shorter than the whole stream.",
        },
      },
      {
        type: "question" as const,
        id: "downloads-folder-q1",
        question: "On BRK-LT-07, a deleted DLL in an extracted folder shows `uSecZeros True`, `Copied True` and `SI<FN False`; its LastModified0x10 is `2026-03-10 18:04:26.0000000` and its Created0x10 is the extraction moment. What best explains the row?",
        options: [
          "Timestomping: whole-second times are the mark of a timestomp tool",
          "The file was extracted from a ZIP: Explorer set the modified time from the archive, whose times have two-second resolution",
          "The file was copied from a network share, which always zeroes sub-seconds",
          "NTFS rounds the times of deleted records to whole seconds",
        ],
        answer: 1,
        explanation: "Extraction makes a new file (created = now) and then sets its modified time from the archive entry; ZIP stores DOS times with two-second resolution, so the modified time is earlier than the creation and has zero sub-seconds: Copied and uSecZeros, with SI<FN False because the creation time is real. A timestomp would normally push the created time back too (SI<FN True). A copy keeps the source's full-precision modified time, so it sets Copied but not uSecZeros. NTFS does not change a record's times when it frees it.",
        xp: 30,
      },
      DOWNLOADS_FOLDER_M1,
      {
        type: "reading" as const,
        id: "downloads-folder-r3",
        heading: "Your Tools, Part 2: The USN Change Journal",
        content: `**What this reading covers.** The USN change journal: what NTFS writes to it, what each update reason means, the patterns that downloads, extraction, saving, renaming and deleting leave, and how MFTECmd turns it into a CSV that joins with the MFT.
After it you will be able to rebuild a file's life from the journal, tell a Recycle Bin deletion from a permanent one, and name a file whose MFT record has already been reused. The examples use host BRK-LT-07.

### What the journal is

The **Update Sequence Number (USN) journal** is NTFS's change log. Every time a file is created, written, renamed, has its times or attributes changed, gains a stream or is deleted, NTFS appends a record to the stream \`$J\` of the file \`$Extend\\$UsnJrnl\`. Where the MFT is a building's directory board (who is in which office now), the journal is the reception logbook (who came, who moved, who left, and when).

- The journal has a **maximum size** (\`fsutil usn queryjournal C:\` shows it; Windows picks the default from the volume size, and 32 MB is a common maximum on Windows 10 and 11 system volumes). When it is full, the oldest records are dropped. On a busy laptop that is days to a few weeks.
- The **USN** of a record is its byte offset in $J, so USNs only grow, and the $SI of a file holds the USN of its latest record.
- The stream is **sparse**: the dropped part reads as zeros. Collection tools copy the live part.

A record (USN_RECORD_V2) holds: the file's entry and sequence (FileReferenceNumber), the parent folder's (ParentFileReferenceNumber), the USN, a UTC TimeStamp, the **Reason** flags, the file's attributes and its **name at that moment**. It does not hold a path, a size or the content.

### Update reasons

| Reason | Means |
|---|---|
| FileCreate | the file or folder was created |
| DataExtend, DataOverwrite, DataTruncation | the content grew, was overwritten, was cut |
| NamedDataExtend, NamedDataOverwrite, NamedDataTruncation | the same, for an alternate data stream |
| StreamChange | a named stream was added or removed |
| RenameOldName, RenameNewName | a rename or move: two records, the old name and parent, then the new ones |
| BasicInfoChange | times or attributes were set (SetFileTime, attrib, an extractor setting times) |
| SecurityChange, EaChange, ObjectIdChange, ReparsePointChange, HardLinkChange | permissions, extended attributes, object id, reparse point, hard links |
| IndexableChange, CompressionChange, EncryptionChange, IntegrityChange, TransactedChange | the matching attribute or state changed |
| FileDelete | the file was deleted |
| Close | the handle that made the changes was closed |

Reasons **accumulate per open handle**: while a program writes, NTFS writes a record each time a new reason appears, each carrying all reasons so far, and a last one with Close. So \`FileCreate\`, then \`DataExtend|FileCreate\`, then \`DataExtend|FileCreate|Close\` is one creation. MFTECmd writes the flags in the order of their values, joined with \`|\`.

### The patterns

| Activity | What the journal shows |
|---|---|
| Browser download | \`Unconfirmed 50117.crdownload\` FileCreate and DataExtend, then RenameOldName and RenameNewName to the real name, then StreamChange and NamedDataExtend for Zone.Identifier |
| Explorer's Extract All | the folder (FileCreate), then each file: FileCreate, DataExtend, **BasicInfoChange** (times from the archive), then its propagated Zone.Identifier |
| Office save | an owner file \`~$name.xlsx\` created (Hidden), a temp file written, the original renamed away, the temp renamed to the original name, the old copy deleted, the owner file deleted |
| Delete in Explorer (Recycle Bin) | RenameOldName in the old folder, RenameNewName as \`$R\` plus six characters in \`$Recycle.Bin\\<SID>\`, and a new \`$I\` file holding the original path, size and deletion time. No FileDelete until the bin is emptied |
| Shift+Delete, \`del\`, \`Remove-Item\`, a script | a single \`FileDelete|Close\`; for a folder, its files first, then the folder |
| Timestomp | \`BasicInfoChange\` and \`BasicInfoChange|Close\` on a file with no data change around it |

None of these is suspicious on its own. A week of a laptop's journal holds hundreds of deletions (browser cache, Office temp files, Windows Update's downloads) and plenty of BasicInfoChange (extractors, sync clients). Names, folders, timing and sequence make the difference.

### MFTECmd on the journal

\`\`\`
MFTECmd -f '/cases/brk/C/$Extend/$UsnJrnl%3A$J' -m '/cases/brk/C/$MFT' --mno --csv /tmp --csvf usn.csv
\`\`\`

The columns: **Name, Extension, EntryNumber, SequenceNumber, ParentEntryNumber, ParentSequenceNumber, ParentPath, UpdateSequenceNumber, UpdateTimestamp, UpdateReasons, FileAttributes, OffsetToData, SourceFile**. Without \`-m\`, ParentPath is empty; with \`-m\` the $MFT fills it in (and rewinds renamed folders through the journal), and \`--mno\` skips writing the $MFT's own CSV again.

\`\`\`
$ grep ',51220,' /tmp/usn.csv | cut -d, -f1,3,4,9,10
Unconfirmed 50117.crdownload,51220,4,2026-03-09 15:02:11.4031122,FileCreate
report.zip,51220,4,2026-03-09 15:02:13.0118800,RenameNewName
report.zip,51220,4,2026-03-10 08:41:57.9930211,FileDelete|Close
\`\`\`

### Joining the journal with the MFT

- **Join on the entry number, read the sequence.** A journal record says which file existed at that moment (51220-4). The MFT says what is in entry 51220 now: the same file (51220-4, in use), the same file deleted (51220-5, InUse False: NTFS bumped the sequence when it freed the record), or a different file that took the entry (51220-5, in use, another name).
- **The journal remembers names the MFT has lost.** When an entry is reused, the old name, parent and times are gone from $MFT but every journal record written before the reuse still names it.
- **A folder's entry is a filter.** Every file created in a folder carries that folder's entry as ParentEntryNumber: \`grep ',<entry>,'\` lists its children, even after the folder is deleted.
- **Times are when the change was logged**, to the 100 nanoseconds. A burst of deletions a few milliseconds apart is a program, not a person clicking.

### Why this matters in an investigation

- **The question it answers:** what happened to a file that is no longer there: was it renamed, recycled or deleted, and when?
- **Where it shows in evidence:** $J rows with EntryNumber, SequenceNumber, ParentPath and UpdateReasons (FileCreate, RenameOldName, RenameNewName, FileDelete).
- **What you do next:** join the journal to the MFT on entry and sequence, and read the $I file for anything recycled.
- **Classic pitfall:** reading silence as innocence. The journal has a size cap, so the oldest records may simply have rolled out.`,
        image: {
          src: "/lesson-images/ntfs/usn-file-lifecycle.svg",
          alt: "The life of one download on host BRK-LT-07 in the USN journal: the browser writes Unconfirmed 50117.crdownload (FileCreate, DataExtend|FileCreate, DataExtend|FileCreate|Close), renames it to report.zip (RenameOldName, RenameNewName), writes its Zone.Identifier stream (StreamChange, NamedDataExtend), and has its times set (BasicInfoChange). Then two endings: through the Recycle Bin as a rename to $R7KD2QX.zip in $Recycle.Bin with a $I file beside it and no FileDelete, or deleted outright with one FileDelete|Close. Underneath, the MFT entry 51220: in use with sequence 4, free with sequence 5 after the delete, then reused by a cache file that keeps sequence 5 while the old name survives only in the journal.",
          caption: "The journal tells the story; the MFT shows the last chapter.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On BRK-LT-07 the journal shows `invoice.pdf` with RenameOldName in Downloads, then RenameNewName as `$RH31KQ2.pdf` under `$Recycle.Bin\\S-1-5-21-...-1104`, and a new `$IH31KQ2.pdf` beside it. Nothing else follows. What happened to the file?",
          options: [
            "It was permanently deleted with Shift+Delete",
            "It was moved to the Recycle Bin and is still there",
            "It was renamed by a script to hide it",
            "It was overwritten and then deleted",
          ],
          answer: 1,
          explanation: "A Recycle Bin deletion is a rename into $Recycle.Bin as $R plus six characters, with a $I file that stores the original path, size and deletion time; there is no FileDelete until the bin is emptied. Shift+Delete leaves a single FileDelete|Close and nothing in the Recycle Bin. A script renaming a file would not create the $I companion. Overwriting would show DataOverwrite or DataTruncation records.",
        },
      },
      {
        type: "question" as const,
        id: "downloads-folder-q2",
        question: "On BRK-LT-07 the MFT row for entry 73311 reads `73311,9,True,...,f_00a1c4`, a Chrome cache file. The journal has `budget.xlsx,73311,8,...,FileCreate` on Monday and `budget.xlsx,73311,8,...,FileDelete|Close` on Tuesday. What is the right reading?",
        options: [
          "The journal is corrupt: entry 73311 cannot be both budget.xlsx and a cache file",
          "budget.xlsx was entry 73311 with sequence 8; it was deleted, NTFS bumped the sequence to 9, and a cache file later took the entry",
          "The cache file was renamed to budget.xlsx and back",
          "budget.xlsx is still on disk under the name f_00a1c4",
        ],
        answer: 1,
        explanation: "Entry plus sequence identifies a file. Sequence 8 was budget.xlsx until its deletion; freeing the record bumped it to 9, and the new file that took the entry kept 9. A rename would appear as RenameOldName and RenameNewName records, not as FileCreate and FileDelete. The cache file's content has nothing to do with the spreadsheet: only the slot was reused. Nothing is corrupt; the two sources describe different moments.",
        xp: 30,
      },
      DOWNLOADS_FOLDER_M2,
      {
        type: "reading" as const,
        id: "downloads-folder-r4",
        heading: "Your Tools, Part 3: Prefetch, PECmd, and How to Spot a Timestomp",
        content: `**What this reading covers.** Windows Prefetch as evidence of execution, how to read PECmd's output line by line, and a method for deciding whether a file's timestamps were changed, including the innocent things that look like it.
After it you will be able to prove that a program ran and when, find the files it touched in its first seconds, and argue a timestomp from three independent sources instead of one flag. The examples use host BRK-LT-07.

### Prefetch: what Windows remembers about every program it starts

To start programs faster, Windows watches the first seconds of each launch and saves what it loaded in \`C:\\Windows\\Prefetch\\<EXE>-<HASH>.pf\`. Think of a gym's sign-in sheet: it does not say what you did inside, but it proves you came, how many times, and when.

- **On by default on Windows clients** (\`EnablePrefetcher\` = 3 under \`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters\`); often off on servers.
- **The name**: the executable's name in capitals, a dash, and an eight-digit hex hash of its path. The same program run from two folders gets two files. For hosting programs (\`rundll32.exe\`, \`dllhost.exe\`, \`mmc.exe\`) the hash also covers the command line, so each DLL or snap-in they host gets its own file: one run of one DLL by rundll32 is easy to isolate.
- **Formats**: version 17 (XP), 23 (Vista, 7), 26 (8, 8.1), 30 (Windows 10 and 11; 31 on some recent Windows 11 builds). Since Windows 10 the files are compressed (signature \`MAM\`), so \`strings\` and \`grep\` on a .pf find nothing. Use PECmd.
- **Contents**: a run count, the **last eight run times** (one before Windows 8), the volumes, and the directories and files referenced in roughly the first ten seconds after start.
- **Limits**: about 1024 files on Windows 8 and later (128 on 7); the oldest are replaced. The .pf is written about ten seconds after the program starts.

### PECmd, line by line

\`\`\`
$ PECmd -f /cases/brk/C/Windows/Prefetch/HELPER.EXE-5B2E77A1.pf
Created on: 2026-03-09 15:04:21          the .pf file's own times: about 10 s after the FIRST run
Modified on: 2026-03-11 08:02:37         ... and after the LAST run
Last accessed on: 2026-03-12 09:00:03
Executable name: HELPER.EXE
Hash: 5B2E77A1
File size (bytes): 9,412
Version: Windows 10 or Windows 11
Run count: 3
Last run: 2026-03-11 08:02:27
Other run times: 2026-03-10 08:05:51, 2026-03-09 15:04:11
#0: Name: \\VOLUME{01dab3c2...-6a1f02bc} Serial: 6A1F02BC Created: 2025-01-15 09:12:40 Directories: 9 File references: 21
Directories referenced: 9
00: \\VOLUME{01dab3c2...-6a1f02bc}\\USERS\\J.OSEI\\APPDATA\\LOCAL\\VENDOR
Files referenced: 21
01: \\VOLUME{01dab3c2...-6a1f02bc}\\USERS\\J.OSEI\\APPDATA\\LOCAL\\VENDOR\\HELPER.EXE (Executable: True)
05: \\VOLUME{01dab3c2...-6a1f02bc}\\USERS\\J.OSEI\\APPDATA\\LOCAL\\TEMP\\X1.TMP (Keyword: True)
\`\`\`

- **Run count** and **Last run** are what you quote. With a run count of 1, Last run is also the first run. With more, the oldest of the (up to eight) times is the earliest run Windows still remembers, and **Created on** (about ten seconds after the first run that created the file) is a cross-check.
- **Files referenced** is the gold: a DLL loaded from Downloads, a file written in AppData, a script read from Temp. PECmd highlights paths containing \`temp\` or \`tmp\` (\`-k\` adds your own keywords).
- \`PECmd -d DIR\` processes a whole folder; \`-q\` drops the details. On this workstation, pipe it through grep: \`PECmd -d DIR | grep -i -e '^Processing' -e 'name.dll'\` shows which file mentions a name.
- **Absence is not proof.** No .pf can mean prefetch was off, the file was evicted, or someone deleted it (which itself leaves FileDelete in the journal).

### Spotting a timestomp: the method

A **timestomp** is changing a file's timestamps so it blends in: a dropped program dated like the legitimate files beside it. MITRE ATT&CK calls it Indicator Removal: Timestomp. Do not decide on one flag; collect three sources.

1. **The flags.** In the MFT CSV, filter \`SI<FN\` True (\`awk -F, '$15=="True"'\`), then look at uSecZeros. Whole-second $SI times (\`03:12:45.0000000\`) are typical of scripts and tools that set a date from a string.
2. **The record-change time.** Most scripts set created, modified and accessed through SetFileTime; the $SI record-change time (LastRecordChange0x10) then moves to the moment of the change, later than the other three. Tools that call NtSetInformationFile can set it too, so its absence proves nothing.
3. **The journal.** Find the file's \`BasicInfoChange\` record: it is the moment the times were set, whatever they were set to. Compare its FileCreate with the claimed creation.
4. **Execution and neighbors.** A first prefetch run long after the claimed birth date, no Zone.Identifier on a program that claims to be an installed component, and a date that matches a neighbor to the second but not to the 100 nanoseconds.

**Innocent look-alikes**, which you must be able to name:

| Looks like | Innocent cause | Tell |
|---|---|---|
| SI<FN True | Windows servicing and some installers set the creation time to the build date | in WinSxS or Program Files, written by TiWorker or an installer, ordinary sub-seconds |
| uSecZeros and Copied | extracted from a ZIP (two-second DOS times) | in the extracted folder, BasicInfoChange right after FileCreate |
| uSecZeros and Copied | a sync client (OneDrive) setting the modified time from the cloud copy | in the synced folder, documents, created moments earlier |
| Copied alone | a copy keeps the source's modified time | full-precision times, no BasicInfoChange |

**Stronger timestomps.** Some tools also defeat $FN: they set $SI, move the file to another folder and back (a move copies $SI into $FN), then set $SI again. The journal still shows RenameOldName and RenameNewName pairs around BasicInfoChange, at the real time.

### Where $LogFile fits

$LogFile is NTFS's transaction log: every metadata change is written there before it is applied, so the volume can recover after a crash. It is fixed-size and circular (64 MiB is typical), so on a working laptop it covers hours, not days. Parse it when the event is very recent; otherwise the MFT and the journal are your sources.

### Mapping a download-and-run case to ATT&CK (v19)

MITRE ATT&CK gives each behavior a technique ID, and a sub-technique after the dot names one specific form. These are the entries a download-and-run case like this one draws on, with the look-alikes you must not confuse them with:

| ID | Name | What it covers |
|---|---|---|
| T1204.001 | User Execution: Malicious Link | The user clicks a link; the click itself is the execution |
| T1204.002 | User Execution: Malicious File | The user opens a file, such as a shortcut or document, and that runs code |
| T1218.011 | System Binary Proxy Execution: Rundll32 | rundll32.exe is used to run an attacker's DLL |
| T1564.001 | Hide Artifacts: Hidden Files and Directories | Setting the Hidden attribute so a file drops out of normal folder views |
| T1070.006 | Indicator Removal: Timestomp | Changing a file's timestamps to blend in |
| T1070.004 | Indicator Removal: File Deletion | Deleting the tools and files used, to remove evidence |
| T1036.005 | Masquerading: Match Legitimate Resource Name or Location | Naming or placing a file like a legitimate one |
| T1036.007 | Masquerading: Double File Extension | A name such as invoice.pdf.lnk that hides the real type |

In ATT&CK v19, Hide Artifacts and Indicator Removal sit in the Stealth tactic (TA0005).

### Why this matters in an investigation

- **The question it answers:** did this program run, when, what did it touch, and were its dates forged?
- **Where it shows in evidence:** PECmd's run count, last run times and loaded-files list; the journal's BasicInfoChange; the MFT flags.
- **What you do next:** write the real times into the timeline and mark the forged ones, citing all three sources.
- **Classic pitfall:** calling a timestomp on one flag, or expecting Prefetch on Windows Server, where it is off by default.`,
        checkpoint: {
          question: "On BRK-LT-07 you find two prefetch files for RUNDLL32.EXE with different hashes. What does that most likely mean?",
          options: [
            "One of them is fake, because Windows keeps exactly one prefetch file per executable name",
            "rundll32 hosted two different DLLs: its prefetch hash includes the command line",
            "rundll32.exe was started from two different volumes with the same folder path",
            "The second file is a copy that the collection tool left behind in the folder",
          ],
          answer: 1,
          explanation: "For hosting programs such as rundll32, dllhost and mmc, the prefetch hash includes the command line, so each DLL or snap-in gets its own .pf; that is what lets you isolate one malicious run among many benign ones. Windows keeps one file per path and hash, not per name. Two volumes would give different device paths and different hashes, but the common reason is the command line. Collection copies keep the original names; they do not create new hashes.",
        },
      },
      {
        type: "matching" as const,
        id: "downloads-folder-mt1",
        heading: "Which Artifact Proves It?",
        instructions: "Match each fact you need in an NTFS case to the artifact field that records it.",
        pairs: [
          { id: "a", left: "The URL a downloaded archive came from", right: "The archive's Zone.Identifier stream: HostUrl (ZoneIdContents)" },
          { id: "b", left: "The name of a deleted file whose MFT entry was reused", right: "USN journal records with the old entry and sequence" },
          { id: "c", left: "That a program ran, how often and when", right: "Prefetch: Run count and Last run" },
          { id: "d", left: "The real creation time of a timestomped file", right: "$FILE_NAME Created0x30, and the journal's FileCreate" },
          { id: "e", left: "The moment a file's times were changed", right: "The journal's BasicInfoChange record" },
          { id: "f", left: "Whether a file went to the Recycle Bin or was deleted outright", right: "RenameNewName into $Recycle.Bin versus a single FileDelete|Close" },
          { id: "g", left: "The DLL a hosting program loaded in its first seconds", right: "Prefetch: Files referenced" },
        ],
        explanation: "Each fact has one place that records it directly. HostUrl exists only in the archive's own stream (extracted files point at the archive). A reused entry's MFT row shows the new file, so the old name is in the journal. Prefetch proves execution and lists the files touched at start. $FN and FileCreate keep the real birth when $SI is changed, and BasicInfoChange dates the change. Recycle Bin deletions are renames; permanent ones are FileDelete.",
        xp: 40,
      },
      DOWNLOADS_FOLDER_M3,
      DOWNLOADS_FOLDER_M4,
      DOWNLOADS_FOLDER_M5,
      {
        type: "ordering" as const,
        id: "downloads-folder-o1",
        heading: "Rebuild the Timeline",
        instructions: "Put FIN-LT-114's events of 18 November in the order they happened (UTC).",
        items: [
          { id: "e", text: "The dropped program's $SI times are set back to June 2025 (BasicInfoChange)" },
          { id: "b", text: "Explorer extracts the archive into a folder (FileCreate, BasicInfoChange, Zone.Identifier)" },
          { id: "g", text: "Chrome's cache reuses the shortcut's MFT entry" },
          { id: "a", text: "Chrome writes Unconfirmed 412873.crdownload and renames it to the ZIP" },
          { id: "d", text: "The DLL writes OneDriveUpdateCore.exe and starts it" },
          { id: "f", text: "The shortcut, the DLL, the folder and the ZIP are deleted (FileDelete|Close)" },
          { id: "c", text: "rundll32.exe runs the DLL (RUNDLL32.EXE-4C9A1F27.pf, run count 1)" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g"],
        explanation: "Download at 09:38:12, extraction at 09:40:58, the rundll32 run at 09:41:22, the dropped program written at 09:41:29 and started at 09:41:33, its dates changed at 09:58:47, the cleanup at 10:02:51 and the entry reuse at 10:14:08. The program cannot be dropped before the DLL runs, and the timestomp comes before the cleanup, which removed the evidence of the delivery but not the program it left.",
        xp: 40,
      },
    ],
  },
];
