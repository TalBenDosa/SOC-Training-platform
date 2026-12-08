/**
 * memory-disk-forensics (variety audit).
 *  mdf-m2 (SIGNATURE) The Log Was Cleared: Rebuild the Night From What Is Left. Parsed
 *    output from one server's triage collection (EvtxECmd, PECmd, AmcacheParser, MFTECmd on
 *    $J, the TaskScheduler Operational log): who cleared the log, what ran before, what it
 *    left. Replaces mdf-m1 and mdf-q3. The workstation version (machine image with the raw
 *    hives and evtx) needs a shared registry entry and is listed as deferred.
 *  mdf-m3 Contain or Preserve, written: the live-response order for a host encrypting a
 *    share, as a short plan. Replaces mdf-o1 and mdf-q1.
 */
import type { MissionTask } from "../types";

const SEC = [
  "EvtxECmd.exe -f Security.evtx --csv out  (HMT-FS02, collected 2026-04-18 06:40 UTC)",
  "",
  "RecordNumber,TimeCreated,EventId,Provider,UserName,PayloadData1",
  "1,2026-04-18 02:14:09.4471,1102,Microsoft-Windows-Eventlog,HMT\\adm-jkaur,SubjectLogonId: 0x8F21A3",
  "2,2026-04-18 02:14:31.0120,4634,Microsoft-Windows-Security-Auditing,HMT\\adm-jkaur,LogonType 10  TargetLogonId: 0x8F21A3",
  "3,2026-04-18 06:31:02.8810,4624,Microsoft-Windows-Security-Auditing,HMT\\ir-collector,LogonType 3",
].join("\n");

const PF = [
  "PECmd.exe -f C:\\Windows\\Prefetch\\RCL.EXE-6B1F0C2D.pf",
  "",
  "Executable name: RCL.EXE",
  "Hash: 6B1F0C2D",
  "File size (bytes): 58,412",
  "Version: Windows 10 or Windows Server 2016",
  "",
  "Run count: 3",
  "Last run: 2026-04-18 02:09:51",
  "Other run times: 2026-04-18 01:58:02, 2026-04-17 23:40:15",
  "",
  "Volume information:",
  "#0: Name: \\VOLUME{01d9a41e3c7b2f10-5e8a1c44} Serial: 5E8A1C44 Created: 2023-02-07 10:12:44 Directories: 18 File references: 61",
  "",
  "Files referenced: 61",
  "...",
  "38: \\VOLUME{01d9a41e3c7b2f10-5e8a1c44}\\USERS\\ADM-JKAUR\\APPDATA\\LOCAL\\TEMP\\RCL.EXE (Executable: True)",
  "41: \\VOLUME{01d9a41e3c7b2f10-5e8a1c44}\\USERS\\ADM-JKAUR\\APPDATA\\LOCAL\\TEMP\\RCL.CONF",
  "44: \\VOLUME{01d9a41e3c7b2f10-5e8a1c44}\\SHARES\\COLLECTIONS\\CATALOGUE\\LOANS-2026.XLSX",
].join("\n");

const AM = [
  "AmcacheParser.exe -f Amcache.hve --csv out   (Amcache_UnassociatedFileEntries.csv, one row)",
  "",
  "ProgramName,FileKeyLastWriteTimestamp,SHA1,FullPath,Name,ProductName,Version,Size,IsOsComponent",
  "Unassociated,2026-04-17 23:40:09,5f3c9a0e7d21b84c6a9f0e13d7b2c48a91e6f203,c:\\users\\adm-jkaur\\appdata\\local\\temp\\rcl.exe,rcl.exe,rclone,1.66.0,58412,False",
].join("\n");

const TASK = [
  "EvtxECmd.exe -f Microsoft-Windows-TaskScheduler%4Operational.evtx --csv out",
  "",
  "TimeCreated,EventId,UserName,PayloadData1,PayloadData2",
  "2026-04-17 23:44:02.1180,106,HMT\\adm-jkaur,Task: \\Microsoft\\Windows\\WinSAT\\SyncTask,User: HMT\\adm-jkaur",
  "2026-04-18 01:58:00.0040,200,NT AUTHORITY\\SYSTEM,Task: \\Microsoft\\Windows\\WinSAT\\SyncTask,Action: C:\\Users\\adm-jkaur\\AppData\\Local\\Temp\\sync.cmd",
  "2026-04-18 03:00:00.0110,101,NT AUTHORITY\\SYSTEM,Task: \\Microsoft\\Windows\\WinSAT\\SyncTask,ResultCode: 2147942402 (file not found)",
].join("\n");

const USN = [
  "MFTECmd.exe -f $J --csv out   (filtered: ParentPath contains AppData\\Local\\Temp, 2026-04-18 02:00 to 02:20)",
  "",
  "UpdateTimestamp,Name,Extension,EntryNumber,UpdateReasons,ParentPath",
  "2026-04-18 02:13:51.2204,rcl.conf,.conf,184022,FileDelete|Close,.\\Users\\adm-jkaur\\AppData\\Local\\Temp",
  "2026-04-18 02:13:52.0091,sync.cmd,.cmd,184019,FileDelete|Close,.\\Users\\adm-jkaur\\AppData\\Local\\Temp",
  "2026-04-18 02:13:58.6470,rcl.exe,.exe,184017,FileDelete|Close,.\\Users\\adm-jkaur\\AppData\\Local\\Temp",
].join("\n");

export const MDF_REBUILD: MissionTask = {
  type: "mission",
  id: "mdf-m2",
  heading: "The Log Was Cleared: Rebuild the Night From What Is Left",
  mentor: "Yusra Lindahl, DFIR Analyst",
  story: "HMT-FS02, the Trust's collections file server, was collected at 06:40. Its Security log has one useful record left: the clearing itself. Yusra ran the usual parsers over the triage collection. The attacker cleared one log and deleted three files; the server remembered the rest in places nobody thinks to wipe.",
  objective: "From the parsed collection: who cleared the log and when, what tool ran before it (how often, last when, its hash and real product), the scheduled task it set up, and what was deleted.",
  artifacts: [
    { id: "sec", title: "Security.evtx (EvtxECmd)", format: "mono", body: SEC },
    { id: "pf", title: "Prefetch (PECmd)", format: "mono", body: PF },
    { id: "am", title: "Amcache.hve (AmcacheParser)", format: "mono", body: AM },
    { id: "task", title: "TaskScheduler Operational log (EvtxECmd)", format: "mono", body: TASK },
    { id: "usn", title: "$UsnJrnl:$J (MFTECmd)", format: "mono", body: USN },
  ],
  steps: [
    {
      kind: "fields", id: "clear", xp: 25,
      prompt: "**Start with what the clearing itself recorded.**\n1. Read the 1102 record: the account, the time (UTC) and the logon session.\n2. Find the other record from the same session.",
      artifactIds: ["sec"],
      fields: [
        { id: "who", label: "Account that cleared the Security log", format: "account", accept: ["adm-jkaur", "HMT\\adm-jkaur"], coach: "1102 names the account that cleared the log." },
        { id: "when", label: "When it was cleared (UTC, to the minute)", format: "utc", accept: ["2026-04-18 02:14"], tolerance: 1, coach: "TimeCreated of the 1102 record. EvtxECmd writes UTC." },
        { id: "type", label: "How was that session connected? (LogonType of the same logon id)", format: "choice", options: ["2 Interactive (console)", "3 Network", "10 RemoteInteractive (RDP)", "5 Service"], accept: ["10 RemoteInteractive (RDP)"], coach: "Find the record with the same logon id, 0x8F21A3." },
      ],
      hint: "The clearing is logged in the log it cleared, as record 1.",
      where: "Read record 1 of the cleared log: event 1102 names the account and the time. The next record, with the same logon ID, tells you how that account was signed in.",
      worked: "**adm-jkaur** cleared the log at **02:14 UTC** in logon session 0x8F21A3, which was a **Remote Desktop** session (LogonType 10, logged off at 02:14:31).",
      debrief: "1102 is the attacker's own signature on the erasure: an account, a time and a session to pivot on. Everything that happened in that session before 02:14 is gone from this log, so the time and the account become the window you search for in every other source.",
    },
    {
      kind: "fields", id: "tool", xp: 35,
      prompt: "**What ran before the clearing?** Prefetch and Amcache survive a log clear.\n1. From the Prefetch file: how many times the tool ran and when it last ran.\n2. From Amcache: its SHA1 and the product it really is.",
      artifactIds: ["pf", "am"],
      fields: [
        { id: "runs", label: "Run count", format: "int", accept: ["3"], coach: "PECmd prints Run count near the top." },
        { id: "last", label: "Last run (UTC, to the minute)", format: "utc", accept: ["2026-04-18 02:09"], tolerance: 1, coach: "Last run, not the other run times." },
        { id: "sha1", label: "SHA1 of the executable", format: "hash", accept: ["5f3c9a0e7d21b84c6a9f0e13d7b2c48a91e6f203"], coach: "Amcache records a SHA1 for each executable it saw." },
        {
          id: "product", label: "What is rcl.exe really?", format: "text", accept: ["rclone", "rclone 1.66.0"], coach: "Read ProductName in the Amcache row.",
          traps: [{ value: "rcl.exe", say: "That is the file's name on disk. The ProductName in its version information says what it really is." }],
        },
      ],
      hint: "Prefetch counts runs and keeps the last eight run times; Amcache keeps a hash and version information.",
      where: "The PECmd output gives the run count and the last run time; the Amcache entry for the same path gives the SHA1 and the product name.",
      worked: "rcl.exe ran **3** times, last at **02:09 UTC**, five minutes before the clear. Amcache gives SHA1 **5f3c9a0e7d21b84c6a9f0e13d7b2c48a91e6f203** and ProductName **rclone**: a renamed copy of the file-sync tool attackers use to send data out. Its Prefetch also references RCL.CONF and the LOANS-2026.XLSX catalogue.",
      debrief: "Clearing an event log does not touch Prefetch or the Amcache hive. Together they prove execution: when, how often, from where, and with a hash you can hunt for across the estate. The file list inside the Prefetch entry even shows what the tool opened: here, the loans catalogue on the collections share.",
    },
    {
      kind: "fields", id: "left", xp: 35,
      prompt: "**What did it leave behind?**\n1. In the TaskScheduler log, find the task the account registered (event 106).\n2. In the $J output, list the files deleted just before the log was cleared.",
      artifactIds: ["task", "usn"],
      fields: [
        { id: "task", label: "Scheduled task registered by adm-jkaur (full task path)", format: "text", accept: ["\\Microsoft\\Windows\\WinSAT\\SyncTask", "Microsoft\\Windows\\WinSAT\\SyncTask", "\\Microsoft\\Windows\\WinSAT\\SyncTask\\"], coach: "Event 106 is \"task registered\"; the task path is in PayloadData1." },
        {
          id: "deleted", label: "Files deleted from Temp before the clear (comma-separated names)", format: "set", item: "text", accept: ["rcl.exe", "rcl.conf", "sync.cmd"],
          coach: "Read UpdateReasons: FileDelete marks a deletion.",
        },
      ],
      hint: "The task hides in a Microsoft folder name. The $J deletions all fall between 02:13 and 02:14.",
      where: "TaskScheduler event 106 gives the task path and its action. Filter $J on FileDelete|Close inside the minute before the log was cleared.",
      worked: "Task **\\Microsoft\\Windows\\WinSAT\\SyncTask**, registered at 23:44 and pointing at sync.cmd (it failed at 03:00 because the script was gone). Deleted at 02:13: **rcl.conf, sync.cmd, rcl.exe**, eleven seconds before the log was cleared.",
      debrief: "The night rebuilt from sources the clearing never touched: 23:40 rclone first runs, 23:44 a task is registered under a Microsoft-looking path, 01:58 the task runs it again, 02:09 last run, 02:13 the tool, its config and its script are deleted, 02:14 the Security log is cleared over RDP. The task still exists: it goes on the eradication list, and the SHA1 goes into a hunt across every server.",
    },
  ],
};

const EDR = [
  "Microsoft Defender XDR, device timeline, HMT-FS01 (UTC), filtered to the last 5 minutes",
  "",
  "14:02:11  svc_backup2.exe (PID 7712)  FileRenamed  \\\\HMT-FS01\\collections\\images\\IMG_0441.tif -> IMG_0441.tif.lckd",
  "14:02:11  svc_backup2.exe (PID 7712)  FileRenamed  \\\\HMT-FS01\\collections\\images\\IMG_0442.tif -> IMG_0442.tif.lckd",
  "14:02:12  ... 1,840 more FileRenamed events in the last 3 minutes, still rising ...",
  "14:02:12  svc_backup2.exe (PID 7712)  ConnectionSuccess  10.30.2.15:445 (HMT-ARCH01, archive share)",
  "",
  "Device actions available to you: Isolate device, Collect investigation package, Run antivirus scan, Restrict app execution.",
  "Your memory capture tool on the collection USB is ready. Playbook: you may isolate a single host on your own; tell the incident commander at once.",
].join("\n");

export const MDF_LIVE_PLAN: MissionTask = {
  type: "mission",
  id: "mdf-m3",
  heading: "Contain or Preserve: Write the Live-Response Call",
  mentor: "Yusra Lindahl, DFIR Analyst",
  story: "You are mid-triage on HMT-FS01 when its timeline starts filling with renames. A process is encrypting the collections share over the network, and it has just connected to the archive share too. Yusra is on the phone with the incident commander: \"Write me your order of actions, now, so I can read it to them.\"",
  objective: "Write the order of actions for a host encrypting a network share, why that order, and what comes after.",
  artifacts: [{ id: "edr", title: "Device timeline, HMT-FS01", format: "mono", body: EDR }],
  steps: [
    {
      kind: "report", id: "plan", xp: 50,
      prompt: "**Write the call in three parts.**\n1. Order: your first two actions, in order.\n2. Why: what that order protects, and what it costs.\n3. After: what you collect next and how you keep it usable as evidence.",
      slots: [
        {
          id: "order", label: "1. Order of the first two actions", maxWords: 50,
          checks: [
            { label: "Isolate (network-contain) the host first", anyOf: ["re:isolat\\w*[^.]*\\b(then|before|first|after)\\b[^.]*(memory|dump|ram)", "re:^\\s*(1[.)]?\\s*)?isolat", "re:first[^.]*isolat"] },
            { label: "Then capture memory on the isolated, powered-on host", anyOf: ["memory", "dump", "ram"] },
          ],
          forbidden: [
            { pattern: "re:\\b(power(ed|ing)? (it )?off|shut ?down|pull the (plug|power))\\b", say: "Powering off destroys everything in RAM. Isolation stops the encryption of the shares and keeps memory intact." },
            { pattern: "re:(dump|memory|capture)[^.]*\\b(then|before)\\b[^.]*isolat", say: "While you dump first, the process keeps encrypting the shares over the network. When data is actively being destroyed, isolate first and dump the isolated host straight after." },
          ],
        },
        {
          id: "why", label: "2. Why this order", maxWords: 60,
          checks: [
            { label: "It stops the damage that travels over the network (the shares)", anyOf: ["share", "network", "445", "archive"] },
            { label: "Memory survives isolation", anyOf: ["memory", "ram", "volatile"] },
          ],
        },
        {
          id: "after", label: "3. After", maxWords: 60,
          checks: [
            { label: "Image the disk or collect the investigation package", anyOf: ["image", "imaging", "investigation package", "disk"] },
            { label: "Hash and record custody", anyOf: ["hash", "sha256", "custody", "chain"] },
            { label: "Tell the incident commander", anyOf: ["incident commander", "commander", "escalat"] },
          ],
        },
      ],
      hint: "Reading 6: when data is being destroyed over the network, isolation comes first, because it stops the damage and leaves RAM intact.",
      where: "Isolate HMT-FS01 in Defender, then capture memory on the isolated host, then the investigation package and a disk image, hashed and logged, and tell the incident commander now.",
      worked: "1. **Isolate HMT-FS01** from the device page, **then capture memory** on the isolated, still-running host. 2. Isolation cuts it off from the collections and archive shares, which stops the network encryption at once; RAM stays intact, so the dump still holds the process, its key material and its connections. The cost: you no longer watch where it was going next. 3. **Collect the investigation package and image the disk**, hash each item and log it in the custody record; **tell the incident commander** now, since the archive share means wider scope.",
      debrief: "Reading 6's middle path, applied: dump-first is for hosts where nothing is burning; here every minute costs files on two shares. The written order matters because the incident commander, the legal team and the next shift will all read it, and it shows you preserved what you could while stopping the damage.",
      solution: { slots: {
        order: "Isolate HMT-FS01 first, then capture memory on the isolated host.",
        why: "Isolation stops the encryption of the network shares at once, and memory stays intact because the host keeps running.",
        after: "Collect the investigation package and image the disk, hash each item for the chain of custody, and tell the incident commander.",
      } },
    },
  ],
};
