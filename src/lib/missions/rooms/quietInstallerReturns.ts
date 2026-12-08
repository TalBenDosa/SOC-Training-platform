/**
 * Room "quiet-installer-returns": "The Day After" for the quiet-installer case. The same
 * RocketStack laptop LAP-021, collected again on Monday morning (image
 * "quiet-installer-returns", src/lib/missions/machines/quietInstallerReturns.ts), worked
 * with EvtxECmd's CSV, Chainsaw, Hayabusa and evtx_dump, starting from the first case's
 * handover note.
 *
 *   m1  did Friday's fix hold: the task's deletion, its silence, the old name's last sighting (fields)
 *   m2  what came back: the renamed program, its PE name, the hash that matched, its parent   (fields)
 *   m3  the way back in: the Run value, when and by whom; why the cleanup missed it           (fields, fields)
 *   m4  the new channel: name, address, rhythm, and the missing Sysmon 3                      (fields)
 *   m5  why each Friday detection stayed quiet, and ATT&CK                                     (fields, fields)
 *   m6  a rule that survives a rename and a move                                               (rule, Sigma)
 *   m7  the follow-up note to the incident manager                                             (report)
 *
 * Every answer below was read off the image with the workstation's own tools;
 * quietInstallerReturns.case.test.ts runs those commands and checks they still agree.
 */
import type { MissionEvent, MissionTask } from "../types";

const MENTOR = "Shira Golan, SOC Lead, RocketStack";
const MACHINE = "quiet-installer-returns";
const LOGS = "LAP-021/C/Windows/System32/winevt/Logs";
const CSV = "EvtxECmd/20261123084907_EvtxECmd_Output.csv";
const HUNT = `chainsaw hunt ${LOGS} -s /opt/sigma/rules --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml -r /opt/chainsaw/rules`;
const P = String.raw;

/** Values read off the image. */
export const QIR = {
  agentSha256: "65A827F7C49AD152B6F982643A53DB85ED04453C09BE1ABADC22492B4FD194C4",
  agentHashes: "SHA1=CB8503710CC5745464C385E08DF3F25D2EC2BBF3,MD5=A7EBEACED466F5B049B9D09EDD0D0F0E,SHA256=65A827F7C49AD152B6F982643A53DB85ED04453C09BE1ABADC22492B4FD194C4,IMPHASH=C2E57E5EFED5CD6B24EBAEBF1D308E1F",
  newImage: P`C:\ProgramData\WindowsUpdateCache\wuhelper.exe`,
  newDir: P`C:\ProgramData\WindowsUpdateCache`,
  oldImage: P`C:\Users\AviMizrahi\AppData\Roaming\TrellisSync\TrellisSync.exe`,
  runValue: "WindowsUpdateHelper",
  newC2: "cdn.lumenpath-static.example",
  newC2Cname: "edge-14.lumenpath-static.example",
  newC2Ip: "203.0.113.142",
};

// ─── M1. Did Friday's fix hold? ──────────────────────────────────────────────

const PROOF = [
  "Security 4699 and TaskScheduler 141",
  "Security 4698 and TaskScheduler 106",
  "TaskScheduler 102 (instance finished)",
  "Sysmon 13 on the task's registry key",
];
const FIRED = [
  "No: its last run is Friday 06:52, and nothing names it after the deletion",
  "Yes: it fired again at Monday's logon",
  "Cannot tell: the Task Scheduler log does not reach Monday",
];

export const QIR_M1: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m1",
  heading: "Did Friday's Fix Hold?",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Shira has Monday's collection from LAP-021 on your workstation, next to your own handover note from Friday. \"Before anyone says 'the cleanup failed', prove what it did. The note says the task was deleted and the old domain was blocked. I want the deletion in the logs, I want to know the task stayed dead, and I want the last time this laptop asked for the old name.\"",
  objective: "Prove from the logs that Friday's remediation of the known persistence and channel held.",
  steps: [
    {
      kind: "fields", id: "held", xp: 40,
      prompt: "Read the handover note, then check it against the logs. When (UTC) was **\\PDFFluxUpdateTaskUser deleted**, which **events** prove it, did the task **run again** after that, how many times did LAP-021 ask for **cdn.statuslink-api.example on Monday**, and when was the **last** time it asked for that name?",
      fields: [
        {
          id: "deleted", label: "Task deleted (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-20 13:02", "13:02"], tolerance: 0,
          coach: "A deleted task leaves an event in Security and another in the Task Scheduler's own log. Read their times, not the note's.",
          traps: [
            { value: "11:20", say: "11:20 is when IT stopped the agent's process (RSIT job 88391). The task itself was deleted later, by the cleanup job." },
            { value: "15:02", say: "That is the laptop's local clock (UTC+2). TimeCreated is UTC." },
            { value: "13:55", say: "13:55 is the shutdown IT ordered after the cleanup (System 1074)." },
            { value: "15:10", say: "15:10 is when the case was closed, from the note. The logs date the deletion itself." },
          ],
        },
        {
          id: "proof", label: "Events that prove the deletion", format: "choice", options: PROOF, accept: [PROOF[0]],
          coach: "One event in Security, one in Microsoft-Windows-TaskScheduler/Operational, both written when a task is deleted.",
          traps: [
            { value: PROOF[1], say: "4698 and 106 are the task's creation on Thursday. A deletion has its own pair." },
            { value: PROOF[3], say: "Config v3.2 logs registry writes for Run keys only, and the task store is not one of them." },
          ],
        },
        {
          id: "fired", label: "Did the task run again after the deletion?", format: "choice", options: FIRED, accept: [FIRED[0]],
          coach: "List every TaskScheduler event that names the task, in time order, and check the log's own time range.",
          traps: [{ value: FIRED[2], say: "The Task Scheduler log reaches Monday 08:24 (Edge's hourly task is in it). Silence there is evidence, because the log was recording." }],
        },
        {
          id: "monday", label: "Queries for cdn.statuslink-api.example on Monday", format: "int", accept: ["0"], tolerance: 0,
          coach: "Sysmon 22 records every lookup on this laptop. Count the ones for the old name dated 2026-11-23.",
        },
        {
          id: "last", label: "Last query for the old name (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-20 11:18", "11:18"], tolerance: 0,
          coach: "Sort the DNS queries for the old name by time and read the last one.",
          traps: [
            { value: "09:35", say: "09:35 is the end of the first collection. The agent went on calling out after it, and Monday's logs still hold those queries." },
            { value: "09:36", say: "09:36 is the end of the first collection. The agent went on calling out after it, and Monday's logs still hold those queries." },
            { value: "11:20", say: "The process was stopped at 11:20, but its last lookup came a little before that." },
          ],
        },
      ],
      hint: "A fix is proven by three things in the logs: the event of the removal, silence afterwards where the log was recording, and the last sighting of the old indicator. Start with `cat HANDOVER-IR-2611-0207.txt`.",
      where: `\`grep PDFFluxUpdateTaskUser ${CSV} | grep TaskScheduler | cut -d, -f3,4,13\` lists the task's life; \`chainsaw search -q -t 'Event.System.EventID: =4699' ${LOGS}\` shows the deletion whole. For the old name: \`grep 'DNS query' ${CSV} | grep statuslink | cut -d, -f3 | tail -3\` and the same with \`grep -c 2026-11-23\`.`,
      try: ["cat HANDOVER-IR-2611-0207.txt", `grep PDFFluxUpdateTaskUser ${CSV} | grep TaskScheduler | cut -d, -f3,4,13`, `grep 'DNS query' ${CSV} | grep statuslink | cut -d, -f3 | tail -3`],
      worked: "```\n$ grep PDFFluxUpdateTaskUser " + CSV + " | grep TaskScheduler | cut -d, -f3,4,13\n2026-11-19 10:05:24.8064415,106,Scheduled Task created\n2026-11-20 06:52:28.1409035,119,Scheduled Task triggered on logon\n2026-11-20 06:52:28.2000311,100,Scheduled Task started\n2026-11-20 06:52:28.2201966,129,Scheduled Task created\n2026-11-20 06:52:28.2303262,200,Scheduled Task executed\n2026-11-20 13:02:17.3666147,141,Scheduled Task deleted\n$ grep 'DNS query' " + CSV + " | grep statuslink | cut -d, -f3 | tail -1\n2026-11-20 11:18:12.4063320\n```\nThe task was deleted at **13:02 UTC** on Friday: Security **4699** (SubjectUserName LAP-021$, ClientProcessId 7972, the cleanup job's PowerShell) and TaskScheduler **141** forty milliseconds later. Nothing names it after that, although the Task Scheduler log runs to Monday 08:24: **it did not fire** at Monday's logon. The old name was asked for **0** times on Monday; the last query was at **11:18:12** on Friday, two minutes before IT stopped the agent.",
      debrief: "Remediation is proven the same way an intrusion is: by events. The removal event (4699, 141), silence where the log was recording (the scheduler log covers Monday, and Sysmon logs every DNS query), and the last sighting of the old indicator. All three agree: Friday's fix held. Whatever is calling out this morning is something Friday's cleanup did not know about.",
    },
  ],
};

// ─── M2. What came back ──────────────────────────────────────────────────────

const IOCS = [
  "The TrellisSync.exe SHA256",
  "The version.dll SHA256",
  "The installer SHA256",
  "The domain cdn.statuslink-api.example",
  "The address 203.0.113.77",
];
const PARENTS = ["explorer.exe", "svchost.exe (the Schedule service)", "userinit.exe", "TrellisSync.exe in AppData\\Roaming", "services.exe"];

export const QIR_M2: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m2",
  heading: "What Came Back: A Name Nobody Knows",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The hourly hash search in the SIEM matched LAP-021 at 07:40,\" Shira says. \"A process start with one of Friday's SHA256s, under a name none of us has seen. Find that start. Then tell me what the program really is, which of Friday's indicators matched it, and who started it.\"",
  objective: "Find Monday's process start that matches a Friday indicator, and name it properly.",
  steps: [
    {
      kind: "fields", id: "return", xp: 40,
      prompt: "On Monday 23 November, which program **path** started with a Friday hash? What does its **OriginalFileName** say it is, **which indicator** from the handover matched, which **parent** started it, and **when** (UTC)?",
      fields: [
        {
          id: "image", label: "Image (full path)", format: "text", accept: [QIR.newImage],
          coach: "Search the Sysmon process creations for the SHA256 values the handover lists, and read the Image of the Monday hit.",
          traps: [
            { value: QIR.oldImage, say: "That is Friday's copy, started by the task at 06:52 and stopped at 11:20. Monday's start is somewhere else." },
            { value: "wuhelper.exe", say: "Right file. Give the full path: the folder is half of this finding." },
          ],
        },
        {
          id: "ofn", label: "OriginalFileName", format: "text", accept: ["TrellisSync.exe"],
          coach: "Sysmon 1 copies OriginalFileName from the program's version resource. Renaming the file does not change it.",
          traps: [{ value: "wuhelper.exe", say: "That is the name on disk (Image). OriginalFileName is the name compiled into the file." }],
        },
        {
          id: "ioc", label: "Which Friday indicator matched", format: "choice", options: IOCS, accept: [IOCS[0]],
          coach: "Compare the Hashes field of the Monday start with the INDICATORS block of the handover.",
          traps: [
            { value: IOCS[1], say: "A DLL is not a process: Sysmon 1 hashes the program that starts. And there is no Sysmon 7 for this program at all (the next missions explain why)." },
            { value: IOCS[3], say: "Nothing asked for the old domain on Monday (you counted 0)." },
          ],
        },
        {
          id: "parent", label: "Parent process", format: "choice", options: PARENTS, accept: [PARENTS[0]],
          coach: "ParentImage and ParentCommandLine of the same event.",
          traps: [
            { value: PARENTS[1], say: "That was Friday's parent, when the task started the old copy. The task is gone." },
            { value: PARENTS[2], say: "userinit.exe starts explorer.exe at logon; explorer.exe then starts the programs listed in the Run keys." },
            { value: PARENTS[3], say: "The old copy wrote this file on Friday, but it was stopped at 11:20 and never ran again. Read ParentImage." },
          ],
        },
        {
          id: "time", label: "Started at (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-23 06:49"], tolerance: 0,
          coach: "UtcTime of that Sysmon 1.",
          traps: [
            { value: "2026-11-23 07:40", say: "07:40 is when the SIEM search ran and matched. The process started earlier." },
            { value: "2026-11-23 08:49", say: "That is the laptop's local clock (UTC+2)." },
          ],
        },
      ],
      hint: "A hash does not care about names. The handover's INDICATORS block has three SHA256 values: search the process creations for each.",
      where: `\`grep 'Process creation' ${CSV} | grep -c 65A827F7\` counts the starts with the agent's hash; \`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.OriginalFileName: TrellisSync.exe' ${LOGS}\` shows every start, whatever the file is called.`,
      try: ["grep -A3 INDICATORS HANDOVER-IR-2611-0207.txt", `grep 'Process creation' ${CSV} | grep 65A827F7 | cut -d, -f3`, `chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.OriginalFileName: TrellisSync.exe' ${LOGS} | grep -E '  Image|OriginalFileName|ParentImage|UtcTime'`],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.OriginalFileName: TrellisSync.exe' " + LOGS + " | grep -E '  Image|OriginalFileName|ParentImage|UtcTime'\n    Image: C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe\n    OriginalFileName: TrellisSync.exe\n    ParentImage: C:\\Windows\\System32\\svchost.exe\n    UtcTime: \"2026-11-20 06:52:28.350\"\n    Image: C:\\ProgramData\\WindowsUpdateCache\\wuhelper.exe\n    OriginalFileName: TrellisSync.exe\n    ParentImage: C:\\Windows\\explorer.exe\n    UtcTime: \"2026-11-23 06:49:31.659\"\n```\nAt **06:49:31 UTC** on Monday **explorer.exe** started **C:\\ProgramData\\WindowsUpdateCache\\wuhelper.exe**, whose version resource says **TrellisSync.exe** (Trellis Sync Agent, Trellis Data Systems Inc., 2.14.7.1022). Its Hashes carry SHA256 65A827F7...94C4: **the TrellisSync.exe hash** from the handover, the genuine signed agent, renamed.",
      debrief: "A rename changes one field, Image. Everything that comes from the file's bytes stays: the hashes, OriginalFileName, Description, Company, FileVersion. That is why the hash search caught it and why a rule on OriginalFileName would have too. Note the parent: explorer.exe 19 seconds after the logon is what a Run key launch looks like.",
    },
  ],
};

// ─── M3. The way back in ─────────────────────────────────────────────────────

const WINDOW = [
  "After the 09:35 collection and before the 11:20 containment",
  "Before the 09:35 collection: the first case missed it in its own evidence",
  "After the 13:02 cleanup",
  "At Monday's logon",
];
const WHY_CLEAN = [
  "It looked for Run values by the old names only (TrellisSync, PDFFlux)",
  "It never looked at the Run key",
  "A SYSTEM job cannot read a user's Run key",
  "Defender's full scan put the value back",
];

export const QIR_M3: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m3",
  heading: "The Way Back In",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"explorer.exe started it at logon, so something told explorer.exe to,\" Shira says. \"Find what, when it was written and by which process. Then the part I will be asked about upstairs: our first collection was at 09:35 and the cleanup at 13:02. Where in that day does this fall, and why did the cleanup walk past it?\"",
  objective: "Find the persistence that brought the program back, date it against Friday's response, and explain why the cleanup missed it.",
  steps: [
    {
      kind: "fields", id: "runkey", xp: 40,
      prompt: "Which **Run value** starts the renamed program, **when** (UTC) was it written, which **process** wrote it, and where does that moment fall in Friday's response?",
      fields: [
        {
          id: "value", label: "Run value name", format: "text", accept: [QIR.runValue],
          coach: "Sysmon 13 records writes to Run keys. TargetObject ends with the value's name; Details holds the command it runs.",
          traps: [
            { value: "com.squirrel.slack.slack", say: "That is Slack's own Run value, rewritten by Slack's Update.exe at 09:58. Its command is slack.exe in Slack's folder." },
            { value: "OneDrive", say: "OneDrive's Run value was not written in this period; it is an old one that explorer.exe ran at logon." },
          ],
        },
        {
          id: "written", label: "Written at (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-20 10:14"], tolerance: 0,
          coach: "UtcTime of the Sysmon 13.",
          traps: [{ value: "2026-11-23 06:49", say: "That is when explorer.exe read the value and ran it. It was written on Friday." }],
        },
        {
          id: "writer", label: "Process that wrote it", format: "text", accept: ["TrellisSync.exe", `re:^${QIR.oldImage.replace(/\\/g, "\\\\").replace(/\./g, "\\.").toLowerCase()}$`],
          coach: "The Image of the Sysmon 13; pivot on its ProcessGuid to see what else it did that minute.",
          traps: [
            { value: "wuhelper.exe", say: "wuhelper.exe did not exist yet as a running program: it was being written in the same minute. Read Image." },
            { value: "reg.exe", say: "There is no reg.exe or PowerShell in that minute. The agent called the registry API itself, as the setup did with the task on Thursday." },
            { value: "explorer.exe", say: "explorer.exe reads Run values on Monday; it did not write this one." },
          ],
        },
        {
          id: "window", label: "When in Friday's response", format: "choice", options: WINDOW, accept: [WINDOW[0]],
          coach: "Put 10:14 next to the handover's timeline.",
          traps: [{ value: WINDOW[1], say: "The first collection ended at 09:36; this value is from 10:14. The first case could not have seen it." }],
        },
      ],
      hint: "Something that starts at logon with explorer.exe as its parent is usually a Run key. Sysmon config v3.2 logs Run keys (README).",
      where: `\`grep RegistryEvent ${CSV} | cut -d, -f3,13,17-20\` lists the registry writes; \`grep ProgramData ${CSV} | cut -d, -f3,4,13\` shows the files written to the new folder in the same minute.`,
      try: [`grep RegistryEvent ${CSV} | grep -c .`, `grep RegistryEvent ${CSV} | grep -o 'TargetObject: [^,]*'`, `grep ProgramData ${CSV} | cut -d, -f3,4,13 | head`],
      worked: "```\n$ grep RegistryEvent " + CSV + " | grep -o 'TargetObject: [^,]*'\nTargetObject: HKU\\S-1-12-1-...\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\com.squirrel.slack.slack\nTargetObject: HKU\\S-1-12-1-...\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdateHelper\n$ grep ProgramData " + CSV + " | cut -d, -f3,4,13 | sed -n 3,6p\n2026-11-20 10:14:22.3132173,11,FileCreate\n2026-11-20 10:14:24.8905605,11,FileCreate\n2026-11-20 10:14:25.1116911,11,FileCreate\n2026-11-20 10:14:31.5101447,13,RegistryEvent (Value Set)\n```\nThe Run value **WindowsUpdateHelper** in Avi's hive, Details `\"C:\\ProgramData\\WindowsUpdateCache\\wuhelper.exe\" --sync-agent`, written at **10:14:31 UTC** on Friday by **TrellisSync.exe** (the old copy in AppData\\Roaming, PID 25152), nine seconds after the same process wrote wuhelper.exe, version.dll and tsync.cfg into C:\\ProgramData\\WindowsUpdateCache. That is **after the 09:35 collection and before the 11:20 containment**.",
      debrief: "A collection is a photograph: it shows the host up to the moment it was taken. The agent kept its channel for another hour and three quarters and used part of it to plant a second way in, which no one could see in the 09:35 evidence. Every eradication plan should ask what the attacker could do between the last collection and containment, and look again before it closes.",
    },
    {
      kind: "fields", id: "cleanup", xp: 30,
      prompt: "IT's cleanup job ran at 13:02 and checked the Run key. Read **what it actually ran**: why did it leave WindowsUpdateHelper in place, and which **folder** did it never touch?",
      fields: [
        {
          id: "why", label: "Why the Run value survived", format: "choice", options: WHY_CLEAN, accept: [WHY_CLEAN[0]],
          coach: "Script block logging recorded the whole job. Read its Where-Object.",
          traps: [
            { value: WHY_CLEAN[1], say: "It did look: Get-ItemProperty on the Run key of Avi's hive. Read what it kept." },
            { value: WHY_CLEAN[2], say: "SYSTEM can read and write every loaded hive under HKEY_USERS; the job reads Avi's by SID." },
          ],
        },
        {
          id: "folder", label: "Folder the cleanup never removed", format: "text", accept: [QIR.newDir, `${QIR.newDir}\\`],
          coach: "Compare the Remove-Item lines with the folder the old agent wrote to at 10:14.",
          traps: [{ value: P`C:\Users\AviMizrahi\AppData\Roaming\TrellisSync`, say: "That folder the job did remove. The renamed copy lives elsewhere." }],
        },
      ],
      hint: "PowerShell's event 4104 holds the text of every script block, including a script file run with -File; its Path field names the file.",
      where: `\`chainsaw search -q -t 'Event.System.EventID: =4104' -t 'Event.EventData.Path: i*cleanup*' ${LOGS}\`, or \`grep -A12 'RSIT job 88412' ${CSV}\` (the script spans lines).`,
      try: [`grep -c 'Contains contents of scripts run' ${CSV}`, `chainsaw search -q -t 'Event.System.EventID: =4104' -t 'Event.EventData.Path: i*cleanup*' ${LOGS} | grep -A14 ScriptBlockText`],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =4104' -t 'Event.EventData.Path: i*cleanup*' " + LOGS + " | grep -A14 ScriptBlockText\n    ScriptBlockText: |-\n      # IR-2611-0207 cleanup for LAP-021 (RSIT job 88412)\n      ...\n      Unregister-ScheduledTask -TaskName 'PDFFluxUpdateTaskUser' -Confirm:$false\n      Remove-Item -LiteralPath \"$prof\\AppData\\Roaming\\TrellisSync\" -Recurse -Force\n      $run = \"Registry::HKEY_USERS\\$sid\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\"\n      (Get-ItemProperty -Path $run).PSObject.Properties |\n          Where-Object { $_.Value -match 'TrellisSync|PDFFlux' } |\n          ForEach-Object { Remove-ItemProperty -Path $run -Name $_.Name; ... }\n      Start-MpScan -ScanType FullScan\n```\nThe job read every Run value but **removed only those whose command matched TrellisSync or PDFFlux**. WindowsUpdateHelper runs wuhelper.exe from ProgramData: it matched neither. Nothing touched **C:\\ProgramData\\WindowsUpdateCache**, and Defender's full scan (1000 at 13:02, 1001 at 13:49) found nothing in it: the program is the genuine signed agent and the new DLL is a build no signature knew.",
      debrief: "The cleanup was written from the indicators, and the attacker changed every indicator it could change cheaply: the folder, the file name, the persistence, the domain. Eradication that searches by old names finds only old names. Search by what does not change (OriginalFileName, the signer, the hash of the host program) and by places (every Run value, every new folder under ProgramData), and treat a clean antivirus scan as no evidence either way.",
    },
  ],
};

// ─── M4. The new channel ─────────────────────────────────────────────────────

const WHY_NO_S3 = [
  "Config v3.2 logs network connections only for images under C:\\Users",
  "The program carries its traffic inside DNS, so there are no TCP connections",
  "The quarantine VLAN blocked the connections, so nothing was logged",
  "Sysmon was not running on Monday",
];

export const QIR_M4: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m4",
  heading: "Who It Talks to Now",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Friday's block is on the old domain, and you showed nothing asks for it any more,\" Shira says. \"So it talks to something else. Give me the new name, the address, the rhythm. And tell me why I have no connection events for it, when on Friday we had more than fifty.\"",
  objective: "Name the new command-and-control domain and address, measure the interval, and explain the missing connection events.",
  steps: [
    {
      kind: "fields", id: "channel", xp: 40,
      prompt: "Which **domain** does the renamed program ask for again and again, which **address** does it resolve to, what is the **interval in seconds**, how many **Sysmon 3** events does the program have, and **why**?",
      fields: [
        {
          id: "domain", label: "New C2 domain (the name queried)", format: "domain", accept: [QIR.newC2],
          coach: "Sysmon 22 for the renamed program's ProcessGuid (or its Image). Count by QueryName.",
          traps: [
            { value: QIR.newC2Cname, say: "That is the CNAME in QueryResults (`type:  5 ...`). The program asks for another name; block and hunt on both." },
            { value: "update.trellisdata.example", say: "The genuine program's own update check to its vendor, once at start, exactly as on Thursday and Friday." },
            { value: "cdn.statuslink-api.example", say: "That is Friday's domain. You counted 0 queries for it on Monday." },
          ],
        },
        {
          id: "ip", label: "Address it resolves to", format: "ip", accept: [QIR.newC2Ip],
          coach: "The last entry in QueryResults, in IPv6-mapped form (::ffff:).",
          traps: [
            { value: "198.51.100.140", say: "That is the Trellis vendor's update server." },
            { value: "203.0.113.77", say: "Friday's address, blocked at the proxy since 11:18 Friday." },
          ],
        },
        {
          id: "interval", label: "Interval (seconds)", format: "int", accept: ["600"], tolerance: 30,
          coach: "Subtract consecutive UtcTime values of the queries for that name.",
          traps: [
            { value: "300", say: "300 s was Friday's rhythm. Measure Monday's." },
            { value: "10", say: "Ten is the interval in minutes. The field asks for seconds." },
          ],
        },
        {
          id: "s3", label: "Sysmon 3 events for the renamed program", format: "int", accept: ["0"], tolerance: 0,
          coach: "Count network connection events whose Image is the renamed program.",
        },
        {
          id: "why", label: "Why that many", format: "choice", options: WHY_NO_S3, accept: [WHY_NO_S3[0]],
          coach: "Read the README's description of the Sysmon config, then compare where Friday's copy and Monday's copy live.",
          traps: [
            { value: WHY_NO_S3[1], say: "The lookups are ordinary A queries answered by a CNAME and an address, once every ten minutes: a program that resolves a name and then connects to it. DNS tunneling would mean many queries with long, changing names." },
            { value: WHY_NO_S3[2], say: "LAP-021 is back on the office network on Monday: Slack and VS Code have Sysmon 3 connections all morning. Something about this one program keeps its connections out of the log." },
            { value: WHY_NO_S3[3], say: "Sysmon 4 shows the service started at 06:44 on Monday, and Sysmon logged the process start and the DNS queries." },
          ],
        },
      ],
      hint: "Count names per process first, then measure, exactly as on Friday. Then look for the connection events, and if they are not there, ask whether they could have been logged at all.",
      where: `\`grep 'DNS query' ${CSV} | grep wuhelper | grep -o 'QueryName: [^,]*' | sort | uniq -c\`, then \`chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryName: NAME' ${LOGS} | grep -E 'UtcTime|QueryResults'\`. For connections: \`grep 'Network connection' ${CSV} | grep -c wuhelper\`, and \`grep -A3 'config v3.2' README.txt\`.`,
      try: [`grep 'DNS query' ${CSV} | grep wuhelper | grep -o 'QueryName: [^,]*' | sort | uniq -c`, `grep 'Network connection' ${CSV} | grep -c wuhelper`, "grep -A3 'config v3.2' README.txt"],
      worked: "```\n$ grep 'DNS query' " + CSV + " | grep wuhelper | grep -o 'QueryName: [^,]*' | sort | uniq -c\n     11 QueryName: cdn.lumenpath-static.example\n      1 QueryName: update.trellisdata.example\n$ chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryName: cdn.lumenpath-static.example' " + LOGS + " | grep -E 'UtcTime|QueryResults' | head -4\n    QueryResults: \"type:  5 edge-14.lumenpath-static.example;::ffff:203.0.113.142;\"\n    UtcTime: \"2026-11-23 06:49:41.508\"\n    QueryResults: \"type:  5 edge-14.lumenpath-static.example;::ffff:203.0.113.142;\"\n    UtcTime: \"2026-11-23 06:59:48.149\"\n$ grep 'Network connection' " + CSV + " | grep -c wuhelper\n0\n```\n**cdn.lumenpath-static.example** (a CNAME to edge-14.lumenpath-static.example), **203.0.113.142**, every **600 seconds** with up to 20 s of jitter. **0** Sysmon 3 events: config v3.2 logs network connections (and module loads) **only for images under C:\\Users**, and the copy now runs from C:\\ProgramData.",
      debrief: "The move out of the user profile did more than dodge path-based rules: it took the program out of the telemetry. On Friday the beacon left a DNS query and a connection every five minutes, and version.dll left a Sysmon 7. On Monday the same program leaves a process start and DNS lookups, nothing else. Before you say 'it did not connect' or 'nothing was loaded', ask whether the sensor was configured to see it.",
    },
  ],
};

// ─── M5. Why the detections missed ───────────────────────────────────────────

const REASONS = [
  "No task was created: the new persistence is a Run value",
  "The event it needs was never logged: no Sysmon 7 for images outside C:\\Users",
  "It matches the file name, and the file was renamed",
  "It matches the old domain, and the copy uses a new one",
  "It needs \\Users\\ in the command, and the value points into C:\\ProgramData",
  "It fired, and the alert was closed by mistake",
];
const CAUGHT = [
  "Process Image Matches an IR-2611-0207 Hash",
  "Trellis Sync Agent Started From a User Folder",
  "Run Key Value Points Into a User Folder",
  "Windows System DLL Name Loaded From a User Folder",
];

export const QIR_M5: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m5",
  heading: "Why Friday's Detections Stayed Quiet",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Six rules were watching for this on Monday morning and one fired,\" Shira says. \"The detection review will ask why, rule by rule. Run the pack over the logs, read each rule's condition, and give me one sentence per rule. Then the ATT&CK for what changed.\"",
  objective: "Explain, rule by rule, why Friday's detections missed the return, and map the new behavior to ATT&CK.",
  steps: [
    {
      kind: "fields", id: "missed", xp: 45,
      prompt: "For each rule, pick **why it did not fire on Monday's activity**. Then name the **one rule that did fire** on it.",
      fields: [
        { id: "task", label: "Scheduled Task Created With an Action in a User Folder (4698)", format: "choice", options: REASONS, accept: [REASONS[0]], coach: "What kind of persistence did you find in the previous mission?" },
        {
          id: "dll", label: "Windows System DLL Name Loaded From a User Folder (Sysmon 7)", format: "choice", options: REASONS, accept: [REASONS[1]],
          coach: "Is there any Sysmon 7 event for the renamed program at all?",
          traps: [{ value: REASONS[4], say: "Its path condition would also fail (ImageLoaded contains \\Users\\), but the rule never got that far: there is no event for it to read." }],
        },
        { id: "name", label: "Trellis Sync Agent Started From a User Folder", format: "choice", options: REASONS, accept: [REASONS[2]], coach: "Read its selection: Image|endswith and Image|contains." },
        { id: "dns", label: "DNS Query for the IR-2611-0207 C2 Domain", format: "choice", options: REASONS, accept: [REASONS[3]], coach: "Read its QueryName condition and the name you found in the previous mission." },
        { id: "run", label: "Run Key Value Points Into a User Folder", format: "choice", options: REASONS, accept: [REASONS[4]], coach: "Read its Details condition, then the Details of WindowsUpdateHelper. Note what it fired on instead." },
        {
          id: "caught", label: "The rule that fired on Monday's start", format: "choice", options: CAUGHT, accept: [CAUGHT[0]],
          coach: "Run the hunt from Monday onwards: `--from 2026-11-23T00:00:00`.",
        },
      ],
      hint: "Run the whole pack once, then read each rule file under /opt/sigma/rules/windows. A rule stays quiet for one of three reasons: no event of its kind exists, the event exists but the condition does not match, or it matched and someone closed the alert.",
      where: `\`${HUNT} -q --from 2026-11-20T09:36:00\` shows what fired after the first collection; \`cat /opt/sigma/rules/windows/registry_set/registry_set_win_run_key_user_folder.yml\` and the other files show each condition.`,
      try: [`${HUNT} -q --from 2026-11-23T00:00:00`, "ls -R /opt/sigma/rules/windows", `grep 'Image loaded' ${CSV} | grep -c 2026-11-23`],
      worked: "```\n$ " + HUNT + " -q --from 2026-11-23T00:00:00\n[+] Group: Sigma\n│ 2026-11-23 06:49:31 │ ‣ Process Image Matches an IR-2611-0207 Hash │ ... Sysmon │ 1 │ ...\n```\n- **4698 rule:** no task was created; the persistence is a Run value.\n- **System DLL rule:** it reads Sysmon 7, and config v3.2 logs module loads only for images under C:\\Users. The renamed copy runs from C:\\ProgramData, so version.dll's load was never logged.\n- **Trellis-from-user-folder rule:** `Image|endswith: '\\TrellisSync.exe'` and `Image|contains: '\\AppData\\'`: the file is now wuhelper.exe in ProgramData.\n- **C2 DNS rule:** `QueryName|endswith: '.statuslink-api.example'`; the copy asks for cdn.lumenpath-static.example.\n- **Run-key rule:** `Details|contains: '\\Users\\'`; the value points to C:\\ProgramData (the rule fired on Slack's own value at 09:58 instead).\nOnly the **hash rule** fired: SHA256 of the genuine agent, which a rename cannot change.",
      debrief: "Every rule written on Friday described Friday: its file name, its folder, its domain. The attacker changed the cheap things, and each rule went quiet. The one that held keyed on something the attacker could not change without giving up the signed program. Two lessons for the review: a detection is only as good as the telemetry under it (the DLL rule never had an event), and a rule should describe what stays true across versions of the attack, not one instance of it.",
    },
    {
      kind: "fields", id: "attack", xp: 30,
      prompt: "Map Monday's new behavior to MITRE ATT&CK (v19): one technique or sub-technique ID each.",
      fields: [
        {
          id: "run", label: "The Run value in Avi's hive", format: "text", placeholder: "Txxxx.xxx", accept: ["T1547.001"],
          coach: "Boot or Logon Autostart Execution has a sub-technique for Run keys and the Startup folder.",
          traps: [
            { value: "T1053.005", say: "That was Friday's persistence, the scheduled task. Monday's is a Run value." },
            { value: "T1547", say: "T1547 is the parent. Name the Run keys sub-technique." },
            { value: "T1112", say: "Modify Registry describes registry changes made to hide or to weaken defenses. A Run value written so a program starts at logon is mapped as autostart persistence." },
          ],
        },
        {
          id: "rename", label: "The genuine program renamed to wuhelper.exe", format: "text", placeholder: "Txxxx.xxx", accept: ["T1036.003"],
          coach: "Masquerading has a sub-technique for a legitimate program copied and renamed to slip past controls tied to its name.",
          traps: [
            { value: "T1036.005", say: "Match Legitimate Resource Name or Location fits the folder and file names chosen to look like Windows Update. The act of renaming a legitimate program has its own sub-technique." },
            { value: "T1036", say: "T1036 is the parent (Masquerading). Name the sub-technique." },
          ],
        },
        {
          id: "look", label: "A folder and file named to look like Windows Update", format: "text", placeholder: "Txxxx.xxx", accept: ["T1036.005"],
          coach: "Masquerading has a sub-technique for names and locations that imitate legitimate ones.",
          traps: [{ value: "T1036.003", say: "That one is the rename of the program. This field is the choice of a Windows-looking name and folder." }],
        },
        {
          id: "dll", label: "The new version.dll beside the signed program", format: "text", placeholder: "Txxxx.xxx", accept: ["T1574.001"],
          coach: "Same mechanism as Friday: Hijack Execution Flow, DLL.",
          traps: [{ value: "T1574.002", say: "T1574.002 (DLL Side-Loading) was revoked in ATT&CK v17 and merged into T1574.001." }],
        },
      ],
      hint: "One ID per behavior: an autostart, a rename, a look-alike name and location, a planted DLL.",
      where: "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder. Masquerading: Rename Legitimate Utilities. Masquerading: Match Legitimate Resource Name or Location. Hijack Execution Flow: DLL. Check each in the ATT&CK library.",
      worked: "Run value **T1547.001**. Renamed program **T1036.003** (Masquerading: Rename Legitimate Utilities; its detection compares the name on disk with the PE metadata). Windows-looking folder and name **T1036.005**. The planted version.dll **T1574.001**, as on Friday.",
      debrief: "Friday's map and Monday's map share only T1574.001. That difference is the point of the follow-up: persistence moved from T1053.005 to T1547.001 and two masquerading techniques were added, so the review has new controls to look at (Run-key monitoring outside user folders, name-versus-metadata checks), not just new indicators.",
    },
  ],
};

// ─── M6. A rule that survives a rename ───────────────────────────────────────

/** A Sysmon Event ID 1 record in Sigma's process_creation field names. */
function ev(id: string, label: "bad" | "good", p: { host: string; time: string; image: string; ofn: string; cmd: string; parent: string; parentCmd: string; user: string; hashes: string; desc?: string; company?: string; ver?: string; cwd?: string }, note?: string): MissionEvent {
  return {
    id, label, note,
    fields: {
      EventID: 1,
      UtcTime: p.time,
      Computer: p.host,
      Image: p.image,
      FileVersion: p.ver ?? "2.14.7.1022",
      Description: p.desc ?? "Trellis Sync Agent",
      Company: p.company ?? "Trellis Data Systems Inc.",
      OriginalFileName: p.ofn,
      CommandLine: p.cmd,
      // Started by explorer.exe from a Run value or by the Task Scheduler: both hand the child C:\Windows\system32\,
      // wherever the file lives (as Sysmon recorded for the real starts on LAP-021). A double-click gets the file's folder.
      CurrentDirectory: p.cwd ?? "C:\\Windows\\system32\\",
      User: p.user,
      IntegrityLevel: "Medium",
      Hashes: p.hashes,
      ParentImage: p.parent,
      ParentCommandLine: p.parentCmd,
    },
  };
}
const EXPLORER = P`C:\Windows\explorer.exe`;
const EXPLORER_CMD = P`C:\Windows\Explorer.EXE`;
const PF = P`C:\Program Files\Trellis Data Systems\Trellis Sync`;
const PF86 = P`C:\Program Files (x86)\Trellis Data Systems\Trellis Sync`;
const H_2147 = QIR.agentHashes;
const H_2150 = "SHA1=0E5A41C27B9D3F6084A1C2E95D7B30F1A8C64E22,MD5=5C1D7E9A03B6F2484D0E9A71C3B5F826,SHA256=C41E9B07D2A65F38E1B04C79A2D68F15B3E07A94C6D21F85B70E3A9C4D16E2B8,IMPHASH=C2E57E5EFED5CD6B24EBAEBF1D308E1F";
const H_UPDATE = "SHA1=7B2C90E4D15A3F6809C1E2B47D5A8F03C6E91B24,MD5=9E0A4C71B3D52F8604A7E1C9B2D5F306,SHA256=3D8A0F5C27B9E14D6A03C8F1E5B72D94A6C01E3F8B25D7A409E6C1B3F82D5A07,IMPHASH=6A1F3C9E0B4D27859E3A1C6F0D2B8E47";
const H_SETUP = "SHA1=4C8E1A03F9B26D57E0A3C91B4F7D2E6085A1C3B9,MD5=1A7F3E9C05B2D4860E1A9C3F7B5D2E04,SHA256=8F2B6D0A4E91C37F5A08D2E6B1C49F73E0A5D28B6C1F947E3D0A2B85C6E1F49A,IMPHASH=0B9D2E5F7A3C1E8406D2B9F1A5C3E7D0";

const EVENTS_VISIBLE: MissionEvent[] = [
  ev("evt-01", "bad", { host: "LAP-021", time: "2026-11-23 06:49:31.659", image: QIR.newImage, ofn: "TrellisSync.exe", cmd: `"${QIR.newImage}" --sync-agent`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\AviMizrahi`, hashes: H_2147 }),
  ev("evt-02", "bad", { host: "LAP-021", time: "2026-11-20 06:52:28.350", image: QIR.oldImage, ofn: "TrellisSync.exe", cmd: `"${QIR.oldImage}" --sync-agent`, parent: P`C:\Windows\System32\svchost.exe`, parentCmd: P`C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`, user: P`AzureAD\AviMizrahi`, hashes: H_2147 }),
  ev("evt-03", "good", { host: "FIN-LAP-04", time: "2026-11-23 07:02:11.208", image: `${PF}\\TrellisSync.exe`, ofn: "TrellisSync.exe", cmd: `"${PF}\\TrellisSync.exe" --tray`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\DanaLevi`, hashes: H_2147 }),
  ev("evt-04", "good", { host: "FIN-LAP-09", time: "2026-11-23 07:15:40.512", image: `${PF86}\\TrellisSync.exe`, ofn: "TrellisSync.exe", cmd: `"${PF86}\\TrellisSync.exe" --tray`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\OmerSaar`, hashes: H_2147 }),
  ev("evt-05", "good", { host: "FIN-LAP-04", time: "2026-11-23 08:05:02.017", image: `${PF}\\TrellisUpdate.exe`, ofn: "TrellisUpdate.exe", desc: "Trellis Sync Updater", cmd: `"${PF}\\TrellisUpdate.exe" /check`, parent: P`C:\Windows\System32\svchost.exe`, parentCmd: P`C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`, user: P`NT AUTHORITY\SYSTEM`, hashes: H_UPDATE }),
  ev("evt-06", "good", { host: "LAP-021", time: "2026-11-23 06:49:30.828", image: P`C:\Program Files\Microsoft OneDrive\OneDrive.exe`, ofn: "OneDrive.exe", desc: "Microsoft OneDrive", company: "Microsoft Corporation", ver: "24.211.1020.0003", cmd: P`"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\AviMizrahi`, hashes: "SHA1=2D7E0B4A19C35F6E8A01D3C7B9E52F4A6C0D81E3,MD5=6F3A1C8E0D5B29A47E1C0B3D9F6A2E85,SHA256=A0C3E5F71B9D24680E2A4C6F8B1D3E5A7C9F0B2D4E6A8C1E3F5B7D9A0C2E4F61,IMPHASH=3E5A7C9B1D2F4E6A8C0B1D3F5E7A9C2B" }),
];

/** Server-only: the next variants, and the look-alikes a loose rule catches. */
const EVENTS_HIDDEN: MissionEvent[] = [
  ev("hid-01", "bad", { host: "LAP-033", time: "2026-11-24 07:11:52.330", image: P`C:\Users\Public\Libraries\OneDriveSync.exe`, ofn: "TrellisSync.exe", cmd: P`"C:\Users\Public\Libraries\OneDriveSync.exe" --sync-agent`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\YaelBarak`, hashes: H_2147 }, "Renamed again, in another folder."),
  ev("hid-02", "bad", { host: "LAP-033", time: "2026-11-24 07:12:40.004", image: P`C:\Users\YaelBarak\AppData\Local\Trellis Data Systems\Trellis Sync\TrellisSync.exe`, ofn: "TrellisSync.exe", cmd: P`"C:\Users\YaelBarak\AppData\Local\Trellis Data Systems\Trellis Sync\TrellisSync.exe" --sync-agent`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\YaelBarak`, hashes: H_2150, ver: "2.15.0.1104" }, "The vendor's folder names, rebuilt under a user profile: a filter that only checks for 'Trellis Data Systems' in the path lets it through."),
  ev("hid-03", "bad", { host: "LAP-040", time: "2026-11-24 09:30:17.611", image: P`C:\ProgramData\IntelGraphics\gfxsync.exe`, ofn: "TrellisSync.exe", cmd: P`"C:\ProgramData\IntelGraphics\gfxsync.exe" --sync-agent`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\NirOfek`, hashes: H_2150, ver: "2.15.0.1104" }, "A newer signed build: its hash is not on Friday's list."),
  ev("hid-04", "good", { host: "FIN-LAP-12", time: "2026-11-24 07:01:09.442", image: `${PF}\\TrellisSync.exe`, ofn: "TrellisSync.exe", cmd: `"${PF}\\TrellisSync.exe" --tray`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\GalShemesh`, hashes: H_2150, ver: "2.15.0.1104" }, "Finance on the new version, installed where the vendor installs."),
  ev("hid-05", "good", { host: "FIN-LAP-12", time: "2026-11-24 06:55:30.118", image: P`C:\Users\GalShemesh\Downloads\TrellisSyncSetup-2.15.0.exe`, ofn: "TrellisSyncSetup.exe", desc: "Trellis Sync Setup", ver: "2.15.0.1104", cmd: P`"C:\Users\GalShemesh\Downloads\TrellisSyncSetup-2.15.0.exe"`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\GalShemesh`, hashes: H_SETUP, cwd: "C:\\Users\\GalShemesh\\Downloads\\" }, "The vendor's installer, run from Downloads: its PE name only starts like the agent's."),
  ev("hid-06", "good", { host: "FIN-LAP-02", time: "2026-11-24 07:20:44.906", image: `${PF86}\\TrellisSync.exe`, ofn: "TrellisSync.exe", cmd: `"${PF86}\\TrellisSync.exe" --tray`, parent: EXPLORER, parentCmd: EXPLORER_CMD, user: P`AzureAD\RonitAzulay`, hashes: H_2147 }, "A 32-bit install under Program Files (x86)."),
];

const SIGMA_STARTER = P`title: Trellis Sync Agent Started From a User Folder
id: 5e0b7c21-9a43-4d18-b6f2-0c8e1d7a3f95
status: experimental
description: The Trellis Sync agent abused in IR-2611-0207 ran from a user's AppData folder. The genuine product installs under Program Files.
author: RocketStack SOC (IR-2611-0207 follow-up)
date: 2026-11-20
tags:
  - attack.persistence
  - attack.t1574.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\TrellisSync.exe'
    Image|contains: '\AppData\'
  condition: selection
falsepositives:
  - Unknown
level: high
`;

const SIGMA_SOLUTION = P`title: Trellis Sync Agent Running Outside Its Install Folder
id: 5e0b7c21-9a43-4d18-b6f2-0c8e1d7a3f95
status: experimental
description: The Trellis Sync agent, whatever the file is called, started from anywhere but the vendor's install folders under Program Files.
author: RocketStack SOC (IR-2611-0231 follow-up)
date: 2026-11-23
tags:
  - attack.stealth
  - attack.t1036.003
  - attack.t1574.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    OriginalFileName: 'TrellisSync.exe'
  filter_installed:
    Image|startswith:
      - 'C:\Program Files\Trellis Data Systems\'
      - 'C:\Program Files (x86)\Trellis Data Systems\'
  condition: selection and not filter_installed
falsepositives:
  - A portable copy run by Finance from a network share
level: high
`;

export const QIR_M6: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m6",
  heading: "A Rule That Survives a Rename",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The hash rule caught it, and the hash rule will also page us every morning for Finance, who run the same signed agent from Program Files,\" Shira says. \"And the next build will have a new hash anyway. Rewrite Friday's rule so it catches this program whatever it is called and wherever it is put, and stays quiet on Finance.\"",
  objective: "Rewrite Friday's process-creation rule so it survives a rename, a move and a new build, with no false positives on the genuine installs.",
  events: EVENTS_VISIBLE,
  steps: [
    {
      kind: "rule", id: "sigma", xp: 90, language: "sigma",
      prompt: "These are Sysmon process-creation events (Event ID 1) from LAP-021 and from Finance laptops, in Sigma's `process_creation` field names. **Fire on every start of the Trellis agent outside its install folders and on nothing else**, here and on the events the grader holds back (more renames, more folders, a newer build, more genuine installs). The starter is Friday's rule.",
      starter: SIGMA_STARTER,
      hidden: { events: EVENTS_HIDDEN },
      hint: "Two questions: is this the Trellis agent, whatever the file is called? Is it running from where the vendor installs it? The first is a selection, the second a filter.",
      where: "Compare `Image` and `OriginalFileName` on evt-01: the rename changed one and not the other. Compare the `Hashes` of evt-01 and evt-03: same bytes, one is the attack. Then list where the genuine copies live (evt-03, evt-04) and anchor the filter to the start of the path, so a lookalike folder elsewhere does not pass.",
      worked: "```yaml\n" + SIGMA_SOLUTION + "```\n`selection` names the program by the name compiled into it, which a rename cannot touch. `filter_installed` removes the vendor's own folders, anchored with `startswith`, so a copy under `C:\\Users\\...\\Trellis Data Systems\\` is still caught. No hash: the genuine agent and the abused copy are the same bytes, and the next build has new ones.",
      debrief: "When an attacker abuses a genuine signed program, the file is not the evidence: the hash is the vendor's and the signature is valid. The evidence is the context, here a known program running where it is never installed. OriginalFileName plus an anchored location filter is the shape of a rule that survives the attacker's cheap changes. Remember that the PE name can be edited too, so pair it with the hunt for new folders under ProgramData.",
      solution: { source: SIGMA_SOLUTION },
    },
  ],
};

// ─── M7. The follow-up note ──────────────────────────────────────────────────

export const QIR_M7: MissionTask = {
  type: "mission",
  id: "quiet-installer-returns-m7",
  heading: "The Follow-Up Note to the Incident Manager",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Noa Ben-Ami owns the incident now,\" Shira says. \"She closed IR-2611-0207 on Friday on our word. Write her the follow-up: what held, how it came back, what was different, why we missed it, and what we do today. Short. She will forward it.\"",
  objective: "Write the follow-up note to the incident manager, one slot at a time.",
  steps: [
    {
      kind: "report", id: "note", xp: 50,
      prompt: "The follow-up note to Noa Ben-Ami, Incident Manager. Short sentences; every claim from the evidence you read.",
      slots: [
        {
          id: "held", label: "Friday's remediation", maxWords: 50, placeholder: "What held, and is the incident over?",
          checks: [
            { label: "Says the task removal held (4699 or 141, no run since)", anyOf: ["held", "4699", "141", "task was deleted", "task deleted", "task is gone"] },
            { label: "Says the incident is not over (reopen, active, returned)", anyOf: ["reopen", "re-open", "not over", "still active", "active again", "returned", "came back", "is back", "persists"] },
          ],
          forbidden: [
            { pattern: "re:\\b(the )?(task|cleanup) (fired|ran) (again|on monday)\\b", say: "The task did not run after the 13:02 deletion: no 119, 100, 129 or 200 names it." },
            { pattern: "re:(?<!not a )\\bfalse positive\\b", say: "A renamed copy of the agent, started at logon and beaconing every ten minutes: nothing supports a false positive." },
          ],
        },
        {
          id: "how", label: "How it came back", maxWords: 60, placeholder: "Persistence, when, by what",
          checks: [
            { label: "Names the Run value", anyOf: ["WindowsUpdateHelper", "Run key", "Run value"] },
            { label: "Names the new location or file", anyOf: ["wuhelper", "ProgramData", "WindowsUpdateCache"] },
            { label: "Places it between the collection and containment on Friday", anyOf: ["10:14", "before containment", "before the containment", "after the collection", "after collection", "before isolation"] },
          ],
        },
        {
          id: "diff", label: "What the attacker did differently", maxWords: 60, placeholder: "Name, place, persistence, channel",
          checks: [
            { label: "Says the program was renamed (OriginalFileName TrellisSync.exe)", anyOf: ["rename", "renamed", "OriginalFileName"] },
            { label: "Names the new C2 domain or address", anyOf: ["lumenpath", "203.0.113.142"] },
            { label: "Gives the new interval", anyOf: ["600", "10 minutes", "ten minutes", "10-minute", "ten-minute"] },
          ],
        },
        {
          id: "missed", label: "Why our detections missed it", maxWords: 70, placeholder: "Rules and telemetry",
          checks: [
            { label: "Explains the telemetry gap (Sysmon config logs loads and connections only under C:\\Users)", anyOf: ["C:\\Users", "config", "not logged", "no Sysmon 7", "no sysmon 3", "telemetry"] },
            { label: "Says the rules keyed on old names, paths or domains", anyOf: ["old name", "old domain", "file name", "filename", "path", "old indicators", "indicator"] },
            { label: "Says which rule caught it (the hash)", anyOf: ["hash", "SHA256"] },
          ],
        },
        {
          id: "actions", label: "What we do today", maxWords: 80, placeholder: "Contain, eradicate, detect, prevent",
          checks: [
            { label: "Contains or isolates LAP-021 (and reimages now)", anyOf: ["isolate", "contain", "quarantine", "reimage"] },
            { label: "Removes the Run value and the ProgramData folder", anyOf: ["WindowsUpdateHelper", "Run value", "Run key", "WindowsUpdateCache", "ProgramData"] },
            { label: "Blocks the new domain or address", anyOf: ["block"] },
            { label: "Hunts the fleet by OriginalFileName or rewrites the rule", anyOf: ["OriginalFileName", "hunt", "rule"] },
            { label: "Rotates credentials again", anyOf: ["rotate", "revoke", "reset", "reissue"] },
          ],
        },
      ],
      solution: {
        slots: {
          held: "Friday's fix held: the task was deleted at 13:02 (4699, 141) and never ran again, and the old domain was not queried after 11:18. But the attacker came back: the incident is reopened.",
          how: "At 10:14 Friday, after our 09:35 collection and before the 11:20 containment, the old agent wrote a renamed copy to C:\\ProgramData\\WindowsUpdateCache\\wuhelper.exe and a Run value, WindowsUpdateHelper. Explorer started it at Monday's 06:49 logon.",
          diff: "Same signed agent, renamed (OriginalFileName TrellisSync.exe), a Run key instead of a task, outside the user profile, and a new C2: cdn.lumenpath-static.example (203.0.113.142) every 600 seconds.",
          missed: "Our rules keyed on Friday's file name, AppData path and domain. Sysmon config v3.2 logs module loads and connections only under C:\\Users, so the DLL rule had no event. Only the SHA256 hash search caught it.",
          actions: "Isolate LAP-021 and reimage today instead of Wednesday. Delete the Run value and the WindowsUpdateCache folder first if the reimage slips. Block the new domain and IP. Hunt the fleet by OriginalFileName outside Program Files. Rotate Avi's keys again, and extend Sysmon to ProgramData.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts, not for length.",
      where: "Everything is in your earlier answers: the deletion and silence (m1), the renamed start (m2), the Run value and its time (m3), the new channel (m4), the rule review (m5, m6).",
      worked: "Held: Friday's removal held (task deleted 13:02, 4699 and 141, never ran again; old domain silent since 11:18), but the attacker is back: reopened.\nHow: At 10:14 Friday, between our collection and containment, the old agent planted wuhelper.exe in C:\\ProgramData\\WindowsUpdateCache and the Run value WindowsUpdateHelper; explorer.exe started it at Monday's logon.\nDifferent: Renamed genuine agent (OriginalFileName TrellisSync.exe), Run key not task, new C2 cdn.lumenpath-static.example (203.0.113.142) every 600 s.\nMissed: Rules keyed on the old name, path and domain; Sysmon config logs loads and connections only under C:\\Users; only the SHA256 hash search fired.\nToday: Isolate and reimage now, delete the Run value and folder, block the domain and IP, hunt OriginalFileName fleet-wide with the new rule, rotate credentials again, extend the Sysmon config.",
      debrief: "Avi's keys were reissued at 12:30 on Friday, but the new copy started on Monday with his session and his access to whatever he signed in to since. Rotating again is not ceremony: anything issued since Friday afternoon was reachable by the program. And say plainly that Friday's fix held: the review must learn that the gap was the time between collection and containment and the rules keyed on indicators, not a cleanup that failed to run.",
    },
  ],
};

export const QUIET_INSTALLER_RETURNS_MISSIONS = { m1: QIR_M1, m2: QIR_M2, m3: QIR_M3, m4: QIR_M4, m5: QIR_M5, m6: QIR_M6, m7: QIR_M7 };
