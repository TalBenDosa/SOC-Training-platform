/**
 * eradication-persistence-removal (room review wave 2).
 *  - IRERAD_CC1: the change record check before the new-task verdict (irerad-ac1).
 *  - IRERAD_MX1 (signature): build the host rows of the foothold inventory from an autorunsc sweep
 *    of the scoped hosts: mark every foothold, find the copy that only its hash gives away, and pick
 *    the removal order for the task Group Policy keeps putting back.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRERAD_CC1: MissionTask = changeCheck({
  id: "irerad-cc1",
  heading: "Before the Verdict: Which Change Record Covers the Task on NS-ENG07?",
  story: "26 November. The task-creation rule fires on NS-ENG07, an engineering workstation outside the scoped set. The creator is the software deployment account, and IT pushes reboot tasks often enough that two change records look alike. Match the event to the record that covers this task, these hosts and this day before you give a verdict.",
  alert: {
    title: "NS-ENG07: Windows Security event 4698 (trimmed)",
    body: [
      "TimeCreated: 2026-11-26T08:14:03.2071190Z  Computer: NS-ENG07.norrlandsteel.example  EventID: 4698",
      "SubjectUserName: svc_swdeploy  SubjectDomainName: NORRSTEEL",
      "TaskName: \\NorrlandIT\\MES-PatchReboot",
      "TaskContent (excerpt): <StartBoundary>2026-11-26T22:00:00</StartBoundary> <UserId>S-1-5-18</UserId>",
      "  <Command>cmd.exe</Command><Arguments>/c \"c:\\program files\\norrlandit\\patchagent\\patchreboot.cmd\"</Arguments>",
    ].join("\n"),
  },
  calendar: {
    title: "ServiceNow change records, Norrland IT (November)",
    body: [
      "Number      | Short description                                     | Configuration items              | Planned date | Owner",
      "CHG0081114  | MES-PatchReboot task, reboot after MES client patch     | All engineering workstations     | 19 Nov       | Petter Ekdahl",
      "CHG0081127  | MES-PatchReboot task, reboot after MES client patch     | All engineering workstations     | 26 Nov       | Petter Ekdahl",
      "CHG0081131  | PatchReboot task, reboot after Office update            | All finance workstations         | 26 Nov       | Petter Ekdahl",
      "",
      "Deployment account for all three: svc_swdeploy. NS-ENG07 is an engineering workstation.",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG0081127"],
  coachRecord: "Two records push the same task to the same hosts. Which one is planned for the event's date?",
  nearMiss: {
    id: "CHG0081114",
    reason: "It is for a different day",
    say: "CHG0081114 pushes the same task to the same hosts, but it was planned for 19 November. The task was created on 26 November.",
  },
  otherTraps: [{ value: "CHG0081131", say: "CHG0081131 is on the right day, but for finance workstations and a different task. NS-ENG07 is in engineering." }],
  reasonOptions: ["It is for a different day", "It covers different hosts", "It names a different task", "Nothing, it covers the event as well"],
  coachReason: "Same task, same hosts, same owner. Compare the dates.",
  hint: "Task name, host group, date, creator: the record must match all four.",
  where: "TaskName, Computer, TimeCreated and SubjectUserName in the event; every column of the change records.",
  worked: "CHG0081127 covers it: MES-PatchReboot, engineering workstations, 26 November, pushed by svc_swdeploy, owner Petter Ekdahl. CHG0081114 is the same push a week earlier; a task created today under last week's record would be a change nobody approved.",
  debrief: "Repeated changes create look-alike records. A deployment that runs a week late under an old record is exactly where an intruder with the deployment account would hide.",
});

const SWEEP = [
  "autorunsc -a * -c -h -s -t -nobanner, scoped hosts, merged (columns trimmed; hashes are SHA-256)",
  "",
  "Row | Host     | Category | Entry                                                   | Image Path                                         | Signer                         | SHA-256 (first 16)",
  "A1  | NS-ENG14 | Tasks    | \\Microsoft\\Windows\\Maintenance\\DiskCleanupHelper        | c:\\programdata\\nsdiag\\nsdiag.dll                    | (Not verified)                 | 6637A8C42CD289E3",
  "A2  | NS-ENG14 | Tasks    | \\NorrlandIT\\MES-PatchReboot                              | c:\\program files\\norrlandit\\patchagent\\patchreboot.cmd | (Not verified)            | EEB520AD1D3326F1",
  "A3  | NS-ENG14 | Logon    | HKLM\\...\\CurrentVersion\\Run  NsDiagUpdate                 | c:\\programdata\\nsdiag\\nsupd.exe                     | (Not verified)                 | 91C27E04B6A1D3F8",
  "A4  | NS-ENG14 | Logon    | HKLM\\...\\CurrentVersion\\Run  SecurityHealth               | c:\\windows\\system32\\securityhealthsystray.exe       | (Verified) Microsoft Windows   | 2D7F3C1A90B4E65C",
  "A5  | NS-FS03  | Services | NsIndexSync                                             | c:\\programdata\\nsindex\\nsidx.exe                    | (Not verified)                 | C40E8B2F17D9A356",
  "A6  | NS-FS03  | Tasks    | \\NorrlandIT\\BackupVerify                                 | c:\\program files\\norrlandit\\backupagent\\verify.exe | (Verified) Norrland Steel IT   | 8BB2BF74A03813F6",
  "A7  | NS-FS03  | Tasks    | \\Microsoft\\Windows\\WDI\\SvcHealthProbe                    | c:\\programdata\\microsoft\\wdi\\wdiprobe.dll          | (Not verified)                 | 6637A8C42CD289E3",
  "A8  | NS-WEB02 | WMI      | NsPerfWatch (CommandLineEventConsumer)                  | powershell.exe -nop -w hidden -enc SQBFAFgA...       | (Verified) Microsoft Windows   | 9F4A27C3B1E05D88",
  "A9  | NS-WEB02 | Services | W3SVC                                                   | c:\\windows\\system32\\svchost.exe                     | (Verified) Microsoft Windows   | 4E1B90D2C7A3F615",
  "",
  "Notes: A2 is the patch agent's reboot task under change CHG0081127. The engineering workstation GPO holds a ScheduledTasks.xml entry for DiskCleanupHelper (5136, 22 Nov).",
].join("\n");

export const IRERAD_MX1: MissionTask = {
  type: "mission",
  id: "irerad-mx1",
  heading: "Build the Host Rows of the Foothold Inventory",
  story: "Eradication day minus one. Edvin's autorunsc sweep of the scoped hosts is merged into one sheet. Every foothold needs its own inventory row, the same payload can hide under another name, and one task will come back by itself unless it is removed in the right order.",
  objective: "Mark every foothold in the sweep, name the copy that only its hash reveals, and pick the removal order for DiskCleanupHelper.",
  artifacts: [{ id: "sweep", title: "autorunsc sweep, scoped hosts", format: "mono", body: SWEEP }],
  steps: [
    {
      kind: "fields",
      id: "rows",
      prompt: [
        "1. Read each row: what runs, from where, and who signed it.",
        "2. Type the rows that are the intruder's footholds. A signed launcher can still run an unsigned payload.",
        "3. Type the row that no name or path search for nsdiag would find.",
        "4. Pick the removal order for DiskCleanupHelper.",
      ].join("\n"),
      artifactIds: ["sweep"],
      fields: [
        { id: "footholds", label: "Foothold rows", format: "set", item: "text", accept: ["A1", "A3", "A5", "A7", "A8"],
          coach: "Five rows. Look at where each payload lives, who signed it, and whether two rows share a hash.",
          traps: [
            { value: "A2", item: true, say: "A2 is unsigned, but it is the patch agent's script under approved change CHG0081127, in Program Files. Unsigned alone does not make a foothold." },
            { value: "A6", item: true, say: "A6 is Norrland's own signed backup verifier in Program Files." },
            { value: "A4", item: true, say: "A4 is Windows Security's tray icon, signed by Microsoft Windows." },
            { value: "A9", item: true, say: "A9 is the IIS service host, signed by Microsoft Windows." },
          ] },
        { id: "copy", label: "Row found only by its hash", format: "text", accept: ["A7"],
          coach: "Which row shares the first 16 characters of A1's SHA-256?",
          traps: [{ value: "A3", say: "A3 sits in the same NsDiag folder, so a path search finds it. The row the name hides is on another host, under a Microsoft-looking path." }] },
        { id: "order", label: "Removal order for DiskCleanupHelper", format: "choice",
          options: [
            "Remove it from the engineering workstation GPO first, then delete it and nsdiag.dll on NS-ENG14, then check for no new 4698 after the next policy refresh",
            "Delete it on NS-ENG14 first, then remove it from the GPO when time allows",
            "Rebuild NS-ENG14; a fresh build will not have the task",
            "Disable the task on NS-ENG14 and leave the GPO entry for the post-incident review",
          ],
          accept: ["Remove it from the engineering workstation GPO first, then delete it and nsdiag.dll on NS-ENG14, then check for no new 4698 after the next policy refresh"],
          coach: "What puts the task back within 90 to 120 minutes?",
          traps: [
            { value: "Delete it on NS-ENG14 first, then remove it from the GPO when time allows", say: "Group Policy refreshes every 90 minutes plus up to 30. The task comes back before the GPO is fixed." },
            { value: "Rebuild NS-ENG14; a fresh build will not have the task", say: "A rebuilt host applies the same GPO at its first start, and the task is back." },
          ] },
      ],
      xp: 45,
      hint: "rundll32.exe and powershell.exe are signed launchers. Judge the DLL or the command they run.",
      where: "Image Path, Signer and SHA-256 columns; the notes under the sheet; the Group Policy section of the second reading.",
      worked: "Footholds: A1 (DiskCleanupHelper loading the unsigned nsdiag.dll), A3 (a Run value for nsupd.exe in the same folder), A5 (service NsIndexSync, unsigned, in ProgramData), A7 (SvcHealthProbe loading wdiprobe.dll, which has A1's hash: the same payload under a Microsoft-looking name) and A8 (a WMI consumer running encoded PowerShell; powershell.exe is signed, the command is the intruder's). A7 is the one only the hash search finds. DiskCleanupHelper comes out of the GPO first, then off the host, then the check after a policy refresh.",
      debrief: "Every inventory row now has a mechanism and an artifact. A name search would have missed A7, and a host-first removal would have watched A1 come back an hour later with nothing in the logs but the computer account's 4698.",
    },
  ],
};
