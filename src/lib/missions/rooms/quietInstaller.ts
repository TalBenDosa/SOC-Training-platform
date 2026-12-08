/**
 * Room "quiet-installer": a Windows endpoint case on the analysis workstation
 * (src/lib/machine), over the event logs of RocketStack's developer laptop LAP-021
 * (image "quiet-installer", src/lib/missions/machines/quietInstaller.ts), worked with
 * EvtxECmd's CSV, Chainsaw, Hayabusa and evtx_dump.
 *
 *   m1  the download: the host, the full URL, the page that sent it     (fields)
 *   m2  the installer's hash and child; the side-loaded DLL and its host (fields, fields)
 *   m3  the scheduled task: name, trigger, action; proof that it fired  (fields, fields)
 *   m4  the beacon: domain, address, interval                           (fields)
 *   m5  first execution, the Defender gap, ATT&CK, the finding          (fields, fields, report)
 *
 * Every answer below was read off the image with the workstation's own tools;
 * quietInstaller.case.test.ts runs those commands and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Shira Golan, SOC Lead, RocketStack";
const MACHINE = "quiet-installer";
const LOGS = "LAP-021/C/Windows/System32/winevt/Logs";
const CSV = "EvtxECmd/20261120094412_EvtxECmd_Output.csv";
const HUNT = `chainsaw hunt ${LOGS} -s /opt/sigma/rules --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml -r /opt/chainsaw/rules`;

/** Values read off the image (Sysmon's Hashes field). */
export const QI = {
  installerSha256: "97FBF1CBAC9CAEBD0ABC4EECE5333F8A38151949D0CBF1A277EC808609FC5F9B",
  installerSha1: "78DEE65AA1DCFCC729C3F7458359B16B3374CA4A",
  installerMd5: "8AAE944DCAE57E4A48AA723AC63D07BE",
  installerImphash: "392EE63B4608277E99BECF49212113DC",
  dllSha256: "62A2601BBC0F2C40742AD2A42AD25DEE003243242E2EF2A8F2520DAA8BB0FC9E",
  dllSha1: "5B17CFEF442E098E0ACA7CF986CB0F48B15EA402",
  dllMd5: "A0DDC133491FEC966EA3B69486B92762",
  agentSha256: "65A827F7C49AD152B6F982643A53DB85ED04453C09BE1ABADC22492B4FD194C4",
  coreSha256: "EA6DFA757CA02225075AD8E59EF33E082C978F497595ECDC8683F2D2C0CE79FF",
  bcryptSha256: "E8E57B4B28D0B9C50FDCCD0F331FE7A37DDD550A51D958639A6D6FFEB4E639A6",
};

// ─── M1. The download ─────────────────────────────────────────────────────────

export const QUIET_INSTALLER_M1: MissionTask = {
  type: "mission",
  id: "quiet-installer-m1",
  heading: "Where It Came From: The Download",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Shira has LAP-021's logs on your workstation. \"Avi says he installed a PDF converter on Thursday morning because he needed a Word copy of the API spec. Before we talk about what it did, I want to know where it came from: the exact host, the exact URL, and the page that sent him there. Browsers leave that behind on every download.\"",
  objective: "Name the host and the URL the installer was downloaded from, and the page that linked to it.",
  steps: [
    {
      kind: "fields", id: "download", xp: 35,
      prompt: "Thursday 19 November: which **host** served the PDF converter's installer, what was the **full download URL**, and which **domain** was the page that linked to it?",
      fields: [
        {
          id: "host", label: "Host that served the file", format: "domain", accept: ["files.flux-cdn.example"],
          coach: "The Mark of the Web stream (Zone.Identifier) that the browser writes beside a download holds two URLs. One is the file itself.",
          traps: [
            { value: "pdfflux-converter.example", say: "pdfflux-converter.example is the ReferrerUrl: the landing page Avi clicked through from the ad. The file itself came from a different host, in HostUrl." },
            { value: "www.google.com", say: "Google is where Avi searched. The ad redirect and the landing page came next, and the download after them." },
            { value: "api.pdfflux-converter.example", say: "That name is looked up by PDFFlux.exe after the install (the app's own update check). The download came earlier, from another host." },
          ],
        },
        {
          id: "url", label: "Full download URL (HostUrl)", format: "url", accept: ["https://files.flux-cdn.example/r/3.8.2/PDFFlux_Setup_3.8.2.exe"],
          coach: "Copy HostUrl exactly as the stream recorded it.",
          traps: [{ value: "https://pdfflux-converter.example/download/?src=gads&kw=pdf+to+word+free", say: "That is ReferrerUrl, the page that linked to the file. HostUrl is the file's own URL." }],
        },
        {
          id: "referrer", label: "Domain of the page that linked to it (ReferrerUrl)", format: "domain", accept: ["pdfflux-converter.example"],
          coach: "ReferrerUrl is the page the user was on when the download started.",
          traps: [{ value: "files.flux-cdn.example", say: "That is HostUrl's host, where the file came from. The question asks for the page that linked to it." }],
        },
      ],
      hint: "A browser that saves a file from the internet writes an alternate data stream called Zone.Identifier beside it. Sysmon records that stream (event 15, FileCreateStreamHash), including what is written in it.",
      where: `Search the EvtxECmd CSV for the stream: \`grep Zone.Identifier ${CSV}\`, or read it whole with Chainsaw: \`chainsaw search -q -i zone.identifier ${LOGS}\` and look at Contents. There are three downloads in the week: pick the installer on 19 November.`,
      try: ["cat README.txt", `grep -c Zone.Identifier ${CSV}`, `chainsaw search -q -i zone.identifier ${LOGS} | grep -E 'TargetFilename|Contents'`],
      worked: "```\n$ chainsaw search -q -i zone.identifier " + LOGS + " | grep -E 'TargetFilename|Contents' | grep -A1 PDFFlux\n    Contents: \"[ZoneTransfer]  ZoneId=3  ReferrerUrl=https://pdfflux-converter.example/download/?src=gads&kw=pdf+to+word+free  HostUrl=https://files.flux-cdn.example/r/3.8.2/PDFFlux_Setup_3.8.2.exe  \"\n    TargetFilename: C:\\Users\\AviMizrahi\\Downloads\\PDFFlux_Setup_3.8.2.exe:Zone.Identifier\n```\nThe installer came from **files.flux-cdn.example**, URL **https://files.flux-cdn.example/r/3.8.2/PDFFlux_Setup_3.8.2.exe**, linked from **pdfflux-converter.example** (`src=gads`: the visit came from a Google ad). Chrome wrote the stream at 10:03:48 UTC; the DNS queries before it show the search, the ad redirect and the landing page. The other two streams of the week are Postman's installer from Postman's own site on Wednesday, and the API spec PDF from RocketStack's Confluence at 09:55, the reason Avi wanted a converter.",
      debrief: "Malvertising rarely hosts the file on the page you land on: the landing page is cheap and disposable, the file sits on a CDN-looking host. Block and hunt on both, and keep the referrer's query string: `src=gads&kw=pdf+to+word+free` tells the company which search term the ad was bought for, which is how you warn other staff.",
    },
  ],
};

// ─── M2. The installer and the side-load ─────────────────────────────────────

export const QUIET_INSTALLER_M2: MissionTask = {
  type: "mission",
  id: "quiet-installer-m2",
  heading: "What Ran: The Installer and the Borrowed Signature",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Defender's alert names the installer, and the installer is gone: quarantined,\" Shira says. \"So the hash in Sysmon is all we have to share with the other Windows laptops. Then follow what it started. Inno Setup installers always spawn a .tmp child that does the real work; read what that child wrote, and what loaded it.\"",
  objective: "Record the installer's SHA256 and its working child, then find the DLL that was side-loaded and the signed program that loaded it.",
  steps: [
    {
      kind: "fields", id: "installer", xp: 35,
      prompt: "When Avi ran the installer, Sysmon hashed it. What is its **SHA256**, and what is the **image name of the child process** that did the installing?",
      fields: [
        {
          id: "sha256", label: "Installer SHA256", format: "hash", accept: [QI.installerSha256],
          coach: "Sysmon event 1 has a Hashes field with several algorithms, comma separated. Take the one labeled SHA256.",
          traps: [
            { value: QI.installerSha1, say: "That is the SHA1 in the Hashes field (40 hex characters). SHA256 is 64." },
            { value: QI.installerMd5, say: "That is the MD5 (32 hex characters). The question asks for SHA256." },
            { value: QI.installerImphash, say: "That is the IMPHASH: a hash of the import table, shared by many builds. It does not identify this file." },
            { value: QI.agentSha256, say: "That is TrellisSync.exe, the program the installer dropped. The installer itself is PDFFlux_Setup_3.8.2.exe." },
            { value: QI.dllSha256, say: "That is the side-loaded DLL, the next step. The question asks for the installer." },
          ],
        },
        {
          id: "child", label: "Image name of the child that installed", format: "text", accept: ["PDFFlux_Setup_3.8.2.tmp", "re:^(c:\\\\users\\\\avimizrahi\\\\appdata\\\\local\\\\temp\\\\is-k3v9p\\.tmp\\\\)?pdfflux_setup_3\\.8\\.2\\.tmp$"],
          coach: "Find Sysmon 1 events whose ParentProcessGuid is the installer's ProcessGuid.",
          traps: [
            { value: "TrellisSync.exe", say: "TrellisSync.exe is a grandchild: the .tmp started it. Name the installer's direct child." },
            { value: "smartscreen.exe", say: "SmartScreen ran just before the installer, started by svchost to check the download. It is not the installer's child." },
            { value: "PDFFlux.exe", say: "PDFFlux.exe is the working converter (the decoy), started at the end by the .tmp child." },
          ],
        },
      ],
      hint: "Sysmon event 1 (Process creation) carries Image, CommandLine, Hashes, ProcessGuid and the parent's ParentProcessGuid. The installer's own ProcessGuid is your pivot to its children.",
      where: `\`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Image: i*PDFFlux_Setup*' ${LOGS}\` shows both the installer and its child. In the CSV: \`grep 'Process creation' ${CSV} | grep PDFFlux_Setup\` (PayloadData3 is Hashes, PayloadData5 the parent's GUID).`,
      try: [`grep 'Process creation' ${CSV} | grep -c .`, `chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Image: i*PDFFlux_Setup*' ${LOGS} | grep -E 'Image|Hashes|ProcessGuid|UtcTime'`],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Image: i*PDFFlux_Setup*' " + LOGS + " | grep -E '  Image|Hashes|ProcessGuid|UtcTime'\n    Hashes: SHA1=78DEE65A...,MD5=8AAE944D...,SHA256=97FBF1CBAC9CAEBD0ABC4EECE5333F8A38151949D0CBF1A277EC808609FC5F9B,IMPHASH=392EE63B...\n    Image: C:\\Users\\AviMizrahi\\Downloads\\PDFFlux_Setup_3.8.2.exe\n    ProcessGuid: 4F3E9A2C-C9B5-6AFE-...\n    UtcTime: \"2026-11-19 10:04:37.512\"\n    Image: C:\\Users\\AviMizrahi\\AppData\\Local\\Temp\\is-K3V9P.tmp\\PDFFlux_Setup_3.8.2.tmp\n    ParentProcessGuid: 4F3E9A2C-C9B5-6AFE-...   (the installer)\n```\nSHA256 **97FBF1CBAC9CAEBD0ABC4EECE5333F8A38151949D0CBF1A277EC808609FC5F9B**; the child is **PDFFlux_Setup_3.8.2.tmp**, Inno Setup's extracted engine in a random is-XXXXX.tmp folder, started with `/SL5=` pointing back at the installer. The same SHA256 is in the Zone.Identifier event's Hash field: Sysmon 15 hashes the file the stream belongs to.",
      debrief: "Sysmon 1 and Sysmon 15 agree on the hash, from two different moments (the download and the run): that is your proof the file that ran is the file that was downloaded. Share the SHA256, never the IMPHASH or MD5 alone, and note that the file is now quarantined, so this event is the only copy of its hash on the host.",
    },
    {
      kind: "fields", id: "sideload", xp: 40,
      prompt: "The .tmp child wrote a folder into AppData\\Roaming and started a program from it. Which **DLL** was side-loaded, what is its **SHA256**, and which **signed program** loaded it?",
      fields: [
        {
          id: "dll", label: "Side-loaded DLL (file name)", format: "text", accept: ["version.dll", "re:^c:\\\\users\\\\avimizrahi\\\\appdata\\\\roaming\\\\trellissync\\\\version\\.dll$"],
          coach: "Sysmon 7 (Image loaded) has Signed and SignatureStatus. Look for an unsigned module that sits beside a signed program in a user folder.",
          traps: [
            { value: "trellis_core.dll", say: "trellis_core.dll loads from the same folder but is signed by Trellis Data Systems with a valid signature: it is the program's real library." },
            { value: "bcrypt_lib.node", say: "bcrypt_lib.node is a Node.js native module that node.exe loads whenever Avi runs his dev server. Unsigned, in a user folder, and completely normal on a developer's laptop." },
            { value: "TrellisSync.exe", say: "TrellisSync.exe is the signed program doing the loading, not the library being loaded." },
          ],
        },
        {
          id: "sha256", label: "DLL SHA256", format: "hash", accept: [QI.dllSha256],
          coach: "Sysmon 7 has its own Hashes field for the module (ImageLoaded).",
          traps: [
            { value: QI.agentSha256, say: "That hash belongs to TrellisSync.exe (the Image, which is also logged as a load of itself). Take the event whose ImageLoaded is the DLL." },
            { value: QI.coreSha256, say: "That is trellis_core.dll, the signed library." },
            { value: QI.dllSha1, say: "That is the DLL's SHA1. SHA256 is the 64-character one." },
            { value: QI.bcryptSha256, say: "That is the Node.js native module, a different and benign file." },
          ],
        },
        {
          id: "host", label: "Signed program that loaded it", format: "text", accept: ["TrellisSync.exe", "re:^c:\\\\users\\\\avimizrahi\\\\appdata\\\\roaming\\\\trellissync\\\\trellissync\\.exe$"],
          coach: "The Image field of the same Sysmon 7 event.",
          traps: [
            { value: "PDFFlux.exe", say: "PDFFlux.exe is the decoy converter. It loads its own signed libraries from AppData\\Local\\Programs\\PDFFlux." },
            { value: "PDFFlux_Setup_3.8.2.tmp", say: "The .tmp wrote the DLL and started the program, but the program loaded the DLL." },
          ],
        },
      ],
      hint: "Windows looks for a DLL in the program's own folder before System32. A Windows system DLL name sitting beside a program in a user folder gets loaded instead of the real one in System32.",
      where: `\`chainsaw search -q -t 'Event.System.EventID: =7' -t 'Event.EventData.Signed: false' ${LOGS}\` lists every unsigned load, or hunt with the Sigma rules and \`--level high\`: \`${HUNT} --level high\`.`,
      try: [`${HUNT} --level high -q`, `grep 'Image loaded' ${CSV} | grep -c 'Signed: false'`, `grep 'Image loaded' ${CSV} | grep 'Signed: false' | grep -o 'Image: [^,]*' | sort | uniq -c`],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =7' -t 'Event.EventData.Signed: false' " + LOGS + " | grep -E 'ImageLoaded|  Image:|SHA256' | grep -B2 'ImageLoaded.*version.dll'\n    Hashes: SHA1=5B17CFEF...,MD5=A0DDC133...,SHA256=62A2601BBC0F2C40742AD2A42AD25DEE003243242E2EF2A8F2520DAA8BB0FC9E,IMPHASH=F1386EA7...\n    Image: C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe\n    ImageLoaded: C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\version.dll\n```\n**version.dll**, SHA256 **62A2601BBC0F2C40742AD2A42AD25DEE003243242E2EF2A8F2520DAA8BB0FC9E**, loaded by **TrellisSync.exe** (signed, Trellis Data Systems Inc., Valid) at 10:05:31 UTC and again at 06:52:28 on 20 November. The other unsigned loads in the week are node.exe's bcrypt_lib.node.",
      debrief: "This is DLL side-loading: a genuine signed program, copied next to a planted library with the name of one it imports. Every process view shows a signed, valid TrellisSync.exe; only the module load shows the unsigned version.dll in its own folder. That is why the high-level rule keys on the system DLL name in a user folder, and why `Signed: false` alone (the low rule) drowns in node modules on a developer's machine.",
    },
  ],
};

// ─── M3. Persistence ─────────────────────────────────────────────────────────

const TRIGGERS = [
  "At log on of AzureAD\\AviMizrahi, after a 30-second delay",
  "Every day at 12:05",
  "Every 5 minutes, indefinitely",
  "At system startup",
  "When PDFFlux.exe starts",
];
const PARENTS = ["svchost.exe (the Schedule service)", "explorer.exe", "PDFFlux_Setup_3.8.2.tmp", "taskhostw.exe", "userinit.exe"];

export const QUIET_INSTALLER_M3: MissionTask = {
  type: "mission",
  id: "quiet-installer-m3",
  heading: "How It Stays: The Task Nobody Typed",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The laptop was shut down on Thursday evening and the callouts were back on Friday morning,\" Shira says. \"Something started it again. There is no schtasks.exe and no Run key from the installer in Sysmon, so if it is a task it was made through the API. The Security log records the whole task definition when that happens.\"",
  objective: "Name the persistence, its trigger and its action, then prove from the logs that it fired after the reboot.",
  steps: [
    {
      kind: "fields", id: "task", xp: 40,
      prompt: "Which **scheduled task** did the installer register, what is its **trigger**, and which **program** does its action run?",
      fields: [
        {
          id: "name", label: "Task name (path)", format: "text", accept: ["\\PDFFluxUpdateTaskUser", "PDFFluxUpdateTaskUser"],
          coach: "Security event 4698 (A scheduled task was created) names the task and carries its full XML in TaskContent. Its ClientProcessId is the process that asked for it.",
          traps: [
            { value: "\\MicrosoftEdgeUpdateTaskMachineCore{9C1B3A55-0D2E-4F7C-9E28-3B6A1D7F0C42}", say: "That task was registered by SYSTEM on 18 November during an Edge update; its action is MicrosoftEdgeUpdate.exe in Program Files." },
            { value: "MicrosoftEdgeUpdateTaskMachineCore{9C1B3A55-0D2E-4F7C-9E28-3B6A1D7F0C42}", say: "That task was registered by SYSTEM on 18 November during an Edge update; its action is MicrosoftEdgeUpdate.exe in Program Files." },
            { value: "\\Microsoft\\Office\\Office Automatic Updates 2.0", say: "That is a 4702 (task updated) by Office Click-to-Run on 17 November, not a new task." },
            { value: "com.squirrel.slack.slack", say: "That is Slack's Run key value, rewritten by Slack's own updater on 18 November. Not a task, and not from the installer." },
          ],
        },
        {
          id: "trigger", label: "Trigger", format: "choice", options: TRIGGERS, accept: [TRIGGERS[0]],
          coach: "Read the Triggers element of TaskContent.",
          traps: [
            { value: TRIGGERS[1], say: "12:05 is in RegistrationInfo/Date, the moment the task was registered, written in the laptop's local time (UTC+2). It is not a trigger." },
            { value: TRIGGERS[2], say: "Five minutes is the beacon's rhythm, not the task's. The task only has to start the program once per logon; the program keeps itself running." },
          ],
        },
        {
          id: "action", label: "Program the action runs", format: "text", accept: ["TrellisSync.exe", "re:^c:\\\\users\\\\avimizrahi\\\\appdata\\\\roaming\\\\trellissync\\\\trellissync\\.exe( --sync-agent)?$", "re:^trellissync\\.exe --sync-agent$"],
          coach: "Actions/Exec/Command in TaskContent.",
          traps: [{ value: "PDFFlux.exe", say: "The task is named after PDFFlux and described as its updater, but read the Command: it runs something else." }],
        },
      ],
      hint: "TaskContent spans many lines, so one grep of the CSV shows only part of it. Chainsaw's search prints the whole definition as a block.",
      where: `\`chainsaw search -q -t 'Event.System.EventID: =4698' ${LOGS}\` (two tasks were created this week). TaskScheduler 106 shows the same registration from the scheduler's side: \`grep ',106,' ${CSV}\`.`,
      try: [`grep -c 'Scheduled Task created' ${CSV}`, `chainsaw search -q -t 'Event.System.EventID: =4698' ${LOGS} | grep -E 'TaskName|Date|Command|Trigger|UserId|Hidden'`],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =4698' " + LOGS + " | grep -E 'TaskName|<Date|<Command|Trigger>|<Delay|<Hidden|ClientProcessId'\n    ClientProcessId: 23240\n          <Date>2026-11-19T12:05:24.7718236</Date>\n          <LogonTrigger>\n            <Delay>PT30S</Delay>\n          </LogonTrigger>\n          <Hidden>true</Hidden>\n            <Command>C:\\Users\\AviMizrahi\\AppData\\Roaming\\TrellisSync\\TrellisSync.exe</Command>\n    TaskName: \\PDFFluxUpdateTaskUser\n```\nTask **\\PDFFluxUpdateTaskUser**, a **LogonTrigger** for AzureAD\\AviMizrahi with a 30-second delay, hidden, running **TrellisSync.exe --sync-agent**. ClientProcessId 23240 is PDFFlux_Setup_3.8.2.tmp's ProcessId in Sysmon 1: the setup registered it through the Task Scheduler API at 10:05:24 UTC (12:05:24 on the laptop's clock).",
      debrief: "The name and description borrow the decoy app's identity (\"keeps PDFFlux up to date\"), the action runs something else, and Hidden=true keeps it out of the default Task Scheduler view. Always read the action, not the name. Note also that an API-registered task leaves no schtasks.exe in Sysmon 1: 4698 and TaskScheduler 106 are where it shows.",
    },
    {
      kind: "fields", id: "fired", xp: 30,
      prompt: "Prove the task worked. On Friday 20 November, at what **time (UTC)** did it start TrellisSync.exe, and which **parent process** does Sysmon show for that start?",
      fields: [
        {
          id: "time", label: "Task started the program (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-20 06:52", "06:52"], tolerance: 0,
          coach: "TaskScheduler 119 (triggered on logon), 100 and 200 for the task, and the Sysmon 1 for TrellisSync.exe a moment later.",
          traps: [
            { value: "06:51", say: "06:51:58 is Avi's logon (Security 4624, LogonType 2). The trigger has a 30-second delay." },
            { value: "2026-11-20 06:51", say: "06:51:58 is Avi's logon (Security 4624, LogonType 2). The trigger has a 30-second delay." },
            { value: "08:52", say: "That is the right moment on the laptop's local clock. Answer in UTC, as TimeCreated and UtcTime are." },
            { value: "06:47", say: "06:47 is the boot (Kernel-General 12). The task waits for the logon." },
          ],
        },
        {
          id: "parent", label: "Parent of TrellisSync.exe on 20 November", format: "choice", options: PARENTS, accept: [PARENTS[0]],
          coach: "Read ParentImage and ParentCommandLine of that Sysmon 1, or pivot: its ParentProcessGuid.",
          traps: [
            { value: PARENTS[2], say: "That was the parent on Thursday, at install time. On Friday the setup was long gone: the task started it." },
            { value: PARENTS[3], say: "taskhostw.exe runs tasks implemented as DLLs. An Exec action is started by the Schedule service itself, inside svchost.exe." },
          ],
        },
      ],
      hint: "Pivot by ProcessGuid: find the Sysmon 1 for TrellisSync.exe on the 20th, then read its parent fields. The task's own events in TaskScheduler/Operational give the same minute.",
      where: `\`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.Image: i*TrellisSync.exe' ${LOGS} | grep -E 'UtcTime|ParentImage|ParentCommandLine'\` and \`grep '<the task you found>' ${CSV} | grep TaskScheduler | cut -d, -f3,4,13\`.`,
      try: [`grep TaskScheduler ${CSV} | grep ',119,' | cut -d, -f3,4,13`],
      worked: "```\n$ grep PDFFluxUpdateTaskUser " + CSV + " | grep TaskScheduler | cut -d, -f3,4,13\n2026-11-19 10:05:24.8...,106,Scheduled Task created\n2026-11-20 06:52:28.1...,119,Scheduled Task triggered on logon\n2026-11-20 06:52:28.2...,100,Scheduled Task started\n2026-11-20 06:52:28.2...,129,Scheduled Task created\n2026-11-20 06:52:28.2...,200,Scheduled Task executed\n```\nThe task fired at **06:52 UTC** on 20 November, 30 seconds after the 06:51:58 logon. The Sysmon 1 for TrellisSync.exe at 06:52:28 has ParentImage **C:\\Windows\\System32\\svchost.exe** with ParentCommandLine `svchost.exe -k netsvcs -p -s Schedule`, and its ProcessId matches the ProcessID in TaskScheduler 129.",
      debrief: "Look at that 129: EvtxECmd's map labels it \"Scheduled Task created\", but event 129 is \"Task Scheduler launched a process\", and its ProcessID is the new process. MapDescription is a label someone wrote; the event ID and the fields are the evidence. Three sources agree on one minute (the scheduler, Sysmon, the logon), which is what makes \"the task brought it back\" a finding rather than a guess.",
    },
  ],
};

// ─── M4. The beacon ──────────────────────────────────────────────────────────

export const QUIET_INSTALLER_M4: MissionTask = {
  type: "mission",
  id: "quiet-installer-m4",
  heading: "Who It Talks To: The Beacon",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Network flagged LAP-021 this morning for regular connections to a name registered last month,\" Shira says. \"I want it from the endpoint's side: which name the program asks for, which address it connects to, and how often. Careful: a genuine signed program phones its own vendor too, and the installer's decoy app has its own update check.\"",
  objective: "Name the command-and-control domain and address, and measure the beacon interval.",
  steps: [
    {
      kind: "fields", id: "c2", xp: 40,
      prompt: "Which **domain** does TrellisSync.exe beacon to, which **IP address** does it connect to, and what is the **interval in seconds** between beacons?",
      fields: [
        {
          id: "domain", label: "C2 domain (the name queried)", format: "domain", accept: ["cdn.statuslink-api.example"],
          coach: "Filter Sysmon 22 (DNS query) and Sysmon 3 (Network connection) to TrellisSync.exe's ProcessGuid, then look for the name that repeats.",
          traps: [
            { value: "edge-77.statuslink-api.example", say: "That is the CNAME in QueryResults (`type:  5 ...`), where the name points. The program asked for another name; block and hunt on what it asks for, and on both." },
            { value: "update.trellisdata.example", say: "TrellisSync.exe looks that name up once per start: the genuine program's own update check to its vendor. It does not repeat." },
            { value: "api.pdfflux-converter.example", say: "That lookup is from PDFFlux.exe, the decoy converter, once after install." },
            { value: "files.flux-cdn.example", say: "That host served the installer. Nothing talks to it again." },
          ],
        },
        {
          id: "ip", label: "C2 IP address", format: "ip", accept: ["203.0.113.77"],
          coach: "DestinationIp in the Sysmon 3 events of the same process; QueryResults agrees.",
          traps: [
            { value: "198.51.100.140", say: "That is the vendor's update server, contacted once per start." },
            { value: "203.0.113.24", say: "That address serves the landing page and the decoy's update check." },
            { value: "203.0.113.31", say: "That address served the installer download." },
            { value: "172.16.10.21", say: "That is LAP-021 itself (SourceIp)." },
          ],
        },
        {
          id: "interval", label: "Beacon interval (seconds)", format: "int", accept: ["300"], tolerance: 10,
          coach: "Take the UtcTime of consecutive DNS queries (or connections) for the C2 name and subtract.",
          traps: [
            { value: "5", say: "Five is the interval in minutes. The field asks for seconds." },
            { value: "30", say: "30 seconds is the task's logon delay, not the beacon." },
            { value: "60", say: "Measure between consecutive queries for the C2 name only; mixing in other names gives the wrong rhythm." },
          ],
        },
      ],
      hint: "A beacon is the same name, the same destination and the same port, again and again, a fixed number of seconds apart, with a little jitter. Count the repeats per name for TrellisSync.exe.",
      where: `\`grep 'DNS query' ${CSV} | grep TrellisSync | grep -o 'QueryName: [^,]*' | sort | uniq -c\` shows which names it asks for and how often; \`chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryName: NAME' ${LOGS} | grep UtcTime | head\` gives the rhythm.`,
      try: [`grep 'DNS query' ${CSV} | grep TrellisSync | grep -o 'QueryName: [^,]*' | sort | uniq -c`, `grep 'Network connection' ${CSV} | grep TrellisSync | cut -d, -f3 | head`],
      worked: "```\n$ grep 'DNS query' " + CSV + " | grep TrellisSync | grep -o 'QueryName: [^,]*' | sort | uniq -c\n    105 QueryName: cdn.statuslink-api.example\n      2 QueryName: update.trellisdata.example\n$ chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryName: cdn.statuslink-api.example' " + LOGS + " | grep -E 'UtcTime|QueryResults' | head -4\n    QueryResults: \"type:  5 edge-77.statuslink-api.example;::ffff:203.0.113.77;\"\n    UtcTime: \"2026-11-19 10:05:36.420\"\n    QueryResults: \"type:  5 edge-77.statuslink-api.example;::ffff:203.0.113.77;\"\n    UtcTime: \"2026-11-19 10:10:34.606\"\n```\n**cdn.statuslink-api.example** (a CNAME to edge-77.statuslink-api.example), **203.0.113.77** on TCP 443, every **300 seconds** with a couple of seconds of jitter: 105 queries over the two runs of the program. update.trellisdata.example appears twice, once per program start.",
      debrief: "Count by name first, then measure: the vendor check appears once per start, the beacon over a hundred times at a steady five minutes. Hunting by the queried name (not only the CNAME or the IP) is what survives when the operator moves the domain to a new CDN edge. And note that Sysmon 3 here exists only because the config logs network connections for programs under C:\\Users: a payload run from Program Files would have left DNS only.",
    },
  ],
};

// ─── M5. The timeline, the Defender gap, ATT&CK and the finding ─────────────

const QUARANTINED = [
  "The installer in Downloads (PDFFlux_Setup_3.8.2.exe)",
  "TrellisSync.exe in AppData\\Roaming",
  "version.dll in AppData\\Roaming",
  "The scheduled task \\PDFFluxUpdateTaskUser",
  "PDFFlux.exe, the converter app",
];
const AFTER = [
  "Yes: it went on until the 16:02 shutdown, and came back after Friday's logon",
  "No: the beacon stopped at the quarantine",
  "It stopped at the quarantine and came back only after the reboot",
  "There is no beacon after 10:24",
];

export const QUIET_INSTALLER_M5: MissionTask = {
  type: "mission",
  id: "quiet-installer-m5",
  heading: "What Defender Saw, and the Finding",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Defender raised an alert on Thursday afternoon, it said 'remediated', and the queue closed it,\" Shira says. \"I need the first moment the bad code ran, what Defender actually removed, whether that ended anything, and then the finding with ATT&CK for the incident review.\"",
  objective: "Fix the first execution in UTC, show what Defender caught and what it missed, map the case to ATT&CK and write the finding.",
  steps: [
    {
      kind: "fields", id: "defender", xp: 40,
      prompt: "When (UTC) did the malicious code **first execute**? What did Defender **quarantine**, **when** (UTC), and did the beacon **continue** afterwards?",
      fields: [
        {
          id: "first", label: "First execution (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: ["2026-11-19 10:04:37", "10:04"], tolerance: 0,
          coach: "The first process creation of the downloaded file itself.",
          traps: [
            { value: "10:03", say: "10:03:48 is the download finishing (Sysmon 15). Nothing ran yet." },
            { value: "2026-11-19 10:03:48", say: "10:03:48 is the download finishing (Sysmon 15). Nothing ran yet." },
            { value: "10:05", say: "10:05:31 is the side-load, the second stage. The installer ran first." },
            { value: "12:04", say: "12:04 is the laptop's local time (UTC+2). Answer in UTC." },
            { value: "12:05", say: "12:05 is the task XML's local registration time: local time, and a later stage." },
            { value: "13:41", say: "13:41 is Defender's detection, three and a half hours after the first run." },
          ],
        },
        {
          id: "what", label: "What Defender quarantined", format: "choice", options: QUARANTINED, accept: [QUARANTINED[0]],
          coach: "Event 1116 (detection) and 1117 (action) carry Path, Threat Name and Action Name.",
          traps: [
            { value: QUARANTINED[1], say: "No event names TrellisSync.exe: it is a genuine signed program, and it kept running." },
            { value: QUARANTINED[2], say: "Defender never detected version.dll. Its only detection is the installer in Downloads." },
          ],
        },
        {
          id: "when", label: "Defender detection time (UTC)", format: "utc", placeholder: "hh:mm", accept: ["2026-11-19 13:41", "13:41"], tolerance: 0,
          coach: "The Detection Time field, or TimeCreated of 1116.",
          traps: [{ value: "15:41", say: "Detection Time is already UTC (it ends in Z). 15:41 would be the laptop's local clock." }],
        },
        {
          id: "after", label: "Did the beacon continue after the quarantine?", format: "choice", options: AFTER, accept: [AFTER[0]],
          coach: "Compare the C2 DNS queries' times with 13:41 and with the shutdown.",
        },
      ],
      hint: "Separate the stages: the download (Sysmon 15), the first run (Sysmon 1 of the downloaded file), the second stage (Sysmon 7 of the DLL). Defender's events are in their own channel; Chainsaw's Antivirus group reads them.",
      where: `\`${HUNT} -q\` shows the Antivirus group (1116 and 1117) next to the Sigma hits. \`grep 'DNS query' ${CSV} | grep '<the C2 name>' | cut -d, -f3 | sed -n '40,50p'\` shows the beacon around the detection.`,
      try: [`${HUNT} -q --level critical`, `grep 'DNS query' ${CSV} | grep TrellisSync | cut -d, -f3 | awk '{print $1, substr($2,1,5)}' | uniq -c | tail -5`],
      worked: "```\n$ chainsaw hunt ... -r /opt/chainsaw/rules -q   (Antivirus group)\n│ 2026-11-19 13:41:07 │ ‣ Windows Defender Detections │ 1116 │ ... │ Trojan:Win32/Wacatac.H!ml │ file:_C:\\Users\\AviMizrahi\\Downloads\\PDFFlux_Setup_3.8.2.exe │\n│ 2026-11-19 13:41:09 │ ‣ Windows Defender Detections │ 1117 │ ... │ Trojan:Win32/Wacatac.H!ml │ file:_C:\\Users\\AviMizrahi\\Downloads\\PDFFlux_Setup_3.8.2.exe │\n```\nFirst execution: **2026-11-19 10:04:37 UTC** (Sysmon 1 of PDFFlux_Setup_3.8.2.exe, parent explorer.exe). Defender quarantined **the installer in Downloads** at **13:41 UTC**, after a signature update at 13:18, when Explorer opened the folder (Process Name explorer.exe, real-time protection). The C2 queries carry on every five minutes past 13:41 to the 16:02 shutdown, and resume at 06:52 on Friday: **the beacon continued**.",
      debrief: "\"Remediated\" meant one file in Downloads, three and a half hours after it had done its work. The dropper was detected; the side-loaded DLL and the task were not, and the alert was closed on the word remediated. A detection on an installer is a reason to look for what the installer left, not a reason to close.",
    },
    {
      kind: "fields", id: "attack", xp: 35,
      prompt: "Map the case to MITRE ATT&CK (v19): the technique or sub-technique ID for each behavior.",
      fields: [
        {
          id: "exec", label: "The user ran a downloaded installer", format: "text", placeholder: "Txxxx.xxx", accept: ["T1204.002"],
          traps: [
            { value: "T1189", say: "T1189 (Drive-by Compromise) is code running because the browser visited a page, usually through an exploit. Here the user downloaded and ran the file himself." },
            { value: "T1204", say: "T1204 is the parent (User Execution). Name the sub-technique for a file." },
            { value: "T1204.001", say: "T1204.001 is a malicious link. The user ran a file." },
          ],
          coach: "User Execution has one sub-technique per lure (a link, a file, an image, a pasted command, a library). Pick the one for a file.",
        },
        {
          id: "sideload", label: "The signed program loading the planted version.dll", format: "text", placeholder: "Txxxx.xxx", accept: ["T1574.001"],
          traps: [
            { value: "T1574.002", say: "T1574.002 (DLL Side-Loading) was revoked in ATT&CK v17 and merged into T1574.001, now named Hijack Execution Flow: DLL." },
            { value: "T1574", say: "T1574 is the parent (Hijack Execution Flow). Name the DLL sub-technique." },
            { value: "T1036.005", say: "Masquerading covers the borrowed names, but loading a planted library into a trusted program is Hijack Execution Flow." },
          ],
          coach: "Hijack Execution Flow has a DLL sub-technique.",
        },
        {
          id: "task", label: "The hidden logon task", format: "text", placeholder: "Txxxx.xxx", accept: ["T1053.005"],
          traps: [
            { value: "T1547.001", say: "T1547.001 is Run keys and the Startup folder. This was a scheduled task." },
            { value: "T1053", say: "T1053 is the parent (Scheduled Task/Job). Name the Windows Scheduled Task sub-technique." },
          ],
          coach: "Scheduled Task/Job has a sub-technique for Windows scheduled tasks.",
        },
        {
          id: "c2", label: "The 5-minute HTTPS beacon", format: "text", placeholder: "Txxxx.xxx", accept: ["T1071.001"],
          traps: [
            { value: "T1071.004", say: "T1071.004 is command and control carried inside DNS. Here DNS is only the lookup; the channel is TCP 443." },
            { value: "T1071", say: "T1071 is the parent (Application Layer Protocol). Name the web protocols sub-technique." },
          ],
          coach: "Application Layer Protocol has a sub-technique for web protocols.",
        },
        {
          id: "ps", label: "The encoded PowerShell from TrellisSync.exe", format: "text", placeholder: "Txxxx.xxx", accept: ["T1059.001"],
          traps: [{ value: "T1027", say: "Encoding hides the command, but the behavior being mapped is PowerShell execution. Map the interpreter." }],
          coach: "Command and Scripting Interpreter has a PowerShell sub-technique.",
        },
      ],
      hint: "One ID per behavior: user execution of a file, DLL hijacking, a scheduled task, web-protocol C2, PowerShell.",
      where: "User Execution: Malicious File. Hijack Execution Flow: DLL. Scheduled Task/Job: Scheduled Task. Application Layer Protocol: Web Protocols. Command and Scripting Interpreter: PowerShell. Check each in the ATT&CK library; the Sigma rules' tags carry some of them.",
      try: ["grep -rh 'attack.t' /opt/sigma/rules | sort | uniq -c"],
      worked: "Execution **T1204.002** (User Execution: Malicious File). Side-load **T1574.001** (Hijack Execution Flow: DLL; side-loading lived at T1574.002 until ATT&CK v17). Task **T1053.005** (Scheduled Task/Job: Scheduled Task). Beacon **T1071.001** (Application Layer Protocol: Web Protocols). PowerShell **T1059.001**. The discovery commands add T1033 (whoami) and T1482 (nltest /domain_trusts).",
      debrief: "Mapping each behavior separately is what makes the review useful: T1204.002 points at user training and download controls, T1574.001 at module-load monitoring, T1053.005 at 4698 alerting, T1071.001 at egress controls. One ID for the whole case points at nothing.",
    },
    {
      kind: "report", id: "finding", xp: 45,
      prompt: "The finding for the incident review, one slot at a time. Short sentences; every claim from the evidence you read.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Verdict, host, how it started",
          checks: [
            { label: "States the verdict (true positive)", anyOf: ["true positive"] },
            { label: "Names the trojanized installer", anyOf: ["PDFFlux_Setup", "PDFFlux Setup", "PDFFlux installer"] },
            { label: "Names the side-loaded DLL (version.dll)", anyOf: ["version.dll"] },
          ],
          forbidden: [
            { pattern: "re:(?<!not a )\\bfalse positive\\b", say: "A side-loaded DLL, a hidden task and a five-minute beacon: nothing supports a false positive." },
            { pattern: "re:\\b(remediated|resolved) by defender\\b", say: "Defender removed only the installer; the beacon continued. The case was not remediated." },
          ],
        },
        {
          id: "how", label: "How it got in", maxWords: 60, placeholder: "Search, ad, download host, first run",
          checks: [
            { label: "Names the download host or URL", anyOf: ["files.flux-cdn.example"] },
            { label: "Says it came through an ad or search", anyOf: ["re:\\bads?\\b", "google ad", "malvertising", "search ad", "advert"] },
            { label: "Gives the first execution time", anyOf: ["10:04"] },
          ],
        },
        {
          id: "stay", label: "How it stayed and called out", maxWords: 60, placeholder: "Persistence, C2, interval",
          checks: [
            { label: "Names the task", anyOf: ["PDFFluxUpdateTaskUser"] },
            { label: "Names the C2 domain or IP", anyOf: ["cdn.statuslink-api.example", "statuslink-api", "203.0.113.77"] },
            { label: "Gives the interval", anyOf: ["300", "5 minutes", "five minutes", "5-minute", "five-minute"] },
          ],
        },
        {
          id: "evidence", label: "Evidence (cite the sources)", maxWords: 60, placeholder: "Which channel and event proves which part",
          checks: [
            { label: "Cites Sysmon (1, 7, 15, 22 or 3)", anyOf: ["sysmon"] },
            { label: "Cites the Security task event (4698)", anyOf: ["4698"] },
            { label: "Cites Defender (1116 or 1117)", anyOf: ["1116", "1117", "defender"] },
          ],
        },
        {
          id: "actions", label: "Recommended actions", maxWords: 70, placeholder: "Contain, eradicate, and what to rotate",
          checks: [
            { label: "Isolates or contains the laptop", anyOf: ["isolate", "contain", "network quarantine"] },
            { label: "Removes the task and the TrellisSync folder", anyOf: ["PDFFluxUpdateTaskUser", "TrellisSync"] },
            { label: "Blocks the C2 and the download infrastructure", anyOf: ["block"] },
            { label: "Rotates the credentials the implant could reach", anyOf: ["rotate", "revoke", "reset"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "True positive: on LAP-021 a trojanized PDFFlux_Setup_3.8.2.exe installed a signed TrellisSync.exe that side-loaded an unsigned version.dll.",
          how: "Avi searched for a PDF converter, clicked an ad to pdfflux-converter.example and downloaded the installer from files.flux-cdn.example; it first ran at 10:04:37 UTC on 19 November.",
          stay: "A hidden logon task, \\PDFFluxUpdateTaskUser, starts TrellisSync.exe, which beacons to cdn.statuslink-api.example (203.0.113.77:443) every 300 seconds.",
          evidence: "Sysmon 15 (Zone.Identifier), Sysmon 1 (installer, hashes), Sysmon 7 (unsigned version.dll), Security 4698 and TaskScheduler 106/119/200, Sysmon 22 and 3 (beacon), Defender 1116/1117.",
          actions: "Isolate LAP-021, delete the task and the TrellisSync folder, block both domains and 203.0.113.77, rotate Avi's SSH keys and cloud credentials, hunt the SHA256s on the other 13 Windows laptops, reimage.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts, not for length.",
      where: "Everything is in your earlier answers: the download host and time, the installer and the DLL, the task, the beacon, and Defender's single detection. For what to rotate, read the PowerShell 4104 script blocks: they show which credential folders the implant listed.",
      worked: "What: True positive: a trojanized PDFFlux installer side-loaded an unsigned version.dll into a signed TrellisSync.exe on LAP-021.\nHow: Google ad to pdfflux-converter.example, download from files.flux-cdn.example, first run 10:04:37 UTC.\nStay: Hidden logon task \\PDFFluxUpdateTaskUser; beacon to cdn.statuslink-api.example (203.0.113.77) every 300 s.\nEvidence: Sysmon 15, 1, 7, 22 and 3; Security 4698; TaskScheduler 119/200; Defender 1116/1117.\nActions: Isolate, remove the task and folder, block the domains and IP, rotate the SSH and cloud keys, hunt the hashes fleet-wide, reimage.",
      debrief: "The PowerShell listed Avi's .ssh, .aws and .azure folders. Listing is not stealing, but a five-minute channel was open for a day afterwards, so treat every key in them as exposed. A finding that asks for rotation, not only cleanup, is the one that protects the company.",
    },
  ],
};

export const QUIET_INSTALLER_MISSIONS = { m1: QUIET_INSTALLER_M1, m2: QUIET_INSTALLER_M2, m3: QUIET_INSTALLER_M3, m4: QUIET_INSTALLER_M4, m5: QUIET_INSTALLER_M5 };
