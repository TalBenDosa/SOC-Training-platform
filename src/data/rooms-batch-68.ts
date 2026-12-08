/**
 * Learning Rooms -- Batch 68
 *
 * Rooms in this batch:
 *  1. quiet-installer-returns -- The Day After: The Quiet Installer Comes Back
 *
 * "The Day After" format: a sequel case that starts the first working morning after the
 * quiet-installer case was closed. The same RocketStack laptop LAP-021, collected again
 * (image "quiet-installer-returns", src/lib/missions/machines/quietInstallerReturns.ts),
 * with the first case's handover note in the evidence. The learner proves Friday's fix held,
 * finds the new way back in (a Run value and a renamed copy of the signed agent outside the
 * user profile), shows why every Friday detection stayed quiet, rewrites the rule, and writes
 * the follow-up note (missions in src/lib/missions/rooms/quietInstallerReturns.ts).
 *
 * LOG RULES: every event in the image is in its channel's native schema; readings use another
 * host (WS-17 at a fictional firm) and other names for their examples, never the case's.
 */
import { QIR_M1, QIR_M2, QIR_M3, QIR_M4, QIR_M5, QIR_M6, QIR_M7 } from "@/lib/missions/rooms/quietInstallerReturns";

export const roomsBatch68 = [
  {
    id: "quiet-installer-returns",
    title: "The Day After: The Quiet Installer Comes Back",
    description: "A sequel case on the same RocketStack laptop, the first morning after the quiet-installer case was closed. Start from your own handover note, prove from the event logs that Friday's cleanup held, then find how the attacker got back in anyway, and why the telemetry and all but one of Friday's detections stayed quiet. Write the rule that survives the attacker's next change, and send the follow-up to the incident manager.",
    difficulty: "intermediate" as const,
    category: "Incident Response",
    estimatedMinutes: 95,
    xp: 515,
    icon: "🔁",
    prerequisites: ["quiet-installer"],
    tasks: [
      {
        type: "reading" as const,
        id: "quiet-installer-returns-r1",
        heading: "The Case Letter: Monday Morning",
        content: `**What this room is.** A sequel investigation: the same Windows laptop as the quiet-installer case, collected again three days after that case was closed, worked from its event logs on the analysis workstation with the same tools (EvtxECmd, Chainsaw with Sigma rules, Hayabusa).
By the end you will be able to verify a remediation from the logs, find how an attacker came back when the known persistence is gone, explain why each existing detection missed it, and write the follow-up an incident manager needs.

**From:** Shira Golan, SOC Lead, RocketStack Technologies
**To:** you
**Case:** IR-2611-0231, LAP-021 (follows IR-2611-0207)

Good morning. Sorry to start your week with this.

**Where we left it.** On Friday you worked IR-2611-0207: Avi Mizrahi's laptop, the trojanized PDF converter, the signed TrellisSync.exe side-loading an unsigned version.dll, the hidden logon task, the five-minute beacon. You wrote the handover note, IT ran the cleanup, and the case was closed at 15:10 UTC. Your note is in the evidence folder: read it first, it is your own memory of Friday.

**What happened this morning.**
- After your case we started forwarding the 14 Windows laptops' Sysmon process creations to the SIEM, with an hourly search for the SHA256 values in your note.
- Monday 23 November, 07:40 UTC: that search matched on LAP-021. A process start carried one of Friday's hashes, under a name none of us recognized.
- That hash search is one of the three rules we added on Friday, and the only one that fired. The other two stayed quiet, and so did the old pack's side-loading, scheduled task and Run-key rules.
- At 08:30 UTC IT ran KAPE (target EventLogs) on LAP-021 again through the RSIT agent and parsed it with EvtxECmd. Avi worked on it this morning until IT took the collection; he is on a loaner now, and the laptop is idle but still on the network.

**What I need from you, in this order.**
1. Did Friday's remediation hold? Prove it from the logs, not from the note.
2. What came back: the program, what it really is, which indicator caught it, who started it.
3. The new way in: what starts it, when it was written and by what, and why the cleanup missed it.
4. Who it talks to now, and why our telemetry shows less than on Friday.
5. Rule by rule, why Friday's detections stayed quiet, and ATT&CK for what changed.
6. A rule that will catch the next copy, and a follow-up note for Noa Ben-Ami, the incident manager.

**The evidence** is mounted read-only at /cases/quiet-installer-returns. Start with README.txt and HANDOVER-IR-2611-0207.txt.
- LAP-021/C/Windows/System32/winevt/Logs/: the same six channels as Friday. Sysmon's log has wrapped since, so its oldest event is from Friday morning; the other channels reach back to the start of last week.
- EvtxECmd/20261123084907_EvtxECmd_Output.csv: all six, parsed.
- /opt: the same rule packs as Friday, plus the three rules added after the case.

**Time.** UTC everywhere, as on Friday. The laptop's clock is two hours ahead.

**One more thing.** Nobody is in trouble. Friday's work was right on the evidence we had. I need to know what we could not see, so we stop not seeing it.`,
      },
      {
        type: "reading" as const,
        id: "quiet-installer-returns-r2",
        heading: "Your Tools, Part 1: Proving a Fix From the Logs",
        content: `**What this reading covers.** How to verify a remediation from Windows event logs: the events that record a removal, how to prove that something did NOT happen (and when you cannot), how to read a cleanup script that PowerShell logged, and the gap between a collection and containment.
After it you will be able to state, with event IDs and times, which parts of a cleanup held and which part of the timeline no one has looked at yet. The examples use another host, WS-17, at another firm.

### Remediation is a claim, and claims need events

A handover note says what someone did. The logs say what the host recorded. When a case reopens, read the note as a list of claims and check each one against the events, in three ways:

1. **The removal event.** Deleting a task, a service or a registry value writes its own event, if the channel and the audit policy record it.
2. **Silence where the log was recording.** After the removal, the thing never appears again, in a log that provably covers that time.
3. **The last sighting.** The last time the old indicator (a domain, a hash, a path) appears, and what happened just before it stopped.

Think of a building after the locks were changed: the locksmith's invoice is the removal event, a door log with no use of the old key is the silence, and the last time the old key opened a door tells you when it really stopped working.

### The removal events

| What was removed | Event | Channel | What it holds |
|---|---|---|---|
| A scheduled task | **4699** "A scheduled task was deleted" | Security (audit policy: Other Object Access Events) | Subject (who), TaskName, **TaskContent** (the deleted task's full XML), ClientProcessId (the process that asked) |
| The same task | **141** "User deleted Task Scheduler task" | Microsoft-Windows-TaskScheduler/Operational | TaskName, UserName |
| A task disabled or enabled | 4701, 4700 (Security); 142 disabled (TaskScheduler) | | TaskName and content |
| A task changed | 4702 (Security, TaskContentNew); 140 (TaskScheduler) | | the new XML |
| A registry key or value | Sysmon **12** (EventType CreateKey, DeleteKey or DeleteValue) | Sysmon, if the config includes that key | TargetObject, Image |
| A file | Sysmon **23** FileDelete (the file is archived) or **26** FileDeleteDetected | Sysmon, if the config has those rules | TargetFilename, Image, Hashes |
| A process | Sysmon **5** Process terminated | Sysmon, if configured | Image, ProcessGuid |
| A service | System **7036** (stopped), and the service's key deleted | System | name and state |

A deleted task is the best case: 4699 carries the whole definition of what was removed, so you can prove it was the right task (same action, same trigger), not just one with the same name. EvtxECmd labels both 4699 and 141 "Scheduled Task deleted" in MapDescription and puts the task name in PayloadData1.

\`\`\`
$ grep -i nightlysync out.csv | grep TaskScheduler | cut -d, -f3,4,13
2026-03-02 14:10:05.1120443,106,Scheduled Task created
2026-03-03 07:02:11.4410082,119,Scheduled Task triggered on logon
2026-03-04 11:47:30.0718815,141,Scheduled Task deleted
\`\`\`

Most cleanups leave less than this. Files deleted by a script leave no event at all unless Sysmon has FileDelete rules, and a killed process leaves no event unless Sysmon logs event 5. Then the script itself is the evidence.

### Reading a cleanup that PowerShell logged

With script block logging on, PowerShell/Operational **4104** records the text of every script block it compiles, including a whole script run with \`-File\`:

- **ScriptBlockText** is the code, line breaks included (so in the CSV one event spans many lines).
- **Path** is the script file's path when it came from a file, and empty for typed commands and \`-Command\`.
- **MessageNumber / MessageTotal**: a long script is split over several 4104 events with the same ScriptBlockId. Read all parts.
- The event's UserID (Security_attributes in Chainsaw) is the account that ran it: S-1-5-18 for a management agent running as SYSTEM.

\`\`\`
$ chainsaw search -q -t 'Event.System.EventID: =4104' -t 'Event.EventData.Path: i*remediate*' Logs/ | grep -A8 ScriptBlockText
    ScriptBlockText: |-
      Stop-Service -Name NbSync -Force
      sc.exe delete NbSync
      Remove-Item 'C:\\Users\\kim\\AppData\\Local\\NbSync' -Recurse -Force
      Get-ChildItem 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' ...
\`\`\`

Read a cleanup script for **what it searched by**. A line such as \`Where-Object { $_.Value -match 'NbSync' }\` removes only what still carries the old name. That is the most common way a remediation "works" and still leaves the door open.

### Proving that something did not happen

"The task did not run again" and "the laptop never asked for the old domain on Monday" are claims about absence. A grep that returns nothing proves them only if three things are true:

| Check | How | Example of failing it |
|---|---|---|
| **The log covers the time** | the first and last record times of the channel (\`head\`/\`tail\` of the CSV for that channel, or \`hayabusa eid-metrics\`) | Sysmon wrapped: its first event is after the moment you ask about |
| **The configuration records that kind of event** | the Sysmon config, the audit policy, the README | Sysmon logs network connections only for some folders; 4688 is off |
| **The search would have found it** | the right field, case, GUID form and name variants | searching \`{GUID}\` braces against Chainsaw's upper-case output; searching the old file name for a renamed copy |

Absence in a log that covers the time, records that kind of event and was searched correctly is evidence. Absence anywhere else is only silence.

### The gap between collection and containment

A collection is a photograph of the logs at one moment. Containment (isolation, killing the process, blocking the domain) usually comes later, after someone has read the photograph. Between the two, the attacker still has their channel and can do anything they could do before: plant a second persistence, copy themselves somewhere new, change their domain. The first collection cannot show any of it.

\`\`\`
09:00  collection on WS-17         <- everything you analyzed ends here
09:00-11:30  the channel is still up, nobody is watching this host
11:30  isolation, process killed
13:00  cleanup by the old indicators
\`\`\`

So before you close a case, collect again after containment, or at least search the time between the two. On a reopened case, that window is the first place to look.

### The last sighting

The last appearance of the old indicator tells you when it really stopped and whether that matches the response: a beacon whose last DNS query is two minutes before the process was killed stopped because it was killed, not because the domain block worked. Sort and take the tail:

\`\`\`
$ grep 'DNS query' out.csv | grep 'sync.nb-cdn.example' | cut -d, -f3 | tail -1
2026-03-04 11:28:40.2216017
\`\`\`

### Why this matters in an investigation

- **The question it answers:** did yesterday's fix really happen, and has the intruder's code run since?
- **Where it shows in evidence:** removal events such as 4699 for a deleted task, 4104 for a cleanup script, and process events after the claimed fix time.
- **What you do next:** check every claim in the handover against an event with a time, and find the last sighting of the intruder's code.
- **Classic pitfall:** taking 'removed' in a ticket as proof. A claim without a removal event is a claim, not a fact.`,
        image: {
          src: "/lesson-images/wineventlog/remediation-proof-timeline.svg",
          alt: "A timeline for host WS-17 from Wednesday 08:00 to Thursday, in four rows: Response, Security, TaskScheduler and Sysmon DNS. The Response row marks the 09:00 collection, the 11:30 containment and the 13:00 cleanup (4104). A shaded band from 09:00 to 11:30 is labeled 'the gap: channel still up, nobody watching, not in the first collection'. The Security row shows 4699 task deleted after 13:00, followed by a dotted green line of silence; the TaskScheduler row shows the task's earlier 119/200 run, then 141 deleted and silence while the log runs to Thursday. The Sysmon DNS row shows regular red ticks for the old domain that stop at a chip reading 'last sighting 11:28', then silence. Three legend boxes name the proofs: the removal event, silence where the log records, and the last sighting.",
          caption: "Three proofs of a fix, and the window no first collection can see.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On WS-17 you grep Thursday's rows of the EvtxECmd CSV for the old C2 domain and get nothing. What else must hold before you write 'the host did not contact the old domain on Thursday'?",
          options: [
            "Nothing more: an empty grep over a parsed collection proves that no query was made",
            "Sysmon must cover Thursday, log DNS for every process, and the search must match the name",
            "Defender must have run a full scan of the host on Thursday and found nothing",
            "The domain must also be missing from the Security log for the same day",
          ],
          answer: 1,
          explanation: "Absence is evidence only in a log that covers the time, records that kind of event and was searched the right way. An empty grep alone could mean the Sysmon log wrapped before Thursday, or that DNS queries were not configured. A Defender scan says nothing about network activity, and the Security log does not record DNS lookups at all.",
        },
      },
      {
        type: "reading" as const,
        id: "quiet-installer-returns-r3",
        heading: "Your Tools, Part 2: Renamed, Relocated, Unlogged",
        content: `**What this reading covers.** The three cheap changes an attacker makes when they come back, and what each does to your evidence and your rules: a different persistence (Run keys), a renamed copy of the same program, and a new folder that falls outside the sensor's configuration.
After it you will be able to find a Run-key persistence in Sysmon, recognize a renamed program from its PE metadata, tell "not done" from "not logged", and rewrite a rule so it survives the next change. The examples use host WS-17 and a remote-support tool called NorthBeam.

### Run keys: the oldest autostart

When a user logs on, **explorer.exe** reads a set of registry keys and starts every command listed in them. No scheduler, no service, nothing to register:

| Key | Runs | Who can write it |
|---|---|---|
| HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\**Run** | at every logon of that user | the user, no admin needed |
| HKCU\\...\\CurrentVersion\\**RunOnce** | at the next logon, then the value is deleted | the user |
| HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run | at every logon of every user | administrators |
| HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run | the same, written by 32-bit programs | administrators |

Each **value** is one entry: its name is a label (anything at all), its data is the command line. Task Manager's Startup tab can disable an entry without deleting it: it writes a value of the same name under ...\\Explorer\\**StartupApproved**\\Run. The format is undocumented: in practice the data starts with 02 (sometimes 06) while the entry is enabled and with 03 once it is disabled, followed by the time it was disabled.

How it looks in the logs:

- **Sysmon 13** (RegistryEvent Value Set), if the config watches Run keys. **TargetObject** is the full path, and a write to HKCU appears under the user's SID: \`HKU\\S-1-5-21-...-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\NbHelper\`. **Details** is the command written. **Image** is the process that wrote it: reg.exe or powershell.exe when someone typed it, or the program itself when it called the registry API (no child process at all).
- **Sysmon 1** at the next logon: the program starts with **ParentImage explorer.exe**, seconds after the logon (4624 LogonType 2), alongside the other Run entries (OneDrive, Teams, the Windows Security tray icon). A program with explorer.exe as its parent a few seconds after logon, that the user never clicked, is a Run-key launch until proven otherwise.

\`\`\`
$ grep RegistryEvent out.csv | grep -o 'TargetObject: [^,]*' | grep CurrentVersion.Run
TargetObject: HKU\\S-1-5-21-...-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Teams
TargetObject: HKU\\S-1-5-21-...-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\NbHelper
\`\`\`

Most Run values belong to ordinary per-user apps that rewrite their own entry when they update (chat clients, cloud drives). Judge a value by its **data**: which program, in which folder, written by which process.

### A renamed program keeps its bytes

Every Windows program carries a **version resource** (VS_VERSIONINFO) compiled into it: OriginalFilename, FileDescription, CompanyName, ProductName, FileVersion. Sysmon 1 copies them into **OriginalFileName, Description, Company, Product, FileVersion**. Renaming or moving the file changes **Image** and nothing else:

| Sysmon 1 field | After a rename and a move |
|---|---|
| Image | changes (the new path) |
| CommandLine | changes with the path |
| CurrentDirectory | set by whatever started it, not by the file: a service or a Run-key launch at logon gets C:\\Windows\\system32\\ wherever the file lives |
| OriginalFileName, Description, Company, Product, FileVersion | **unchanged** (inside the file) |
| Hashes (SHA1, MD5, SHA256, IMPHASH) | **unchanged** (same bytes) |
| Signature (Sysmon 7, for DLLs) | unchanged: still validly signed |

So \`Image\` ending in \`\\svcmgr.exe\` with \`OriginalFileName: nbsupport.exe\` is NorthBeam renamed. ATT&CK calls this Masquerading: Rename Legitimate Utilities (T1036.003), and its detection is exactly that comparison: the name on disk against the name in the PE metadata. A name chosen to look like part of Windows (a folder called WindowsUpdateCache, a file called svcmgr.exe) is the sibling technique, Match Legitimate Resource Name or Location (T1036.005).

Two limits. An attacker who rebuilds the file or edits its version resource changes those fields too, so treat OriginalFileName as strong but not absolute. And when the program is a **genuine signed** one, its hash is the vendor's hash: a hash rule fires on every honest install too.

### Not done, or not logged?

Sysmon logs only what its configuration includes. A typical config logs every process creation but limits noisy events by folder:

\`\`\`xml
<RuleGroup name="" groupRelation="or">
  <ImageLoad onmatch="include">
    <Image condition="begin with">C:\\Users\\</Image>
  </ImageLoad>
</RuleGroup>
<RuleGroup name="" groupRelation="or">
  <NetworkConnect onmatch="include">
    <Image condition="begin with">C:\\Users\\</Image>
  </NetworkConnect>
</RuleGroup>
\`\`\`

\`onmatch="include"\` means **only** matching events are logged. Here a program under C:\\Users gets module loads (7) and connections (3); the same program copied to C:\\ProgramData gets neither, while process creation (1) and DNS (22) still appear because those are logged for everything. The program did load its DLL and did connect: the sensor was told not to look. \`sysmon -c\` with no file prints the configuration a host is running; a collection's README should say it.

| You see | It could mean |
|---|---|
| no Sysmon 3 for a process that resolves a name every few minutes | no connections, or connections outside the config's include list |
| no Sysmon 7 for a side-loading host program | no DLL loaded, or module loads not configured for that folder |
| no 4688 | no process, or process-creation auditing off |

C:\\ProgramData is a favorite for exactly this reason: by default a standard user can create a folder there and write to it, it is outside every user profile, and many configs and rules assume user-level malware lives under C:\\Users.

### Why rules miss the second time

After an incident, rules are written from that incident's indicators. Ask of each rule: what does it key on, and is that something the attacker can change cheaply?

| A rule keyed on | Survives a rename? | A move? | A new domain? | A new build? |
|---|---|---|---|---|
| the file name (Image endswith) | no | yes | yes | yes |
| the folder (Image contains AppData) | yes | no | yes | yes |
| the domain (QueryName) | yes | yes | no | yes |
| the hash of the payload DLL | yes | yes | yes | no |
| the hash of a genuine host program | yes | yes | yes | no, and it fires on honest installs |
| **OriginalFileName outside the vendor's install folder** | **yes** | **yes** | **yes** | **yes** (until the resource is edited) |

The last row is the shape to aim for: identify the program by something inside it, then say where it is never legitimately found.

\`\`\`yaml
title: NorthBeam Support Agent Running Outside Its Install Folder
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    OriginalFileName: 'nbsupport.exe'
  filter_installed:
    Image|startswith: 'C:\\Program Files\\NorthBeam\\'
  condition: selection and not filter_installed
level: high
\`\`\`

\`startswith\` anchors the filter: a copy in \`C:\\Users\\kim\\AppData\\Local\\NorthBeam\\\` does not escape it, as it would with \`contains\`. Check every legitimate install path (64-bit and 32-bit Program Files, per-user installs if the vendor offers one) before you ship the filter.

### Why this matters in an investigation

- **The question it answers:** is this the same program back under a new name or in a new place, and why did no rule fire?
- **Where it shows in evidence:** Run key values, the file's hash and original file name against the renamed copy, and the gap between what was done and what was logged.
- **What you do next:** hunt on the bytes (hash, OriginalFileName) and on the behavior, not on the path or name the first rule used.
- **Classic pitfall:** reading 'no log' as 'not done'. Check first whether that action was ever logged on this host.`,
        image: {
          src: "/lesson-images/wineventlog/renamed-binary-what-survives.svg",
          alt: "Two Sysmon process-creation cards side by side for host WS-17. The left card is nbsupport.exe in C:\\Program Files\\NorthBeam; the right card is the same program copied to C:\\ProgramData\\SystemHost\\svcmgr.exe. Fields that changed (Image, CommandLine, ParentImage) are marked in amber; CurrentDirectory is C:\\Windows\\system32\\ on both, because it comes from how the program was started; fields that stayed the same (OriginalFileName nbsupport.exe, Description, Company, FileVersion, SHA256) are linked by green lines. Below, a strip shows which Sysmon events each location produces under a config that includes module loads and connections only for images that begin with C:\\Users\\: a copy under C:\\Users gets events 1, 7, 3 and 22; the copy in ProgramData gets only 1 and 22, with 7 and 3 dashed and labeled 'not logged'.",
          caption: "A rename changes the path, not the bytes; a move can take a program out of the sensor's view.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On WS-17, a side-loading kit that ran from C:\\Users\\kim\\AppData\\Local\\NbSync now runs from C:\\ProgramData\\SystemHost. Sysmon's config includes module loads only for images that begin with C:\\Users\\. What happens to a Sigma rule on Sysmon 7 that looks for an unsigned version.dll?",
          options: [
            "It still fires, because Sigma reads the loaded DLL straight from the disk of the host",
            "It never fires for the new copy: no Sysmon 7 is written for it at all",
            "It fires only if the DLL is renamed as well, because the DLL name is its key",
            "It fires on the process creation instead, since both share one logsource",
          ],
          answer: 1,
          explanation: "A rule can only match events that exist. With an include list limited to C:\\Users, the copy in ProgramData produces no module-load events at all, whatever the DLL is called. Sigma does not read files from disk, it matches logged events. A rule on image_load is only ever applied to Sysmon 7, never to process creation.",
        },
      },
      {
        type: "question" as const,
        id: "quiet-installer-returns-q1",
        question: "On WS-17 the Monday collection shows `Image: C:\\ProgramData\\SystemHost\\svcmgr.exe` with `OriginalFileName: nbsupport.exe`, `Company: NorthBeam Software`, and the same SHA256 as the NorthBeam agent in Program Files on the helpdesk PCs. Which statement is right?",
        options: [
          "A different program that shares a version resource: a rename would have changed the SHA256",
          "The NorthBeam agent renamed and moved: same bytes, so the hash cannot tell it from honest copies",
          "Safe: a validly signed program with a known vendor hash cannot be abused by an attacker",
          "The helpdesk's own install, because OriginalFileName records where a program was installed",
        ],
        answer: 1,
        explanation: "Renaming or moving a file changes Image and nothing compiled into the file, so the hashes and OriginalFileName match the genuine agent. A rename does not change a hash. A genuine signed program can still be abused: it is what side-loading kits rely on. OriginalFileName is the name the developer compiled into the file and says nothing about its location; the location is in Image, and here it is a folder the vendor never uses.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "quiet-installer-returns-mt1",
        heading: "Which Event Proves It?",
        instructions: "Match each claim in a reopened case to the event that proves it.",
        pairs: [
          { id: "a", left: "A scheduled task was deleted, and exactly which one", right: "Security 4699: TaskName and TaskContent" },
          { id: "b", left: "The Task Scheduler itself recorded the deletion", right: "TaskScheduler 141" },
          { id: "c", left: "What a cleanup script actually ran", right: "PowerShell 4104: ScriptBlockText and Path" },
          { id: "d", left: "A program set itself to start at every logon of this user", right: "Sysmon 13: TargetObject under ...\\CurrentVersion\\Run" },
          { id: "e", left: "A renamed copy of a known program started", right: "Sysmon 1: Image differs from OriginalFileName" },
          { id: "f", left: "Sysmon was running again after the reboot", right: "Sysmon 4: State Started" },
          { id: "g", left: "An antivirus full scan ran to the end", right: "Defender 1001 with Scan Parameters Full Scan" },
        ],
        explanation: "Each claim has one event that records it directly. 4699 carries the deleted task's whole XML, and 141 is the scheduler's own record of the deletion. 4104 holds the code a script ran, with Path naming the file. A Run-key persistence is a Sysmon 13 value set under CurrentVersion\\Run. A rename shows in Sysmon 1 when Image and OriginalFileName disagree. Sysmon 4 marks the service starting, which is what makes silence after the reboot meaningful. Defender's 1000 only says a scan started; 1001 says it finished.",
        xp: 40,
      },
      QIR_M1,
      QIR_M2,
      QIR_M3,
      QIR_M4,
      QIR_M5,
      QIR_M6,
      QIR_M7,
      {
        type: "ordering" as const,
        id: "quiet-installer-returns-o1",
        heading: "Rebuild the Three Days",
        instructions: "Put LAP-021's events from Friday to Monday in the order they happened (UTC).",
        items: [
          { id: "f", text: "Security 4699 and TaskScheduler 141: the old task is deleted" },
          { id: "c", text: "The old agent writes wuhelper.exe and version.dll into C:\\ProgramData\\WindowsUpdateCache (Sysmon 11)" },
          { id: "h", text: "explorer.exe starts wuhelper.exe after Avi's logon (Sysmon 1)" },
          { id: "a", text: "The old task starts TrellisSync.exe after Friday's logon (TaskScheduler 119 and 200)" },
          { id: "e", text: "IT's RSIT agent stops TrellisSync.exe (PowerShell 4104)" },
          { id: "b", text: "The first collection with KAPE" },
          { id: "i", text: "wuhelper.exe asks for cdn.lumenpath-static.example for the first time (Sysmon 22)" },
          { id: "d", text: "The Run value WindowsUpdateHelper is set (Sysmon 13)" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "h", "i"],
        explanation: "Friday: the task fires at 06:52, the first collection runs at 09:35, the old agent writes the renamed copy at 10:14:22 and its Run value at 10:14:31, IT stops the agent at 11:20 and deletes the task at 13:02. Monday: explorer.exe runs the Run value at 06:49:31 and the copy's first lookup of its new domain follows ten seconds later. The files must exist before the value that points at them is useful, and the value is read only at the next logon, which comes after Friday's shutdown.",
        xp: 40,
      },
    ],
  },
];
