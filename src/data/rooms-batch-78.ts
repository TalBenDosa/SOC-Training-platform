/**
 * Learning Rooms -- Batch 78
 *
 * Rooms in this batch:
 *  1. quiet-installer -- The Quiet Installer: A Trojanized Download in a Laptop's Event Logs
 *
 * A Windows case on the analysis workstation (src/lib/machine): RocketStack's developer laptop
 * LAP-021 (image "quiet-installer", src/lib/missions/machines/quietInstaller.ts), six EVTX
 * channels plus their EvtxECmd CSV, worked with grep, Chainsaw (Sigma hunts and searches),
 * Hayabusa and evtx_dump. The learner types what the evidence shows; the server grades it
 * (missions in src/lib/missions/rooms/quietInstaller.ts).
 *
 * LOG RULES: every event in the image is in its channel's native schema; readings use another
 * host (WS-17 at a fictional firm) and other names for their examples, never the case's.
 */
import { QUIET_INSTALLER_M1, QUIET_INSTALLER_M2, QUIET_INSTALLER_M3, QUIET_INSTALLER_M4, QUIET_INSTALLER_M5 } from "@/lib/missions/rooms/quietInstaller";

export const roomsBatch78 = [
  {
    id: "quiet-installer",
    title: "The Quiet Installer: A Trojanized Download in a Laptop's Event Logs",
    description: "Work a Windows endpoint case from its event logs alone: a developer installed a free PDF converter from an ad, and the laptop started calling out. Read the EvtxECmd CSV, hunt with Chainsaw and Sigma, build a Hayabusa timeline, pivot by ProcessGuid from the download to a side-loaded DLL, a hidden scheduled task and a steady beacon, and find what Defender's \"remediated\" missed.",
    difficulty: "intermediate" as const,
    category: "Incident Response",
    estimatedMinutes: 100,
    xp: 450,
    icon: "📦",
    prerequisites: ["windows-event-logs", "persistence-mechanisms", "cold-bastion"],
    tasks: [
      {
        type: "reading" as const,
        id: "quiet-installer-r1",
        heading: "The Case Letter",
        content: `**What this room is.** A Windows endpoint investigation worked from the event logs alone, on an analysis workstation, with the tools DFIR teams use on EVTX files: EvtxECmd, Chainsaw with Sigma rules, and Hayabusa.
By the end you will be able to take a laptop's collected logs and prove, event by event, where a malicious download came from, what it ran, how it stays, who it talks to, and what the antivirus did and did not stop.

**From:** Shira Golan, SOC Lead, RocketStack Technologies
**To:** you
**Case:** IR-2611-0207, LAP-021

Morning. This one is yours, with me behind you.

**The host.** LAP-021 is a Windows 11 laptop used by Avi Mizrahi, a developer on our desktop-client team. It is one of fourteen Windows laptops that are not on Falcon yet, so there is no EDR console to pull from: Microsoft Defender Antivirus is the AV, and Sysmon is the telemetry. Everything we know is in its event logs.

**What we know.**
- Thursday 19 November, 13:41 UTC: Defender raised a "Trojan" alert on LAP-021. The alert said the threat was quarantined, and the queue closed it as remediated.
- Friday 20 November, 07:20 UTC: the network team flagged LAP-021 for regular HTTPS connections to a domain registered last month.
- Avi says that on Thursday morning he needed a Word copy of an API spec, searched for a free PDF converter, and installed one. "It worked fine."
- At 09:35 UTC on Friday, IT ran KAPE (target EventLogs) on the laptop through our remote agent and parsed the result with EvtxECmd. The laptop is still on the network, with Avi working on it.

**What I need from you, in this order.**
1. Where the installer came from: the host, the URL, and the page that sent him there.
2. What ran: the installer's hash, what it spawned, and anything loaded that should not have been.
3. How it survives a reboot.
4. Who it talks to, and how often.
5. When the bad code first ran, and what Defender actually removed.
6. ATT&CK, and a finding I can take to the incident review.

**The evidence** is mounted read-only at /cases/quiet-installer. Start with README.txt. In short:
- LAP-021/C/Windows/System32/winevt/Logs/: Security, System, Sysmon, PowerShell, TaskScheduler and Windows Defender, as .evtx files.
- EvtxECmd/20261120094412_EvtxECmd_Output.csv: all six parsed, one row per event.
- /opt holds our rule packs: Sigma rules, Chainsaw's mapping and rules, Hayabusa's rules.

**Time.** Event timestamps are UTC. The laptop's own clock is Asia/Jerusalem, two hours ahead in November, so anything Windows writes in local time will look two hours late. Answer in UTC.

**Rules of the house.** Work on the copy. Scratch files go to /tmp. Do not browse to any address you find: an analyst who visits the attacker's server tells them we are looking.

Shout when you have the download.`,
      },
      {
        type: "reading" as const,
        id: "quiet-installer-r2",
        heading: "Your Tools, Part 1: EVTX Files, Channels and the EvtxECmd CSV",
        content: `**What this reading covers.** How Windows stores its event logs, which channels and event IDs carry an endpoint investigation, and how EvtxECmd turns them into a CSV you can search, including the columns, the maps behind them and the traps in the file.
After it you will be able to find any event in a parsed collection with grep, know which column holds what, and know when the CSV is hiding part of an event from you. The examples use another host, WS-17, and other names.

### EVTX: the file behind every channel

Windows writes each event log channel to its own file in \`C:\\Windows\\System32\\winevt\\Logs\`. A channel name with a slash becomes \`%4\` in the file name: Microsoft-Windows-Sysmon/Operational is \`Microsoft-Windows-Sysmon%4Operational.evtx\`.

The format (EVTX, since Windows Vista) is binary: a file header that starts with the bytes \`ElfFile\`, then 64 KB chunks, each holding records. A record is one event: an EventRecordID (a counter per channel), a TimeCreated stamp in UTC with 100-nanosecond precision, and the event as binary XML (a System block, then EventData). Think of a ring binder of fixed-size pages: when the file reaches its maximum size, the oldest pages are thrown out to make room. That is why a busy channel such as Sysmon can be days shorter than Security on the same host, and why "no event" before a channel's first record means "no evidence", not "nothing happened".

\`cat\` cannot read EVTX, and \`file\` names it:

\`\`\`
$ file Logs/Security.evtx
Logs/Security.evtx: MS Windows Vista Event Log, 63 chunks (no. 12 in use), next record no. 88214
\`\`\`

### The channels an endpoint case turns on

| Channel (file) | What writes it | Event IDs you will use |
|---|---|---|
| Microsoft-Windows-Sysmon/Operational | Sysmon, as its config allows | 1, 3, 7, 11, 13, 15, 22 (table below) |
| Security | the Local Security Authority, as the audit policy allows | 4624 logon (LogonType 2 console, 7 unlock, 10 RDP), 4698 task created, 4702 task updated, 5379 Credential Manager read, 4688 process created (only if enabled) |
| Microsoft-Windows-TaskScheduler/Operational | the Schedule service | 106 registered, 119 logon trigger fired, 100 instance started, 129 process launched, 200 action started, 201 action finished, 102 instance finished, 140 updated |
| Microsoft-Windows-Windows Defender/Operational | Defender Antivirus | 1116 detection, 1117 action taken, 2000 signature update, 1000 and 1001 scan start and end, 5007 configuration change |
| Microsoft-Windows-PowerShell/Operational | PowerShell 5.1 | 4104 script block (the text of what ran, decoded), 40961 and 40962 console start |
| System | services and the kernel | 7045 service installed, 7036 service state, 1074 shutdown or restart requested, 12 and 13 OS start and stop, 6005 and 6006 log service start and stop |

### Sysmon: the events and the fields that matter

| ID | Name | Fields you read |
|---|---|---|
| 1 | Process creation | Image, CommandLine, User, IntegrityLevel, Hashes, ProcessGuid and ProcessId, ParentImage, ParentCommandLine, ParentProcessGuid |
| 3 | Network connection | Image, DestinationIp, DestinationPort, DestinationHostname, SourcePort, Initiated |
| 7 | Image loaded (a DLL) | Image (the process), ImageLoaded (the module), Signed, Signature, SignatureStatus, Hashes |
| 11 | File created | Image, TargetFilename, CreationUtcTime |
| 13 | Registry value set | TargetObject (the key and value), Details (the data written) |
| 15 | File stream created | TargetFilename (ending in :Zone.Identifier for a download), Hash, Contents |
| 22 | DNS query | QueryName, QueryResults, Image |

Points that decide cases:
- **ProcessGuid** names one process for its whole life and never repeats; ProcessId is recycled within minutes and resets on reboot. Every Sysmon event of a process carries its ProcessGuid.
- **UtcTime** is when the thing happened; TimeCreated is when the event was written, a few milliseconds later. Both are UTC.
- **Hashes** holds every algorithm the config asks for, comma separated: \`SHA1=...,MD5=...,SHA256=...,IMPHASH=...\`, in upper case. IMPHASH hashes the import table and is shared by many builds: never use it as a file's identity.
- **Event 15 on a download** records the Zone.Identifier stream (the Mark of the Web). Its Contents look like \`[ZoneTransfer]  ZoneId=3  ReferrerUrl=https://...  HostUrl=https://...\`: ZoneId 3 is the Internet zone, ReferrerUrl is the page the user was on, HostUrl is the file's own URL. Its Hash is the hash of the downloaded file itself, so it must match the Hashes of a later event 1 for that file.
- **QueryResults** lists answers separated by semicolons: \`type:  5 edge.cdn.example;\` is a CNAME (DNS record type 5), \`::ffff:192.0.2.9;\` is an IPv4 address in IPv6-mapped form.
- **The config decides what exists.** Most configs log every process creation but only some network connections and module loads (often: programs under C:\\Users). Read the README's description of the config before you conclude something did not happen.

### Scheduled tasks: 4698 holds the whole definition

When anything registers a task (schtasks.exe, PowerShell's Register-ScheduledTask, or a program calling the Task Scheduler API directly), Security writes 4698 with the task's full XML in **TaskContent**. Read these parts:

\`\`\`
<RegistrationInfo><Date>2026-03-04T10:12:44.1182</Date> ...   local time of the host, no zone
<Triggers><LogonTrigger><UserId>LAB\\kim</UserId><Delay>PT1M</Delay> ...
<Settings> ... <Hidden>true</Hidden> ...                        not shown in the default UI
<Actions><Exec><Command>C:\\ProgramData\\Upd\\upd.exe</Command><Arguments>-q</Arguments>
\`\`\`

The **Date** is written in the host's local time, not UTC: on a UTC+2 host it reads two hours ahead of every TimeCreated around it. **ClientProcessId** in 4698 is the process that asked for the task: match it to a Sysmon 1 ProcessId from the same minute. A task registered through the API leaves no schtasks.exe process at all, so 4698 and TaskScheduler 106 are where it shows. When it later fires, TaskScheduler writes 119 (logon trigger), 100, 129 (with the ProcessID of the new process) and 200, and Sysmon 1 shows the program started by \`svchost.exe -k netsvcs -p -s Schedule\`.

### Defender's events

1116 is a detection and 1117 the action taken. Their **Path** has a prefix (\`file:_C:\\...\`), **Detection Time** ends in Z (UTC), **Source Name** says how it was found (Real-Time Protection, a scan), **Process Name** is the process that touched the file, and in 1117 **Action Name** says what was done (Quarantine, Remove). Read exactly which path was acted on: a detection on one file says nothing about files that were never detected.

### EvtxECmd: from EVTX to one CSV

Eric Zimmerman's EvtxECmd parses EVTX into CSV, one row per event, all files in one output:

\`\`\`
EvtxECmd.exe -d "E:\\Cases\\WS-17\\C\\Windows\\System32\\winevt\\Logs" --csv "E:\\Cases\\WS-17\\out"
\`\`\`

The file is named \`<yyyyMMddHHmmss>_EvtxECmd_Output.csv\`. Its columns, in order:

| Column | Holds |
|---|---|
| RecordNumber | EvtxECmd's own row counter within the file it read |
| EventRecordId | the event's record id in its channel |
| TimeCreated | UTC, \`yyyy-MM-dd HH:mm:ss.fffffff\` |
| EventId, Level, Provider, Channel | from the System block (Level: Info, Warning, Error, LogAlways) |
| ProcessId, ThreadId | the process that WROTE the event (Sysmon's own service, lsass for Security), not the process the event is about |
| Computer, ChunkNumber, UserId | host name, chunk in the file, the SID in the System block |
| MapDescription, UserName, RemoteHost, PayloadData1 to PayloadData6, ExecutableInfo | filled by the map for that channel and event ID |
| HiddenRecord, SourceFile, Keywords, ExtraDataOffset | parser details; Keywords reads "Audit success", "Classic" and so on |
| Payload | the whole EventData as JSON, every field |

**Maps.** For each channel and event ID, a small YAML map file decides what goes in the map columns. The Sysmon 1 map, for example, puts \`ProcessID: %ProcessID%, ProcessGUID: %ProcessGUID%\` in PayloadData1, the Hashes in PayloadData3, the parent image in PayloadData4, and the command line in ExecutableInfo; the Sysmon 3 map puts the destination IP in PayloadData6, but not the destination port, which you find only in Payload. **MapDescription is a label a map author wrote, not the event's meaning**: TaskScheduler 129 ("Task Scheduler launched a process") is labeled "Scheduled Task created". Always check the EventId column. An event with no map has empty map columns and everything in Payload.

### Reading the CSV with text tools, and its traps

\`\`\`
$ grep -c 'Process creation' out.csv
4211
$ grep 'Image loaded' out.csv | grep -i 'Signed: false' | cut -d, -f3,4
2026-03-04 10:12:51.2203190,7
\`\`\`

- **Commas inside fields.** PayloadData values such as \`ProcessID: 4120, ProcessGUID: {...}\` contain commas, so CSV quotes them. \`cut -d,\` is safe for the first columns (up to MapDescription, column 13) and wrong after a quoted field. Use grep on the whole row, or the tools in the next reading.
- **Multi-line fields.** TaskContent, PrivilegeList and script blocks contain line breaks, kept inside their quotes. One event then spans many lines: \`grep 4698\` shows the first line only, and grep for a word inside the XML returns a line with no time on it. Read such events with Chainsaw or evtx_dump.
- **Not sorted.** EvtxECmd writes file by file, in record order. For a timeline across channels, sort on column 3.
- **GUIDs and case.** EvtxECmd writes GUIDs as Windows does, \`{3f6c8a12-5e91-6741-a804-000000001b00}\`: lower case, in braces. Tools built on the Rust evtx library (Chainsaw, Hayabusa, evtx_dump) print the same GUID as \`3F6C8A12-5E91-6741-A804-000000001B00\` in the versions on this workstation (evtx 0.8, Chainsaw 2.12). Other versions may print it differently, so check which version a colleague's output came from. Pivot with \`grep -i\` and without the braces, and it works either way.
- **The file starts with a byte-order mark** (EF BB BF), which shows as odd characters before the first header in some viewers.

### Why this matters in an investigation

- **The question it answers:** what ran on this laptop, what started it, and what did it leave behind to run again?
- **Where it shows in evidence:** Sysmon 1 (Image, CommandLine, ParentImage, Hashes), Security 4688, 4698 with the whole task definition, and Defender's detection events in the EvtxECmd CSV.
- **What you do next:** filter the CSV to the time window, pivot on the hash and the task name, and check the same values on other hosts.
- **Classic pitfall:** reading times in Event Viewer's local display, or reading 'no 4688' as 'nothing ran' when process auditing was simply off.`,
        image: {
          src: "/lesson-images/wineventlog/evtxecmd-row-anatomy.svg",
          alt: "A Sysmon event 1 from host WS-17 on the left, with its EventData fields; on the right the EvtxECmd CSV columns it becomes. Arrows show the Sysmon 1 map sending ProcessId and ProcessGuid to PayloadData1, Hashes to PayloadData3, ParentImage to PayloadData4, the parent GUID to PayloadData5, ParentCommandLine to PayloadData6, CommandLine to ExecutableInfo and User to UserName, while Payload keeps every field as JSON. A note warns that ProcessId and ThreadId columns belong to the writer of the event, and that GUIDs are lower case in braces in the CSV but upper case without braces in Chainsaw and Hayabusa.",
          caption: "One event, one row: what the map puts where, and what stays only in Payload.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On WS-17 you run `grep 4698 out.csv` to read a task an installer registered. You see the task name but not its action or trigger. Why?",
          options: [
            "EvtxECmd drops TaskContent unless it is run with --inc 4698",
            "TaskContent holds the task XML with line breaks, so the event spans several lines and grep printed only the first",
            "Security event 4698 never records the action; only TaskScheduler 106 does",
            "The task was registered through the API, so Windows wrote an empty TaskContent",
          ],
          answer: 1,
          explanation: "TaskContent is multi-line XML kept inside the CSV quotes, so the row continues on the following lines and grep shows only the line that matched. EvtxECmd parses every event by default; --inc only limits which IDs are kept. 4698 carries the whole definition including actions, while TaskScheduler 106 has only the name and the user. A task registered through the API still produces a full 4698: that is exactly why 4698 matters when there is no schtasks.exe.",
        },
      },
      {
        type: "reading" as const,
        id: "quiet-installer-r3",
        heading: "Your Tools, Part 2: Chainsaw, Sigma, Hayabusa and the ProcessGuid Pivot",
        content: `**What this reading covers.** Hunting EVTX files with rules (Sigma through Chainsaw, and Hayabusa's timeline with levels), searching them for exact values (Chainsaw's search with strings, regexes and tau expressions), and tying events together by ProcessGuid across Sysmon, Security and Task Scheduler.
After it you will be able to run a first-pass hunt, read its output without being fooled by it, write your own rule for the case, and walk a process tree up and down from any event. The examples use host WS-17 and other names.

### Sigma rules in one page

A Sigma rule is YAML that describes events, independent of any SIEM. Its parts:

\`\`\`
title: Encoded PowerShell From an Office Child
id: 7a1e...           status: test        level: high
tags: [attack.execution, attack.t1059.001]
logsource:
  category: process_creation      # which events: Sysmon 1 or Security 4688
  product: windows
detection:
  selection_img:
    Image|endswith: '\\powershell.exe'
  selection_cli:
    CommandLine|windash|contains: ' -enc '
  filter_admin:
    ParentImage|endswith: '\\mgmt-agent.exe'
  condition: all of selection_* and not filter_admin
\`\`\`

- **logsource** names a kind of event, not an event ID: \`process_creation\` means Sysmon 1 or Security 4688, \`image_load\` Sysmon 7, \`file_event\` 11, \`registry_set\` 13, \`create_stream_hash\` 15, \`dns_query\` 22, \`network_connection\` 3, \`ps_script\` PowerShell 4104; \`service: security\` means the Security channel.
- **Modifiers** after a field: \`contains\`, \`startswith\`, \`endswith\`, \`all\` (every listed value must match), \`re\` (a regular expression), \`windash\` (also try \`/\` and other dashes for \`-\`, because Windows tools accept \`/all\` and \`-all\`), \`cidr\`. Matching is case-insensitive unless \`cased\` is added.
- **Inside one selection** the fields are ANDed; a list of values for one field is ORed. **condition** combines selections with \`and\`, \`or\`, \`not\`, \`1 of\`, \`all of\`.
- **level** (informational, low, medium, high, critical) is the author's opinion of how much a hit matters on its own.

### Chainsaw hunt

Chainsaw (WithSecure) loads EVTX files and runs rules over them:

\`\`\`
chainsaw hunt Logs/ -s sigma/rules --mapping mappings/sigma-event-logs-all.yml -r rules/
\`\`\`

- \`-s\` loads Sigma rules and **needs** \`--mapping\`: the mapping file tells Chainsaw which events each logsource means and where each Sigma field lives in the event (\`Image\` is \`Event.EventData.Image\`). No mapping, no Sigma.
- \`-r\` loads Chainsaw's own rules, which come in groups: Antivirus (Defender, and other AV channels), Log Tampering (1102, 104), Account Tampering and others. Each group prints its own table with its own columns: Antivirus shows Threat Name, Threat Path and User.
- The **Sigma** table shows timestamp (UTC), the matching rule titles, Provider, Event ID, Record ID, Computer and **Event Data**: the event's fields, sorted by name, with long values cut short unless you add \`--full\`.
- Narrow the run: \`--level high\` (only rules of that level), \`--status\`, \`--from 2026-03-04T10:00:00 --to ...\`, \`-q\` (no banner). \`--json\` gives one object per detection with the whole event; \`--csv --output DIR\` writes a file per group.
- The last line, \`[+] 12 Detections found on 9 documents\`, counts rule hits and the events they hit (two rules on one event: two detections, one document).

A hunt finds what its rules describe and nothing else. A rule pack is a first pass: low rules (an unsigned DLL anywhere in a user profile) fire on a developer's Node.js modules, a medium Run-key rule fires on Slack's own startup entry, and a payload that matches no rule makes no noise at all. A hit is a lead; the event is the evidence.

### Chainsaw search

Search reads events for exact values, with no rules:

\`\`\`
chainsaw search -i 'invoice_viewer' Logs/                         # a string, any field, -i ignores case
chainsaw search -e 'upd(ate)?s?\\.lab\\.example' Logs/              # a regular expression
chainsaw search -t 'Event.System.EventID: =4698' Logs/              # a tau expression on one field
chainsaw search -t 'Event.System.EventID: =1' -t 'Event.EventData.ParentImage: i*\\setup.tmp' Logs/
\`\`\`

Tau expressions name a field by its path (\`Event.System.EventID\`, \`Event.EventData.QueryName\`). Numbers take \`=\`, \`>\` or \`<\`; text matches exactly, \`*\` is a wildcard, and a leading \`i\` makes it case-insensitive. Several \`-t\` must all match. The output is one YAML document per event, as the Rust evtx library renders it: keys sorted, values quoted when YAML would misread them (\`"-"\`, \`"0x3e7"\`, timestamps), multi-line values as \`|-\` blocks (a task's XML reads cleanly here), and GUIDs in upper case without braces. Add \`--json\` for a JSON array. \`-q\` drops the banner; the last line counts the hits.

### Hayabusa csv-timeline

Hayabusa (Yamato Security) builds a timeline of rule hits, one row per hit, from its own rules (one informational rule per interesting event: "Proc Exec", "DNS Query", "Task Created") plus Sigma rules:

\`\`\`
hayabusa csv-timeline -d Logs/ -w                     # to the screen
hayabusa csv-timeline -d Logs/ -w -m medium -U        # medium and above, times in UTC
hayabusa csv-timeline -d Logs/ -w -o ws17.csv         # to a file (-C to overwrite)
\`\`\`

- \`-w\` skips the questions the scan wizard would ask. \`-m\` sets the minimum level; output abbreviates levels as **crit, high, med, low, info**.
- **Timestamp** is in the analysis machine's local time by default (\`2026-03-04 12:12:44.118 +02:00\`); \`-U\` prints UTC. Check the offset before you copy a time.
- The **standard profile** columns: Timestamp, RuleTitle, Level, Computer, Channel (abbreviated: Sysmon, Sec, Sys, PwSh, Defender, TaskSch), EventID, RecordID, **Details** (the fields that matter, \`Cmdline: ... ¦ Proc: ... ¦ PGUID: ...\`), ExtraFieldInfo (the rest) and RuleID.
- The **Results Summary** at the end counts hits per level and shows the "data reduction": how many events matched nothing. \`hayabusa eid-metrics -d Logs/\` counts events per channel and ID, a quick map of what a collection holds.

| Question | Tool |
|---|---|
| What is in this collection, and how much? | \`hayabusa eid-metrics\` |
| What do the rules think is worth a look? | \`chainsaw hunt\` (by rule group) or \`hayabusa csv-timeline -m low\` (by time) |
| Show me every event with this value | \`chainsaw search\`, or grep on the CSV |
| Show me this whole event, multi-line fields included | \`chainsaw search -t\`, or \`evtx_dump FILE\` |
| Build a timeline of everything | \`hayabusa csv-timeline\` (informational included), or the CSV sorted on column 3 |

### The ProcessGuid pivot

Sysmon gives every process a **ProcessGuid**, and every event about a process carries it. That turns a pile of events into a tree:

1. **Start anywhere.** A hit on a DNS query (22) gives you its ProcessGuid.
2. **Up:** find the Sysmon 1 whose ProcessGuid is that value; its ParentProcessGuid is the parent; repeat until you reach explorer.exe (a user double-click), services.exe or svchost.exe (a service or task), or a browser.
3. **Down:** search Sysmon 1 events whose ParentProcessGuid is your process: its children.
4. **Across:** search every event with that ProcessGuid: its files (11), registry writes (13), modules (7), connections (3) and lookups (22).
5. **Out of Sysmon:** other channels use the ProcessId, not the GUID. Match Security 4698's ClientProcessId, or TaskScheduler 129's ProcessID, to a Sysmon 1 ProcessId **at the same time**, because ProcessIds are reused.

\`\`\`
$ chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.ParentProcessGuid: 9C2E41D0-7A11-6650-0B12-000000004E00' Logs/ | grep -E '  Image|UtcTime'
    Image: C:\\Users\\kim\\AppData\\Local\\Temp\\is-QA21B.tmp\\viewer_setup.tmp
    UtcTime: "2026-03-04 10:12:40.611"
\`\`\`

### Measuring a beacon

A beacon is the same name, the same address and the same port, again and again, a fixed number of seconds apart with a little jitter. Count per name first, then subtract consecutive times:

\`\`\`
$ grep 'DNS query' out.csv | grep helper.exe | grep -o 'QueryName: [^,]*' | sort | uniq -c
     64 QueryName: sync.lab-cdn.example
      1 QueryName: update.vendor.example
\`\`\`

A name seen once per program start is usually the program's own update check; a name seen dozens of times at a steady interval is the channel.

### Why this matters in an investigation

- **The question it answers:** which known behaviors fired, and how do one process's children, files and connections link together?
- **Where it shows in evidence:** Chainsaw and Hayabusa hits with the rule title and level; the Sysmon ProcessGuid shared by events 1, 3, 11 and 13 of one process.
- **What you do next:** pivot on the ProcessGuid, not the PID, and measure a beacon's interval from the Sysmon 3 times.
- **Classic pitfall:** treating a rule hit as a verdict. A hit is a lead; the events behind it decide.`,
        image: {
          src: "/lesson-images/wineventlog/processguid-pivot.svg",
          alt: "A process tree on host WS-17 built from Sysmon events linked by ProcessGuid: explorer.exe starts viewer_setup.exe, which starts viewer_setup.tmp, which starts helper.exe. Each box shows its ProcessGuid and the ParentProcessGuid arrow to its parent. Side boxes hang off helper.exe by the same GUID: Sysmon 7 loading an unsigned DLL, Sysmon 22 and 3 for a repeating DNS name and connection. A dashed link joins Security 4698's ClientProcessId to the .tmp's ProcessId, and TaskScheduler 129's ProcessID to a later helper.exe started by svchost.exe (Schedule).",
          caption: "Up by ParentProcessGuid, down by children, across by ProcessGuid, out to other channels by ProcessId and time.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "A Sigma rule has `logsource: category: image_load` and `detection: selection: ImageLoaded|endswith: '\\winhttp.dll', Signed: 'false'` with `condition: selection`. Which events can it match?",
          options: [
            "Any Sysmon event whose ImageLoaded ends in winhttp.dll, whatever its event ID",
            "Sysmon 7 events where the loaded module ends in winhttp.dll AND is unsigned",
            "Sysmon 7 events where the module ends in winhttp.dll OR is unsigned",
            "Security 4688 events for processes that load winhttp.dll",
          ],
          answer: 1,
          explanation: "image_load means Sysmon event 7 (through Chainsaw's mapping), and fields inside one selection are ANDed, so both must hold. Other event IDs are excluded by the logsource, not by the field. OR would need two selections joined with `or` in the condition, or a list of values for one field. 4688 is process creation, which the process_creation category covers, and it has no module fields.",
        },
      },
      {
        type: "question" as const,
        id: "quiet-installer-q1",
        question: "On WS-17, `chainsaw search` shows a suspicious process with `ProcessGuid: 9C2E41D0-7A11-6650-0B12-000000004E00`. You run `grep '9C2E41D0-7A11-6650-0B12-000000004E00' out.csv` on the EvtxECmd CSV and get nothing. What is the right next command?",
        options: [
          "Re-run EvtxECmd with --inc 1,3,7,11,22, because the CSV dropped the Sysmon events",
          "`grep -i '9c2e41d0-7a11-6650-0b12-000000004e00' out.csv`, because EvtxECmd writes GUIDs in lower case inside braces",
          "`grep '{9C2E41D0-7A11-6650-0B12-000000004E00}' out.csv`, because the GUID needs its braces",
          "Search for the ProcessId instead, because ProcessGuid is not exported to CSV",
        ],
        answer: 1,
        explanation: "The two tools render the same GUID differently: the Rust evtx library behind Chainsaw prints it upper case without braces, EvtxECmd prints {lower case} as Windows does. A case-insensitive grep without braces finds it in PayloadData1, PayloadData5 and Payload. Nothing was dropped (EvtxECmd keeps every event unless told otherwise); adding braces keeps the upper-case mismatch; and a ProcessId is reused within minutes, so it is a weaker pivot than the GUID, which the CSV does contain.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "quiet-installer-mt1",
        heading: "Which Event Holds It?",
        instructions: "Match each fact you need in a Windows endpoint case to the event that records it.",
        pairs: [
          { id: "a", left: "The URL a downloaded file came from", right: "Sysmon 15: the Zone.Identifier stream's Contents (HostUrl)" },
          { id: "b", left: "The SHA256 of a program when it ran", right: "Sysmon 1: Hashes" },
          { id: "c", left: "An unsigned library loaded by a signed program", right: "Sysmon 7: ImageLoaded with Signed false" },
          { id: "d", left: "A scheduled task's trigger and action", right: "Security 4698: TaskContent" },
          { id: "e", left: "The ProcessId a task's program got when it fired", right: "TaskScheduler 129: ProcessID" },
          { id: "f", left: "The name a process looked up, and what it resolved to", right: "Sysmon 22: QueryName and QueryResults" },
          { id: "g", left: "The file the antivirus quarantined", right: "Defender 1117: Path and Action Name" },
        ],
        explanation: "Each fact has one event that records it directly. The download URL is only in the Mark of the Web stream (Sysmon 15), not in the process event. Hashes are in Sysmon 1 (and 7 for modules). A task's definition is in 4698, while TaskScheduler 106 has only its name; when it fires, 129 gives the new process's id. DNS names and answers are Sysmon 22; Sysmon 3 has only the address. Defender's 1116 is the detection and 1117 says what was done to which path.",
        xp: 40,
      },
      QUIET_INSTALLER_M1,
      QUIET_INSTALLER_M2,
      QUIET_INSTALLER_M3,
      QUIET_INSTALLER_M4,
      QUIET_INSTALLER_M5,
      {
        type: "ordering" as const,
        id: "quiet-installer-o1",
        heading: "Rebuild the Timeline",
        instructions: "Put LAP-021's events in the order they happened (UTC).",
        items: [
          { id: "g", text: "Defender quarantines the installer in Downloads (1116, 1117)" },
          { id: "d", text: "A hidden logon task is registered (Security 4698, TaskScheduler 106)" },
          { id: "a", text: "Chrome writes the installer's Zone.Identifier stream (Sysmon 15)" },
          { id: "f", text: "whoami /all and nltest run under TrellisSync.exe (Sysmon 1)" },
          { id: "c", text: "The setup's .tmp child writes version.dll into AppData\\Roaming (Sysmon 11)" },
          { id: "h", text: "After Friday's logon the task starts TrellisSync.exe again (TaskScheduler 119 and 200, Sysmon 1)" },
          { id: "b", text: "explorer.exe starts PDFFlux_Setup_3.8.2.exe (Sysmon 1)" },
          { id: "e", text: "TrellisSync.exe loads the unsigned version.dll (Sysmon 7)" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g", "h"],
        explanation: "Download at 10:03:48, first run at 10:04:37, the payload written at 10:05:14, the task registered at 10:05:24, the side-load when the program starts at 10:05:31, discovery at 10:21, Defender at 13:41, and the task firing at 06:52 on Friday. The task is registered before the program first runs because the installer does both; the side-load cannot come before its DLL is written; Defender comes hours after the installer had finished its work.",
        xp: 40,
      },
    ],
  },
];
