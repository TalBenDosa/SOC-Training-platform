/**
 * Learning Rooms -- Batch 64
 *
 * Gap closed: Windows event logs at scale. The platform already teaches the
 * core Security event IDs (windows-event-logs) and Sysmon in many rooms, and
 * the PowerShell room shows one FilterHashtable line. Nothing taught
 * Get-WinEvent in depth (every FilterHashtable key, FilterXPath against
 * EventData, FilterXml with Suppress, offline .evtx, field extraction through
 * ToXml() and Properties), why client-side Where-Object filtering is slow,
 * wevtutil and Log Parser, Event Tracing for Windows (providers, sessions,
 * controllers, consumers, the security-relevant providers, logman and
 * SilkETW), attacks on ETW and their traces, or the EVTX hunting tools
 * Chainsaw, Hayabusa and EvtxECmd with Timeline Explorer.
 *
 * Rooms in this batch:
 *  1. windows-event-logs-at-scale
 *
 * TECHNIQUES cited in structured fields (ATT&CK v19, verified):
 *   - T1685 Disable or Modify Tools, Defense Impairment (TA0112). ETW
 *     tampering was T1562.006 Indicator Blocking before v19; v19 revoked
 *     T1562.006 into T1685 (scripts/attack-deprecated.mjs).
 *
 * Fictional organisations: Corvane Shipping (graded tasks, corvane.local) and
 * Halden Pharma (briefing labs only, halden.local). Lab data never repeats a
 * graded value.
 *
 * Primary sources consulted (never shown to learners): Microsoft Learn
 * Get-WinEvent reference and "Creating Get-WinEvent queries with
 * FilterHashtable"; Microsoft Learn Event Selection / XPath 1.0 limitations;
 * wevtutil command reference; Log Parser 2.2 EVT input format help; Microsoft
 * Learn "About Event Tracing", logman reference and autologger sessions;
 * Mandiant SilkETW README; Palantir "Tampering with Windows Event Tracing";
 * the Sigma rule "ETW Trace Evasion Activity"; WithSecure Labs Chainsaw
 * README; Yamato Security Hayabusa documentation; Eric Zimmerman EvtxECmd and
 * Timeline Explorer documentation; MITRE ATT&CK T1685 and the v19 release
 * notes.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { WLS_CHANGE_CHECK } from "@/lib/missions/rooms/changeCalendarChecks";

/** Authoring helper: String.raw keeps Windows paths readable; § stands for a backtick. */
const md = (s: TemplateStringsArray, ...v: unknown[]) => String.raw(s, ...v).replace(/§/g, "`");

// Log analysis 1: Sysmon Event 13 on a Corvane workstation. The PowerShell
// provider's entry in the EventLog-Application autologger is switched off.
const autologgerDisableEvent: TelemetryEvent = {
  id: "evt-wls-la1-001",
  ts: "2026-11-09T21:47:12.604Z",
  source: "sysmon",
  vendor: "Microsoft Sysmon",
  event_type: "registry_set",
  severity: "high",
  mitre_technique: "T1685.001",
  mitre_tactic: "Defense Impairment",
  hostname: "CVS-WKS-0418.corvane.local",
  user_title: "IT Support Technician",
  description:
    "A registry value under the WMI Autologger key on CVS-WKS-0418 was set by powershell.exe running as adm-k.brandt. No change ticket for this host is open in the same window.",
  process: {
    name: "powershell.exe",
    pid: 7420,
    path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    user: "CORVANE\\adm-k.brandt",
  },
  raw: {
    "event.code": "13",
    "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
    "winlog.provider_name": "Microsoft-Windows-Sysmon",
    "winlog.computer_name": "CVS-WKS-0418.corvane.local",
    "winlog.event_id": "13",
    "winlog.event_data.RuleName": "-",
    "winlog.event_data.EventType": "SetValue",
    "winlog.event_data.UtcTime": "2026-11-09 21:47:12.604",
    "winlog.event_data.ProcessGuid": "{3e1f7c20-6a0b-4d55-9c1e-0b7a51d2e9f4}",
    "winlog.event_data.ProcessId": "7420",
    "winlog.event_data.Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "winlog.event_data.TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\WMI\\Autologger\\EventLog-Application\\{a0c1853b-5c40-4b15-8766-3cf1c58f985a}\\Enabled",
    "winlog.event_data.Details": "DWORD (0x00000000)",
    "winlog.event_data.User": "CORVANE\\adm-k.brandt",
  },
};

// Analyst choice: a network engineer creates a new DNS-Client trace session
// with logman under a change ticket. Same tool family as ETW tampering, but it
// creates a session rather than stopping or stripping one.
const logmanDiagEvent: TelemetryEvent = {
  id: "evt-wls-ac1-001",
  ts: "2026-11-12T10:05:31.118Z",
  source: "sysmon",
  vendor: "Microsoft Sysmon",
  event_type: "process_create",
  severity: "medium",
  mitre_technique: "T1685",
  mitre_tactic: "Defense Impairment",
  hostname: "CVS-PRT-02.corvane.local",
  user_title: "Network Engineer",
  it_verify_result: "confirmed",
  it_verify_message:
    "R. Ishikawa (Network Engineering), under CHG-40917: I started a 24-hour DNS-Client ETW capture on CVS-PRT-02 at 10:05 to diagnose intermittent name-resolution failures on the print server. Approved 11 Nov 2026, window 12 Nov 10:00 to 13 Nov 10:00.",
  process: {
    name: "logman.exe",
    pid: 5236,
    path: "C:\\Windows\\System32\\logman.exe",
    parent_name: "cmd.exe",
    parent_pid: 4012,
    cmdline: "logman create trace NetDiag-DNS -p Microsoft-Windows-DNS-Client 0xffffffffffffffff 0x5 -o C:\\PerfLogs\\NetDiag\\dns.etl -ets",
    user: "CORVANE\\adm-r.ishikawa",
    integrity: "high",
  },
  description:
    "The rule 'ETW session created or changed with logman' fired on CVS-PRT-02: logman.exe started from an elevated cmd.exe by adm-r.ishikawa.",
  raw: {
    "event.code": "1",
    "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
    "winlog.provider_name": "Microsoft-Windows-Sysmon",
    "winlog.computer_name": "CVS-PRT-02.corvane.local",
    "winlog.event_id": "1",
    "winlog.event_data.UtcTime": "2026-11-12 10:05:31.118",
    "winlog.event_data.ProcessGuid": "{9b04d6e2-17c3-4f0a-a8d1-5e62c0f4b913}",
    "winlog.event_data.ProcessId": "5236",
    "winlog.event_data.Image": "C:\\Windows\\System32\\logman.exe",
    "winlog.event_data.FileVersion": "10.0.20348.1 (WinBuild.160101.0800)",
    "winlog.event_data.Description": "Performance Log Utility",
    "winlog.event_data.Product": "Microsoft® Windows® Operating System",
    "winlog.event_data.Company": "Microsoft Corporation",
    "winlog.event_data.OriginalFileName": "Logman.exe",
    "winlog.event_data.CommandLine": "logman create trace NetDiag-DNS -p Microsoft-Windows-DNS-Client 0xffffffffffffffff 0x5 -o C:\\PerfLogs\\NetDiag\\dns.etl -ets",
    "winlog.event_data.CurrentDirectory": "C:\\Windows\\system32\\",
    "winlog.event_data.User": "CORVANE\\adm-r.ishikawa",
    "winlog.event_data.LogonId": "0x5c21d07",
    "winlog.event_data.IntegrityLevel": "High",
    "winlog.event_data.Hashes": "SHA256=546E99DE5733859B7D0B84990FE5CD790F16FCB1394DAE812FC40E9EA578B13A",
    "winlog.event_data.ParentProcessGuid": "{1d7a3e90-c2f4-4b81-9e05-7f3a6c1b2d48}",
    "winlog.event_data.ParentProcessId": "4012",
    "winlog.event_data.ParentImage": "C:\\Windows\\System32\\cmd.exe",
    "winlog.event_data.ParentCommandLine": "\"C:\\Windows\\system32\\cmd.exe\"",
  },
};

const windowsEventLogsAtScaleRoom = {
  id: "windows-event-logs-at-scale",
  title: "Windows Event Logs at Scale: Get-WinEvent, ETW and EVTX Hunting Tools",
  description:
    "Reading one event in Event Viewer is easy. Answering a question across a 2 GB Security log, forty collected .evtx files or a fleet of hosts is a different skill. This room teaches the tooling for it: Get-WinEvent in depth (log and provider discovery, every FilterHashtable key, FilterXPath against EventData, FilterXml with Suppress, offline files, and pulling fields out through ToXml() and Properties), why server-side filters beat Where-Object, wevtutil and Log Parser, Event Tracing for Windows (providers, sessions, controllers and consumers, the providers EDRs rely on, logman and SilkETW), how attackers blind ETW and how that blinding shows up, and the EVTX hunting tools Chainsaw, Hayabusa and EvtxECmd with Timeline Explorer, ending in a triage workflow for a collected log set.",
  difficulty: "advanced" as const,
  category: "Log Analysis",
  estimatedMinutes: 110,
  xp: 405,
  icon: "🗄️",
  prerequisites: ["windows-event-logs", "powershell-for-soc-analyst"],
  tasks: [
    // ── Station 1: querying the log ─────────────────────────────────────────
    {
      type: "reading" as const,
      id: "wls-r1",
      heading: "Get-WinEvent in Depth: Logs, Providers and the FilterHashtable",
      content: md`Get-WinEvent is the PowerShell cmdlet that reads Windows event logs, archived .evtx files and Event Tracing for Windows (ETW) .etl files through the Windows Event Log API.
After this reading you can find which log a provider writes to and what fields it records, build a FilterHashtable with every key that matters, read evidence files offline, and control how much comes back.

### Three questions the cmdlet answers

**Which logs exist, and how far back do they go?** §-ListLog§ returns one EventLogConfiguration object per log. The default table shows LogMode, MaximumSizeInBytes, RecordCount and LogName; §Format-List *§ adds IsEnabled, LogFilePath, OldestRecordNumber and FileSize.

§§§
PS C:\> Get-WinEvent -ListLog Security, Microsoft-Windows-DNS-Client/Operational

LogMode   MaximumSizeInBytes RecordCount LogName
-------   ------------------ ----------- -------
Circular            20971520       41388 Security
Circular             1052672           0 Microsoft-Windows-DNS-Client/Operational
§§§

Read this table before you read any event. A 20 MB circular Security log on a busy domain controller can hold less than a day of history, so "no 4625 found" may only mean "no 4625 in the last nine hours". A RecordCount of 0 usually means the channel is disabled (IsEnabled False), not that nothing happened. The DNS-Client Operational channel above is off by default.

**Who writes what, with which fields?** §-ListProvider§ returns ProviderMetadata: the provider Name, the LogLinks it writes to, and an Events collection with every event ID and its template. The template is the list of EventData field names, in order, which you need for named-data filters and for the Properties index in the next reading.

§§§
PS C:\> (Get-WinEvent -ListProvider Microsoft-Windows-Security-Auditing).Events |
>>   Where-Object Id -eq 4688 | Select-Object -ExpandProperty Template

<template xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <data name="SubjectUserSid" inType="win:SID" outType="xs:string"/>
  <data name="SubjectUserName" inType="win:UnicodeString" outType="xs:string"/>
  ...
  <data name="CommandLine" inType="win:UnicodeString" outType="xs:string"/>
§§§

**What happened?** Events come from §-LogName§, §-ProviderName§, §-Path§ (files), or one of three filters: §-FilterHashtable§, §-FilterXPath§ and §-FilterXml§. By default they arrive newest first.

### FilterHashtable: every key

| Key | Value type | What it matches |
|---|---|---|
| LogName | String[] | Channel names; wildcards allowed |
| ProviderName | String[] | The event source; wildcards allowed |
| Path | String[] | .evtx, .evt and .etl files |
| ID | Int32[] | Event IDs; several values are OR'd |
| Level | Int32[] | 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose |
| Keywords | Long[] | Keyword bitmask, for example 4503599627370496 (Audit Failure) |
| StartTime, EndTime | DateTime | The time window |
| UserID | SID or account | The System UserID, NOT the account inside EventData |
| Data | String[] | Unnamed EventData values (classic Application-log events) |
| any other name | String[] | A named EventData field, such as TargetUserName or LogonType |
| SuppressHashFilter | Hashtable | A second hashtable of events to leave out (PowerShell 7 only) |

Five rules decide whether a hashtable works. Keys are AND'd and values inside one key are OR'd. Each key appears once. Wildcards work only in LogName and ProviderName, so §TargetUserName='svc-*'§ matches an account literally called "svc-*". Any key the cmdlet does not recognize is treated as a case-sensitive EventData field name, so a typo such as §LogonTyp='10'§ silently becomes a filter on a field that does not exist and returns nothing. And UserID is a trap on Security events: the Security-Auditing provider records the account in EventData (SubjectUserName, TargetUserName), so filter on the named field instead.

§§§
# Logons and failures in a four-hour window
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625; StartTime='2026-11-02 08:00'; EndTime='2026-11-02 12:00' }

# Remote Desktop logons only: a named EventData field
Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; LogonType='10' }

# Service installs, by provider
Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Service Control Manager'; Id=7045 }

# Everything in Application except Information-level noise (PowerShell 7;
# Windows PowerShell 5.1 has no SuppressHashFilter, so use FilterXml with Suppress there)
Get-WinEvent -FilterHashtable @{ LogName='Application'; StartTime=(Get-Date).AddDays(-1); SuppressHashFilter=@{ Level=4 } }
§§§

### Offline evidence with -Path

Collected files never need the original machine. §Get-WinEvent -Path 'E:\Case\*.evtx'§ reads a folder of them, and the hashtable takes the same files through its Path key, for example §@{ Path='E:\Case\DC02\Security.evtx'; Id=4769; TicketEncryptionType='0x17' }§. -FilterXPath also works with -Path. Two pitfalls. First, the Message text is rendered from provider metadata installed on YOUR analysis machine; if a provider is missing there, Message reads "The description for Event ID ... cannot be found", but the fields in Properties and ToXml() are intact. Second, .etl and .evt files are stored oldest first and need §-Oldest§.

### Controlling output and scope

§-MaxEvents 50§ stops after 50 matches, newest first, which is the fastest way to sample a huge log. §-Oldest§ reverses the order. When nothing matches, the cmdlet raises a "No events were found that match the specified selection criteria" error, so scripts add §-ErrorAction SilentlyContinue§ to tell "none" apart from "failed". §-ComputerName§ talks to the remote Event Log service over RPC, does not need PowerShell remoting, and takes one computer at a time, so fleet queries loop over a host list.

### Why it matters in an investigation

- **The question it answers.** On a live host or a collected .evtx file with no SIEM: what happened, to whom, between which times?
- **Where it shows up.** -ListLog tells you how far back each channel reaches before you promise a timeline; -ListProvider tells you which channel and fields a provider writes, so you query the right log.
- **What you do next.** Narrow with LogName or Path, Id, StartTime and EndTime first, then add data keys such as TargetUserName. Export what you find with the file name and EventRecordID, so every finding can be traced back to its record.
- **Classic pitfalls.** Reading a collected file on a machine without the provider's message files and concluding the event is broken (the fields are still there). Trusting an empty result when the error was swallowed by -ErrorAction. Forgetting -Oldest on .evt and .etl files.`,
      image: {
        src: "/lesson-images/winlogs/get-winevent-parameter-map.svg",
        alt: "Map of Get-WinEvent parameter sets: ListLog returns EventLogConfiguration, ListProvider returns ProviderMetadata with event templates, and LogName, ProviderName, Path, FilterHashtable, FilterXPath and FilterXml all return EventLogRecord objects",
        caption: "One cmdlet, three kinds of answer: which logs, which providers and fields, and which events.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "You want every 4624 on a file server where the account inside the event is svc-backup. Which hashtable does what you mean?",
        options: [
          "@{ LogName='Security'; Id=4624; TargetUserName='svc-backup' }, because the account sits in a named EventData field",
          "@{ LogName='Security'; Id=4624; UserID='svc-backup' }, because UserID is the key built for filtering on accounts",
          "@{ LogName='Security'; Id=4624; TargetUserName='svc-*' }, because a wildcard also catches the other service accounts",
          "@{ LogName='Security'; Id=4624; Data='svc-backup' }, because Data matches any EventData value whatever its field name",
        ],
        answer: 0,
        explanation: "A key the cmdlet does not recognize is read as a named EventData field, and the Security-Auditing provider records the logged-on account in TargetUserName. UserID matches the System UserID of the event, which is not where Security events keep the account. Wildcards only work in LogName and ProviderName, so 'svc-*' would match nothing. Data is for unnamed EventData values in classic events, not named fields.",
      },
      xp: 5,
    },
    {
      type: "reading" as const,
      id: "wls-r2",
      heading: "FilterXPath, FilterXml and Pulling Fields Out of EventData",
      content: md`FilterXPath and FilterXml hand the Event Log service a query written in the small part of XPath 1.0 it understands, and ToXml() and Properties turn a returned event into fields you can sort and count.
After this reading you can write XPath against System and EventData, know which XPath features the service rejects, use Suppress, and extract any field from any event version reliably.

### What a record looks like underneath

Every event is an XML document. The System block is the same for every provider; EventData holds the provider's own fields. Some providers use UserData instead of EventData, with their own element names.

§§§
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" />
    <EventID>4624</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-10-14T07:12:41.5521904Z" />
    <EventRecordID>884213</EventRecordID>
    <Channel>Security</Channel>
    <Computer>FS02.example.local</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">svc-scan</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="AuthenticationPackageName">NTLM</Data>
    <Data Name="IpAddress">10.40.12.9</Data>
  </EventData>
</Event>
§§§

### The XPath the service accepts

| You want | XPath |
|---|---|
| One event ID | §*[System[(EventID=4624)]]§ |
| Several IDs | §*[System[(EventID=4624 or EventID=4625)]]§ |
| A provider | §*[System[Provider[@Name='Service Control Manager']]]§ |
| A time window | §*[System[TimeCreated[@SystemTime>='2026-10-14T00:00:00.000Z' and @SystemTime<'2026-10-15T00:00:00.000Z']]]§ |
| The last 24 hours | §*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]§ (milliseconds) |
| A keyword bit | §*[System[band(Keywords,4503599627370496)]]§ |
| One exact record | §*[System[(EventRecordID=884213)]]§ |
| A named field | §*[EventData[Data[@Name='LogonType']='3']]§ |
| An unnamed value | §*[EventData[Data='iexplore.exe']]§ |
| A UserData field | §*[UserData[LogFileCleared[SubjectUserName='adm-x']]]§ (Event 1102) |

Join blocks with §and§ / §or§: §*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='10']]§.

What the service does NOT accept matters as much. It supports only the child and attribute axes and three functions: position(), band() and timediff(). So §contains()§, §starts-with()§ and §substring()§ fail with "The specified query is invalid", and there is no regex and no wildcard. Search for a substring by narrowing server-side first (ID, time, exact fields), then finish with Where-Object on the few records that come back. Comparisons are exact string matches on the field text, so §'0x17'§ and §'23'§ are different values, and LogonType is the text "10".

### FilterXml: several queries and a Suppress

Event Viewer's Filter Current Log dialog shows its query on the XML tab, and that text pastes straight into §-FilterXml§. Its extra power is Suppress: events matching the Suppress path are removed from the Select results. One QueryList can also hold several queries across logs.

§§§
$q = @'
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='3']]</Select>
    <Suppress Path="Security">*[EventData[Data[@Name='TargetUserName']='ANONYMOUS LOGON']]</Suppress>
  </Query>
  <Query Id="1" Path="Microsoft-Windows-PowerShell/Operational">
    <Select Path="Microsoft-Windows-PowerShell/Operational">*[System[(EventID=4104)]]</Select>
  </Query>
</QueryList>
'@
Get-WinEvent -FilterXml $q -MaxEvents 500
§§§

### Getting fields out: three ways, one good one

**Parsing Message text** breaks: it is localized, depends on provider metadata on your machine, and changes wording between builds. Avoid it.

**Properties[n].Value** is an array of EventData values in template order. It is fast, and fine inside one known event version. Common indexes for Security 4624 (version 2): 5 TargetUserName, 8 LogonType, 10 AuthenticationPackageName, 11 WorkstationName, 18 IpAddress. For 4688 (version 2): 5 NewProcessName, 8 CommandLine, 13 ParentProcessName. The pitfall is versions: 4624 version 0 on old systems has fewer fields, and Sysmon schema updates add fields, so a hard-coded index silently reads the wrong column on another host.

**ToXml()** gives the record as XML, so you select fields by Name. It works on every version and every provider:

§§§
Get-WinEvent -FilterHashtable @{ Path='E:\Case-0412\FS02-Security.evtx'; Id=4624; LogonType='3' } |
  ForEach-Object {
    $x = [xml]$_.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [pscustomobject]@{
      Time    = $_.TimeCreated
      User    = $d['TargetUserName']
      Package = $d['AuthenticationPackageName']
      Source  = $d['IpAddress']
    }
  } | Group-Object Source, Package | Sort-Object Count -Descending
§§§

ToXml() costs a little time per record, so call it after the server-side filter has done the narrowing, never on a whole log.

### Why it matters in an investigation

- **The question it answers.** Which logons, processes or changes match several field values at once, such as LogonType 3 over NTLM from one address?
- **Where it shows up.** The EventData fields of the record, reached through XPath for selection and through ToXml() for extraction.
- **What you do next.** Turn the extracted fields into a table and group it (by source, by account, by package). Groups are where an attacker stands out from routine traffic.
- **Classic pitfalls.** Using XPath functions the service does not support and getting an error that looks like no data. Extracting by Properties index and reading the wrong field after an event-version change. Calling ToXml() on a whole log instead of on the filtered set.`,
      image: {
        src: "/lesson-images/winlogs/filterhashtable-vs-xpath.svg",
        alt: "Side-by-side anatomy of one query written as a FilterHashtable and as FilterXPath, showing how LogName, Id and a named EventData field map to the Security channel, the System EventID element and a Data element selected by its Name attribute, plus the XPath functions the service rejects",
        caption: "The same question twice: the hashtable is converted into the XPath on the right before it reaches the Event Log service.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Which FilterXPath will the Event Log service reject as an invalid query?",
        options: [
          "*[System[(EventID=4688)]] and *[EventData[contains(Data[@Name='CommandLine'],'-enc')]]",
          "*[System[(EventID=4688)]] and *[EventData[Data[@Name='ParentProcessName']='C:\\Windows\\explorer.exe']]",
          "*[System[(EventID=4740) and TimeCreated[timediff(@SystemTime) <= 3600000]]]",
          "*[System[Provider[@Name='Service Control Manager'] and (EventID=7045)]]",
        ],
        answer: 0,
        explanation: "The Event Log service accepts only position(), band() and timediff(), so contains() makes the query invalid; a substring search is done with Where-Object after a server-side narrowing. An exact match on a named Data element is valid XPath for the service. timediff() in milliseconds is one of the three supported functions. Selecting on the Provider Name attribute together with EventID is ordinary supported syntax.",
      },
      xp: 5,
    },
    {
      type: "query_fill" as const,
      id: "wls-qf1",
      heading: "Query a Collected Log: Remote Desktop Logons on the Jump Host",
      language: "powershell" as const,
      context:
        "Corvane Shipping's incident lead copied the Security log of the jump host CVS-RDS02 to E:\\Case-7781\\CVS-RDS02\\Security.evtx. You work on the analysis workstation, not on the jump host. Complete the command so the Event Log service returns only successful Remote Desktop logons (logon type 10) from that file.",
      template:
        "Get-WinEvent {{param}} 'E:\\Case-7781\\CVS-RDS02\\Security.evtx' -FilterXPath \"*[System[(EventID={{id}})]] and *[EventData[Data[@Name='{{field}}']='10']]\"",
      blanks: [
        { id: "param", answers: ["-Path"], placeholder: "parameter that reads a file" },
        { id: "id", answers: ["4624"], placeholder: "event ID" },
        { id: "field", answers: ["LogonType"], placeholder: "EventData field name" },
      ],
      explanation:
        "-Path reads a saved .evtx file, and -FilterXPath works with it, so the evidence never needs the original machine. A successful logon is Event 4624, and the logon type lives in the EventData field named LogonType, whose text for Remote Desktop (RemoteInteractive) is '10'. -LogName Security would read the analysis workstation's own live log, not the evidence. The field name must match the template exactly: an XPath comparison on a name that does not exist returns nothing rather than an error.",
      xp: 30,
    },
    {
      type: "query_fill" as const,
      id: "wls-qf2",
      heading: "Pull a Field Out of Every Match: Service Install Paths",
      language: "powershell" as const,
      context:
        "On CVS-APP04 a Sigma hit suggested a new service. From the collected System.evtx, list the binary path of every service installed (Event 7045), using the method that reads fields by name and therefore survives event-version differences.",
      template:
        "Get-WinEvent -FilterHashtable @{ Path='E:\\Case-7781\\CVS-APP04\\System.evtx'; ProviderName='{{prov}}'; Id=7045 } |\n  ForEach-Object {\n    $x = [xml]$_.{{method}}()\n    ($x.Event.EventData.Data | Where-Object Name -eq '{{name}}').'#text'\n  } | Sort-Object -Unique",
      blanks: [
        { id: "prov", answers: ["Service Control Manager"], placeholder: "provider of Event 7045" },
        { id: "method", answers: ["ToXml"], placeholder: "method that returns the record as XML" },
        { id: "name", answers: ["ImagePath"], placeholder: "field holding the binary path" },
      ],
      explanation:
        "Event 7045 in the System log comes from the Service Control Manager provider, and its EventData names the fields ServiceName, ImagePath, ServiceType, StartType and AccountName. ToXml() returns the record as XML, so the field is selected by its Name attribute and the code keeps working on a host whose event version adds or moves fields. Properties[1].Value would also return ImagePath on today's version, but a fixed index silently reads the wrong field when the template changes, and Message parsing depends on the analysis machine's language and provider metadata.",
      xp: 30,
    },

    // ── Station 2: speed and the other tools ────────────────────────────────
    {
      type: "reading" as const,
      id: "wls-r3",
      heading: "Speed at Scale: Server-Side Filters, wevtutil and Log Parser",
      content: md`Filtering at scale means deciding WHERE the filter runs: inside the Event Log service while it reads the file, or in your PowerShell session after every record has been built and shipped to you.
After this reading you can explain and measure the difference, choose the right filter for each part of a question, and use wevtutil and Log Parser for exports, file queries and grouping.

### Why Where-Object is slow

§Get-WinEvent -LogName Security | Where-Object { $_.Id -eq 4625 }§ asks the Event Log service for every record. For each one the cmdlet builds a full EventLogRecord object, sends it down the pipeline, and only then does Where-Object throw 99% of them away. Against a remote host with §-ComputerName§, every one of those records also crosses the network.

§Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625 }§ is converted into an XPath query and handed to the service, which tests each record while it reads the file and returns only the matches. The file is still read, but nothing that fails the test is ever turned into an object or sent anywhere.

An analogy: Where-Object is carrying every book in the library to your desk and then putting back the ones you did not want. A server-side filter is handing the librarian a list of titles.

Measure it on your own evidence instead of trusting folklore:

§§§
Measure-Command { Get-WinEvent -Path .\Security.evtx | Where-Object { $_.Id -eq 4625 } }
Measure-Command { Get-WinEvent -FilterHashtable @{ Path='.\Security.evtx'; Id=4625 } }
§§§

On a log of a million records the first command typically runs for minutes and the second for seconds. The rules that follow from it:

1. Put everything the service CAN test into the filter: log, provider, ID, level, time, exact EventData values.
2. Use Where-Object only for what XPath cannot do: substrings, regex, wildcards, comparisons between two fields.
3. Use §-MaxEvents§ when you need a sample, not a census.
4. Do not touch §.Message§ or call ToXml() inside a loop over an unfiltered log; both cost time per record.

### wevtutil: the built-in command-line tool

| Command | Long form | Use |
|---|---|---|
| §wevtutil el§ | enum-logs | List every channel name |
| §wevtutil gl Security§ | get-log | Configuration: enabled, max size, retention |
| §wevtutil gli Security§ | get-log-info | creationTime, lastWriteTime, fileSize, numberOfLogRecords, oldestRecordNumber |
| §wevtutil qe§ | query-events | Query a log or a file with XPath |
| §wevtutil epl§ | export-log | Write a consistent copy, optionally filtered |
| §wevtutil sl§ | set-log | Enable a channel or change its size |
| §wevtutil cl§ | clear-log | Clear a log (writes 1102 or 104; this is what intruders run) |

§qe§ options: §/q:§ the XPath, §/c:§ a count, §/rd:true§ newest first, §/f:text§ or §/f:xml§ for the format, §/lf:true§ to treat the target as a file.

§§§
wevtutil qe Security /q:"*[System[(EventID=4740)]]" /c:5 /rd:true /f:text
wevtutil epl Security E:\Case-0412\DC01-Security.evtx
wevtutil epl Security E:\Case-0412\DC01-logons.evtx /q:"*[System[(EventID=4624 or EventID=4625)]]"
wevtutil qe E:\Case-0412\DC01-Security.evtx /lf:true /q:"*[System[(EventID=1102)]]" /f:text
wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true
§§§

Why §epl§ matters: the live files in §C:\Windows\System32\winevt\Logs§ are held open by the Event Log service, so a plain copy fails or catches a half-written file. §epl§ asks the service for a consistent export. Collection tools that read the raw volume are the other route.

The text format prints one block per event, beginning §Event[0]:§, with Log Name, Source, Date, Event ID, Task, Level, Opcode, Keyword, User, User Name, Computer and the rendered Description.

### Log Parser 2.2: SQL over event logs

Log Parser is an old (2005) but still useful Microsoft tool that runs SQL over logs. Its EVT input format exposes the fields EventLog, RecordNumber, TimeGenerated, TimeWritten, EventID, EventType, EventTypeName, EventCategory, EventCategoryName, SourceName, Strings, ComputerName, SID, Message and Data. Strings holds the insertion strings joined by "|", in the same order as Properties, so §EXTRACT_TOKEN(Strings, 18, '|')§ is the IpAddress of a 4624.

§§§
LogParser.exe -i:EVT -o:CSV "SELECT TimeGenerated, EXTRACT_TOKEN(Strings, 5, '|') AS TargetUser, EXTRACT_TOKEN(Strings, 18, '|') AS SourceIp INTO rdp.csv FROM E:\Case-0412\Security.evtx WHERE EventID = 4624 AND EXTRACT_TOKEN(Strings, 8, '|') = '10'"

LogParser.exe -i:EVT "SELECT EXTRACT_TOKEN(Strings, 19, '|') AS SourceIp, COUNT(*) AS Failures FROM E:\Case-0412\Security.evtx WHERE EventID = 4625 GROUP BY SourceIp ORDER BY Failures DESC"
§§§

Its strength is GROUP BY and COUNT on an analysis box with no SIEM. Its weakness is the one this reading started with: the WHERE clause runs inside Log Parser, after every record has been read, and the index positions shift between event versions exactly as Properties indexes do (in 4625, IpAddress sits at index 19, not 18).

### Why it matters in an investigation

- **The question it answers.** Can I search millions of records fast enough to answer while the incident is live?
- **Where it shows up.** Server-side filters (FilterHashtable, FilterXPath, wevtutil /q) let the Event Log service skip records; client-side filters read every record first.
- **What you do next.** Use wevtutil epl to export a channel before it rolls over, then run grouping queries on the copy on an analysis machine.
- **Classic pitfalls.** Running Where-Object over a 4 GB Security log on a production domain controller. Trusting Log Parser token positions across event versions (4625 shifts IpAddress to index 19).`,
      diagram: "flowchart LR\n  A[Security.evtx 1,000,000 records] --> B{Where does the filter run?}\n  B -->|FilterHashtable / XPath / wevtutil /q| C[Event Log service tests each record while reading]\n  C --> D[Only matches become objects]\n  B -->|Where-Object / Log Parser WHERE| E[Every record becomes an object]\n  E --> F[Your session discards most of them]",
      diagramCaption: "Server-side against client-side filtering",
      image: {
        src: "/lesson-images/winlogs/where-filtering-happens.svg",
        alt: "Two lanes from the same Security.evtx file: in the upper lane the Event Log service applies the XPath and only a few matching records reach PowerShell; in the lower lane every record is built into an object and sent through the pipeline before Where-Object discards most of them",
        caption: "The file is read either way. What changes is how many records become objects and cross the pipeline or the network.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "You need a consistent copy of a domain controller's live Security log containing only lockouts. Which command does that?",
        options: [
          "wevtutil epl Security E:\\case\\lockouts.evtx /q:\"*[System[(EventID=4740)]]\"",
          "wevtutil cl Security E:\\case\\lockouts.evtx /q:\"*[System[(EventID=4740)]]\"",
          "copy C:\\Windows\\System32\\winevt\\Logs\\Security.evtx E:\\case\\lockouts.evtx",
          "wevtutil qe Security /lf:true /q:\"*[System[(EventID=4740)]]\" /f:xml",
        ],
        answer: 0,
        explanation: "export-log (epl) asks the service for a consistent export and accepts an XPath to keep only 4740 records. clear-log (cl) wipes the live log (it only saves a copy when given /bu:), destroying evidence and writing a 1102; it takes no XPath. A plain copy of the live file fights the service's open handle and does not filter. qe prints events to the screen, and /lf:true tells it the target is a file, which 'Security' is not.",
      },
      xp: 5,
    },
    {
      type: "question" as const,
      id: "wls-q1",
      question:
        "An analyst at Corvane runs Get-WinEvent -ComputerName CVS-DC01 -LogName Security | Where-Object { $_.Id -eq 4740 } and it is still running after forty minutes. What is the cause, and what is the fix?",
      options: [
        "Every Security record is built and shipped across RPC before Where-Object discards it; move the ID into -FilterHashtable @{ LogName='Security'; Id=4740 } so the service returns only lockouts",
        "Lockout events are stored on the PDC emulator only, so the query is waiting for a referral; point -ComputerName at the PDC emulator and keep the Where-Object filter as written",
        "Where-Object cannot compare numbers to Id values until they are cast, so it loops on type conversion; write [int]$_.Id -eq 4740 and the same pipeline will finish quickly",
        "-ComputerName opens a PowerShell remoting session that is slow to start; replace it with Invoke-Command -ComputerName CVS-DC01 and keep the unfiltered Get-WinEvent inside it",
      ],
      answer: 0,
      explanation:
        "With Where-Object the Event Log service returns every record, each one becomes an EventLogRecord and crosses the network, and only then is it thrown away. A FilterHashtable is turned into XPath and evaluated by the service, so only 4740 records come back. Lockouts are written by the DC that processes them (the PDC emulator usually), but that is about which DC to ask, not about the slowness of client-side filtering. Id is already an integer and the comparison works. -ComputerName uses RPC to the Event Log service, not PowerShell remoting, and running the same unfiltered pipeline remotely still builds every record.",
      xp: 25,
    },
    {
      type: "question" as const,
      id: "wls-q2",
      question:
        "Corvane's analysis workstation has a copy of CVS-FS01's Security log at E:\\Case-7781\\fs01-sec.evtx. Which wevtutil command prints the five most recent 1102 events from that file as text?",
      options: [
        "wevtutil qe E:\\Case-7781\\fs01-sec.evtx /lf:true /q:\"*[System[(EventID=1102)]]\" /c:5 /rd:true /f:text",
        "wevtutil qe Security /q:\"*[System[(EventID=1102)]]\" /c:5 /rd:true /f:text, run on the analysis workstation",
        "wevtutil epl E:\\Case-7781\\fs01-sec.evtx Security /q:\"*[System[(EventID=1102)]]\" /c:5 /rd:true",
        "wevtutil gli E:\\Case-7781\\fs01-sec.evtx /lf:true /q:\"*[System[(EventID=1102)]]\" /c:5 /f:text",
      ],
      answer: 0,
      explanation:
        "query-events (qe) with /lf:true reads the target as a log file; /q: holds the XPath, /c:5 limits the count, /rd:true returns newest first, and /f:text renders readable blocks. Querying 'Security' on the analysis workstation reads that machine's own live log, not the evidence. export-log (epl) writes a log out to a file rather than printing it, and the argument order here is reversed. get-log-info (gli) reports size, record count and dates, and takes no XPath query.",
      xp: 25,
    },

    // ── Station 3: ETW ─────────────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "wls-r4",
      heading: "Event Tracing for Windows: Providers, Sessions, Controllers and Consumers",
      content: md`ETW (Event Tracing for Windows) is the tracing system built into the Windows kernel that the Event Log, performance tools and almost every modern EDR (Endpoint Detection and Response) sensor are built on.
After this reading you can name its four parts, explain keywords and levels, see how the Event Log fits in, list and create sessions with logman, and explain why EDRs depend on ETW and where it is weak.

### The four parts

| Part | What it is | Examples |
|---|---|---|
| Provider | Code that emits events, identified by a GUID | Microsoft-Windows-Kernel-Process, Microsoft-Windows-DNS-Client |
| Controller | Starts and stops sessions and enables providers into them | logman, wpr, xperf, the Event Log service's autologger configuration |
| Session | Kernel buffers that collect events from enabled providers | EventLog-Security, Circular Kernel Context Logger, an EDR's own session |
| Consumer | Reads a session in real time, or reads a saved .etl file | The Event Log service, an EDR agent, SilkETW, Get-WinEvent -Path x.etl |

An analogy: providers are radio stations that broadcast constantly, but nothing is heard until a controller tunes a receiver (a session) to them, and a consumer is whoever listens to or records what the receiver picks up. A provider with no session enabled costs almost nothing, which is why Windows can ship thousands of them.

Providers come in four kinds. Manifest-based providers (almost every Microsoft-Windows-* provider) describe their events and field names in a registered manifest, so tools can decode them. MOF providers are the older classic kind. WPP providers are developer debug tracing that needs separate format files to decode. TraceLogging providers describe themselves inside each event. Windows runs at most 64 sessions at the same time by default, so sessions are a shared, limited resource.

### Keywords and levels

A provider tags each event with a level (1 Critical to 5 Verbose) and a keyword: a 64-bit mask of categories. When a controller enables a provider into a session it passes a keyword mask (MatchAnyKeyword) and a maximum level, and the provider only emits what matches. Microsoft-Windows-Kernel-Process, for example, uses 0x10 for process events, 0x20 for threads and 0x40 for image loads, so enabling it with 0x10 gives process start and stop without the flood of thread events.

### Where the Event Log fits

The Event Log service is an ETW consumer. Channels such as Security, System, Application and Microsoft-Windows-PowerShell/Operational are fed by sessions the system starts at boot, called autologgers. Each autologger is defined under §HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\<name>§, and every provider enabled into it is a subkey named by the provider's GUID, with values such as Enabled, EnableLevel and MatchAnyKeyword. Remember that key: attackers who want logging to stay off after a reboot edit it.

Channels also have types. Admin and Operational channels are written to .evtx and are usually on. Analytic and Debug channels are high-volume, off by default, and need §-Force§ in Get-WinEvent to be listed.

### logman: the built-in controller

§§§
logman query providers | findstr /i "Kernel-Process DNS-Client PowerShell"
logman query providers Microsoft-Windows-DNS-Client
logman query -ets
logman create trace dns-case -p Microsoft-Windows-DNS-Client 0xffffffffffffffff 0x5 -o C:\PerfLogs\dns-case.etl -ets
logman stop dns-case -ets
§§§

§query providers§ lists registered providers and their GUIDs; naming one shows its keywords and levels. §query -ets§ lists the sessions running right now (-ets means "act on the live Event Trace Session, not a saved data collector set"):

§§§
Data Collector Set                      Type                          Status
-------------------------------------------------------------------------------
Circular Kernel Context Logger          Trace                         Running
Eventlog-Security                       Trace                         Running
EventLog-Application                    Trace                         Running
EventLog-System                         Trace                         Running
DiagLog                                 Trace                         Running

The command completed successfully.
§§§

§create trace ... -ets§ starts a new session with one provider, all keywords (the mask of all ones) and level 5, writing to an .etl file; §stop ... -ets§ ends it. The file is then read with §Get-WinEvent -Path C:\PerfLogs\dns-case.etl -Oldest§.

### Why EDRs live on ETW

ETW gives a security product visibility it would otherwise have to get by hooking functions inside every process: process and image-load events from kernel providers, DNS queries with the asking process attached, script content from PowerShell and AMSI (the Antimalware Scan Interface), .NET assembly loads, WMI activity, and cross-process memory operations from the Threat-Intelligence provider. EDRs combine it with kernel callbacks (process, thread and image notifications) and file-system minifilters.

The weakness to remember for the attack reading: a user-mode provider emits its events from INSIDE the process being watched. A process that controls its own memory can stop its own events. Kernel providers emit from the kernel, where a user-mode attacker cannot reach.

### Why it matters in an investigation

- **The question it answers.** Where does the telemetry your EDR and Sysmon show you actually come from, and could the attacker have stopped it?
- **Where it shows up.** Providers you can list with logman query providers, sessions you can list with logman query -ets, and the autologger settings under HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger.
- **What you do next.** When a host's telemetry looks thin, list its running sessions and compare them with a healthy host of the same build.
- **Classic pitfalls.** Assuming a quiet process was idle when its user-mode provider may have been silenced from inside. Confusing ETW sessions with event log channels: a channel is only one possible consumer.`,
      diagram: "flowchart LR\n  subgraph Providers\n    P1[Kernel-Process]\n    P2[DNS-Client]\n    P3[PowerShell]\n  end\n  C[Controller: logman, autologger, EDR] -.enables with keywords and level.-> S1\n  C -.-> S2\n  P1 --> S1[Session: EDR real-time]\n  P2 --> S1\n  P3 --> S2[Session: EventLog-Application]\n  S1 --> K1[Consumer: EDR agent]\n  S2 --> K2[Consumer: Event Log service]\n  K2 --> E[Microsoft-Windows-PowerShell/Operational .evtx]",
      diagramCaption: "Providers emit, controllers enable, sessions buffer, consumers read",
      image: {
        src: "/lesson-images/winlogs/etw-architecture.svg",
        alt: "ETW architecture: user-mode and kernel providers on the left feed kernel session buffers in the middle, a controller such as logman enables providers into sessions with a keyword mask and level, and consumers on the right include the Event Log service writing .evtx channels, an EDR agent reading in real time, and .etl files read later",
        caption: "User-mode providers emit from inside the watched process; kernel providers emit from the kernel. That line decides what an attacker can silence.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Where does Windows keep the configuration that decides which providers feed the Event Log's channels from boot?",
        options: [
          "Under HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger, one subkey per session and a GUID subkey per enabled provider",
          "Inside each .evtx file header in winevt\\Logs, which the Event Log service reads at boot to decide which providers to enable",
          "In the provider's own manifest DLL, which turns the provider on automatically whenever its channel is marked as enabled",
          "In a scheduled task that runs logman create trace for each channel a few seconds after every user logs on to the machine",
        ],
        answer: 0,
        explanation: "Boot-time sessions are autologgers, defined under the WMI\\Autologger key, with each enabled provider as a GUID-named subkey holding values such as Enabled and MatchAnyKeyword. The .evtx file stores events, not session configuration. A manifest describes events and channels but does not start a session. No logon task starts these sessions; they start at boot before anyone logs on.",
      },
      xp: 5,
    },
    {
      type: "reading" as const,
      id: "wls-r5",
      heading: "The Providers Defenders Use, and SilkETW",
      content: md`A handful of ETW providers carry most of the security value on a Windows host, and knowing each one's GUID, events and collection method lets you read EDR telemetry critically and collect the same data yourself when there is no EDR.
After this reading you can name the five core security providers and what each reveals, say how each is collected, and run SilkETW to turn any provider into JSON.

### The core five

| Provider | GUID | Key events | Collected how |
|---|---|---|---|
| Microsoft-Windows-Kernel-Process | 22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716 | ProcessStart (1), ProcessStop (2), ImageLoad (5) | An ETW session with keyword 0x10 / 0x40; analytic channel |
| Microsoft-Windows-DNS-Client | 1C95126E-7EEA-49A9-A3FE-A378B03DDB4D | 3006 query sent, 3008 query completed | Operational channel (off by default) or a session |
| Microsoft-Windows-PowerShell | A0C1853B-5C40-4B15-8766-3CF1C58F985A | 4103 pipeline execution, 4104 script block | Operational channel, with script block logging enabled by policy |
| Microsoft-Antimalware-Scan-Interface | 2A576B87-09A7-520E-C21A-4942F0271D67 | 1101 scan request with the content | Only an ETW session, no channel |
| Microsoft-Windows-Threat-Intelligence | F4E1897C-BB5D-5668-F1D8-040F4D8DD344 | Remote allocate, write, protect, APC, set thread context | Only protected antimalware processes |

**Kernel-Process** comes from the kernel itself. ProcessStart carries ProcessID, ParentProcessID, SessionID and ImageName. Because it is kernel-emitted, a process cannot suppress its own start record by patching its memory.

**DNS-Client** records every lookup the Windows resolver makes. 3008 has QueryName, QueryType, QueryStatus and QueryResults, and the event header carries the process ID that asked, which a network DNS log never has. Turn the channel on with §wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true§ and you can tie a beacon's lookups to the exact process making them.

**PowerShell** 4104 records each script block as PowerShell compiles it. Obfuscation that is undone before compilation (string concatenation, -EncodedCommand) appears decoded. Blocks that look suspicious are logged at Warning level even without the policy. PowerShell 7 writes to its own provider, PowerShellCore, so a host with both versions has two places to look.

**AMSI** is the interface script engines (PowerShell, VBScript, JScript, Office VBA, .NET) call to hand content to the antivirus before running it. Event 1101 carries appname, contentname, content, contentsize, hash and scanResult: the actual buffer after the script decoded itself. It has no channel, so you collect it with a session: §logman start AMSITrace -p Microsoft-Antimalware-Scan-Interface Event1 -o C:\PerfLogs\AMSITrace.etl -ets§.

**Threat-Intelligence** is emitted from the kernel when one process allocates, writes, reprotects or queues an APC (asynchronous procedure call) into another, or reads another's memory (as credential dumpers read LSASS). Only processes running as a Protected Process Light with an antimalware signature can consume it, so you see it through your EDR's detections, never directly.

A sixth worth knowing: **Microsoft-Windows-DotNETRuntime** (E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4) reports assembly loads, which exposes .NET tools loaded straight into memory with no file on disk.

### SilkETW: any provider, as JSON

SilkETW is a free C# tool, first published by FireEye/Mandiant, that wraps the .NET TraceEvent library: it enables a provider into its own session and writes every event as one JSON object.

| Flag | Meaning |
|---|---|
| -t user / kernel | Collect from a user-mode provider or the kernel logger |
| -pn | The user-mode provider to collect, by name |
| -uk / -kk | User keyword mask / kernel keyword names (for example ImageLoad) |
| -l | Level (for example verbose) |
| -ot file / url / eventlog | Write to a file, POST to a URL such as Elasticsearch, or write to an event log |
| -p | Output path or URL |
| -y / -yo | A folder of YARA rules to run over each event, and whether to keep all events or only matches |
| -f / -fv | A filter type (EventName, ProcessID, ProcessName, Opcode) and its value |

§§§
SilkETW.exe -t user -pn Microsoft-Windows-DNS-Client -ot file -p C:\Silk\dns.json
SilkETW.exe -t kernel -kk ImageLoad -ot file -p C:\Silk\imageload.json
SilkETW.exe -t user -pn Microsoft-Windows-DotNETRuntime -uk 0x2038 -l verbose -y C:\Silk\yara -yo matches -ot file -p C:\Silk\dotnet.json
§§§

The mask 0x2038 selects the Loader, JIT, NGen and Interop keywords of the .NET runtime. Each JSON record has the same top-level fields: ProviderGuid, YaraMatch, ProviderName, EventName, Opcode, OpcodeName, TimeStamp, ThreadID, ProcessID, ProcessName, PointerSize, EventDataLength and XmlEventData, where XmlEventData holds that provider's own fields. SilkService runs the same collectors as a Windows service from an XML configuration, which is how teams use it as a lightweight sensor during an investigation.

### Why it matters in an investigation

- **The question it answers.** Which provider would have recorded this behavior, for example a .NET assembly loaded in memory, a DNS query with its process, or script content after decoding?
- **Where it shows up.** The provider's own events: in the EDR, in a channel such as PowerShell/Operational (4104), or in SilkETW's JSON output (ProviderName, EventName, ProcessID, XmlEventData).
- **What you do next.** Match the attacker technique to the provider that sees it, then check whether your collection actually enabled that provider and its keywords.
- **Classic pitfalls.** Collecting a provider without the right keyword mask and getting almost nothing. Forgetting that the Threat-Intelligence provider is only available to protected (PPL) consumers such as EDR agents.`,
      image: {
        src: "/lesson-images/winlogs/etw-provider-catalog.svg",
        alt: "Five cards for the core security ETW providers, each with its GUID, the events that matter, what an analyst learns from them, whether it is emitted from user mode or the kernel, and how it is collected",
        caption: "Five providers carry most of the security value. Two of them, Kernel-Process and Threat-Intelligence, are emitted from the kernel.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Which provider can you never read directly with logman or SilkETW, and why?",
        options: [
          "Microsoft-Windows-Threat-Intelligence, because only protected antimalware processes are allowed to consume it",
          "Microsoft-Windows-DNS-Client, because its Operational channel is switched off by default on every Windows build",
          "Microsoft-Antimalware-Scan-Interface, because its events are written only to a channel and never to a session",
          "Microsoft-Windows-Kernel-Process, because kernel providers can only be read by drivers and never by user tools",
        ],
        answer: 0,
        explanation: "The Threat-Intelligence provider is restricted to Protected Process Light antimalware consumers, so you meet it through EDR detections. DNS-Client's channel is off by default, but you can enable it or start a session. AMSI is the opposite of that option: it has no channel and is collected only through a session. Kernel-Process is readable from user mode through a session or SilkETW's kernel collector.",
      },
      xp: 5,
    },
    {
      type: "matching" as const,
      id: "wls-m1",
      heading: "Match the Evidence to the Provider That Produces It",
      instructions:
        "Corvane's EDR vendor says its detections are 'ETW-backed'. For each piece of evidence in a detection, name the ETW provider it came from.",
      pairs: [
        { id: "p1", left: "Microsoft-Windows-Kernel-Process", right: "A process start record that keeps arriving even after the process patches its own user-mode tracing" },
        { id: "p2", left: "Microsoft-Windows-DNS-Client", right: "Event 3008: the name a process looked up and the addresses it got back, with that process's ID" },
        { id: "p3", left: "Microsoft-Windows-PowerShell", right: "Event 4104: the text of a script block as the engine compiled it, encoding already removed" },
        { id: "p4", left: "Microsoft-Antimalware-Scan-Interface", right: "Event 1101: the buffer a script engine handed to the antivirus before running it" },
        { id: "p5", left: "Microsoft-Windows-Threat-Intelligence", right: "A kernel report that one process wrote into another process's memory and queued an APC there" },
        { id: "p6", left: "Microsoft-Windows-DotNETRuntime", right: "Assembly-load events showing a .NET tool loaded into memory with no file on disk" },
      ],
      explanation:
        "Kernel-Process is emitted by the kernel, so user-mode patching inside the process cannot stop its start record. DNS-Client's 3008 records the query and results with the asking process. PowerShell 4104 is script block logging. AMSI's 1101 carries the content scanned. Threat-Intelligence reports cross-process memory operations from the kernel. The .NET runtime provider's Loader keyword reports assembly loads, which exposes in-memory .NET tooling.",
      xp: 25,
    },

    // ── Station 4: attacks on ETW ───────────────────────────────────────────
    {
      type: "reading" as const,
      id: "wls-r6",
      heading: "Blinding ETW: Patching, Switches and Session Tampering, and Their Traces",
      content: md`Attacks on ETW stop events from being produced or delivered, so the activity happens but the telemetry about it does not; ATT&CK files them under T1685 Disable or Modify Tools in the Defense Impairment tactic (TA0112); edits that silence an event log channel, such as switching a provider off in an autologger, are T1685.001 Disable or Modify Windows Event Log.
After this reading you can explain each tampering method, say exactly what it does and does not hide, and name the evidence each one leaves.

### 1. Patching EtwEventWrite inside a process

Every user-mode provider ends up calling §EtwEventWrite§ in ntdll.dll, which makes the system call that hands the event to the kernel. An attacker running code in a process finds that function's address, makes its memory writable with VirtualProtect, and overwrites its first bytes with a return instruction (§C3§ on x64, often §48 33 C0 C3§: xor rax, rax; ret), so the function returns success without sending anything. Variants patch the lower-level §NtTraceEvent§ instead.

What it hides: every user-mode ETW event from THAT process from then on. In powershell.exe that means later 4104 script blocks and the .NET runtime's assembly loads; AMSI is usually patched in the same breath (AmsiScanBuffer), so content scanning stops too.

What it does NOT hide: the patch script itself (script block logging records a block when it is compiled, before it runs, so the block containing §EtwEventWrite§ and §VirtualProtect§ is usually the last one logged); kernel providers (Kernel-Process, Threat-Intelligence, kernel network events); Sysmon's driver; and other processes. Patching ANOTHER process needs OpenProcess and WriteProcessMemory, which the Threat-Intelligence provider and Sysmon Event 10 see.

### 2. Switches that need no code

- §COMPlus_ETWEnabled=0§ set in the environment before a .NET process starts disables the runtime's ETW for that process, so in-memory assembly loads disappear from telemetry.
- §wevtutil sl <channel> /e:false§ disables a channel; the provider may still emit, but the Event Log stops recording.

### 3. Tampering with sessions and providers

With administrator rights an attacker can change the sessions themselves:

§§§
logman stop "EDR-Session-Name" -ets
logman delete "EDR-Session-Name" -ets
Remove-EtwTraceProvider -AutologgerName EventLog-Application -Guid '{A0C1853B-5C40-4B15-8766-3CF1C58F985A}'
Set-EtwTraceProvider -Guid '{A0C1853B-5C40-4B15-8766-3CF1C58F985A}' -AutologgerName EventLog-Application -Property 0x11
§§§

The two cmdlets edit the autologger definition under §HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Application\§ (removing the provider's GUID subkey, or changing its values); the same effect comes from setting that subkey's §Enabled§ value to 0 directly in the registry. Nothing changes until the next boot, then the channel that provider feeds (here Microsoft-Windows-PowerShell/Operational) simply stops receiving events. It is persistent and quiet.

### How each one shows up

| Tampering | Evidence | Where |
|---|---|---|
| EtwEventWrite / AMSI patch | A last 4104 containing EtwEventWrite, AmsiScanBuffer or VirtualProtect; afterwards no 4104 from that process while Sysmon 1, 3 and 22 show it still working | PowerShell Operational, Sysmon, EDR "ETW tampering" alerts |
| Remote patch | Cross-process write into another process | Threat-Intelligence via EDR, Sysmon 10 |
| COMPlus_ETWEnabled | The variable set in a 4104 or a command line; a .NET process with no assembly-load telemetry | PowerShell Operational, EDR |
| Channel disabled | §wevtutil sl ... /e:false§ in 4688 / Sysmon 1; the channel's record count stops growing | Security, Sysmon, SIEM ingestion |
| Autologger edit | Registry set under ...\WMI\Autologger\... (Sysmon 12/13, Security 4657 with auditing); 4104 with Remove-EtwTraceProvider or Set-EtwTraceProvider; silence after the next reboot | Sysmon, Security, PowerShell Operational |
| Session stopped | logman.exe with stop, delete or update and -ets | 4688 / Sysmon 1 |

A detection for the registry route, in Sigma:

§§§
title: ETW autologger provider disabled through the registry
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\Control\WMI\Autologger\'
    TargetObject|endswith: '\Enabled'
    Details: 'DWORD (0x00000000)'
  condition: selection
level: high
§§§

The most robust control is not a signature at all: monitor that each host's important channels keep arriving. A SIEM search for hosts whose PowerShell or Sysmon events stopped while their Security events continue catches every method in the table, including ones nobody has written a rule for.

### Why it matters in an investigation

- **The question it answers.** Did the attacker blind the sensors before acting, and from when can you no longer trust the silence?
- **Where it shows up.** The traces in the table above: registry writes under the Autologger key, logman or wevtutil command lines in 4688 or Sysmon 1, and channels that stop while others continue.
- **What you do next.** Mark the time the blinding started. Treat everything after it on that host as unobserved, and fall back on sources the attacker could not reach: network logs, the domain controller, memory.
- **Classic pitfalls.** Writing "no malicious PowerShell" for a host whose PowerShell channel stopped. Hunting only for the patch technique and missing a simple session stop.`,
      diagram: "sequenceDiagram\n  participant S as Script in powershell.exe\n  participant N as ntdll!EtwEventWrite\n  participant K as Kernel ETW\n  participant L as PowerShell/Operational\n  S->>K: 4104 for the patch script itself is logged first\n  K->>L: last 4104 recorded\n  S->>N: VirtualProtect, write C3 (ret)\n  S->>N: later script blocks call EtwEventWrite\n  N-->>S: returns at once, nothing sent\n  Note over K,L: Kernel-Process and Sysmon still see the process",
      diagramCaption: "An in-process patch: the patch is logged, everything after it is not",
      image: {
        src: "/lesson-images/winlogs/etw-patch-in-memory.svg",
        alt: "The first bytes of ntdll EtwEventWrite before and after an in-process patch, the original function prologue replaced by a return instruction, with a timeline below showing 4104 events stopping after the patch while Sysmon process and network events from the same process continue",
        caption: "The patch changes a few bytes in one process. Everything outside that process keeps reporting, and the silence itself is evidence.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "A script in powershell.exe patches EtwEventWrite. Which evidence is still produced for that process after the patch?",
        options: [
          "Kernel-Process start and stop records and Sysmon network events, because they are emitted outside the patched process",
          "Further 4104 script blocks, because script block logging is written by the kernel rather than by powershell.exe itself",
          "AMSI 1101 events for later scripts, because AMSI uses its own channel that the EtwEventWrite patch cannot reach",
          "Nothing at all, because the patch stops every ETW provider on the host until the machine is next restarted",
        ],
        answer: 0,
        explanation: "The patch only affects user-mode events emitted from inside that process. Kernel providers and the Sysmon driver report from outside it. 4104 is emitted by the PowerShell provider inside powershell.exe, so later blocks are lost. AMSI's provider also runs in-process and has no channel; it is usually patched at the same time. The patch is per process, not host-wide.",
      },
      xp: 5,
    },
    {
      type: "log_analysis" as const,
      id: "wls-la1",
      heading: "Investigate: A Registry Write Under the WMI Autologger Key",
      context:
        "Corvane Shipping's SIEM raised 'Registry change under WMI Autologger' for CVS-WKS-0418. The account adm-k.brandt is an IT support admin account. Read the Sysmon record and decide what it changes and what to do next.",
      event: autologgerDisableEvent,
      questions: [
        {
          question: "What does this registry change do?",
          options: [
            "From the next boot, the PowerShell provider is no longer enabled in the EventLog-Application session, so 4103 and 4104 stop reaching PowerShell/Operational",
            "It stops the EventLog-Application session at once, so Application, System and Security events all stop being written immediately",
            "It switches script block logging on for every user, so 4104 events start being written to the Application log after the next logon",
            "It deletes the existing PowerShell/Operational log file, which writes a 1102 cleared event to the Security log on the next boot",
          ],
          answer: 0,
          explanation:
            "The GUID a0c1853b-5c40-4b15-8766-3cf1c58f985a is the Microsoft-Windows-PowerShell provider, and the key is its entry in the EventLog-Application autologger. Enabled set to 0 means the provider is not enabled into that boot-time session, so after a reboot its events stop arriving in PowerShell/Operational. An autologger edit does not stop the running session, and Security is fed by its own session. Setting Enabled to 0 turns a provider off, not on. No log file is deleted, so there is no 1102.",
          xp: 20,
        },
        {
          question: "What is the best next step?",
          options: [
            "Check for a reboot and when PowerShell/Operational last received events on this host, pull Sysmon and 4688 activity of adm-k.brandt around 21:47, restore the value, and search the fleet for the same TargetObject",
            "Rely on the 4104 events from CVS-WKS-0418 to follow everything the account runs from now on, since script block logging records every later command",
            "Close the alert, because adm-k.brandt is an IT admin account and administrators routinely tune ETW autologger settings while troubleshooting",
            "Reimage CVS-WKS-0418 straight away and disable adm-k.brandt, before looking at any other logs, since the change proves the account is compromised",
          ],
          answer: 0,
          explanation:
            "The change only takes effect after a reboot, so confirm whether one happened and when the channel went quiet, then use sources it does not touch (Sysmon, 4688) to see what the account did, fix the value, and check other hosts. 4104 is exactly what this change silences once the host restarts, so relying on it for what comes next is the trap. An admin account making an unticketed logging change is not a reason to close: it is one of the most important things to verify. Reimaging before scoping destroys evidence and misses other hosts.",
          xp: 20,
        },
      ],
    },
    {
      type: "flag" as const,
      id: "wls-f1",
      logTask: "wls-la1",
      prompt:
        "In the CVS-WKS-0418 registry record, the GUID in TargetObject names the provider that was switched off. Enter that provider's name.",
      answer: "Microsoft-Windows-PowerShell",
      hint: "The provider table in the reading on security providers lists each GUID. Enter the full provider name.",
      xp: 15,
    },
    WLS_CHANGE_CHECK,
    {
      type: "analyst_choice" as const,
      id: "wls-ac1",
      heading: "Triage: logman on the Print Server",
      scenario:
        "Corvane's rule 'ETW session created or changed with logman' fired on CVS-PRT-02. You have just worked an ETW tampering case, and you matched this session to a change record in the calendar. Read the command line and the engineer's answer when you verify with IT before choosing a verdict.",
      event: logmanDiagEvent,
      correct_verdict: "benign_true_positive",
      explanation:
        "The command creates a NEW session (create trace ... -ets) that enables Microsoft-Windows-DNS-Client and writes to C:\\PerfLogs\\NetDiag\\dns.etl. It does not stop, delete or update an existing session, and it does not remove a provider from an autologger, which are the tampering patterns. It runs from an elevated cmd.exe under a named network engineer's admin account, and change CHG-40917 covers exactly this host, provider, purpose and window. The rule did its job: it caught real logman ETW activity, which is authorized, so this is a benign true positive with the change number cited. It is not a false positive, because the rule matched exactly what it was built to watch.",
      fp_trap:
        "logman appears in tampering (stop, delete, update), so the tool name alone tempts an escalation. The verbs decide it: create starts collection, while stop, delete and provider removal end it. Check the verb, the session name and whether the change is ticketed.",
      xp: 25,
    },

    // ── Station 5: EVTX hunting tools ───────────────────────────────────────
    {
      type: "reading" as const,
      id: "wls-r7",
      heading: "Chainsaw: Searching and Hunting Collected EVTX with Sigma",
      content: md`Chainsaw is a free command-line tool from WithSecure Labs, written in Rust, that searches and hunts through collected .evtx files (and some other Windows artifacts) at speed, using Sigma rules and its own rules, without needing Windows or the Event Log service.
After this reading you can run search and hunt correctly, explain what the mapping file does, read the grouped output, and pivot from a detection back to the exact record.

### chainsaw search: find strings, patterns and field values

§§§
chainsaw search mimikatz -i E:\Case-0412\evtx\
chainsaw search -e "10\.40\.7\.[0-9]+" E:\Case-0412\evtx\ --json -o E:\Case-0412\ip-hits.json
chainsaw search -t 'Event.System.EventID: =4104' E:\Case-0412\evtx\
chainsaw search -t 'Event.System.EventID: =4625' --from 2026-10-28T22:00:00 --to 2026-10-29T03:00:00 E:\Case-0412\evtx\
§§§

A plain pattern is a string search across every field (-i makes it case-insensitive). -e takes a regular expression. -t takes a Tau expression, Chainsaw's field query language: a path into the event such as §Event.System.EventID§ or §Event.EventData.TargetUserName§, then a condition; §=4104§ is an exact numeric match. Several -t options must all match. --from and --to limit the time window. Matching events print in full (YAML by default, --json for JSON), so search is how you answer "where else does this indicator appear in the whole collection?".

### chainsaw hunt: run detection rules over the collection

§§§
chainsaw hunt E:\Case-0412\evtx\ -s sigma\rules --mapping mappings\sigma-event-logs-all.yml
chainsaw hunt E:\Case-0412\evtx\ -s sigma\rules --mapping mappings\sigma-event-logs-all.yml -r rules\ --csv -o E:\Case-0412\chainsaw
chainsaw hunt E:\Case-0412\evtx\ -s sigma\rules --mapping mappings\sigma-event-logs-all.yml --level high --level critical
chainsaw hunt E:\Case-0412\evtx\ -r rules\ --from "2026-10-28T22:00:00" --to "2026-10-29T06:00:00" --json -o out.json
§§§

| Option | What it does |
|---|---|
| -s | A folder of Sigma rules |
| --mapping | Translates Sigma's generic field names and log sources into EVTX paths and channels; without it Sigma rules cannot be applied |
| -r | Chainsaw's own rules (groups such as Antivirus, Log Tampering and account or login rules) |
| --level / --status | Load only rules of these levels (informational to critical) or statuses (stable, experimental) |
| --from / --to | Time window |
| --csv / --json, -o | Output format and destination; --csv writes one file per group |

Sigma is the vendor-neutral YAML rule format; the mapping file is what turns "process_creation, Image endswith \rundll32.exe" into "Sysmon Event 1 Image, or Security 4688 NewProcessName".

### Reading the output

Hunt prints one table per group: each Chainsaw rule group (for example "Log Tampering") and one "Sigma" group.

§§§
[+] Group: Log Tampering
 timestamp           | detections                  | Event ID | Record ID | Computer              | User
 2026-10-29 02:31:07 | ‣ Security Audit Logs Cleared | 1102   | 52211     | FS02.example.local    | adm-x

[+] Group: Sigma
 timestamp           | detections                         | count | Event.System.Provider     | Event ID | Record ID | Computer           | Event Data
 2026-10-29 02:03:40 | ‣ Suspicious Service Path          | 1     | Service Control Manager   | 7045     | 9921      | FS02.example.local | ServiceName: upd ImagePath: C:\Users\Public\upd.exe
§§§

- **timestamp** is UTC unless you ask for a time zone.
- **detections** lists each rule title that matched this event, one per "‣" line.
- **Record ID** is the EventRecordID: the key back to the exact event. Pull it with §Get-WinEvent -Path ...\System.evtx -FilterXPath "*[System[(EventRecordID=9921)]]"§ to read every field.
- **Event Data** shows the key fields the mapping chose, not the whole record.

### Other commands

§chainsaw dump <file>§ prints raw records. §chainsaw analyse gaps§ looks for jumps in EventRecordID or time inside a file, the trace that selective record deletion leaves behind. §chainsaw lint§ checks that rules load.

### Pitfalls

- No detections is not "clean". Sigma rules for process creation need Sysmon or 4688 with command lines; if the collection lacks them, those rules have nothing to match. Check which channels you have before trusting silence.
- A rule that cannot be mapped is not loaded. Read the count of loaded rules at the top of the output.
- Rule levels are the rule author's view of severity, not a verdict; a "low" rule on the one host in scope can matter more than a "high" rule firing on every server.`,
      image: {
        src: "/lesson-images/winlogs/chainsaw-hunt-output.svg",
        alt: "Annotated Chainsaw hunt output: the group header, then one row with callouts on the UTC timestamp, the matched rule titles, the provider and event ID, the Record ID used to pivot back to the full event, the computer, and the Event Data fields chosen by the Sigma mapping",
        caption: "Read a hunt row left to right, then use the Record ID to pull the full event.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "What does the --mapping file do in a Chainsaw hunt with Sigma rules?",
        options: [
          "It translates Sigma's generic field names and log sources into the EVTX field paths and channels Chainsaw reads",
          "It maps each host's local time zone to UTC so that the timestamps in the output line up across the collection",
          "It maps event IDs to MITRE ATT&CK techniques so that each detection in the output is tagged with a tactic",
          "It maps EventRecordIDs to file offsets so that the dump command can jump straight to each matching record",
        ],
        answer: 0,
        explanation: "Sigma rules are written against generic categories and field names; the mapping file tells Chainsaw which channel, event ID and EVTX path each one means. Time zones are an output option, not the mapping's job. ATT&CK tags come from the rules themselves. Record IDs are read from each event; no mapping file is involved.",
      },
      xp: 5,
    },
    {
      type: "question" as const,
      id: "wls-q3",
      question:
        "During Corvane's triage, a colleague runs: chainsaw hunt E:\\Case-7781\\evtx -s sigma\\rules --mapping mappings\\sigma-event-logs-all.yml --level critical --csv -o E:\\Case-7781\\cs. It returns two detections and the colleague writes 'Chainsaw found only two suspicious events'. What is wrong with that statement?",
      options: [
        "--level critical loaded only critical Sigma rules, so high, medium and low rules never ran; the statement describes the rule filter, not the evidence",
        "--csv makes Chainsaw keep only the first detection per host, so the real number of matching events is larger than the two rows shown",
        "Without -r rules\\ Chainsaw skips every Sigma rule, so the two rows came from built-in defaults and not from the Sigma folder given",
        "-o writes the results to disk and prints only a summary to the screen, so the colleague read the screen summary and not the result files",
      ],
      answer: 0,
      explanation:
        "--level restricts which rules are LOADED, so every rule below critical was never evaluated, and the conclusion overstates what was checked. --csv changes the format (one file per group), not how many detections are kept. -r adds Chainsaw's own rules; Sigma rules given with -s run without it. -o sets where output goes, but the problem with the statement is the rule level filter, not where the colleague looked.",
      xp: 25,
    },
    {
      type: "reading" as const,
      id: "wls-r8",
      heading: "Hayabusa, EvtxECmd and a Triage Workflow for a Collected EVTX Set",
      content: md`Hayabusa and EvtxECmd turn a folder of collected .evtx files into timelines: Hayabusa as a list of rule detections ranked by level, EvtxECmd as a normalized CSV of every event that you explore in Timeline Explorer.
After this reading you can run both with the options that matter, read their output columns, and follow a triage order that tells you what you can and cannot see before you trust any detection.

### Hayabusa: a detection timeline

Hayabusa, from Yamato Security, is a fast Rust tool that applies its own rules and converted Sigma rules to EVTX.

§§§
hayabusa.exe update-rules
hayabusa.exe csv-timeline -d E:\Case-0412\evtx -o E:\Case-0412\hayabusa.csv -w -U -m medium
hayabusa.exe csv-timeline -d E:\Case-0412\evtx -o E:\Case-0412\hayabusa-verbose.csv -p verbose -w
hayabusa.exe csv-timeline -f E:\Case-0412\evtx\Security.evtx -o sec.csv -H E:\Case-0412\summary.html
hayabusa.exe logon-summary -d E:\Case-0412\evtx
hayabusa.exe eid-metrics -d E:\Case-0412\evtx
hayabusa.exe search -d E:\Case-0412\evtx -k "EtwEventWrite"
§§§

| Option | Meaning |
|---|---|
| -d / -f | A directory of .evtx files / one file |
| -o | Output file |
| -p | Profile: minimal, standard (default), verbose, all-field-info, super-verbose, timesketch-minimal and others |
| -m | Minimum rule level: informational, low, medium, high, critical |
| -w | Skip the start-up wizard |
| -U | Timestamps in UTC |
| -H | An HTML summary report |

Without -w a wizard asks which rule set to load: Core (stable and test rules, high and critical), Core+ (adds medium), Core++ (adds experimental rules), plus Emerging Threats and Threat Hunting add-ons.

The standard profile writes these columns:

§§§
"Timestamp","RuleTitle","Level","Computer","Channel","EventID","RecordID","Details","ExtraFieldInfo","RuleID"
"2026-10-29 02:03:40.118 +00:00","Suspicious Service Path","high","FS02.example.local","Sys","7045","9921","Svc: upd ¦ Path: C:\Users\Public\upd.exe ¦ Acct: LocalSystem ¦ StartType: auto start","ServiceType: user mode service","3b2c1a9e-6f04-4d7b-9a51-0e8c2d7f4b16"
§§§

Level is abbreviated (crit, high, med, low, info), Channel too (Sec, Sys, PwSh, Sysmon), and Details holds the key fields with short names separated by ¦ (a broken bar, not a pipe). RuleID is the ID of the rule that fired, so you can open it. RecordID, as in Chainsaw, is the pivot back to the full record.

Three other commands earn their place in triage. **eid-metrics** counts events per event ID and channel, which shows what each file actually contains and when it starts. **logon-summary** tabulates successful and failed logons per account and source. **search -k** is a keyword search across every file.

### EvtxECmd and Timeline Explorer: every event, normalized

EvtxECmd, by Eric Zimmerman, parses every record into CSV and uses maps (one YAML file per channel and event ID) to normalize the important fields into the same columns whatever the event.

§§§
EvtxECmd.exe -d E:\Case-0412\evtx --csv E:\Case-0412\out --csvf all_evtx.csv
EvtxECmd.exe -f E:\Case-0412\evtx\Security.evtx --csv E:\Case-0412\out --inc 4624,4625,4648,4672
EvtxECmd.exe -d E:\Case-0412\evtx --csv E:\Case-0412\out --sd "2026-10-28 00:00:00" --ed "2026-10-30 00:00:00"
§§§

The CSV columns include RecordNumber, EventRecordId, TimeCreated, EventId, Level, Provider, Channel, ProcessId, ThreadId, Computer, UserId, MapDescription, UserName, RemoteHost, PayloadData1 to PayloadData6, ExecutableInfo, HiddenRecord, SourceFile and Payload. MapDescription says what the event is ("Successful logon"); UserName, RemoteHost and ExecutableInfo hold the who, from where and what, so a 4624, a Sysmon 3 and a 7045 line up in the same columns. --inc and --exc keep or drop event IDs, --sd and --ed set the date range, and --vss also parses copies in volume shadow copies.

Timeline Explorer opens that CSV for pivoting: drag a column header to the grouping bar (group by Computer, then UserName), filter any column, search with highlighting, tag rows you will cite, and hide columns you do not need. It is where "what else did this account do within ten minutes of the detection?" gets answered.

### A triage workflow for a collected set

1. **Preserve.** Hash every collected file and note the collection time and time zone. Work on copies.
2. **Know your visibility.** Run eid-metrics (or wevtutil gli on each file). Note the oldest event per channel, missing channels (no Sysmon, no PowerShell Operational, no 4688 command lines), and any 1102 or 104. A Security log that starts two days ago cannot show a logon from last week.
3. **Broad sweep.** Hayabusa csv-timeline with -m medium. Sort by level, then count rule titles: rare rules on few hosts first, rules firing everywhere last.
4. **Second opinion.** Chainsaw hunt with Sigma and its own rules. Different rule sets catch different things; compare.
5. **Pivot.** EvtxECmd into Timeline Explorer around each lead: same host, same account, same logon ID, a window before and after.
6. **Ask precise questions.** Get-WinEvent with XPath on a specific file and record ID; chainsaw search or hayabusa search for an indicator across the whole set.
7. **Write it up** with times in UTC, host, file and RecordID for every event cited, and the visibility gaps stated plainly.`,
      diagram: "flowchart TD\n  A[Collected EVTX set] --> B[Hash and note time zone]\n  B --> C[eid-metrics: channels, oldest event, 1102 or 104]\n  C --> D[Hayabusa csv-timeline -m medium]\n  C --> E[Chainsaw hunt Sigma plus rules]\n  D --> F[Leads by level and rarity]\n  E --> F\n  F --> G[EvtxECmd CSV in Timeline Explorer]\n  G --> H[Get-WinEvent XPath on record IDs]\n  H --> I[Report: UTC, host, file, RecordID, gaps]",
      diagramCaption: "Triage order for a collected EVTX set",
      image: {
        src: "/lesson-images/winlogs/evtx-triage-workflow.svg",
        alt: "Triage workflow in four lanes: preserve and check visibility with eid-metrics, sweep with Hayabusa and Chainsaw, pivot in EvtxECmd output inside Timeline Explorer, and confirm single records with Get-WinEvent XPath, with the RecordID carried between every stage",
        caption: "Visibility first, detections second, pivots third. The RecordID ties every stage to the same evidence.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Why does the workflow check eid-metrics and the oldest event per channel BEFORE reading any detection?",
        options: [
          "Because a detection list only covers what the files contain, so missing channels, short retention and cleared logs decide what a quiet result can prove",
          "Because Hayabusa refuses to run csv-timeline on a folder until eid-metrics has written its index of event IDs for that folder",
          "Because eid-metrics converts each file to UTC, and the detection timeline would otherwise mix the hosts' local time zones",
          "Because eid-metrics removes duplicate records copied from shadow copies, which would otherwise double every detection",
        ],
        answer: 0,
        explanation: "Detections can only be found in data you have. Knowing which channels exist, how far back each goes and whether a log was cleared tells you what silence means. csv-timeline runs without eid-metrics. Time zones are handled by -U, not by eid-metrics. eid-metrics counts events; it does not deduplicate anything.",
      },
      xp: 5,
    },
    {
      type: "question" as const,
      id: "wls-q4",
      question:
        "Corvane collected EVTX from 40 hosts. hayabusa.exe csv-timeline -d E:\\Case-7781\\evtx -m high -w produced no rows for CVS-FS01. eid-metrics shows that CVS-FS01's Security.evtx starts 31 hours ago with a 1102 as its first record. What can you conclude about CVS-FS01?",
      options: [
        "Only that no high or critical rule matched in the last 31 hours of data; the earlier history was cleared, medium rules never ran, and the 1102 itself needs investigating",
        "That the host is clean for the whole incident window, because Hayabusa reads deleted records back from the file slack and found nothing there either",
        "That the host was not involved, because a 1102 at the start of a Security log is written by Windows every time the log rolls over when full",
        "That the collection failed, because Hayabusa always reports at least one informational row per host when the files were read correctly",
      ],
      answer: 0,
      explanation:
        "-m high loaded only high and critical rules, and the log covers only 31 hours after a clear. A quiet result proves little about anything earlier or about medium-level activity, and a cleared Security log is itself a lead. csv-timeline does not recover cleared history from slack. A full circular log overwrites old records; it does not write a 1102, which records a clear. With -m high, informational rules are not loaded, so no row is expected from them.",
      xp: 25,
    },
    {
      type: "ordering" as const,
      id: "wls-o1",
      heading: "Put the EVTX Triage Steps in Order",
      instructions:
        "Corvane hands you a folder of collected .evtx files from twelve hosts. Order the steps the way this room's workflow runs them.",
      items: [
        { id: "hash", text: "Hash every collected file, note the collection time and time zone, and work on copies" },
        { id: "vis", text: "Run eid-metrics to see each file's channels, oldest event, and any 1102 or 104" },
        { id: "sweep", text: "Run Hayabusa csv-timeline with -m medium and rank rule titles by level and rarity" },
        { id: "second", text: "Run Chainsaw hunt with Sigma and its own rules and compare the leads" },
        { id: "pivot", text: "Load EvtxECmd's CSV into Timeline Explorer and group around each lead's host, account and time" },
        { id: "confirm", text: "Pull each cited record with Get-WinEvent and an EventRecordID XPath, and write up with UTC, file and RecordID" },
      ],
      correct_order: ["hash", "vis", "sweep", "second", "pivot", "confirm"],
      explanation:
        "Preservation comes first so every later step works on verifiable copies. Visibility comes before detections, because it decides what silence means. The broad Hayabusa sweep and the Chainsaw second opinion produce leads; Timeline Explorer is where those leads are pivoted in context; precise Get-WinEvent pulls confirm the exact records cited in the write-up. Pivoting before you have leads wastes time, and writing up before confirming records cites detections rather than evidence.",
      xp: 30,
    },
    {
      type: "written_report" as const,
      id: "wls-wr1",
      heading: "Write the Handover Note for CVS-WKS-0418",
      context:
        "Corvane collected EVTX from CVS-WKS-0418 after the autologger alert you investigated. Hayabusa (standard profile, -U) and eid-metrics give you this, in UTC:\n\n- 2026-11-09 21:46:58, PwSh 4104, RecordID 31877, script block run by adm-k.brandt in powershell.exe PID 7420 containing Set-ItemProperty on HKLM:\\System\\CurrentControlSet\\Control\\WMI\\Autologger\\EventLog-Application\\{a0c1853b-5c40-4b15-8766-3cf1c58f985a} -Name Enabled -Value 0.\n- 2026-11-09 21:47:12, Sysmon 13 (the record you analyzed): Enabled set to DWORD (0x00000000) by powershell.exe PID 7420.\n- 2026-11-09 21:52:40, Sys 1074, restart initiated by adm-k.brandt.\n- eid-metrics: the last Microsoft-Windows-PowerShell/Operational event on CVS-WKS-0418 is at 21:46:58; Sysmon and Security continue to the time of collection, including powershell.exe process creations after the restart.\n- No change ticket exists for this host or account in November.",
      prompt:
        "Write the handover note for the next shift: what happened, the evidence with times and record identifiers, what it means for visibility on this host, what has to be checked next, and the immediate actions you recommend.",
      rubricHints: [
        "Name the host, the account, the process and PID, and the provider that was disabled",
        "Explain why the change needed the restart and what has been invisible since",
        "Cite times in UTC and the RecordID or event IDs you rely on",
        "Say which sources still show activity after the restart and how you will use them",
        "Recommend containment, restoring the value, and a fleet search for the same registry path",
      ],
      referenceIocs: [
        "CVS-WKS-0418",
        "adm-k.brandt",
        "7420",
        "a0c1853b-5c40-4b15-8766-3cf1c58f985a",
        "Microsoft-Windows-PowerShell",
        "EventLog-Application",
        "31877",
        "1074",
      ],
      minWords: 140,
      explanation:
        "A strong note: \"At 21:46:58 UTC on 9 Nov, adm-k.brandt ran a script block in powershell.exe (PID 7420, PwSh 4104 RecordID 31877) that set Enabled=0 for the Microsoft-Windows-PowerShell provider ({a0c1853b-5c40-4b15-8766-3cf1c58f985a}) under the EventLog-Application autologger; Sysmon 13 confirms the write at 21:47:12. The same account restarted the host at 21:52:40 (System 1074), which put the change into effect: PowerShell/Operational has recorded nothing since 21:46:58, so every script run after the restart is invisible in 4104. Sysmon and Security still record process creation, including later powershell.exe launches, and are the sources for scoping. No change ticket covers this. Actions: treat adm-k.brandt as possibly compromised (reset, review its logons and hosts), isolate CVS-WKS-0418 for collection, restore Enabled=1 and reboot, review Sysmon 1, 3 and 22 after 21:52 for what PowerShell did, and search every host for registry sets under WMI\\Autologger\\...\\Enabled with value 0.\" Writing it this way gives the next analyst the evidence, the blind spot and the work still to do.",
      xp: 40,
    },
  ],
};

export const roomsBatch64 = [windowsEventLogsAtScaleRoom];
