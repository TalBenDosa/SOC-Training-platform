/**
 * dns-investigation, rule-1 production task (room review wave 2): "The One Name That Answered".
 * Step 1: from the DGA storm on WKSTN-HR-033 the learner finds the single name that resolved, the
 * address the process then connected to, and the document that started it (Sysmon 22, 3 and 1
 * for one ProcessId). Step 2 (signature): the learner rewrites the night's narrow Sigma rule into
 * a dns_query detection for system binary names querying DNS from outside their home folders,
 * tested on visible and hidden Sysmon 22 events. Replaces dns-q3 (fast flux in prose), dns-q2
 * (RuntimeBroker masquerade in prose) and dns-flag1 (QueryStatus value read off the record).
 *
 * Sources: Microsoft Sysinternals Sysmon (Event ID 22 DNSEvent fields QueryName, QueryStatus,
 * QueryResults, Image; Event ID 3 and 1); Windows DNS status code 9003 (DNS_ERROR_RCODE_NAME_ERROR);
 * SigmaHQ rule format and the dns_query log source; MITRE ATT&CK T1568.002 (Domain Generation
 * Algorithms) and T1036.005 (Match Legitimate Name or Location).
 */
import type { MissionEvent, MissionTask } from "../types";

const P = String.raw;
const DAY = "2026-06-24";

interface Q { host: string; user: string; image: string; query: string; status: string; results: string; time: string; pid: number }

/** One Sysmon Event ID 22 record in Sigma's dns_query field names. */
function ev(id: string, label: "bad" | "good", q: Q, note?: string): MissionEvent {
  return {
    id, label, note,
    fields: {
      EventID: 22,
      RuleName: "-",
      UtcTime: `${DAY} ${q.time}`,
      ProcessId: q.pid,
      QueryName: q.query,
      QueryStatus: q.status,
      QueryResults: q.results,
      Image: q.image,
      User: q.user,
      Computer: `${q.host}.pemberton.example`,
    },
  };
}

const SYS = P`C:\Windows\System32`;
const WOW = P`C:\Windows\SysWOW64`;
const SARAH = P`C:\Users\sarah.okafor`;

const EVENTS_VISIBLE: MissionEvent[] = [
  ev("evt-01", "bad", { host: "WKSTN-HR-033", user: P`PEMBERTON\sarah.okafor`, image: `${SARAH}\\AppData\\Local\\Temp\\WindowsUpdate\\svchost.exe`, query: "a7xk9m2j4q8b3n1r.cc", status: "9003", results: "-", time: "11:22:17.438", pid: 7412 }),
  ev("evt-02", "bad", { host: "WKSTN-HR-033", user: P`PEMBERTON\sarah.okafor`, image: `${SARAH}\\AppData\\Local\\Temp\\WindowsUpdate\\svchost.exe`, query: "k2v8n4q1x7m3b9p5.cc", status: "0", results: "::ffff:198.51.100.143;", time: "11:26:51.902", pid: 7412 }),
  ev("evt-03", "bad", { host: "WKSTN-FIN-012", user: P`PEMBERTON\frank.adeyemi`, image: P`C:\Users\frank.adeyemi\AppData\Roaming\RuntimeBroker.exe`, query: "m4p9x2k7.cc", status: "9003", results: "-", time: "12:04:33.115", pid: 5120 }),
  ev("evt-04", "bad", { host: "LIB-PC-117", user: P`PEMBERTON\libpublic`, image: P`C:\ProgramData\Intel\dllhost.exe`, query: "q8r1t5w3.cc", status: "9003", results: "-", time: "12:40:09.660", pid: 3388 }),
  ev("evt-05", "good", { host: "WKSTN-HR-033", user: P`NT AUTHORITY\NETWORK SERVICE`, image: `${SYS}\\svchost.exe`, query: "settings-win.data.microsoft.com", status: "0", results: "::ffff:192.0.2.71;", time: "11:20:02.004", pid: 1844 }),
  ev("evt-06", "good", { host: "WKSTN-FIN-012", user: P`PEMBERTON\frank.adeyemi`, image: `${SYS}\\RuntimeBroker.exe`, query: "login.live.com", status: "0", results: "::ffff:192.0.2.88;", time: "11:31:40.517", pid: 6204 }),
  ev("evt-07", "good", { host: "WKSTN-HR-033", user: P`PEMBERTON\sarah.okafor`, image: `${SARAH}\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe`, query: "teams.microsoft.com", status: "0", results: "::ffff:192.0.2.90;", time: "11:33:12.880", pid: 9020 },
    "Teams installs per user under AppData: a user folder alone is not suspicious."),
  ev("evt-08", "good", { host: "LIB-PC-117", user: P`NT AUTHORITY\NETWORK SERVICE`, image: `${SYS}\\svchost.exe`, query: "wpad.pemberton.example", status: "9003", results: "-", time: "12:02:45.311", pid: 1388 },
    "Windows looking for a proxy auto-config host that does not exist: NXDOMAIN on its own is everyday noise."),
  ev("evt-09", "good", { host: "WKSTN-FIN-012", user: P`PEMBERTON\frank.adeyemi`, image: P`C:\Program Files\Google\Chrome\Application\chrome.exe`, query: "www.google.com", status: "0", results: "::ffff:192.0.2.95;", time: "12:10:27.744", pid: 7716 }),
  ev("evt-10", "good", { host: "WKSTN-HR-033", user: P`PEMBERTON\sarah.okafor`, image: `${WOW}\\dllhost.exe`, query: "ocsp.pki-vendor.example", status: "0", results: "::ffff:203.0.113.31;", time: "12:15:03.090", pid: 4410 },
    "The 32-bit dllhost.exe lives in SysWOW64, its genuine home on 64-bit Windows."),
];

/** Server-only: variants the next infection will use, and the lookalikes a loose rule catches. */
const EVENTS_HIDDEN: MissionEvent[] = [
  ev("hid-01", "bad", { host: "LIB-PC-204", user: P`PEMBERTON\libpublic`, image: P`C:\Users\Public\lsass.exe`, query: "z3c8v1n6.cc", status: "9003", results: "-", time: "13:02:11.400", pid: 2950 },
    "lsass.exe from the Public folder."),
  ev("hid-02", "bad", { host: "WKSTN-HR-041", user: P`PEMBERTON\j.mwangi`, image: P`C:\Windows\Temp\svchost.exe`, query: "p6w2e9r4.cc", status: "9003", results: "-", time: "13:14:52.019", pid: 6612 },
    "svchost.exe under C:\\Windows\\Temp: inside the Windows folder, but not System32."),
  ev("hid-03", "bad", { host: "WKSTN-FIN-019", user: P`PEMBERTON\c.dubois`, image: P`C:\Users\c.dubois\AppData\Roaming\Microsoft\taskhostw.exe`, query: "n1m7b4v8.cc", status: "0", results: "::ffff:198.51.100.150;", time: "13:40:03.774", pid: 4120 },
    "taskhostw.exe in a Roaming folder, and its query resolved."),
  ev("hid-04", "bad", { host: "LIB-PC-117", user: P`PEMBERTON\libpublic`, image: P`C:\ProgramData\Intel\CSRSS.EXE`, query: "h5j2k8l3.cc", status: "9003", results: "-", time: "13:55:47.208", pid: 3602 },
    "csrss.exe in upper case from ProgramData."),
  ev("hid-05", "good", { host: "DC-PEM-01", user: P`NT AUTHORITY\SYSTEM`, image: `${SYS}\\lsass.exe`, query: "_ldap._tcp.dc._msdcs.pemberton.example", status: "0", results: "type:  33 dc-pem-02.pemberton.example;", time: "13:01:00.115", pid: 712 },
    "The real lsass.exe looking up domain controllers."),
  ev("hid-06", "good", { host: "WKSTN-HR-041", user: P`PEMBERTON\j.mwangi`, image: `${SYS}\\taskhostw.exe`, query: "g.live.com", status: "0", results: "::ffff:192.0.2.120;", time: "13:20:31.662", pid: 5530 },
    "The real taskhostw.exe in System32."),
  ev("hid-07", "good", { host: "WKSTN-FIN-019", user: P`PEMBERTON\c.dubois`, image: P`C:\Users\c.dubois\AppData\Local\Microsoft\OneDrive\OneDrive.exe`, query: "api.onedrive.example", status: "0", results: "::ffff:192.0.2.131;", time: "13:44:18.090", pid: 8844 },
    "OneDrive, a per-user app under AppData."),
  ev("hid-08", "good", { host: "WKSTN-HR-033", user: P`NT AUTHORITY\NETWORK SERVICE`, image: `${WOW}\\svchost.exe`, query: "ctldl.windowsupdate.example", status: "0", results: "::ffff:192.0.2.140;", time: "14:05:59.501", pid: 2216 },
    "A 32-bit svchost.exe from SysWOW64."),
];

const SIGMA_STARTER = P`title: DGA Dropper Lookups From Temp
id: 2f7b9c41-6e0d-4a83-b512-8d4c1e9a7f30
status: experimental
description: The svchost.exe copy in Temp that made the DGA storm on WKSTN-HR-033.
author: Pemberton SOC
date: 2026-06-24
tags:
  - attack.t1568.002
  - attack.t1036.005
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    Image|endswith: '\svchost.exe'
    Image|contains: '\Temp\'
  condition: selection
falsepositives:
  - Unknown
level: high
`;

const SIGMA_SOLUTION = P`title: Windows System Binary Name Querying DNS From Outside Its Home Folder
id: 2f7b9c41-6e0d-4a83-b512-8d4c1e9a7f30
status: experimental
description: A process named like a Windows system binary makes DNS queries from a folder other than System32 or SysWOW64, as the DGA droppers on WKSTN-HR-033, WKSTN-FIN-012 and LIB-PC-117 did.
author: Pemberton SOC
date: 2026-06-24
tags:
  - attack.t1568.002
  - attack.t1036.005
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    Image|endswith:
      - '\svchost.exe'
      - '\RuntimeBroker.exe'
      - '\dllhost.exe'
      - '\lsass.exe'
      - '\taskhostw.exe'
      - '\csrss.exe'
  filter_home:
    Image|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Windows\SysWOW64\'
  condition: selection and not filter_home
falsepositives:
  - None expected; a hit is a renamed or planted binary
level: high
`;

export const DNS_ONE_NAME: MissionTask = {
  type: "mission",
  id: "dns-m1",
  heading: "The One Name That Answered",
  mentor: "Nasrin Tehrani",
  story: "The DGA storm on WKSTN-HR-033 is confirmed. Nasrin has the host's Sysmon records for ProcessId 7412 and a narrow rule someone wrote at midnight. \"A DGA throws hundreds of names and the attacker registers one. Find the one that answered and where the process went with it. Then the rule: tonight's only catches this one copy. Two more hosts lit up this morning with different names in different folders.\"",
  objective: "Find the name that resolved, the address the process reached and how it started, then rewrite the rule so it catches every planted copy and no real Windows process.",
  events: EVENTS_VISIBLE,
  artifacts: [
    {
      id: "dnsm1-22", title: "WKSTN-HR-033: Sysmon Event ID 22 for ProcessId 7412, 11:22-11:27 UTC (grouped by QueryStatus)", format: "mono",
      body: [
        "QueryStatus  count  sample QueryName                          QueryResults",
        "9003         231    a7xk9m2j4q8b3n1r.cc, p3m1q9z4k7x2b6n8.cc ...   -",
        "9501         15     b9t2w6e1r4y8u3i7.cc, c5n8m1q4w7e2r9t6.cc ...   -",
        "0            1      k2v8n4q1x7m3b9p5.cc                       ::ffff:198.51.100.143;",
        "",
        "First 9003: 11:22:17.438   Status 0: 11:26:51.902   Last query: 11:26:51.902 (the storm stops)",
      ].join("\n"),
    },
    {
      id: "dnsm1-3", title: "WKSTN-HR-033: Sysmon Event ID 3 for ProcessId 7412", format: "mono",
      body: [
        "UtcTime: 2026-06-24 11:26:52.117",
        P`Image: C:\Users\sarah.okafor\AppData\Local\Temp\WindowsUpdate\svchost.exe`,
        "ProcessId: 7412",
        "Protocol: tcp   Initiated: true",
        "SourceIp: 10.40.3.33   SourcePort: 51877",
        "DestinationIp: 198.51.100.143   DestinationPort: 443   DestinationHostname: -",
      ].join("\n"),
    },
    {
      id: "dnsm1-1", title: "WKSTN-HR-033: Sysmon Event ID 1 for ProcessId 7412", format: "mono",
      body: [
        "UtcTime: 2026-06-24 11:21:58.640",
        P`Image: C:\Users\sarah.okafor\AppData\Local\Temp\WindowsUpdate\svchost.exe`,
        "OriginalFileName: dnsnode.exe",
        "ProcessId: 7412",
        P`CommandLine: "C:\Users\sarah.okafor\AppData\Local\Temp\WindowsUpdate\svchost.exe" -k netsvcs`,
        P`ParentImage: C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`,
        P`ParentCommandLine: "C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\sarah.okafor\Downloads\Candidate_CV_Rivera.docm" /o ""`,
        P`User: PEMBERTON\sarah.okafor`,
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "answer", xp: 30,
      prompt: "1. In the Event 22 summary, find the one query that did not fail (QueryStatus 0) and read its answer.\n2. In Event 3, confirm the process connected to that address, and on which port.\n3. In Event 1, read the parent process and its command line: which file did the user open?\n4. Decide why one name in hundreds answered.",
      artifactIds: ["dnsm1-22", "dnsm1-3", "dnsm1-1"],
      fields: [
        { id: "domain", label: "The DGA name that resolved", format: "domain", placeholder: "name", accept: ["k2v8n4q1x7m3b9p5.cc"], coach: "QueryStatus 0 means success. 9003 is no such name; 9501 is no record of that type." },
        { id: "ip", label: "Address the process connected to", format: "ip", placeholder: "x.x.x.x", accept: ["198.51.100.143"], coach: "QueryResults on the successful query, then DestinationIp on Event 3 for the same ProcessId." },
        { id: "doc", label: "File that started the dropper", format: "text", placeholder: "file name", accept: ["Candidate_CV_Rivera.docm"], coach: "Event 1's ParentCommandLine names the file Word opened." },
        {
          id: "why", label: "Why did only one name answer?", format: "choice",
          options: [
            "The attacker registered only that day's name; the algorithm tries names until one resolves, then stops",
            "The resolver was down for all the other queries",
            "The other names were blocked by the DNS firewall",
            "The .cc registry only answers one query per minute",
          ],
          accept: ["The attacker registered only that day's name; the algorithm tries names until one resolves, then stops"],
          coach: "Look at what the process did right after the success.",
        },
      ],
      hint: "Count only the status 0 row. The storm stops the moment a name answers, and a connection follows within a second.",
      where: "The QueryStatus 0 row, DestinationIp in Event 3, and ParentCommandLine in Event 1.",
      worked: "Of 247 queries, 231 returned 9003 (no such name) and 15 returned 9501 (no record); only k2v8n4q1x7m3b9p5.cc answered, with 198.51.100.143, at 11:26:51.902. The storm stopped and 215 ms later the process connected to 198.51.100.143:443. Event 1 shows Word started it from Candidate_CV_Rivera.docm in Downloads, a macro-enabled CV sent to HR, and the binary's OriginalFileName is dnsnode.exe, not svchost.exe.",
      debrief: "A DGA is cheap for the attacker: the malware generates many names a day and the attacker registers only one. The failures are the noise that gets noticed; the success is the indicator that matters, and the next event, a connection, confirms the channel. Event 1 for the same ProcessId tells you how it got there.",
    },
    {
      kind: "rule", id: "sigma", xp: 50, language: "sigma",
      prompt: "The test set holds Sysmon Event ID 22 records from this morning, in Sigma's `dns_query` field names. Three hosts ran a planted dropper; the rest are ordinary lookups. **Fire on every malicious event and on nothing else**, here and on the hidden set the next infection will look like.\n1. Run the starter and see which planted copies it misses.\n2. Describe the planted copies by what they share: a Windows system binary name (svchost.exe, RuntimeBroker.exe, dllhost.exe, lsass.exe, taskhostw.exe, csrss.exe) outside that binary's home folders.\n3. Do not use the query names or the folders the attacker chose this time: both change with every infection.\n4. Run it again until every malicious event fires and no clean one does.",
      starter: SIGMA_STARTER,
      hidden: { events: EVENTS_HIDDEN },
      hint: "Two blocks: one for the names attackers borrow, one for the folders where those names really live. Fire on the first and not the second.",
      where: "Compare evt-05 and evt-06 with evt-01 and evt-03: the same names, different folders. evt-10 shows the second genuine home on 64-bit Windows. evt-07 and evt-08 show that a user folder or an NXDOMAIN alone proves nothing.",
      worked: "```yaml\n" + SIGMA_SOLUTION + "```\n`selection` lists the system binary names by their file name with a leading backslash, so a file such as `mysvchost.exe` is not caught by accident. `filter_home` removes the genuine copies in System32 and SysWOW64. Starting the filter at `C:\\Windows\\` would miss a copy in `C:\\Windows\\Temp`.",
      debrief: "The storm's names change every day, and so do the folders a dropper picks. What stays is the disguise: a system binary's name running from the wrong place. A rule built on that catches the next copy, while a rule built on tonight's query names catches only tonight.",
      solution: { source: SIGMA_SOLUTION },
    },
  ],
};
