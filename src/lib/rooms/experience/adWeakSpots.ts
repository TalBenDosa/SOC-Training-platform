import type { RoomExperience } from "./types";

// "Operation Open Doors" for the "ad-weak-spots" room.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// Tessaly Engineering (fictional). Signature mechanic: one weak spot per station, each read from its
// native evidence: a five-source trace of a coercion into an unconstrained-delegation host, an LDAP
// attribute audit worksheet, a GPO file diff, a poisoned lookup in a packet capture, and a closing
// queue that mixes every weak spot with its look-alike benign cases.
// Game mix: duel + hunt + spotdiff + tune.
// Lab data differs from the graded tasks: labs use TES-* hosts, tessaly.local, 10.60.x.x,
// b.lindqvist, svc-printmgr and GPO {5A9C07D3-...}; the graded tasks use Marlowe (MCU-*),
// 10.30.x.x, j.pereira, hd-t.nkosi, svc-idsync, GPO {4F2C9A1E-...} and the 'Branch Workstations
// Baseline' 5136. The queue's decoy-read and GPO cases are Tessaly accounts and times.
export const AD_WEAK_SPOTS: RoomExperience = {
  roomId: "ad-weak-spots",
  codename: "Operation Open Doors",
  theme: "ad",
  handler: { name: "Mateo Vrabec", role: "Identity Security Lead, Tessaly Engineering" },
  briefing: [
    "Tessaly Engineering. Six offices, one forest, and an Active Directory that has been 'working fine' since 2011.",
    "The last penetration test needed no exploit. It used a print service, a forgotten server setting, a password in a description field and one edit right on a policy.",
    "Mateo Vrabec has the test report on his desk and a SIEM that saw none of it.",
    "Learn each weak spot the way the tester used it, then the records it leaves, the rule that catches it, and the setting that closes it.",
  ],
  mission: "Play your controls against the coercion chain, trace a DC's ticket to the server that kept it, audit the directory's attributes, catch a policy edit in SYSVOL and in Splunk, find the poisoner in a capture, tune the poisoning rule, and clear a queue of look-alikes.",
  estimate: "~105 min",
  look: { primary: "#f59e0b", secondary: "#22d3ee", warn: "#ef4444" },
  scene: "facilityadweakspots",
  layout: "facility",
  stations: [
    {
      id: "coerce",
      label: "The Printer Call",
      topic: "Unconstrained delegation · MS-RPRN coercion · 5145, 4624 delegation, Zeek dce_rpc · hardening",
      tagline: "Make the DC come to you",
      building: "control",
      taskIds: ["adw-r1", "adw-r2", "adw-la1", "adw-o1", "adw-q1"],
    },
    {
      id: "attributes",
      label: "Notes in the Directory",
      topic: "description, info, userPassword, unixUserPassword · LDAP searches · 1644 and 4662",
      tagline: "Often readable by everyone",
      building: "archive",
      taskIds: ["adw-r3", "adw-qf1", "adw-chg", "adw-ac1"],
    },
    {
      id: "gpo",
      label: "One Edit Right",
      topic: "GPC and GPT · scheduled task and startup script abuse · 5136 and 5145 · detection and hardening",
      tagline: "Policy is code",
      building: "office",
      taskIds: ["adw-r4", "adw-la2", "adw-f1", "adw-qf2"],
    },
    {
      id: "poison",
      label: "Who Answered?",
      topic: "LLMNR, NBT-NS, mDNS and WPAD · Zeek dns and ntlm · 4624 name and address mismatch · switching it off",
      tagline: "The first answer wins",
      building: "lab",
      taskIds: ["adw-r5", "adw-q2", "adw-m1"],
    },
    {
      id: "boss",
      label: "Open Shares",
      topic: "Scripts in SYSVOL and NETLOGON · unattend.xml · MDT deployment shares · crawl evidence",
      tagline: "Everything everyone can read",
      building: "vault",
      taskIds: ["adw-r6", "adw-q3", "adw-wr1"],
      boss: true,
    },
  ],
  personas: {
    "adw-la1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "A DC logged on to a reporting server. Tell me what it left behind." },
    "adw-o1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "Five steps. Put them in the order the tester ran them." },
    "adw-q1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "One fix proposed. Is it enough?" },
    "adw-qf1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "Find them before the auditors do." },
    "adw-ac1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "The decoy fired. Who read it, and when?" },
    "adw-la2": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "A helpdesk account touched a branch policy. What will the branches do?" },
    "adw-f1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "I need the folder name in SYSVOL." },
    "adw-qf2": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "Write the search we should have had running." },
    "adw-q2": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "A teller PC is answering names. Did anyone give it a password?" },
    "adw-m1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "Every path needs its exact setting in the change request." },
    "adw-q3": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "412 files in seven minutes. Call it." },
    "adw-wr1": { name: "Mateo Vrabec", role: "Identity Security Lead", line: "The manager reads this first. Make every line checkable." },
  },
  briefings: {
    // ── Reading 1: controls against the chain ──
    "adw-r1": [
      {
        kind: "duel",
        title: "Your Settings Against the Tester",
        teaches: "Choosing the one setting that breaks each step of the coercion-to-DCSync chain, and seeing which strong-sounding settings stop nothing. It practices the reading on coercion and unconstrained delegation. On the job this is the hardening list you hand IT after a penetration test or an incident.",
        hints: ["For each move in the report, name the link of the chain it uses: the coercion call, the delegation cache, or the replication.","A setting only helps if it acts on that same link. A setting on a different link, or on a different protocol, stops nothing here."],
        primer: {"title":"Which setting breaks which link","points":["The Print Spooler on a DC is what answers the coercion call: disable it on DCs.","Unconstrained delegation on a non-DC host is what keeps the DC's ticket: remove the flag, or use constrained delegation.","Adding privileged accounts to Protected Users, or marking them sensitive, stops their tickets being delegated.","Replication rights belong to DCs only; removing extra holders stops DCSync."]},
        prompt: "The tester's report replays the chain one move at a time. For each move, play the one setting that would have stopped it. Some cards sound strong and stop nothing here.",
        attacker: "A tester with one phished account and local admin on TES-LEGACY02",
        moves: [
          { id: "m1", move: "Calls the printer notification RPC on TES-DC01", detail: "Any domain user may make the call while the Spooler runs.", counter: "spool", hint: "Which service is being called, and does a DC need it?", why: "With the Spooler stopped and disabled on the DCs, there is nothing on \\pipe\\spoolss to answer the call." },
          { id: "m2", move: "Has TES-DC01 authenticate to TES-LEGACY02 and keeps its TGT", detail: "TES-LEGACY02 is trusted for delegation to any service.", counter: "rbcd", hint: "Why does the server get a TGT at all?", why: "Only unconstrained delegation makes the client forward its TGT. Constrained or resource-based delegation never caches it." },
          { id: "m3", move: "Waits for a domain admin to RDP to TES-LEGACY02", detail: "Their TGT would be cached too.", counter: "pu", hint: "Protect the people, not the server.", why: "Members of Protected Users never have their TGT delegated, so an admin's logon leaves nothing reusable behind." },
          { id: "m4", move: "Switches to EfsRpcOpenFileRaw on TES-DC02", detail: "Its Spooler is already off.", counter: "rpcf", hint: "Same idea, different RPC interface.", why: "RPC filters on the EFS interfaces, and the EFS patches, close the PetitPotam family where the service cannot simply be stopped." },
          { id: "m5", move: "Relays a coerced NTLM logon to the certificate enrollment web page", detail: "No delegation host needed for this one.", counter: "epa", hint: "Bind the authentication to the TLS channel it arrived on.", why: "Extended Protection for Authentication (with HTTPS) makes a relayed NTLM logon fail at the web service." },
        ],
        cards: [
          { id: "spool", name: "Spooler disabled on DCs", effect: "No print service on domain controllers" },
          { id: "rbcd", name: "Constrained delegation instead", effect: "Clear the unconstrained flag, delegate to named services only" },
          { id: "pu", name: "Protected Users", effect: "Members' TGTs are never delegated" },
          { id: "rpcf", name: "RPC filters on EFS", effect: "Block the MS-EFSR interfaces at the RPC layer" },
          { id: "epa", name: "Extended Protection", effect: "Ties NTLM logons to the TLS channel" },
          { id: "mfa", name: "MFA on the VPN", effect: "A second factor for remote access" },
          { id: "len", name: "16-character passwords", effect: "Longer user passwords across the domain" },
        ],
        lesson: "Each link has its own control: Spooler off on DCs, no unconstrained delegation, Protected Users for admins, RPC filters for the sibling coercions, Extended Protection for the relay payoff. MFA and long passwords protect logons, and this chain never types a password.",
      },
    ],
    // ── Reading 2: five sources, one chain ──
    "adw-r2": [
      {
        kind: "trace",
        title: "Five Sources, One Ticket",
        teaches: "Tracing a coerced domain controller logon backwards to who triggered it and forwards to whether its ticket was used, across five evidence sources. It practices the reading on PrinterBug evidence. On the job this decides whether a delegation alert is a near miss or a domain compromise.",
        hints: ["Start from the flagged logon on the delegation server and ask which call on the DC caused it, and from which host.","Then go forward: look for the DC's machine account being used from somewhere it never runs, such as a replication request from a workstation."],
        primer: {"title":"Where each link of the chain is recorded","points":["The DC: the named-pipe access to spoolss (5145) and the RPC call that started it.","The delegation server: a logon by the DC's machine account (4624) and the cached ticket.","The network: Zeek records of the RPC and SMB connections.","After: replication requests from a non-DC address."]},
        prompt: "The SIEM flagged TES-DC01$ logging on to TES-LEGACY02 with a delegation token. Trace it back to who started it, and forward to whether the ticket was used.",
        lead: "Alert: TES-DC01$ Kerberos network logon on TES-LEGACY02 (ImpersonationLevel %%1840) at 23:07:16.",
        steps: [
          {
            id: "pipe", source: "Security · TES-DC01 · Event 5145",
            ask: "Who opened the print spooler pipe on the DC, and from where?",
            columns: ["time", "SubjectUserName", "IpAddress", "ShareName", "RelativeTargetName"],
            rows: [
              ["23:05:40", "TES-PRN01$", "10.60.4.20", "\\\\*\\SYSVOL", "tessaly.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini"],
              ["23:07:14", "b.lindqvist", "10.60.21.71", "\\\\*\\IPC$", "spoolss"],
              ["23:07:30", "svc-backup", "10.60.2.9", "\\\\*\\IPC$", "lsarpc"],
            ],
            answer: 1,
            why: "A user from a workstation opening spoolss on a domain controller. The SYSVOL read is a computer applying policy; lsarpc from the backup server is routine name lookup.",
            learned: "23:07:14 b.lindqvist (10.60.21.71) opened spoolss on TES-DC01",
          },
          {
            id: "rpc", source: "Zeek dce_rpc.log · 10.60.21.71 to 10.60.0.10",
            ask: "Which call made the DC connect back to another host?",
            columns: ["ts", "id.orig_h", "id.resp_h", "named_pipe", "operation"],
            rows: [
              ["23:07:14", "10.60.21.71", "10.60.0.10", "\\pipe\\spoolss", "RpcOpenPrinter"],
              ["23:07:14", "10.60.21.71", "10.60.0.10", "\\pipe\\spoolss", "RpcRemoteFindFirstPrinterChangeNotificationEx"],
              ["23:07:15", "10.60.21.71", "10.60.0.10", "\\pipe\\spoolss", "RpcClosePrinter"],
            ],
            answer: 1,
            why: "Opnum 65 asks the print server to send change notifications to a client the caller names. Opening and closing the printer handle are just its bookends.",
            learned: "RpcRemoteFindFirstPrinterChangeNotificationEx sent to TES-DC01",
          },
          {
            id: "conn", source: "Zeek conn.log · connections opened by 10.60.0.10",
            ask: "Where did the DC go next?",
            columns: ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "service"],
            rows: [
              ["23:07:15", "10.60.0.10", "10.60.0.53", "53", "dns"],
              ["23:07:16", "10.60.0.10", "10.60.3.14", "445", "smb,krb"],
              ["23:07:20", "10.60.0.10", "10.60.0.11", "389", "ldap"],
            ],
            answer: 1,
            why: "The DC opening SMB to a member server, TES-LEGACY02, straight after the call. DNS and LDAP to the other DC are normal DC traffic.",
            learned: "23:07:16 TES-DC01 opened SMB to TES-LEGACY02 (10.60.3.14)",
          },
          {
            id: "logon", source: "Security · TES-LEGACY02 · Event 4624",
            ask: "Which logon left a usable TGT on TES-LEGACY02?",
            columns: ["time", "TargetUserName", "LogonType", "AuthenticationPackageName", "IpAddress", "ImpersonationLevel"],
            rows: [
              ["23:02:51", "svc-reports", "3", "NTLM", "10.60.5.40", "%%1833"],
              ["23:07:16", "TES-DC01$", "3", "Kerberos", "10.60.0.10", "%%1840"],
              ["23:10:45", "b.lindqvist", "3", "Kerberos", "10.60.21.71", "%%1833"],
            ],
            answer: 1,
            why: "%%1840 is Delegation: the DC account's forwarded TGT arrived with the logon and is now in LSASS on a host trusted for unconstrained delegation. The other two are Impersonation-level logons.",
            learned: "23:07:16 TES-DC01$ TGT cached on TES-LEGACY02",
          },
          {
            id: "sync", source: "Security · TES-DC02 · Event 4662 with the source of its logon session",
            ask: "Which replication request came from the wrong place?",
            columns: ["time", "SubjectUserName", "logon source", "AccessMask", "Properties"],
            rows: [
              ["23:00:00", "TES-DC01$", "10.60.0.10", "0x100", "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"],
              ["23:15:33", "TES-DC01$", "10.60.3.14", "0x100", "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"],
              ["23:30:00", "TES-DC01$", "10.60.0.10", "0x100", "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"],
            ],
            answer: 1,
            why: "Same account, same replication rights, but this session came from TES-LEGACY02's address, not from TES-DC01. A rule looking for a non-DC ACCOUNT would stay silent; the source address is the tell.",
            learned: "23:15:33 DCSync as TES-DC01$ from TES-LEGACY02",
          },
        ],
      },
    ],
    // ── Reading 3: the attribute audit ──
    "adw-r3": [
      {
        kind: "worksheet",
        title: "Audit the Attributes",
        teaches: "Working through the results of a directory audit for passwords stored in description, info, userPassword and unixUserPassword, including decoding userPassword. It practices the reading on passwords in plain sight. On the job this is the audit you run before an attacker does, and the list of passwords you must rotate.",
        hints: ["Read the audit output attribute by attribute and note which accounts hold something that looks like a secret.","For userPassword, decode the Base64 value first; the plain text tells you which system it belongs to."],
        primer: {"title":"Reading an attribute audit","points":["Count accounts with any secret in description or info, which most users can read.","userPassword values are often Base64 encoded; decode before judging.","Each finding needs an owner and a rotation, not just a cleared field."]},
        prompt: "Mateo ran the audit queries from the reading against tessaly.local and decoded userPassword. Work through the results the way the auditors will.",
        caption: "Get-ADUser / Get-ADObject results · tessaly.local · description, info, userPassword (decoded), unixUserPassword",
        columns: ["Name", "objectClass", "Enabled", "description", "info", "userPassword", "unixUserPassword"],
        rows: [
          ["svc-scan2", "user", "True", "Scanner to SMB, pw: Scan!2025tes", "", "", ""],
          ["a.moreau", "user", "True", "Mechanical Engineer, Lyon", "", "", ""],
          ["vendor-hvac", "user", "False", "HVAC vendor remote access", "temp password Hvac#4471, reset at renewal", "", ""],
          ["ldap-bind-erp", "user", "True", "ERP LDAP bind account", "", "Erp_Bind_2024", ""],
          ["unix-build", "user", "True", "Build server login", "", "", "$6$rT9qLm2w$Kp0vX3f8tQ1y7Nz4bW6eR5uH2jD9cA0sL8mF3gE1iY.oU7xZ4vB2nM6kP9qS1wT3"],
          ["Plotter Room 3", "contact", "", "Shared plotter mailbox", "", "Plot3r-Room3", ""],
          ["k.osei", "user", "True", "Password reset ticket INC-20931 closed", "", "", ""],
          ["b.lindqvist", "user", "True", "Project Engineer", "", "", ""],
        ],
        questions: [
          { id: "real", q: "How many objects actually expose a password or a password hash? A hit on the word 'password' is not the same thing.", hint: "Read every column of every row. Count rows that hold a secret value, not rows that mention one.", answer: ["5", "five"], why: "svc-scan2 (description), vendor-hvac (info), ldap-bind-erp and Plotter Room 3 (userPassword) and unix-build (a crypt hash). k.osei's description mentions a password but holds none." },
          { id: "missed", q: "Which object would a Get-ADUser query have missed entirely?", hint: "Look at objectClass.", answer: ["Plotter Room 3"], why: "A contact is not a user object, so Get-ADUser never returns it. Get-ADObject finds every class." },
          { id: "hash", q: "Which account's value is a hash rather than a cleartext password?", hint: "$6$ starts a SHA-512 crypt string.", answer: ["unix-build"], why: "unixUserPassword holds a UNIX crypt hash ($6$ is SHA-512 crypt). The attribute is confidential, so Mateo's admin audit sees it but an ordinary user cannot; anyone with the rights to read it can crack it offline." },
          { id: "noise", q: "Which row matches (description=*pass*) but holds no secret at all?", hint: "Which description contains 'pass' only as part of a word about a ticket?", answer: ["k.osei"], why: "'Password reset ticket INC-20931 closed' matches *pass*. Audit results must be read, not just counted." },
        ],
      },
      {
        kind: "reader",
        title: "Read the DC's Search Log",
        teaches: "Reading Directory Service event 1644 to find LDAP searches that hunt for passwords in attributes, and the client that sent them. It practices the reading's detection of the search with Event 1644. On the job this tells you who went looking for stored secrets, and from which machine.",
        hints: ["Read the filter field of each 1644 event and look for searches that ask for password-holding attributes across all users.","Once you find such a filter, read the client field of that event to see which machine sent it."],
        primer: {"title":"What a 1644 event records","points":["The LDAP filter that was run, the base it ran from, and how many entries it visited and returned.","The client address that sent the search.","Filters that ask for description, info or userPassword values across all users are the hunting pattern."]},
        prompt: "Mateo turned on field-engineering logging on TES-DC01 for one morning. Read the Directory Service log's 1644 events and find the searches that are hunting for secrets.",
        source: "Directory Service · TES-DC01 · Event 1644 (Field Engineering)",
        lines: [
          "Event 1644 · 2026-11-02 08:15:03 · TES-DC01",
          "Client: 10.60.2.30:61004",
          "Filter: ( &  (objectClass=user)  (memberOf=CN=VPN Users,OU=Groups,DC=tessaly,DC=local) )",
          "Attribute selection: sAMAccountName,mail",
          "Visited entries: 1873   Returned entries: 214",
          "Event 1644 · 2026-11-02 08:31:47 · TES-DC01",
          "Client: 10.60.21.71:53188",
          "Filter: ( &  (objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=tessaly,DC=local)  (description=*pass*) )",
          "Attribute selection: [all_with_list]sAMAccountName,description",
          "Visited entries: 1902   Returned entries: 3",
          "Event 1644 · 2026-11-02 08:31:52 · TES-DC01",
          "Client: 10.60.21.71:53191",
          "Filter: ( |  (userPassword=*)  (unixUserPassword=*) )",
          "Attribute selection: sAMAccountName,userPassword,unixUserPassword",
          "Visited entries: 2611   Returned entries: 2",
          "Event 1644 · 2026-11-02 09:00:00 · TES-DC01",
          "Client: 10.60.2.30:61377",
          "Filter: ( &  (objectClass=computer)  (operatingSystem=*Server*) )",
          "Attribute selection: dNSHostName,operatingSystem",
          "Visited entries: 2611   Returned entries: 64",
        ],
        notes: {
          0: "Event header: one 1644 per logged search.",
          1: "10.60.2.30 is the inventory server.",
          2: "A group-membership search for VPN users: the inventory job's daily report.",
          4: "Visited many, returned many: a broad but purposeful search.",
          6: "The workstation 10.60.21.71 is a project engineer's laptop.",
          9: "Visited 1,902, returned 3: the inefficient pattern a leading wildcard produces.",
          14: "Visited every object, returned two: the userPassword holders. unixUserPassword is confidential, so an ordinary account's filter cannot match the third.",
          16: "The inventory server again.",
          17: "Servers by operating system: inventory.",
        },
        objectives: [
          { id: "free", type: "line", answer: [7], task: "Tap the filter that searches free-text fields for passwords.", hint: "Look for a substring with a wildcard on a text attribute.", why: "(description=*pass*) is the classic hunt for passwords typed into descriptions." },
          { id: "client", type: "value", answer: ["10.60.21.71"], task: "Copy the client address behind the password searches (without the port).", hint: "The Client line under each suspicious filter.", why: "Both password searches came from 10.60.21.71, a project engineer's laptop, not from the inventory server." },
          { id: "count", type: "count", answer: 2, match: "^Client: 10\\.60\\.21\\.71:", task: "How many logged searches came from that laptop?", hint: "Count the Client lines with that address.", why: "Two searches, five seconds apart: description first, then the stored-password attributes. One session working through a checklist." },
          { id: "attr", type: "line", answer: [12], task: "Tap the filter that goes after the stored-password attributes.", hint: "Two attributes, both with =*.", why: "userPassword=* or unixUserPassword=* returns every object that has a value in either, whatever the class." },
        ],
        lesson: "1644's Filter line shows intent, and its Client line shows the source. Searches for *pass*, userPassword=* or unixUserPassword=* from anywhere but your audit host are worth an alert.",
      },
    ],
    // ── Reading 4: the GPO ──
    "adw-r4": [
      {
        kind: "spotdiff",
        title: "Diff the Policy Against Last Week",
        teaches: "Comparing a GPO with last week's copy, file by file and attribute by attribute, to find the change that makes clients run a command. It practices the reading on GPO permission abuse: both halves of a GPO and the scheduled-task and script abuses. On the job you do this diff after any 5136 or 5145 alert on a policy.",
        hints: ["Compare the two halves separately: the AD container's attributes, then the SYSVOL files.","Look for a new extension in the container's lists and a new task or script file in SYSVOL; those are what make clients run something."],
        primer: {"title":"Where a GPO change hides","points":["In AD: versionNumber and the client-side extension lists (gPCMachineExtensionNames).","In SYSVOL: new ScheduledTasks.xml, scripts.ini or startup scripts.","A bumped version with no change ticket is the first thing to explain."]},
        prompt: "Mateo exported 'Engineering Printers' last Monday. Compare today's copy of the same GPO, file by file and attribute by attribute. Find what was changed to run code; one change is an approved printer move.",
        goodTitle: "Engineering Printers · export 2026-11-02",
        suspectTitle: "Engineering Printers · today",
        good: [
          "displayName: Engineering Printers",
          "GPT.INI: Version=196611",
          "Printers.xml: <SharedPrinter name=\"PLOT-3\" path=\"\\\\TES-PRN01\\PLOT-3\" action=\"U\"/>",
          "ScheduledTasks.xml: (file not present)",
          "Registry.pol: SHA256 9F1C04E7...B2A0 (unchanged since 2025)",
          "gPCMachineExtensionNames: [{00000000-0000-0000-0000-000000000000}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}][{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}]",
          "Linked to: OU=Engineering,DC=tessaly,DC=local",
        ],
        suspect: [
          "displayName: Engineering Printers",
          "GPT.INI: Version=196613",
          "Printers.xml: <SharedPrinter name=\"PLOT-3\" path=\"\\\\TES-PRN02\\PLOT-3\" action=\"U\"/>",
          "ScheduledTasks.xml: <ImmediateTaskV2 name=\"PrinterSync\"> <UserId>NT AUTHORITY\\System</UserId> <Command>cmd.exe</Command> <Arguments>/c powershell -nop -w hidden -enc JABzAD0A...</Arguments>",
          "Registry.pol: SHA256 9F1C04E7...B2A0 (unchanged since 2025)",
          "gPCMachineExtensionNames: [{00000000-0000-0000-0000-000000000000}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}{A8C42CEA-CDB8-4388-97F4-5831F933DA84}]",
          "Linked to: OU=Engineering,DC=tessaly,DC=local",
        ],
        diffs: [
          { line: 1, why: "The computer half of the version went from 3 to 5 (the low 16 bits of 196611 and 196613). Clients reapply the GPO when the number rises." },
          { line: 3, why: "A new immediate task that runs encoded PowerShell as SYSTEM on every computer in OU=Engineering, named to look like printer housekeeping." },
          { line: 5, why: "The Scheduled Tasks extension pair was added, so clients will now process ScheduledTasks.xml from this GPO." },
        ],
        decoys: [
          { line: 2, why: "PLOT-3 moved from TES-PRN01 to TES-PRN02 under the approved print-server migration. A printer preference, not code." },
        ],
        lesson: "A code-running GPO change shows in three places at once: a new Preferences or Scripts file, the matching extension pair in gPCMachineExtensionNames, and a version bump. A diff against a known-good export finds all three.",
      },
      {
        kind: "hunt",
        title: "Find the Policy Edit in Splunk",
        teaches: "Building, line by line, a Splunk search that catches edits to Group Policy containers by anyone outside the expected admins. It practices the reading's detection logic for GPO abuse. On the job this is the detection you ship so the next edit is caught in minutes, not at the next audit.",
        hints: ["Start from the directory change event and narrow to objects that are Group Policy containers.","Then keep only the attributes that change what clients execute, and exclude the accounts that are supposed to edit policy."],
        primer: {"title":"The pieces of the search","points":["Start from 5136 events on the domain controllers.","Keep only objects of class groupPolicyContainer.","Keep only the attributes that change what clients run.","Drop the expected admin accounts, and show who, what and when."]},
        prompt: "Build, line by line, the search that would have caught the edit: Group Policy containers, the attributes that decide what clients run, and changes by anyone who is not a GPO administrator.",
        language: "SPL",
        console: "Search",
        start: "source=\"XmlWinEventLog:Security\" EventCode=5136 earliest=-7d",
        goal: "one row per account and GPO for code-running changes by non-GPO-admins",
        tables: [
          {
            name: "source=\"XmlWinEventLog:Security\" EventCode=5136 earliest=-7d",
            note: "Native Security log, Event 5136 (directory service object modified), from both Tessaly DCs.",
            columns: ["_time", "SubjectUserName", "ObjectClass", "ObjectDN", "AttributeLDAPDisplayName", "OperationType"],
            rows: [
              ["2026-11-02 09:14:22", "hd-s.petit", "user", "CN=a.moreau,OU=Staff,DC=tessaly,DC=local", "telephoneNumber", "%%14674"],
              ["2026-11-02 10:03:51", "adm-e.fischer", "groupPolicyContainer", "CN={8D21E5A0-3C4F-4B6A-9E17-5F02C8A9D3B4},CN=Policies,CN=System,DC=tessaly,DC=local", "versionNumber", "%%14675"],
              ["2026-11-02 10:03:51", "adm-e.fischer", "groupPolicyContainer", "CN={8D21E5A0-3C4F-4B6A-9E17-5F02C8A9D3B4},CN=Policies,CN=System,DC=tessaly,DC=local", "versionNumber", "%%14674"],
              ["2026-11-03 14:40:09", "adm-l.dubois", "container", "CN=Machine,CN={0B6E3F92-71AD-4C55-B0E8-2A94D6C1F730},CN=Policies,CN=System,DC=tessaly,DC=local", "showInAdvancedViewOnly", "%%14674"],
              ["2026-11-03 14:40:12", "adm-l.dubois", "groupPolicyContainer", "CN={0B6E3F92-71AD-4C55-B0E8-2A94D6C1F730},CN=Policies,CN=System,DC=tessaly,DC=local", "gPCMachineExtensionNames", "%%14674"],
              ["2026-11-04 08:55:30", "hd-s.petit", "user", "CN=k.osei,OU=Staff,DC=tessaly,DC=local", "description", "%%14674"],
              ["2026-11-05 21:17:48", "svc-printmgr", "groupPolicyContainer", "CN={5A9C07D3-E21B-4F8A-8C64-B13E7D0F92A6},CN=Policies,CN=System,DC=tessaly,DC=local", "gPCMachineExtensionNames", "%%14674"],
              ["2026-11-05 21:17:48", "svc-printmgr", "groupPolicyContainer", "CN={5A9C07D3-E21B-4F8A-8C64-B13E7D0F92A6},CN=Policies,CN=System,DC=tessaly,DC=local", "versionNumber", "%%14675"],
              ["2026-11-05 21:17:48", "svc-printmgr", "groupPolicyContainer", "CN={5A9C07D3-E21B-4F8A-8C64-B13E7D0F92A6},CN=Policies,CN=System,DC=tessaly,DC=local", "versionNumber", "%%14674"],
              ["2026-11-06 11:20:05", "adm-e.fischer", "groupPolicyContainer", "CN={8D21E5A0-3C4F-4B6A-9E17-5F02C8A9D3B4},CN=Policies,CN=System,DC=tessaly,DC=local", "displayName", "%%14674"],
              ["2026-11-06 11:30:44", "hd-s.petit", "group", "CN=VPN Users,OU=Groups,DC=tessaly,DC=local", "member", "%%14674"],
            ],
          },
        ],
        rungs: [
          {
            id: "class", ask: "Line 2: keep only changes to Group Policy containers.",
            choices: [
              { id: "a", text: "| search ObjectDN=\"*Policies*\"", why: "8 rows, including a 'container' object: the Machine sub-container inside a GPO also has Policies in its DN. Filter on what the object IS, not on its path.", apply: { op: "where", col: "ObjectDN", test: "has", value: "Policies" } },
              { id: "b", text: "| search ObjectClass=groupPolicyContainer", right: true, why: "7 rows: every change to a GPO's directory half, and nothing else.", apply: { op: "where", col: "ObjectClass", test: "eq", value: "groupPolicyContainer" } },
              { id: "c", text: "| search ObjectClass=container", why: "1 row: the sub-container, the one object you did not want.", apply: { op: "where", col: "ObjectClass", test: "eq", value: "container" } },
            ],
          },
          {
            id: "attr", ask: "Line 3: keep the attributes that decide what clients run.",
            choices: [
              { id: "a", text: "| search AttributeLDAPDisplayName=versionNumber", why: "4 rows. Every edit bumps the version, including harmless ones. It says something changed, not that code was added.", apply: { op: "where", col: "AttributeLDAPDisplayName", test: "eq", value: "versionNumber" } },
              { id: "b", text: "| search AttributeLDAPDisplayName IN (\"gPCMachineExtensionNames\", \"gPCUserExtensionNames\")", right: true, why: "2 rows: the changes that add or remove client-side extensions, such as Scheduled Tasks or Scripts.", apply: { op: "where", col: "AttributeLDAPDisplayName", test: "in", value: ["gPCMachineExtensionNames", "gPCUserExtensionNames"] } },
              { id: "c", text: "| search AttributeLDAPDisplayName=displayName", why: "1 row: a rename. Cosmetic.", apply: { op: "where", col: "AttributeLDAPDisplayName", test: "eq", value: "displayName" } },
            ],
          },
          {
            id: "who", ask: "Line 4: set aside the people whose job this is.",
            choices: [
              { id: "a", text: "| search NOT SubjectUserName IN (\"adm-e.fischer\", \"adm-l.dubois\")", right: true, why: "1 row: svc-printmgr, a print-management service account, adding a client-side extension at 21:17. The two named administrators are the GPO owners.", apply: { op: "where", col: "SubjectUserName", test: "notin", value: ["adm-e.fischer", "adm-l.dubois"] } },
              { id: "b", text: "| search SubjectUserName=\"adm-*\"", why: "1 row, but the wrong one: you kept the administrator and dropped the service account.", apply: { op: "where", col: "SubjectUserName", test: "startswith", value: "adm-" } },
              { id: "c", text: "| search NOT SubjectUserName=\"hd-s.petit\"", why: "2 rows. The helpdesk account never touched a GPO here, so excluding it changes nothing; the GPO administrator stays in.", apply: { op: "where", col: "SubjectUserName", test: "notin", value: ["hd-s.petit"] } },
            ],
          },
          {
            id: "stack", ask: "Line 5: one line per account and policy for the ticket.",
            choices: [
              { id: "a", text: "| stats count BY SubjectUserName, ObjectDN", right: true, why: "One row: svc-printmgr changed GPO {5A9C07D3-E21B-4F8A-8C64-B13E7D0F92A6}. That GUID is the SYSVOL folder to open next.", apply: { op: "summarize", by: ["SubjectUserName", "ObjectDN"], as: "count" } },
              { id: "b", text: "| stats count BY AttributeLDAPDisplayName", why: "One row with no account and no GPO: nothing to act on.", apply: { op: "summarize", by: ["AttributeLDAPDisplayName"], as: "count" } },
              { id: "c", text: "| stats count BY OperationType", why: "One row saying 'Value Added'. True, and useless for the ticket.", apply: { op: "summarize", by: ["OperationType"], as: "count" } },
            ],
          },
        ],
        expect: 1,
        lesson: "Object class, then the extension attributes, then the approved owners, then account and GPO. The result is short enough to page someone for, and the GUID leads straight to SYSVOL.",
      },
    ],
    // ── Reading 5: poisoning ──
    "adw-r5": [
      {
        kind: "pcap",
        title: "Who Answered for the Plotter?",
        teaches: "Reading a packet capture of a name-poisoning attack: the broadcast question, the rogue answer, and the NTLM authentication that followed. It practices the reading on LLMNR, NBT-NS and mDNS poisoning on the wire. On the job this is how you prove poisoning from a port mirror and name the rogue host.",
        hints: ["Find the query for the mistyped name first, then the response to it, and read the response's source address.","Follow the connection that goes to that responder and read the NTLM messages for the user and domain."],
        primer: {"title":"The three packets that matter","points":["A multicast or broadcast query for a name that DNS could not resolve.","A response from a host that is not a name server, claiming that name.","An SMB or HTTP connection to that host carrying the user's NTLM authentication."]},
        prompt: "A port mirror on Tessaly's Lyon office switch caught this when an engineer mistyped a plotter's name. Read it like a packet analyst.",
        capture: "lyon-floor2-span.pcapng",
        packets: [
          { no: 1, time: "0.000000", src: "10.60.21.40", dst: "224.0.0.252", proto: "LLMNR", len: 72, info: "Standard query 0x5d2e A plotsrv3", tree: ["Frame 1: 72 bytes on wire", "Internet Protocol Version 4, Src: 10.60.21.40, Dst: 224.0.0.252", "User Datagram Protocol, Src Port: 58211, Dst Port: 5355", "Link-local Multicast Name Resolution (query)", "    Transaction ID: 0x5d2e", "    Queries: plotsrv3: type A, class IN"] },
          { no: 2, time: "0.000412", src: "10.60.21.40", dst: "10.60.21.255", proto: "NBNS", len: 92, info: "Name query NB PLOTSRV3<20>", tree: ["Frame 2: 92 bytes on wire", "Internet Protocol Version 4, Src: 10.60.21.40, Dst: 10.60.21.255", "User Datagram Protocol, Src Port: 137, Dst Port: 137", "NetBIOS Name Service", "    Queries: PLOTSRV3<20>: type NB, class IN"] },
          { no: 3, time: "0.001873", src: "10.60.21.88", dst: "10.60.21.40", proto: "LLMNR", len: 88, info: "Standard query response 0x5d2e A plotsrv3 A 10.60.21.88", tree: ["Frame 3: 88 bytes on wire", "Internet Protocol Version 4, Src: 10.60.21.88, Dst: 10.60.21.40", "User Datagram Protocol, Src Port: 5355, Dst Port: 58211", "Link-local Multicast Name Resolution (response)", "    Transaction ID: 0x5d2e", "    Answers: plotsrv3: type A, class IN, addr 10.60.21.88"] },
          { no: 4, time: "0.002104", src: "10.60.21.40", dst: "10.60.21.88", proto: "TCP", len: 66, info: "50122 > 445 [SYN] Seq=0 Win=64240 Len=0", tree: ["Frame 4: 66 bytes on wire", "Transmission Control Protocol, Src Port: 50122, Dst Port: 445, Flags: 0x002 (SYN)"] },
          { no: 5, time: "0.002390", src: "10.60.21.88", dst: "10.60.21.40", proto: "TCP", len: 66, info: "445 > 50122 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0", tree: ["Frame 5: 66 bytes on wire", "Transmission Control Protocol, Src Port: 445, Dst Port: 50122, Flags: 0x012 (SYN, ACK)"] },
          { no: 6, time: "0.004811", src: "10.60.21.40", dst: "10.60.21.88", proto: "SMB2", len: 220, info: "Session Setup Request, NTLMSSP_NEGOTIATE", tree: ["Frame 6: 220 bytes on wire", "SMB2 (Server Message Block Protocol version 2)", "    Session Setup Request (0x01)", "        Security Blob: NTLMSSP_NEGOTIATE"] },
          { no: 7, time: "0.005377", src: "10.60.21.88", dst: "10.60.21.40", proto: "SMB2", len: 330, info: "Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE", tree: ["Frame 7: 330 bytes on wire", "SMB2 (Server Message Block Protocol version 2)", "    Session Setup Response (0x01)", "        NTLMSSP_CHALLENGE, NTLM Server Challenge: 1122334455667788"] },
          { no: 8, time: "0.006102", src: "10.60.21.40", dst: "10.60.21.88", proto: "SMB2", len: 620, info: "Session Setup Request, NTLMSSP_AUTH, User: TESSALY\\a.moreau", tree: ["Frame 8: 620 bytes on wire", "SMB2 (Server Message Block Protocol version 2)", "    Session Setup Request (0x01)", "        NTLMSSP_AUTH", "            Domain name: TESSALY", "            User name: a.moreau", "            Host name: TES-WKS-0482", "            NTLMv2 Response: 9c1f0e...(truncated)"] },
          { no: 9, time: "0.006590", src: "10.60.21.88", dst: "10.60.21.40", proto: "SMB2", len: 130, info: "Session Setup Response, Error: STATUS_ACCESS_DENIED", tree: ["Frame 9: 130 bytes on wire", "SMB2 (Server Message Block Protocol version 2)", "    Session Setup Response (0x01)", "        NT Status: STATUS_ACCESS_DENIED (0xc0000022)"] },
        ],
        objectives: [
          { id: "who", task: "Which host answered the name lookup?", hint: "llmnr", answer: ["10.60.21.88"], why: "Packet 3: a workstation, not a DNS server, answered 'plotsrv3' with its own address. Legitimate hosts only answer for their own names." },
          { id: "name", task: "What name was the engineer's PC trying to resolve?", hint: "llmnr", answer: ["plotsrv3"], why: "A mistyped plotter name that DNS could not resolve, so Windows asked the subnet by LLMNR and NBT-NS at once." },
          { id: "user", task: "Whose credentials went to the answering host? Give the user name.", hint: "ntlmssp.messagetype == 0x00000003", answer: ["a.moreau", "TESSALY\\a.moreau"], why: "Packet 8 carries a.moreau's NTLMv2 response for the poisoner's challenge: enough to crack offline or relay." },
          { id: "after", task: "What did the poisoner send back once it had the response?", hint: "smb2", answer: ["STATUS_ACCESS_DENIED"], why: "It refuses the session. The engineer sees a plotter that 'does not exist' and retypes the name. Nothing on the PC looks wrong." },
        ],
      },
      {
        "kind": "tune",
        "title": "Tune the Poisoner Rule",
        "teaches": "Tuning a Zeek-based rule that flags hosts answering many name lookups for many names, without firing on real name servers and printers. It practices the reading's network detection of poisoning. On the job you tune this rule for your own subnet and defend its numbers.",
        "hints": [
          "Use both dials together: how many answers a host gave, and how many different names it answered for.",
          "An honest printer can answer often but only for itself; a poisoner answers for whatever name is asked."
        ],
        "primer": {
          "title": "Poisoner or honest responder?",
          "points": [
            "A poisoner answers many queries for many different names: everything anyone asks for.",
            "An honest device answers only for its own name, however many times it is asked.",
            "Use both counts: answers given, and distinct names answered."
          ]
        },
        "prompt": "Mateo's Zeek rule looks at every host that answered LLMNR, NBT-NS or mDNS in ten minutes: how many answers it gave and how many different names it answered for. Set the thresholds so the rule catches the three poisoners and nothing that is just answering for itself.",
        "eventColumn": "Host answering name lookups (10 min)",
        "dials": [
          {
            "id": "names",
            "label": "Different names answered, at least",
            "short": "names",
            "min": 1,
            "max": 15,
            "step": 1,
            "start": 1,
            "dir": "above"
          },
          {
            "id": "answers",
            "label": "Answers sent, at least",
            "short": "answers",
            "min": 1,
            "max": 50,
            "step": 1,
            "start": 1,
            "dir": "above"
          }
        ],
        "events": [
          {
            "id": "p1",
            "label": "10.60.21.88 (laptop, Lyon)",
            "bad": true,
            "values": {
              "names": 12,
              "answers": 46
            },
            "why": "Twelve different names and 46 answers from a laptop: it answers for whatever anyone asks. That is a poisoner."
          },
          {
            "id": "p2",
            "label": "10.60.33.17 (laptop, Graz)",
            "bad": true,
            "values": {
              "names": 5,
              "answers": 9
            },
            "why": "Five names and nine answers from a laptop: a quieter poisoner, perhaps run briefly. The names bar must reach down to four or five."
          },
          {
            "id": "p3",
            "label": "10.60.40.205 (desktop, Porto)",
            "bad": true,
            "values": {
              "names": 4,
              "answers": 6
            },
            "why": "Four different names from a desktop: no ordinary desktop answers for names that are not its own. The lowest catch sets the names bar."
          },
          {
            "id": "n1",
            "label": "TES-PLOT-2 (plotter)",
            "bad": false,
            "values": {
              "names": 1,
              "answers": 14
            },
            "why": "A plotter answering many times, but only for its own name. Volume alone is not poisoning."
          },
          {
            "id": "n2",
            "label": "TES-NAS01 (NAS with two names)",
            "bad": false,
            "values": {
              "names": 2,
              "answers": 22
            },
            "why": "A NAS with two configured names answering often. Two names is its own set, so the names bar must sit above two."
          },
          {
            "id": "n3",
            "label": "Developer laptop hosting a test site",
            "bad": false,
            "values": {
              "names": 1,
              "answers": 5
            },
            "why": "A developer laptop answering for its one test-site name: honest, if unusual."
          },
          {
            "id": "n4",
            "label": "Reception kiosk",
            "bad": false,
            "values": {
              "names": 1,
              "answers": 3
            },
            "why": "A kiosk answering a few times for itself: nothing to see."
          },
          {
            "id": "n5",
            "label": "Meeting-room display (mDNS)",
            "bad": false,
            "values": {
              "names": 1,
              "answers": 30
            },
            "why": "A meeting-room display announcing itself over mDNS 30 times: one name, so not poisoning."
          }
        ],
        "goal": {
          "catch": 3,
          "maxFalse": 0
        },
        "deploys": 4,
        "lesson": "Answer volume alone flags busy devices that only answer for themselves. Breadth is the tell: a host answering for many different names is answering for names that are not its own. Three or more names catches all three here."
      },
    ],
    // ── Reading 6: the closing queue ──
    "adw-r6": [
      {
        kind: "queue",
        title: "Clear the Weak-Spot Queue",
        teaches: "Working a queue of alerts from this room's new detections: delegation logons, attribute searches, GPO edits, poisoning and share harvesting, using Verify with IT where an owner exists. It practices every reading in the room. On the job this is the week after new rules go live: most alerts need context, a few need action.",
        hints: ["For each alert, read the fields first, then use Verify with IT where the context names an owner or a change.","Ask whether the activity matches a step of an attack chain from the readings, and whether anyone can account for it."],
        primer: {"title":"Three outcomes for each alert","points":["An owner and a ticket explain it: close it, citing them.","Activity with no owner that matches an attack step: take the containment action.","Activity you cannot explain yet but that is not clearly an attack: pass it up with what you found."]},
        prompt: "The new rules from this room went live at Tessaly this week. Six alerts are waiting. Use Verify with IT where the context suggests an owner, and take the action an analyst would.",
        console: "SIEM · Identity detections",
        actions: [
          { id: "close", label: "Close as benign", tone: "close" },
          { id: "escalate", label: "Escalate to Tier 2", tone: "escalate" },
          { id: "contain", label: "Contain host", tone: "contain" },
        ],
        alerts: [
          {
            id: "q1", time: "2026-11-10 10:02", severity: "High", rule: "Print spooler pipe opened on a domain controller", entity: "TES-DC02",
            fields: [{ k: "SubjectUserName", v: "svc-vulnscan" }, { k: "IpAddress", v: "10.60.2.44" }, { k: "RelativeTargetName", v: "spoolss" }, { k: "Other DCs, same minute", v: "TES-DC01, TES-DC03" }],
            context: "10.60.2.44 is the vulnerability scanner. Its weekly authenticated scan includes a check for the Spooler service exposed on servers.",
            verify: { result: "confirmed", message: "Vulnerability management: weekly authenticated scan, job VS-WEEKLY-SRV, Monday 10:00, account svc-vulnscan. The 'Spooler running on DC' finding is how TES-DC02 got onto the hardening list." },
            answer: "close",
            why: "The scanner's documented check touches spoolss on every server at its scheduled time, and IT confirms the job. Close it as benign, note the scanner as an expected source, and fix the finding it reported: DC02 still runs the Spooler.",
          },
          {
            id: "q2", time: "2026-11-10 23:41", severity: "Critical", rule: "DC machine account delegation logon on a member server", entity: "TES-LEGACY02",
            fields: [{ k: "TargetUserName", v: "TES-DC03$" }, { k: "AuthenticationPackageName", v: "Kerberos" }, { k: "ImpersonationLevel", v: "%%1840" }, { k: "IpAddress", v: "10.60.0.12" }],
            context: "TES-LEGACY02 still has unconstrained delegation; the change to remove it is scheduled for next week.",
            answer: "contain",
            why: "A DC's TGT now sits in TES-LEGACY02's memory. Isolate the server before the ticket is used, then trace the coercion on TES-DC03 and look for replication from 10.60.3.14.",
          },
          {
            id: "q3", time: "2026-11-11 14:20", severity: "High", rule: "Decoy account description read", entity: "TES-DC01",
            fields: [{ k: "SubjectUserName", v: "b.lindqvist" }, { k: "Object", v: "svc-sqlbackup-old (decoy)" }, { k: "AccessList", v: "%%7684" }, { k: "Logon source (4624)", v: "10.60.21.71" }],
            context: "b.lindqvist is a project engineer. The only expected bulk reader of user descriptions is the identity sync account, nightly at 02:00.",
            verify: { result: "unverified", message: "Identity team: no tool or task of ours runs as b.lindqvist, and project engineers have no reason to read service-account objects." },
            answer: "escalate",
            why: "A person's account reading the decoy in working hours, from a laptop, with no owner for the activity. Escalate: this is the reconnaissance the decoy exists to catch.",
          },
          {
            id: "q4", time: "2026-11-12 18:05", severity: "Medium", rule: "Client-side extension added to a GPO", entity: "GPO {0B6E3F92-71AD-4C55-B0E8-2A94D6C1F730}",
            fields: [{ k: "SubjectUserName", v: "adm-l.dubois" }, { k: "AttributeLDAPDisplayName", v: "gPCMachineExtensionNames" }, { k: "Added pair", v: "{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}" }],
            context: "adm-l.dubois is one of the two GPO administrators. The pair added is the Scripts extension.",
            verify: { result: "confirmed", message: "Change CHG-77310: deploy the new BitLocker recovery-key escrow startup script to OU=Laptops, approved 11 Nov, implemented by adm-l.dubois on 12 Nov." },
            answer: "close",
            why: "A GPO administrator adding a startup script under an approved change that names this script and OU. Close it as benign, citing CHG-77310, after checking that the script in SYSVOL is the one the change describes.",
          },
          {
            id: "q5", time: "2026-11-13 09:47", severity: "High", rule: "Host answering LLMNR or NBT-NS for many names", entity: "10.60.33.17",
            fields: [{ k: "Distinct names answered (10 min)", v: "9" }, { k: "Answers", v: "17" }, { k: "Hostname (DHCP)", v: "TES-WKS-0615" }, { k: "ntlm.log to this host", v: "4 users" }],
            context: "TES-WKS-0615 is an office laptop in Graz. Four users have sent NTLM authentication to it this morning.",
            answer: "contain",
            why: "An active poisoner that has already collected four users' NTLM responses. Contain the laptop to stop further capture and relay, then reset the four users' passwords and look for their logons from 10.60.33.17 elsewhere.",
          },
          {
            id: "q6", time: "2026-11-13 15:22", severity: "High", rule: "Share crawl on SYSVOL, NETLOGON or a deployment share", entity: "10.60.21.55",
            fields: [{ k: "SubjectUserName", v: "r.haas" }, { k: "Distinct files read (10 min)", v: "386" }, { k: "Shares", v: "NETLOGON, DeploymentShare$" }, { k: "Files include", v: "Control\\Bootstrap.ini, Control\\CustomSettings.ini" }],
            context: "r.haas works in finance. Nobody in finance administers deployment.",
            answer: "escalate",
            why: "A finance user reading hundreds of files, including the two MDT files that hold credentials. Escalate the session for investigation and rotate the accounts named in those files, whatever the reason turns out to be.",
          },
        ],
      },
    ],
  },
};
