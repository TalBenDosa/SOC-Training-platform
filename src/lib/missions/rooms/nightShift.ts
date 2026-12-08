/**
 * Room "ir-capstone-case-file", the Incident Response capstone: "Operation Night Shift" at
 * Kittering Components Ltd (UK manufacturer, two plants). One incident run end to end on one
 * workspace (dataset "night-shift", src/lib/missions/datasets/nightShift.ts) and one console
 * (console "night-shift", src/lib/missions/consoles/nightShift.ts). The learner is the incident
 * responder on retainer; Gethin Pryor, Kittering's IT security lead, is the mentor and the incident
 * commander. Tal's 13 response steps, in mission order:
 *
 *   m1 open the incident            (console: take 7302, link 7301 and 7303; fields: classify)
 *   m2 triage and plan              (fields: source per question; fields: collect first, window; report: questions)
 *   m3 collect and analyse          (kql x3: FS02 <- SUP01 <- VPN; fields: the first facts)
 *   m4 source and timeline          (kql x2: Mel's sources, the spray; fields: the source; console: reopen 7298)
 *   m5 scope                        (kql: the pivot loop; kql: what left; fields: scope; report: scope statement)
 *   m6 containment plan             (fields: decisions; report: the plan)
 *   m7 eradication and recovery     (fields: decisions; report: two plans)
 *   m8 report and briefing          (report: four sections; report: the management briefing)
 *
 * Design: C:/dev/track-staging/ir/35-ir-capstone-case-file/DESIGN.md. Every trap states the
 * evidence and what the wrong choice would cost Kittering, and never gives the right value.
 */
import type { MissionArtifact, MissionField, MissionTask } from "../types";

const MENTOR = "Gethin Pryor, IT Security Lead, Kittering Components";
/** The 14 sprayed names other than m.hesketh (visible copy): targeted, not compromised. */
const SPRAYED_OTHERS = ["t.gwilliam", "r.fairclough", "j.brackenbury", "s.mabry", "d.dunstan", "a.kilbride", "p.oakhurst", "n.yelland", "c.tregear", "h.bolitho", "e.trewin", "l.carlyon", "g.angove", "w.sobey"];
const DATASET = "night-shift";
const CONSOLE = "night-shift";

// ─── Shared text ──────────────────────────────────────────────────────────────

/** Claims a written deliverable must not make (m8, and parts of m5). */
/** A negation shortly before a claim turns it into its opposite: "no files were encrypted", "without isolating". */
const NEG = "(?<!\\b(?:no|not|nor|none|nothing|anything|never|without|avoid|avoids|avoiding|n't|no evidence of(?: an?)?)\\b[^.]{0,25})";
const NOT_ENCRYPTED = { pattern: `re:${NEG}\\b(were|was|got|been) encrypted\\b`, say: "Nothing was encrypted. The actor was caught before that stage." };
const PERSONAL_DATA = { pattern: "re:\\bno (personal|staff|employee) data\\b", say: "Payroll left in h.rar. That is personal data." };
const NO_DATA_LOST = { pattern: "re:\\bno data (was )?(lost|taken|stolen)\\b", say: "Payroll and engineering files left. The bytes match the archives." };
const ALL_DATA = { pattern: "re:(?<!\\b(?:not|nor|no)\\s)\\b(all|every)( of)?( our| the| kittering'?s)? (data|files)\\b", say: "Two folders left, not everything. Overclaiming harms the business as much as underclaiming." };
const STATE_ACTOR = { pattern: `re:${NEG}(nation[- ]state|state[- ]sponsored|\\bapt\\b)`, say: "Nothing in this evidence supports state attribution." };
const AKIRA = {
  pattern: "re:(?<!(?:consistent|similar|match|like|pattern)[^.]{0,40})\\bakira\\b(?![^.]{0,40}(?:consistent|similar|like|match|pattern))",
  say: "Name the group only as \"consistent with published Akira affiliate tradecraft\". Nothing here names the actor.",
};
const CERTAIN = [
  { pattern: "re:(fully|completely|100%) (contained|eradicated|clean|secure)", say: "Say what you checked and what you are still watching. Certainty is a claim you cannot prove two days in." },
  { pattern: "re:(attacker|actor|threat) is (gone|over)", say: "Say what you checked and what you are still watching. Certainty is a claim you cannot prove two days in." },
  { pattern: "re:\\bno (further )?risk\\b", say: "Say what you checked and what you are still watching. Certainty is a claim you cannot prove two days in." },
];
const CLOUD = [
  { pattern: "re:(office|microsoft) 365\\b(?![^.]{0,30}\\b(not|never|wasn't|weren't|isn't)\\b)[^.]{0,30}\\b(compromised|breached)", say: "MFA held. The cloud was targeted, not compromised: the sign-ins at 22:51 stopped at MFA, and kc.support exists in Entra ID by sync but never signed in." },
  { pattern: `re:${NEG}\\bcloud (tenant )?(was )?(compromised|breached)`, say: "MFA held. The cloud was targeted, not compromised: the sign-ins at 22:51 stopped at MFA, and kc.support exists in Entra ID by sync but never signed in." },
];
const BLAME_MEL = { pattern: "re:\\b(mel|hesketh)\\b.{0,40}(fault|blame|negligen|careless)", say: "Blameless: the portal had no MFA. That is the control gap, not a person." };
const OVERCLAIMS = [NOT_ENCRYPTED, PERSONAL_DATA, NO_DATA_LOST, ALL_DATA, STATE_ACTOR, AKIRA, ...CERTAIN, ...CLOUD, BLAME_MEL];

const OWNER_OR_DATE = (what: string) => ({ label: `${what}: an owner or a date`, anyOf: ["re:owner|by \\d|within|\\b(it|infrastructure|security|hr|plant) (lead|team|manager)\\b"] });

// ─── Artefacts ────────────────────────────────────────────────────────────────

const SEVERITY_SCHEME: MissionArtifact = {
  id: "severity", title: "Kittering IR plan, section 4: incident severity", format: "text",
  body: "SEV1: privileged domain credentials or the domain itself compromised, OR production stopped at a plant, OR personal data of staff or customers taken. Incident commander and managing director informed the same day; response team stands up now.\n\nSEV2: a server compromised with no privileged credentials. Incident commander informed the same day; handled in office hours.\n\nSEV3: a workstation or a single user. Handled by IT; reviewed at the weekly risk meeting.\n\nSEV4: an attempt with no success. Logged and closed; trends reviewed monthly.\n\nSeverity is set on the facts known now and re-scored when they change.",
};

const BRIEF_7302: MissionArtifact = {
  id: "inc7302", title: "Incident 7302, summary as the queue shows it", format: "mono",
  body: "Incident 7302  High  New  Owner: unassigned\nTitle:   Credential dumping on one endpoint\nAlert:   Suspicious access to LSASS service (Defender for Endpoint)\n         2026-11-10 23:59:02 UTC, detected (ASR rule in audit mode on servers), not blocked\nHost:    KC-FS02 (10.73.1.22), file server\nAccount: kc.support\nProcess: rundll32.exe  C:\\Windows\\System32\\comsvcs.dll, MiniDump 708 C:\\ProgramData\\lsass.dmp full\nFile:    C:\\ProgramData\\lsass.dmp",
};

const CHANGE_RECORD: MissionArtifact = {
  id: "chg", title: "Change CHG0041187 (patch night)", format: "text",
  body: "CHG0041187, standard change, approved. Monthly security updates for Windows servers, Tuesday 10 November 2026, 20:00 to 22:30 UTC. Implementer: R. Okonedo (adm.r.okonedo) from KC-JMP01. Scope: KC-DC01, KC-DC02, KC-FS02, KC-SQL01, KC-APP01, KC-BKP01, KC-PRN01, KC-MES01. KC-P2-SUP01 is patched by WSUS on its own schedule (plant owner's request). Expect reboots, service restarts and a Defender engine driver service install per server.",
};

const TICKET: MissionArtifact = {
  id: "ticket", title: "Help-desk ticket INC0093847", format: "text",
  body: "INC0093847, Tuesday 10 November 2026 07:59 UTC. Caller: Jo Rourke (j.rourke), Payroll, KC-FIN-WS03. \"Locked out after the weekend, I think I typed my old password.\" Identity confirmed by call-back to the desk phone. 08:14 password reset by K. Lisle (adm.k.lisle), user signed in 08:21. Resolved.",
};

const RACI: MissionArtifact = {
  id: "raci", title: "IR plan, annex B: who approves containment actions", format: "text",
  body: "Isolating KC-P2-SUP01 or any Plant 2 system: the Plant 2 operations manager approves.\nDisabling a service account: its application owner approves (svc_sqlbak: the ERP owner).\nDisabling a VPN portal: the IT infrastructure lead.\nAnything that stops a production line: the managing director.\nThe incident commander (G. Pryor) decides on Kittering's IT systems and owns the timing of the window.",
};

const SUP01_NOTE: MissionArtifact = {
  id: "sup01", title: "KC-P2-SUP01, note from the Plant 2 operations manager", format: "text",
  body: "Line-side dashboards and the PLC programming station. Isolation stops the dashboards; the PLCs and the lines keep running. A planned stop needs 30 minutes' notice to the shift leaders. Shift change is at 08:00 and 16:00.",
};

const ANYDESK_TRACE: MissionArtifact = {
  id: "trace", title: "connection_trace.txt from the MDE investigation package of KC-P2-SUP01 (collected 08:20)", format: "mono",
  body: "Incoming    2026-11-11, 06:41    User     712448039    712448039\nIncoming    2026-11-11, 07:12    Closed   712448039    712448039\n\n(No session since 07:12. AnyDesk service \"AnyDesk\" still installed and running, start type automatic.)",
};

const RESTORE_POINTS: MissionArtifact = {
  id: "restore", title: "Veeam restore points (KC-P2-SUP01, KC-FS02 system volume, KC-SQL01)", format: "mono",
  body: "Restore point   Taken (UTC)         Copy\nRP-1105         2026-11-05 01:00    immutable offsite\nRP-1108         2026-11-08 01:00    immutable offsite\nRP-1109         2026-11-09 01:00    immutable offsite\nRP-1110         2026-11-10 01:00    immutable offsite\nRP-1111         2026-11-11 01:00    local only (offsite copy cut by the window)",
};

const KERBEROS_POLICY: MissionArtifact = {
  id: "kerberos", title: "Default Domain Policy: Kerberos, and replication", format: "mono",
  body: "Maximum lifetime for user ticket          10 hours\nMaximum lifetime for user ticket renewal  7 days\nMaximum lifetime for service ticket       600 minutes\nDomain controllers                         KC-DC01 (Coventry), KC-DC02 (Telford)\nReplication between sites                  every 15 minutes",
};

const SWEEP: MissionArtifact = {
  id: "sweep", title: "Persistence sweep, run in the window by R. Okonedo with your queries", format: "text",
  body: "KC-P2-SUP01: service \"AnyDesk\" (C:\\ProgramData\\AnyDesk\\AnyDesk.exe --service), removed and kept as evidence.\nDomain Admins: kc.support (created 2026-11-10 23:02), disabled.\nScheduled tasks and Run keys on KC-P2-SUP01, KC-DC01, KC-BKP01, KC-FS02: nothing new since 8 November.\nServices installed on patch night (MpKsl driver services, CHG0041187): listed with the change record, all signed by Microsoft.",
};

// ─── Sources (m2) ─────────────────────────────────────────────────────────────

const SOURCES = ["SecurityEvent", "DeviceProcessEvents", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceFileEvents", "CommonSecurityLog", "SigninLogs", "AuditLogs"];

const CANNOT: Record<string, string> = {
  SecurityEvent: "SecurityEvent is the Windows Security log of the DCs and servers: logons, account and group changes, service installs, Kerberos tickets. It holds nothing about the firewall, the cloud or bytes on the wire.",
  DeviceProcessEvents: "DeviceProcessEvents records processes starting on MDE devices. It holds no logons from other hosts, no bytes and no cloud sign-ins.",
  DeviceLogonEvents: "DeviceLogonEvents shows who logged on to an MDE device and from where, not what they ran, what they changed in the directory or what left the network.",
  DeviceNetworkEvents: "DeviceNetworkEvents shows which process connected where, but holds no byte counts and no account changes.",
  DeviceFileEvents: "DeviceFileEvents shows files written, changed and deleted on a device. It says nothing about logons, the cloud or what left the network.",
  CommonSecurityLog: "CommonSecurityLog here is the FortiGate: VPN logins and the sessions that cross the firewall. It cannot see one internal server logging on to another, or anything in the cloud.",
  SigninLogs: "SigninLogs records sign-ins to Entra ID. Nothing on the Windows hosts, the VPN or the firewall is in it.",
  AuditLogs: "AuditLogs records changes to the Entra ID directory, not logons, processes or network traffic.",
};

/** A "where do you look?" field: every wrong source gets its own "cannot answer, because" line. */
function whereField(id: string, label: string, right: string[], why: Record<string, string> = {}): MissionField {
  return {
    id, label, format: "choice", options: SOURCES, accept: right,
    coach: "That source cannot answer this question. Name the object the question is about (a logon, bytes, an account change, a cloud sign-in, a process) and pick the source that records exactly that.",
    traps: SOURCES.filter(s => !right.includes(s)).map(s => ({ value: s, say: why[s] ?? CANNOT[s] })),
  };
}

// ─── M1. Open the incident ────────────────────────────────────────────────────

export const NIGHT_SHIFT_M1: MissionTask = {
  type: "mission",
  id: "ircap-m1",
  heading: "Open the Incident",
  mentor: MENTOR,
  story: "It is 08:00 on Wednesday 11 November 2026. You are the incident responder Kittering keeps on retainer, and Gethin Pryor, its IT security lead, has just let you into the console. \"Something sat in the queue all night. 7302 is High, on the file server. You are on retainer for exactly this. Take it, and tell me in ten minutes what we are dealing with.\"",
  objective: "Own the incident, link what belongs to it, and classify it on Kittering's own scheme.",
  dataset: DATASET,
  console: CONSOLE,
  artifacts: [SEVERITY_SCHEME],
  steps: [
    {
      kind: "console", id: "take", xp: 25,
      open: { incidentId: "inc-7302" },
      prompt: "**Take the incident, and find the rest of it.** One intrusion can arrive as several incidents. Open every incident in the queue before you decide what belongs to 7302.",
      todo: [
        "Open **7302**, read its alert and entities. Set **Owner** to yourself and **Status** to Active.",
        "Open the other open incidents (7301, 7303, 7304, 7305) and compare their hosts, accounts and times with 7302.",
        "Take each incident that is the same intrusion: owner yourself, status Active, and a **comment** that names 7302.",
      ],
      fields: [
        {
          id: "linked", label: "Open incidents other than 7302 that belong to the same intrusion (numbers, comma-separated)", format: "text",
          // 7301 and 7303, in any order and spelling (INC-7301, #7301), with or without 7302 itself; nothing else.
          accept: ["7301, 7303", "re:^(?=[\\s\\S]*(?<!\\d)7301(?!\\d))(?=[\\s\\S]*(?<!\\d)7303(?!\\d))\\s*(?:(?:inc(?:ident)?[- #]?|#)?730[123](?:\\s*(?:[,;/&]|\\band\\b)\\s*|\\s+|\\s*$))+$"],
          coach: "Compare each open incident's hosts and accounts with 7302's, and ask whether the same actor could have done it.",
          traps: [
            { value: "7301, 7303, 7304", say: "7304 is KC-SCAN01 sweeping as svc_vulnscan on Tuesday evening, the authenticated scan's account on its usual night. Linking a scheduled scan pulls the scanner team into the incident and hides the real movement, which came from another host." },
            { value: "7301, 7303, 7305", say: "7305 is KC-BKP01 sending to 192.0.2.157, the address the offsite copy uses every night; the closed incidents from the nights before say so. Calling it exfiltration sends you after the backup and away from the file server's own uploads." },
            { value: "7301, 7303, 7304, 7305", say: "Two of these are routine: 7304 is the weekly authenticated scan from KC-SCAN01 as svc_vulnscan, and 7305 is KC-BKP01's nightly offsite copy to 192.0.2.157. Linking them sends the team after the scanner and the backup." },
            { value: "7304", say: "7304 is KC-SCAN01 sweeping as svc_vulnscan on Tuesday evening, the authenticated scan's account on its usual night. Linking a scheduled scan pulls the scanner team into the incident and hides the real movement, which came from another host." },
            { value: "7305", say: "7305 is KC-BKP01 sending to 192.0.2.157, the address the offsite copy uses every night; the closed incidents from the nights before say so. Calling it exfiltration sends you after the backup and away from the file server's own uploads." },
            { value: "7301", say: "One incident is missing. Read 7303's account and compare it with the hosts in 7301 and 7302." },
            { value: "7303", say: "One incident is missing. 7301's accounts include the one 7302 names." },
          ],
        },
        {
          id: "accounts", label: "Accounts named in 7301 and 7302 (comma-separated)", format: "set", item: "account", accept: ["svc_sqlbak", "kc.support"],
          coach: "Read the account entities of 7301 and 7302. One of them did not exist on Monday.",
          traps: [
            { value: "kc.support", say: "That is 7302's account. 7301 names one more: who added kc.support to the group?" },
            { value: "m.hesketh", item: true, say: "m.hesketh is the account 7303 names, on KC-P2-SUP01. The question is about the accounts in 7301 and 7302." },
          ],
        },
      ],
      expect: [
        { incidentId: "inc-7302", ownerIsMe: true, status: "Active" },
        { incidentId: "inc-7301", ownerIsMe: true, status: "Active", comment: { checks: [{ label: "the link to 7302", anyOf: ["7302"] }] } },
        { incidentId: "inc-7303", ownerIsMe: true, status: "Active", comment: { checks: [{ label: "the link to 7302", anyOf: ["7302"] }] } },
        // Read but not required: every open incident is listed, so the list of checked incidents gives nothing away.
        { incidentId: "inc-7304" },
        { incidentId: "inc-7305" },
      ],
      hint: "An incident is more than its first alert. Open every incident in the queue and compare hosts, accounts and times.",
      where: "Incidents grid, then each incident's entities. Compare the host and account lists of 7301, 7303, 7304 and 7305 with 7302.",
      worked: "Take **7302**, **7301** and **7303**, set all three Active, and comment on 7301 and 7303: \"Same intrusion as 7302: kc.support and svc_sqlbak on KC-DC01, then AnyDesk on KC-P2-SUP01.\" Accounts in 7301 and 7302: **svc_sqlbak** and **kc.support**. 7304 is the weekly authenticated scan and 7305 is the Veeam offsite copy.",
      debrief: "One intrusion arrived as three incidents, because three detections fired on three hosts. The incident you run is the intrusion, not the first alert. In Microsoft Sentinel you would link them by merging the incidents or by a comment on each; either way, every analyst who opens one must find the others.",
    },
    {
      kind: "fields", id: "classify", xp: 25,
      prompt: "**Declare and classify.** Gethin needs a category, a severity on Kittering's own scheme, and one judgment: can the actor still get in?",
      artifactIds: ["severity"],
      fields: [
        {
          id: "category", label: "Category", format: "choice",
          options: ["Unauthorized access with credential theft", "Malware infection", "Denial of service", "Insider misuse", "Phishing"],
          accept: ["Unauthorized access with credential theft"],
          coach: "Classify on what the three incidents show: accounts, a domain controller, a memory dump.",
          traps: [
            { value: "Malware infection", say: "ntdsutil, rundll32 with comsvcs.dll and net are Windows' own tools, run by accounts that logged on. Calling it malware sends the work toward reimage-and-close and leaves every stolen password working." },
            { value: "Insider misuse", say: "kc.support was created at 23:02 by svc_sqlbak, a service account whose interactive logon on a DC is the first in the window. Nothing yet ties a Kittering person to it. Name what the evidence shows." },
            { value: "Phishing", say: "Nothing in the three incidents comes from mail. Classify on what you have; you can re-classify when the source is proven." },
            { value: "Denial of service", say: "Every system is still running. What the incidents show is accounts and credentials being taken." },
          ],
        },
        {
          id: "severity", label: "Severity on Kittering's scheme", format: "choice", options: ["SEV1", "SEV2", "SEV3", "SEV4"], accept: ["SEV1"],
          coach: "Read the scheme beside the fields, then 7301's first alert.",
          traps: [
            { value: "SEV2", say: "7301 shows a new account added to Domain Admins and the AD database copied. Under Kittering's own scheme that is privileged domain credentials: the plan calls the incident commander and the managing director today. SEV2 waits for office hours." },
            { value: "SEV3", say: "Three hosts, a domain controller and a domain admin account are not a single user or a workstation." },
            { value: "SEV4", say: "This is not an attempt that failed: an account was created and added to Domain Admins." },
          ],
        },
        {
          id: "live", label: "Can the actor still get in at 08:00?", format: "choice", options: ["Yes, assume so", "No", "Cannot tell yet"], accept: ["Yes, assume so"],
          coach: "List every way in the incidents show, and ask whether anyone has removed it.",
          traps: [
            { value: "No", say: "kc.support is still in Domain Admins and 7303 shows AnyDesk installed as a service. Both work until someone removes them." },
            { value: "Cannot tell yet", say: "Until you prove otherwise, an access path that has not been removed is open. That assumption decides how fast you act and what you tell Gethin." },
          ],
        },
      ],
      hint: "Classify what the evidence shows now, and score severity with Kittering's own scheme.",
      where: "The scheme beside the fields, then 7301's alert \"User added to sensitive group\" and 7303's service name.",
      worked: "**Unauthorized access with credential theft**, **SEV1** (privileged domain credentials: a new Domain Admin and the AD database copied), and **yes, assume the access is live**: kc.support and the AnyDesk service still work.",
      debrief: "Severity is a promise about who is called and how fast. It is set on the facts you have, and re-scored when they change.",
    },
  ],
};

// ─── M2. Triage and plan ──────────────────────────────────────────────────────

export const NIGHT_SHIFT_M2: MissionTask = {
  type: "mission",
  id: "ircap-m2",
  heading: "Triage and Plan the Investigation",
  mentor: MENTOR,
  story: "Gethin: \"Before you open a single log: what are the questions, and where does each answer live? And tell me what goes first, because I am about to call the plant managers.\"",
  objective: "Place each question in the source that can answer it, decide what to collect first and where the window starts, and write the investigation questions.",
  dataset: DATASET,
  console: CONSOLE,
  steps: [
    {
      kind: "fields", id: "where", xp: 30,
      prompt: "**Where do you look?** For each question, pick the source that can answer it. Reading 2's source map says what each table records and what it cannot.",
      fields: [
        whereField("q_from", "Which machine did kc.support's logon on KC-FS02 come from?", ["SecurityEvent", "DeviceLogonEvents"], {
          CommonSecurityLog: "The firewall sees KC-FS02's internet traffic, not one internal server logging on to another.",
          SigninLogs: "kc.support never signed in to Entra ID; it logged on to Windows.",
        }),
        whereField("q_left", "How much left the network from KC-FS02 after the dump?", ["CommonSecurityLog"], {
          DeviceNetworkEvents: "It shows that a process connected and to where, but holds no byte counts. You need it beside the firewall, not instead of it.",
          DeviceFileEvents: "It shows the archives' sizes on disk, which is what was staged. Whether it left is a network question.",
        }),
        whereField("q_created", "When was kc.support created, and by which account?", ["SecurityEvent"], {
          AuditLogs: "It shows the sync service adding kc.support to Entra ID 29 minutes after it was created on-premises. The creator is the subject of event 4720 on the DC.",
        }),
        whereField("q_cloud", "Did the actor use a stolen password against Microsoft 365?", ["SigninLogs"], {
          AuditLogs: "It records changes to the directory, not sign-ins.",
          CommonSecurityLog: "Cloud sign-ins from an outside address do not pass through Kittering's firewall.",
        }),
        whereField("q_dc", "What did the actor run on KC-DC01?", ["DeviceProcessEvents", "SecurityEvent"], {
          DeviceLogonEvents: "It shows who logged on, not what they ran.",
        }),
      ],
      hint: "Name the object each question is about: a logon, bytes, an account change, a cloud sign-in, a process.",
      where: "Reading 2's source map: one line per table, what it records and what it cannot.",
      worked: "Logon source on KC-FS02: **SecurityEvent** or **DeviceLogonEvents**. Bytes out: **CommonSecurityLog** (the firewall's session records). Who created kc.support: **SecurityEvent** (4720 on the DC). Cloud use of a stolen password: **SigninLogs**. What ran on KC-DC01: **DeviceProcessEvents** or **SecurityEvent** (4688).",
      debrief: "A question you cannot place in a source is a collection gap. Write it down as a known unknown.",
    },
    {
      kind: "fields", id: "collect", xp: 25,
      prompt: "**Collect first, and set the window.** Some evidence forgets faster than the rest. And the window decides what you can find.",
      fields: [
        {
          id: "first", label: "What do you collect first, before anything changes?", format: "choice",
          options: ["Memory and an MDE investigation package from KC-P2-SUP01 and KC-FS02", "The FortiGate's VPN logs", "A full disk image of KC-DC01", "The Entra sign-in logs"],
          accept: ["Memory and an MDE investigation package from KC-P2-SUP01 and KC-FS02"],
          coach: "Order collection by how fast each source forgets.",
          traps: [
            { value: "The FortiGate's VPN logs", say: "KC-FW01 forwards to the workspace, which keeps 90 days. Nothing there expires this week. Memory goes the moment a host reboots, and AnyDesk on SUP01 restarts with Windows." },
            { value: "A full disk image of KC-DC01", say: "Imaging a running DC takes hours and gives you nothing you lack: 4720, 4728 and ntdsutil are already in the workspace. Collect what perishes first." },
            { value: "The Entra sign-in logs", say: "Kittering's license keeps sign-ins for 30 days, and these are hours old. They will still be there tomorrow." },
          ],
        },
        {
          id: "window", label: "Which incident in the queue, open or closed, sets the start of your collection window?", format: "choice",
          options: ["7298", "7301", "7302", "7303", "7304"], accept: ["7298"],
          coach: "A closed incident's verdict is a claim. Look for the earliest odd thing on the VPN, even one somebody already closed.",
          traps: [
            { value: "7302", say: "That is when the detections fired, not when the actor arrived. A window that starts at the first alert can only find what happened after it." },
            { value: "7301", say: "That is when the detections fired, not when the actor arrived. A window that starts at the first alert can only find what happened after it." },
            { value: "7304", say: "The weekly scan is noise you will need to rule out, but it says nothing about when the actor came in." },
          ],
        },
      ],
      hint: "Perishable first. Then start the window before the earliest thing that might be part of this.",
      where: "Reading 2's retention table, and the closed incidents in the queue (add Closed to the Status filter and widen the time range).",
      worked: "First: **memory and an MDE investigation package from KC-P2-SUP01 and KC-FS02**. Window: from **7298**, Monday's spray on the VPN, and back to Sunday 00:00 for a baseline.",
      debrief: "Collection order follows how fast each source forgets, not how interesting it is.",
    },
    {
      kind: "report", id: "questions", xp: 40,
      prompt: "**The investigation questions.** Write the questions this investigation must answer, as questions. They become the outline of the case file.",
      slots: [{
        id: "questions", label: "Investigation questions", maxWords: 150, placeholder: "How and when did ...? Which ...?",
        checks: [
          { label: "How and when the actor got in", anyOf: ["re:how .{0,40}(in|access|enter)", "initial access", "way in", "entry"] },
          { label: "Which accounts the actor used or holds", anyOf: ["re:account", "credential", "password"] },
          { label: "Which hosts the actor reached", anyOf: ["re:(host|server|machine|system)s?", "lateral", "spread"] },
          { label: "Which data was taken", anyOf: ["re:(data|files?).{0,40}(taken|left|exfil|stolen|copied|staged)", "exfiltrat", "re:\\b(steal|stole|exfil)", "re:how much[\\s\\S]{0,40}\\bleft\\b", "re:what[^.?]{0,30}\\b(took|taken)\\b", "re:(which|what) data"] },
          { label: "Written as questions", anyOf: ["re:\\?[\\s\\S]*\\?[\\s\\S]*\\?"] },
          { label: "Whether the actor is still in, and how they stay", anyOf: ["re:still (in|active|there|present)", "persist", "anydesk", "re:back ?door"] },
        ],
        forbidden: [
          { pattern: "re:\\b(they|the attacker|the actor) (got|came) in (through|via|by)", say: "That is an answer, not a question. Until you have tested it, write it as a hypothesis to test." },
          { pattern: "re:\\bencrypt(ed|ion)\\b.{0,30}\\b(happened|occurred|started)", say: "Nothing has been encrypted. Write what you need to find out, not a guess." },
        ],
      }],
      solution: { slots: { questions: "1. How and when did the actor get in? 2. Which accounts did the actor use, create or steal credentials for? 3. Which hosts did the actor reach, and from where? 4. Which data was taken, and how much left the network? 5. Is the actor still in, and how do they persist (AnyDesk, kc.support)?" } },
      hint: "Access, accounts, hosts, data, still active.",
      where: "Reading 1's case file section lists the five questions every case file answers.",
      worked: "1. How and when did the actor get in?\n2. Which accounts did the actor use, create or take credentials for?\n3. Which hosts did the actor reach, and from where?\n4. Which data was taken, and how much left the network?\n5. Is the actor still in, and how do they persist?",
      debrief: "These five questions are the outline of your case file. Every mission from here answers one of them.",
    },
  ],
};

// ─── M3. Collect and analyse ──────────────────────────────────────────────────

export const NIGHT_SHIFT_M3: MissionTask = {
  type: "mission",
  id: "ircap-m3",
  heading: "Collect and Analyze: Walk Back from the Dump",
  mentor: MENTOR,
  story: "The memory captures are running. Gethin: \"The plan holds. Now walk back from the dump: who was on the file server, and how did they get there?\" Each question names what you are looking for, not the table. You chose the tables in the last mission.",
  objective: "Follow the logons back from KC-FS02 to the VPN, one hop at a time, and pin the first facts.",
  dataset: DATASET,
  console: CONSOLE,
  artifacts: [BRIEF_7302, CHANGE_RECORD],
  steps: [
    {
      kind: "kql", id: "fs02", xp: 25,
      prompt: "**Who logged on to KC-FS02 through Remote Desktop on Tuesday evening or overnight, up to the dump at 23:58, and from which address?** One row per account and source address.",
      artifactIds: ["inc7302", "chg"],
      hint: "Remote Desktop logons have their own logon type.",
      where: "SecurityEvent 4624 on KC-FS02 with LogonType 10, Tuesday 18:00 to the dump. `Computer` holds the FQDN: compare with `startswith` or `has`. (DeviceLogonEvents works too: `RemoteInteractive`.)",
      answer: {
        reference: [
          "SecurityEvent | where Computer startswith \"KC-FS02\" and EventID == 4624 and LogonType == 10 and TimeGenerated between (datetime(2026-11-10T18:00:00Z) .. datetime(2026-11-10T23:59:00Z)) | distinct TargetUserName, IpAddress",
          "DeviceLogonEvents | where DeviceName startswith \"kc-fs02\" and LogonType == \"RemoteInteractive\" and ActionType == \"LogonSuccess\" and Timestamp between (datetime(2026-11-10T18:00:00Z) .. datetime(2026-11-10T23:59:00Z)) | distinct AccountName, RemoteIP",
        ],
        mode: "rows", keys: ["TargetUserName", "IpAddress"], distinct: true,
        traps: [
          { ifQuery: "LogonType\\s*==\\s*3\\b", say: "Type 3 is a network logon: share access and the scan. Remote Desktop is type 10, the hands-on-keyboard logon." },
          { ifRowsMoreThan: 40, say: "This is every logon of the evening, including the scanner's and the staff's shares. Keep only the remote interactive ones." },
          { ifEmpty: true, say: "Computer holds the FQDN, KC-FS02.kittering.example. Compare with `startswith` or `has`, not `==` on the short name." },
        ],
      },
      worked: "```\nSecurityEvent\n| where Computer startswith \"KC-FS02\" and EventID == 4624 and LogonType == 10\n| where TimeGenerated between (datetime(2026-11-10T18:00:00Z) .. datetime(2026-11-10T23:59:00Z))\n| distinct TargetUserName, IpAddress\n```\nTwo rows: **kc.support** from **10.73.32.14**, and adm.r.okonedo from 10.73.1.15.",
      debrief: "The admin from 10.73.1.15 is KC-JMP01 on patch night (change CHG0041187). The other source, 10.73.32.14, is the next pivot.",
    },
    {
      kind: "kql", id: "sup01", xp: 25,
      prompt: "**10.73.32.14 is KC-P2-SUP01.** Which accounts reached it through Remote Desktop between Monday 00:00 and now, and from which addresses?",
      hint: "Same question, next host back.",
      where: "The beachhead's own logons: type 10 on KC-P2-SUP01 since Monday 00:00 (`TimeGenerated > datetime(2026-11-09T00:00:00Z)`).",
      answer: {
        reference: [
          "SecurityEvent | where Computer startswith \"KC-P2-SUP01\" and EventID == 4624 and LogonType == 10 and TimeGenerated > datetime(2026-11-09T00:00:00Z) | distinct TargetUserName, IpAddress",
          "DeviceLogonEvents | where DeviceName startswith \"kc-p2-sup01\" and LogonType == \"RemoteInteractive\" and ActionType == \"LogonSuccess\" and Timestamp > datetime(2026-11-09T00:00:00Z) | distinct AccountName, RemoteIP",
        ],
        mode: "rows", keys: ["TargetUserName", "IpAddress"], distinct: true,
        traps: [
          { ifQuery: "KC-FS02", say: "You are on the next host now: KC-P2-SUP01." },
          { ifRowsFewerThan: 2, say: "Is the window wide enough? The plan in m2 started on Monday." },
        ],
      },
      worked: "```\nSecurityEvent\n| where Computer startswith \"KC-P2-SUP01\" and EventID == 4624 and LogonType == 10\n| where TimeGenerated > datetime(2026-11-09T00:00:00Z)\n| distinct TargetUserName, IpAddress\n```\nOne account, three addresses: **m.hesketh** from 10.73.250.37 (Monday 02:03), 10.73.250.12 (Monday and Tuesday daytime) and **10.73.250.41** (Tuesday 22:49).",
      debrief: "Every RDP session came from the VPN pool, 10.73.250.0/24, so the next question is who held each address. A pool address on its own names nobody.",
    },
    {
      kind: "kql", id: "vpn", xp: 25,
      prompt: "**Who held the VPN address 10.73.250.41 on Tuesday night, and from which public address did they connect?** One row per user and public address.",
      hint: "Tunnel assignments live where the tunnel ends.",
      where: "CommonSecurityLog, FortiGate, the tunnel-up event 39947. The user is in `DestinationUserName`; the tunnel and remote addresses are inside `AdditionalExtensions` (`FTNTFGTtunnelip=`, `FTNTFGTremip=`). `parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" *` pulls the remote address out.",
      answer: {
        reference: ["CommonSecurityLog | where DeviceVendor == \"Fortinet\" and DeviceEventClassID == \"39947\" and AdditionalExtensions has \"FTNTFGTtunnelip=10.73.250.41\" and TimeGenerated between (datetime(2026-11-10T22:00:00Z) .. datetime(2026-11-11T00:00:00Z)) | parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" * | distinct DestinationUserName, RemoteAddr"],
        mode: "rows", keys: ["DestinationUserName", "RemoteAddr"], distinct: true,
        traps: [
          { ifRowsMoreThan: 1, say: "The pool reuses addresses. Bound the time to the session that fed the RDP logon at 22:49." },
          { ifQuery: "SigninLogs", say: "The field-service portal authenticates against AD, not Entra ID. The tunnel assignment is in the firewall's own log." },
        ],
      },
      worked: "```\nCommonSecurityLog\n| where DeviceVendor == \"Fortinet\" and DeviceEventClassID == \"39947\"\n| where AdditionalExtensions has \"FTNTFGTtunnelip=10.73.250.41\"\n| where TimeGenerated between (datetime(2026-11-10T22:00:00Z) .. datetime(2026-11-11T00:00:00Z))\n| parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" *\n| distinct DestinationUserName, RemoteAddr\n```\n**m.hesketh** from **198.51.100.163**, tunnel up at 22:47. Without the time bound you also get c.gilbart, who held the same address on Monday afternoon.",
      debrief: "Address to user needs a time. FortiGate writes the user into the CEF destination user field and keeps the remote and tunnel addresses in its own extension keys, so a parse is part of every VPN question in Sentinel.",
    },
    {
      kind: "fields", id: "pin", xp: 20,
      prompt: "**Pin the first facts.** Three hops back from the alert. Write down what they handed you.",
      fields: [
        {
          id: "beachhead", label: "The beachhead: the first Kittering host the actor worked from", format: "host", accept: ["KC-P2-SUP01"],
          coach: "Follow the logons back from the file server until they come from the VPN pool.",
          traps: [
            { value: "KC-FS02", say: "The dump ran on KC-FS02, but kc.support reached it from 10.73.32.14. Follow the arrow back." },
            { value: "KC-DC01", say: "KC-DC01 was reached at 22:58 from 10.73.32.14 too." },
          ],
        },
        {
          id: "account_in", label: "The account the actor first used inside", format: "account", accept: ["m.hesketh"],
          coach: "Which account held the RDP sessions on the beachhead that came from the VPN?",
          traps: [
            { value: "svc_sqlbak", say: "svc_sqlbak reached the DC at 22:58, from KC-P2-SUP01, where m.hesketh had been logged on since 22:49. It was taken on the way, not used to come in." },
            { value: "kc.support", say: "kc.support did not exist before 23:02." },
          ],
        },
        {
          id: "ip_night2", label: "The public address of Tuesday night's VPN session", format: "ip", accept: ["198.51.100.163"],
          coach: "The remote address of the tunnel that held 10.73.250.41 on Tuesday night.",
          traps: [{ value: "192.0.2.89", say: "That is Mel Hesketh's home address, in every one of his weekday sessions. The night session came from somewhere else." }],
        },
      ],
      hint: "Pin what the three queries handed you.",
      where: "The results of the second and third queries.",
      worked: "Beachhead **KC-P2-SUP01**, account **m.hesketh**, public address **198.51.100.163**.",
      debrief: "Three hops back from the alert: file server, support server, VPN. The next mission finds where it began.",
    },
  ],
};

// ─── M4. Source and timeline ──────────────────────────────────────────────────

export const NIGHT_SHIFT_M4: MissionTask = {
  type: "mission",
  id: "ircap-m4",
  heading: "Source and Timeline",
  mentor: MENTOR,
  story: "Gethin: \"Mel Hesketh is a good engineer. If his account came in at 22:47 from a VPS, how did they have his password? And when did it really start?\"",
  objective: "Find every source of m.hesketh's VPN sessions, prove the first access and how the domain admin was obtained, and correct the record of the incident that was closed on Monday.",
  dataset: DATASET,
  console: CONSOLE,
  steps: [
    {
      kind: "kql", id: "sources", xp: 25,
      prompt: "**From which public addresses did m.hesketh connect to the VPN since Sunday?** Count only tunnels that came up.",
      hint: "One user, every source address. A failed login has a user but no tunnel.",
      where: "CommonSecurityLog tunnel-up rows (39424, 39947) where `DestinationUserName` is m.hesketh; the remote address is `FTNTFGTremip` inside `AdditionalExtensions` (parse it out).",
      answer: {
        reference: ["CommonSecurityLog | where DeviceVendor == \"Fortinet\" and DestinationUserName =~ \"m.hesketh\" and DeviceEventClassID in (\"39424\", \"39947\") | parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" * | distinct RemoteAddr"],
        mode: "values", keys: ["RemoteAddr"],
        traps: [
          { ifQuery: "198\\.51\\.100\\.163", say: "You already know this one. The question is what else his account did." },
          { ifRowsFewerThan: 2, say: "Since Sunday: check the window and the user name's case (`=~`)." },
        ],
      },
      worked: "```\nCommonSecurityLog\n| where DeviceVendor == \"Fortinet\" and DestinationUserName =~ \"m.hesketh\"\n| where DeviceEventClassID in (\"39424\", \"39947\")\n| parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" *\n| distinct RemoteAddr\n```\nThree addresses: **192.0.2.89** (his home, both weekdays), **198.51.100.163** (Tuesday night) and **198.51.100.149** (Monday 01:58).",
      debrief: "198.51.100.149 also appears in a closed incident.",
    },
    {
      kind: "kql", id: "spray", xp: 25,
      prompt: "**Which user names did 198.51.100.149 try on the VPN, and how many failed logins did each get?** One row per name with its count.",
      hint: "Count failed logins per name from one address.",
      where: "Login-fail rows (39426) with `FTNTFGTremip=198.51.100.149` in `AdditionalExtensions`, then `summarize count() by DestinationUserName`.",
      answer: {
        reference: ["CommonSecurityLog | where DeviceEventClassID == \"39426\" and AdditionalExtensions has \"FTNTFGTremip=198.51.100.149\" | summarize Attempts = count() by DestinationUserName"],
        mode: "rows", keys: ["DestinationUserName", "Attempts"], tolerance: 0,
        traps: [
          { ifQuery: "m\\.hesketh", say: "Every name, not his alone: the shape of the attempts is the evidence." },
          { ifRowsFewerThan: 10, say: "Count per name over the whole spray: drop any filter on one name or one hour." },
        ],
      },
      worked: "```\nCommonSecurityLog\n| where DeviceEventClassID == \"39426\"\n| where AdditionalExtensions has \"FTNTFGTremip=198.51.100.149\"\n| summarize Attempts = count() by DestinationUserName\n```\nFifteen names, three failures each, except m.hesketh with two: his third try at 01:58:41 was the tunnel-up.",
      debrief: "Fifteen names, a few tries each, round robin about a minute apart, and one success for an account on the portal without MFA: a password spray. KC-DC01's 4625s for the FortiGate's LDAP binds say more: nine of the names come back as no such user (SubStatus 0xc0000064), so they are not Kittering accounts at all. The actor guessed names from somewhere public.",
    },
    {
      kind: "fields", id: "source", xp: 30,
      prompt: "**The source.** When did the actor first have access, how, and how did they get a Domain Admin?",
      fields: [
        {
          id: "first_access", label: "When did the actor first have access? (UTC)", format: "utc", placeholder: "YYYY-MM-DD hh:mm", accept: ["2026-11-09 01:58"], tolerance: 1,
          coach: "Access starts with the first success, not the first try.",
          traps: [
            { value: "2026-11-09 01:12", say: "That is the first failed try. A failure is not access. Access starts with the first success." },
            { value: "2026-11-09 02:03", say: "That is the first action inside. The tunnel was up five minutes earlier." },
            { value: "2026-11-10 22:47", say: "That is night two. The account had already been in on Monday." },
          ],
        },
        {
          id: "vector", label: "How did the actor get in?", format: "choice",
          options: ["Password spray against the field-service VPN portal, which has no MFA", "Phishing email with a malicious link", "Exploit of a FortiGate vulnerability", "Stolen Entra ID session token", "An insider using his own account"],
          accept: ["Password spray against the field-service VPN portal, which has no MFA"],
          coach: "What happened on the VPN just before the first success?",
          traps: [
            { value: "Exploit of a FortiGate vulnerability", say: "An exploit does not need 44 failed logins before a success, and the success here was an ordinary password logon for one of the tried names. Nothing in the firewall's own logs needs a vulnerability to explain it." },
            { value: "Phishing email with a malicious link", say: "No mail is involved anywhere in the window. The actor's cloud sign-ins at 22:51 stopped at MFA, and a phished session token would not." },
            { value: "An insider using his own account", say: "At every hour of the attack, Mel's own pattern (192.0.2.89, office hours, MFA in the cloud) is intact and separate from the VPS sessions." },
            { value: "Stolen Entra ID session token", say: "No sign-in succeeded from the actor's addresses. Token theft would show sign-ins or token use from them." },
          ],
        },
        {
          id: "da_how", label: "How did the actor get svc_sqlbak, a Domain Admin?", format: "choice",
          options: [
            "Kerberoasting: a service ticket for its SPN, requested from KC-P2-SUP01 and cracked offline",
            "From the LSASS dump on KC-FS02: its password hash read from memory and reused",
            "From Veeam's stored credentials on KC-BKP01: read by a script from the backup database",
            "Password spray: its password guessed on the field-service VPN portal",
          ],
          accept: ["Kerberoasting: a service ticket for its SPN, requested from KC-P2-SUP01 and cracked offline"],
          coach: "Ask what had to happen before svc_sqlbak could log on to a DC.",
          traps: [
            { value: "From the LSASS dump on KC-FS02: its password hash read from memory and reused", say: "The dump ran at 23:58 on Tuesday, an hour after svc_sqlbak was already on the DC at 22:58. Evidence cannot come before its cause." },
            { value: "From Veeam's stored credentials on KC-BKP01: read by a script from the backup database", say: "KC-BKP01 was reached at 23:24 by kc.support, an account that only exists because svc_sqlbak created it at 23:02." },
            { value: "Password spray: its password guessed on the field-service VPN portal", say: "svc_sqlbak is not among the sprayed names and has no VPN rights." },
          ],
        },
      ],
      hint: "First success, not first attempt. Then ask what had to happen before svc_sqlbak could log on to a DC.",
      where: "The spray query's success for the first access; SecurityEvent 4769 for svc_sqlbak's SPN on the DC of the requesting site (KC-DC02 answers Telford's hosts), with its encryption type.",
      worked: "First access **2026-11-09 01:58 UTC**, by a **password spray on the field-service portal** (no MFA). svc_sqlbak by **Kerberoasting** at 02:31: a 4769 on KC-DC02, ticket encryption 0x17 (RC4), requested by m.hesketh from 10.73.32.14, then cracked offline.",
      debrief: "A service account with an SPN, an old password, an explicit RC4-only setting and Domain Admin rights is the root cause's partner: the spray opened the door, and that account handed over the building. Since the 2026 Kerberos hardening a DC issues RC4 only to accounts set to ask for it, so a 0x17 ticket for a service account is now itself worth a look.",
    },
    {
      kind: "console", id: "reopen", xp: 20,
      open: { incidentId: "inc-7298" },
      prompt: "**Correct the record.** 7298 was closed on Monday as Benign Positive: \"No successful logon from the address, blocked by lockout policy.\" You now know otherwise.",
      todo: [
        "Open **7298** (add Closed to the Status filter).",
        "Reopen it: **Status** Active, **Owner** yourself.",
        "Add a **comment**: what the closing note missed, with the account, the time, and the link to 7302.",
      ],
      expect: [{
        incidentId: "inc-7298", ownerIsMe: true, status: "Active",
        comment: {
          checks: [
            { label: "that the spray succeeded", anyOf: ["succe", "logged in", "logon success", "tunnel"] },
            { label: "the account", anyOf: ["m.hesketh", "hesketh"] },
            { label: "the time of the success", anyOf: ["01:58"] },
            { label: "the link to 7302", anyOf: ["7302"] },
          ],
          forbidden: [{ pattern: "re:\\b(Gethin|Pryor)\\b.{0,40}(fault|mistake|blame|careless)", say: "Blameless wording. The comment states what the closure missed and why, not who." }],
        },
      }],
      hint: "A closed incident can be wrong. Reopen it, and correct the record in it.",
      where: "Incident 7298 > Status > Active, Owner > yourself, then Comments.",
      worked: "Status Active, owner you. Comment: \"Reopened: the spray succeeded for m.hesketh at 01:58 on 9 November (tunnel 10.73.250.37). Part of 7302.\"",
      debrief: "Gethin: \"I read 'no successful logon' off the rule summary and never queried the success events. That is in my part of the review.\" A closure states a claim; the record has to show the query that tested it.",
    },
  ],
};

// ─── M5. Scope ────────────────────────────────────────────────────────────────

export const NIGHT_SHIFT_M5: MissionTask = {
  type: "mission",
  id: "ircap-m5",
  heading: "Scope: How Far Did It Go",
  mentor: MENTOR,
  story: "Gethin: \"I have the plant managers at 10:00. They will ask one thing: how far did it go. Hosts, accounts, data, and how sure you are.\"",
  objective: "Close the pivot loop over hosts and accounts, measure what left, and write the scope statement.",
  dataset: DATASET,
  console: CONSOLE,
  artifacts: [CHANGE_RECORD, TICKET],
  steps: [
    {
      kind: "kql", id: "loop", xp: 30,
      prompt: "**The pivot loop.** On which hosts did svc_sqlbak or kc.support log on since Monday 01:58, other than svc_sqlbak's normal batch and service logons? One row per host.",
      artifactIds: ["chg"],
      hint: "Each new account you find is a new pivot. Run them together.",
      where: "4624 for both accounts since first access, without logon types 4 (batch) and 5 (service): `LogonType !in (4, 5)`.",
      answer: {
        reference: ["SecurityEvent | where TimeGenerated > datetime(2026-11-09T01:58:00Z) and EventID == 4624 and TargetUserName in~ (\"svc_sqlbak\", \"kc.support\") and LogonType !in (4, 5) | distinct Computer"],
        mode: "values", keys: ["Computer"],
        traps: [
          { ifQuery: "^(?![\\s\\S]*LogonType)", ifRowsMoreThan: 4, say: "svc_sqlbak's batch logons (type 4) at 01:00 and its service logons (type 5) after the patch reboots, on KC-SQL01 and KC-BKP01, are the backup agent, every night of the window. They are not the actor." },
          { ifQuery: "^(?![\\s\\S]*(svc_sqlbak|kc\\.support))[\\s\\S]*m\\.hesketh", say: "The actor's own account reached one host. The accounts it took reached the rest." },
        ],
      },
      worked: "```\nSecurityEvent\n| where TimeGenerated > datetime(2026-11-09T01:58:00Z) and EventID == 4624\n| where TargetUserName in~ (\"svc_sqlbak\", \"kc.support\") and LogonType !in (4, 5)\n| distinct Computer\n```\nFour hosts: **KC-P2-SUP01** (svc_sqlbak's runas, type 2, and the robocopy, type 3), **KC-DC01**, **KC-BKP01** and **KC-FS02**.",
      debrief: "Run the loop again with each new host until nothing new appears. Here the loop closes at four hosts.",
    },
    {
      kind: "kql", id: "bytes", xp: 30,
      prompt: "**What left.** How many bytes did KC-FS02 send to the address rclone connected to? One number.",
      hint: "The process that connected tells you where; the firewall tells you how much.",
      where: "rclone.exe's `RemoteIP` in DeviceNetworkEvents on KC-FS02, then `sum(SentBytes)` in CommonSecurityLog for `SourceIP == \"10.73.1.22\"` to that destination. A `let` holds the first result.",
      answer: {
        reference: [
          "let dest = DeviceNetworkEvents | where DeviceName startswith \"kc-fs02\" and InitiatingProcessFileName =~ \"rclone.exe\" | distinct RemoteIP; CommonSecurityLog | where SourceIP == \"10.73.1.22\" and DestinationIP in (dest) | summarize SentTotal = sum(SentBytes)",
          "CommonSecurityLog | where SourceIP == \"10.73.1.22\" and AdditionalExtensions has \"drift-store.example\" | summarize SentTotal = sum(SentBytes)",
        ],
        mode: "rows", keys: ["SentTotal"], tolerance: 50_000_000,
        traps: [
          { ifQuery: "192\\.0\\.2\\.157", say: "192.0.2.157 is KC-BKP01's offsite Veeam copy, every night of the window. It is not this host and not this destination." },
          { ifQuery: "^(?![\\s\\S]*(10\\.73\\.1\\.22|kc-fs02|KC-FS02))", say: "All outbound bytes include the offsite copy, Windows Update and the staff's day. Bound it to the file server." },
          { ifRowsMoreThan: 1, say: "One number: sum the sessions." },
        ],
      },
      worked: "```\nlet dest = DeviceNetworkEvents\n    | where DeviceName startswith \"kc-fs02\" and InitiatingProcessFileName =~ \"rclone.exe\"\n    | distinct RemoteIP;\nCommonSecurityLog\n| where SourceIP == \"10.73.1.22\" and DestinationIP in (dest)\n| summarize SentTotal = sum(SentBytes)\n```\n**35,103,437,656 bytes**, about 35.1 GB, to 198.51.100.156 (s3.drift-store.example) between 00:41 and 03:52 on Wednesday.",
      debrief: "Sixteen sessions of about 2.2 GB each. None crossed the 3 GB per-session threshold of the large-upload rule, which is why the queue showed the backup and not this.",
    },
    {
      kind: "fields", id: "scope", xp: 35,
      prompt: "**The scope.** Touched, exposed and targeted are three different claims. Make each one on its evidence.",
      artifactIds: ["chg", "ticket"],
      fields: [
        {
          id: "hosts", label: "Hosts the actor touched (short names, comma-separated)", format: "set", item: "host", accept: ["KC-P2-SUP01", "KC-DC01", "KC-BKP01", "KC-FS02"],
          coach: "Use the pivot loop's result and check every host against the actor's three accounts.",
          traps: [
            { value: "KC-JMP01", item: true, say: "KC-JMP01 appears in every admin's day. No actor account logged on to it or from it, and its processes on Tuesday are the patch run." },
            { value: "KC-DC02", item: true, say: "No actor logon reached KC-DC02. Its database is a replica of what was stolen, so its credentials are exposed: that goes in eradication, not in the hosts the actor touched." },
            { value: "KC-P2-SUP01, KC-DC01, KC-FS02", say: "kc.support logged on to KC-BKP01 at 23:24 and ran a script there." },
            { value: "KC-SCAN01", item: true, say: "KC-SCAN01 is the weekly authenticated scan, as svc_vulnscan, network logons only. No actor account touched it." },
            { value: "KC-SQL01", item: true, say: "KC-SQL01 shows svc_sqlbak's batch and service logons only: the backup agent, every night. No logon of the actor." },
          ],
        },
        {
          id: "jmp", label: "KC-JMP01", format: "choice", options: ["In scope: the actor used it", "Out of scope: admin use only, proven from its logons"], accept: ["Out of scope: admin use only, proven from its logons"],
          traps: [{ value: "In scope: the actor used it", say: "KC-JMP01 appears in every admin's day. No actor account logged on to it or from it, and its processes on Tuesday are the patch run." }],
        },
        {
          id: "dc02", label: "KC-DC02", format: "choice", options: ["Touched by the actor", "Not touched, but its credentials are exposed", "Clean and outside the incident"], accept: ["Not touched, but its credentials are exposed"],
          traps: [
            { value: "Touched by the actor", say: "KC-DC02 answered the ticket request at 02:31, as every DC does for its site. No logon of the actor on it." },
            { value: "Clean and outside the incident", say: "It holds the same ntds.dit by replication. Every hash in it went at 23:09." },
          ],
        },
        {
          id: "accounts", label: "Compromised accounts (comma-separated)", format: "set", item: "account", accept: ["m.hesketh", "svc_sqlbak", "kc.support"],
          coach: "An account the actor logged on with, created, or took the password of.",
          traps: [
            ...SPRAYED_OTHERS.map(n => ({ value: n, item: true, say: "Targeted is not compromised. The other sprayed names have only failures from 198.51.100.149 and no session from a new address afterwards; nine of them do not even exist in AD. They get a forced change as a precaution, which is not the same claim." })),
            { value: "svc_vulnscan", item: true, say: "svc_vulnscan is the Tuesday authenticated scan: network logons from KC-SCAN01 on its usual night, nothing else." },
            { value: "j.rourke", item: true, say: "j.rourke's reset on Tuesday is help-desk ticket INC0093847: a lockout in office hours, reset by adm.k.lisle after a call-back." },
            { value: "m.hesketh, kc.support", say: "svc_sqlbak logged on interactively to KC-DC01 at 22:58 and created kc.support. The actor has its password." },
          ],
        },
        {
          id: "spray", label: "The 14 other sprayed user names", format: "choice", options: ["Compromised", "Targeted, not compromised"], accept: ["Targeted, not compromised"],
          traps: [{ value: "Compromised", say: "Targeted is not compromised. These names have only failures from 198.51.100.149, and nine of them do not exist in AD. They get a forced change as a precaution, which is not the same claim." }],
        },
        {
          id: "eng", label: "Engineering\\Customer Programs", format: "choice", options: ["Staged and sent", "Staged, not sent", "Not touched"], accept: ["Staged and sent"],
          traps: [{ value: "Staged, not sent", say: "e.part1 to e.part8 were in the folder rclone copied, and the bytes out match the archives." }],
        },
        {
          id: "hr", label: "HR\\Payroll", format: "choice", options: ["Staged and sent", "Staged, not sent", "Not touched"], accept: ["Staged and sent"],
          traps: [{ value: "Staged, not sent", say: "h.rar was in the folder rclone copied, and the bytes out match all nine files." }],
        },
        {
          id: "fin", label: "Finance", format: "choice", options: ["Staged and sent", "Staged, not sent", "Not touched"], accept: ["Not touched"],
          traps: [
            { value: "Staged and sent", say: "No rar command names Finance. The volumes on disk add up to Engineering and HR alone." },
            { value: "Staged, not sent", say: "No rar command names Finance, and no archive of it was written." },
          ],
        },
        {
          id: "gb", label: "How much left, with its unit (for example 1.4 GB)", format: "number", accept: ["35.1 GB"], tolerance: 600_000_000,
          coach: "Your byte total from the last query, written with its unit. The archives on disk are close to it too.",
          traps: [{ value: "41 GB", say: "That is one night of the Veeam offsite copy." }],
        },
      ],
      hint: "Scope is hosts, accounts and data, each proven, plus what you cannot see.",
      where: "The pivot loop for hosts; the spray table and 4720 for accounts; the rar command lines and the byte total for data.",
      worked: "Hosts **KC-P2-SUP01, KC-DC01, KC-BKP01, KC-FS02**; KC-JMP01 out (admin use only); KC-DC02 not touched but its credentials exposed. Accounts **m.hesketh, svc_sqlbak, kc.support**; the 14 other sprayed names targeted, not compromised. Engineering\\Customer Programs and HR\\Payroll staged and sent, Finance not touched, about **35.1 GB** (34.6 GB of archives on disk).",
      debrief: "Touched, exposed and targeted are three different claims, and each drives a different action: rebuild, reset, or a precautionary change.",
    },
    {
      kind: "report", id: "statement", xp: 40,
      prompt: "**The scope statement** Gethin reads to the plant managers at 10:00. Facts with their bounds, and what you cannot yet say.",
      slots: [{
        id: "scope", label: "Scope statement", maxWords: 160, placeholder: "Hosts, accounts, credentials, data and amount, time bound, confidence",
        checks: [
          { label: "KC-P2-SUP01", anyOf: ["SUP01"] },
          { label: "KC-DC01", anyOf: ["DC01"] },
          { label: "KC-FS02", anyOf: ["FS02"] },
          { label: "KC-BKP01", anyOf: ["BKP01"] },
          { label: "m.hesketh", anyOf: ["hesketh"] },
          { label: "svc_sqlbak", anyOf: ["svc_sqlbak"] },
          { label: "kc.support", anyOf: ["kc.support"] },
          { label: "Credentials of the whole domain exposed", anyOf: ["ntds", "re:(all|every) (domain )?(account|password|credential|hash)", "AD database", "active directory database"] },
          { label: "The engineering data", anyOf: ["re:engineering|customer program"] },
          { label: "The payroll data", anyOf: ["payroll"] },
          { label: "The amount", anyOf: ["re:3[45](\\.\\d)?\\s?(gb|gib)"] },
          { label: "A time bound", anyOf: ["01:58", "re:9 nov", "2026-11-09"] },
          { label: "Confidence and known unknowns", anyOf: ["re:unknown", "re:not (yet )?(known|confirmed|clear)", "re:cannot (yet )?(tell|say|confirm)", "confidence", "re:file[- ]level"] },
          { label: "Written as sentences, not a list of words", anyOf: ["re:\\b(reached|used|took|taken|copied|left|was|were|is|are|created|logged|accessed|sent|exposed|touched)\\b[\\s\\S]*\\b(reached|used|took|taken|copied|left|was|were|is|are|created|logged|accessed|sent|exposed|touched)\\b"] },
        ],
        forbidden: [
          PERSONAL_DATA,
          ALL_DATA,
          NOT_ENCRYPTED,
          ...CLOUD,
        ],
      }],
      solution: { slots: { scope: "Since 01:58 on 9 Nov the actor reached four hosts: KC-P2-SUP01, KC-DC01, KC-BKP01 and KC-FS02. Accounts: m.hesketh, svc_sqlbak and kc.support (created by the actor). The AD database (ntds.dit) was copied, so every domain credential is exposed, KC-DC02's included. About 35.1 GB left: Engineering Customer Programs and HR Payroll. Finance was not touched. Known unknown: which files were inside the archives, known only at folder level. High confidence in the hosts and accounts." } },
      hint: "Hosts, accounts, credentials, data with its amount, the time bound, and what you cannot yet say.",
      where: "Your scope fields, the pivot loop, the byte total and the archives' command lines.",
      worked: "\"Since 01:58 UTC on 9 November the actor reached four hosts: KC-P2-SUP01, KC-DC01, KC-BKP01 and KC-FS02. They used m.hesketh, took svc_sqlbak and created kc.support. They copied the AD database (ntds.dit), so every domain credential is exposed, KC-DC02's included. About 35.1 GB left between 00:41 and 03:52 on 11 November: Engineering Customer Programs and HR Payroll. Finance was not touched. Known unknown: which files were in the archives; we know it at folder level only. Confidence: high on hosts and accounts.\"",
      debrief: "A scope statement is a set of claims with bounds. Each one drives an action, and the known unknowns tell the plant managers what could still change.",
    },
  ],
};

// ─── M6. Containment plan ─────────────────────────────────────────────────────

export const NIGHT_SHIFT_M6: MissionTask = {
  type: "mission",
  id: "ircap-m6",
  heading: "Containment Plan",
  mentor: MENTOR,
  story: "It is 09:30. Gethin: \"Directors at 10:00. They want to know what we will do, what it will stop, and what it will cost the plant. Nothing happens before they say yes.\"",
  objective: "Decide the containment actions, their order, their approvers and Mel's account, then write the plan the directors approve.",
  dataset: DATASET,
  console: CONSOLE,
  artifacts: [RACI, SUP01_NOTE, ANYDESK_TRACE],
  steps: [
    {
      kind: "fields", id: "decide", xp: 40,
      prompt: "**The decisions.** Every action has a cost for Kittering. Pick the ones whose cost you can defend.",
      artifactIds: ["raci", "sup01", "trace"],
      fields: [
        {
          id: "now", label: "AnyDesk is idle. What do you do in the next 30 minutes?", format: "choice",
          options: [
            "Capture memory and investigation packages on KC-P2-SUP01 and KC-FS02, prepare every containment action, get the approvals, then run them all in one window",
            "Isolate KC-P2-SUP01 with Defender for Endpoint now, on your own authority as the responder, and tell the plant afterwards",
            "Shut down KC-P2-SUP01 and KC-FS02 now, so that AnyDesk and any tool still running on them stop at once",
            "Disable m.hesketh in Active Directory now, and keep watching the other accounts for a reaction",
            "Watch the actor for a few days from the console, to learn their tools and every host they reach",
          ],
          accept: ["Capture memory and investigation packages on KC-P2-SUP01 and KC-FS02, prepare every containment action, get the approvals, then run them all in one window"],
          coach: "Weigh each option by what it destroys, whom it warns and whose approval it skips.",
          traps: [
            { value: "Isolate KC-P2-SUP01 with Defender for Endpoint now, on your own authority as the responder, and tell the plant afterwards", say: "Isolation keeps the host running and the sensor connected, so evidence is not the issue. Authority is: SUP01's owner is the Plant 2 operations manager, and the shift leaders need 30 minutes' notice. An unannounced cut at shift change pulls the dashboards from a running line, and it tells the actor you are there while kc.support still works everywhere else." },
            { value: "Shut down KC-P2-SUP01 and KC-FS02 now, so that AnyDesk and any tool still running on them stop at once", say: "Power-off erases the memory of both hosts, the only place AnyDesk's live state and any in-memory tooling exist. It also does nothing about kc.support, svc_sqlbak or the stolen database: the actor logs on somewhere else as a domain admin." },
            { value: "Disable m.hesketh in Active Directory now, and keep watching the other accounts for a reaction", say: "The actor no longer needs this account. They hold two domain admin accounts, AnyDesk and every hash in the domain. Taking one away tells them they are seen. CISA's joint guidance on incident handling warns that tipping off an actor can lead them to cover their tracks or detonate ransomware." },
            { value: "Watch the actor for a few days from the console, to learn their tools and every host they reach", say: "Watching is a choice when the actor has little and you lose little. Here the actor holds the whole AD database and a way back in, and has already taken about 35 GB. Ransomware in this pattern follows within hours to days." },
          ],
        },
        {
          id: "isolate", label: "Hosts to isolate with Defender for Endpoint in the window (short names, comma-separated)", format: "set", item: "host", accept: ["KC-P2-SUP01", "KC-FS02", "KC-BKP01"],
          coach: "Isolate where the actor worked and where their tools sit, and contain the rest through the accounts.",
          traps: [
            { value: "KC-DC01", item: true, say: "Isolating a DC stops logons and DNS for Coventry, and both plants' MES authenticate through it. Contain the accounts instead: the DC stays, the actor's identities go." },
            { value: "KC-DC02", item: true, say: "Isolating a DC stops logons and DNS for Telford, and Plant 2's MES authenticates through it. No actor logon reached it: its exposure is handled by the credential resets." },
            { value: "KC-JMP01", item: true, say: "No actor activity on it, and it is the path your own admins need for the next 48 hours." },
            { value: "KC-P2-SUP01, KC-FS02", say: "The actor has read Veeam's stored credentials. Isolating the backup server pauses tonight's backup, which is far cheaper than losing every restore point you will recover from." },
          ],
        },
        {
          id: "approver_sup01", label: "Who approves isolating KC-P2-SUP01?", format: "choice",
          options: ["The Plant 2 operations manager", "The IT infrastructure lead", "The incident commander alone", "Mel Hesketh, its daily user"], accept: ["The Plant 2 operations manager"],
          coach: "The RACI excerpt beside the fields.",
          traps: [
            { value: "The incident commander alone", say: "The IR plan gives the incident commander the call on Kittering's IT systems, and gives systems that serve a line to their plant owner. Asking takes a phone call; skipping it costs the plant's trust in the next incident." },
            { value: "The IT infrastructure lead", say: "The infrastructure lead approves disabling a VPN portal. SUP01 serves a production line, and the RACI names its owner." },
            { value: "Mel Hesketh, its daily user", say: "Mel uses SUP01 every day, but he does not own it, and his account is one the actor holds." },
          ],
        },
        {
          id: "first_action", label: "In the window, what goes first?", format: "choice",
          options: [
            "Cut the ways in: block 198.51.100.149, 198.51.100.163 and 198.51.100.156 at KC-FW01, block AnyDesk by application control, and disable the field-service VPN portal",
            "Reset KRBTGT twice, with replication to KC-DC02 between the resets, so that no stolen ticket survives the window",
            "Delete kc.support from Active Directory and from Domain Admins, so that the actor's own account is gone",
            "Disable m.hesketh and reset his password, so that the account the actor came in with stops working",
          ],
          accept: ["Cut the ways in: block 198.51.100.149, 198.51.100.163 and 198.51.100.156 at KC-FW01, block AnyDesk by application control, and disable the field-service VPN portal"],
          coach: "Close the doors before you change the locks.",
          traps: [
            { value: "Reset KRBTGT twice, with replication to KC-DC02 between the resets, so that no stolen ticket survives the window", say: "KRBTGT is eradication. Its second reset waits about ten hours, and the doors stay open while you wait." },
            { value: "Delete kc.support from Active Directory and from Domain Admins, so that the actor's own account is gone", say: "Disable, don't delete. Deleting removes the object, its SID and its group history, which are your evidence. Disabling stops it as well and keeps them." },
            { value: "Disable m.hesketh and reset his password, so that the account the actor came in with stops working", say: "Needed, but in the same minute as the rest. Alone and first, it leaves AnyDesk and kc.support working." },
          ],
        },
        {
          id: "mel", label: "Mel Hesketh signed in from home at 07:55 with MFA. What happens to his account?", format: "choice",
          options: [
            "Call him on his known mobile, then disable and reset his account in the window, and give him a temporary account",
            "Disable it now without telling him, so that the actor loses the account before the window",
            "Leave it: his 07:55 sign-in from home with MFA shows the account is his again",
            "Email him to change his password today, and check that the change replicated",
          ],
          accept: ["Call him on his known mobile, then disable and reset his account in the window, and give him a temporary account"],
          coach: "The account is the actor's as well as Mel's. Both facts decide what you do.",
          traps: [
            { value: "Leave it: his 07:55 sign-in from home with MFA shows the account is his again", say: "07:55 proves Mel signed in, not that the actor stopped. The actor's VPN login at 22:47 used the same password, and the portal has no MFA." },
            { value: "Email him to change his password today, and check that the change replicated", say: "A change he makes now, alone, happens before the window, and the actor sees it. The reset belongs in the window with everything else. Tell him by phone, which does not depend on a mailbox." },
            { value: "Disable it now without telling him, so that the actor loses the account before the window", say: "Disabling now alerts the actor before the window. And Mel finds out from a locked screen at a customer site." },
          ],
        },
      ],
      hint: "Preserve, prepare, approve, then act once, everywhere.",
      where: "The RACI excerpt, the SUP01 owner note and the AnyDesk status beside the fields.",
      worked: "Preserve, prepare and approve, then **one window**. Isolate **KC-P2-SUP01, KC-FS02 and KC-BKP01** (not the DCs, not KC-JMP01). The **Plant 2 operations manager** approves SUP01. In the window, **cut the ways in first** (the three addresses at KC-FW01, AnyDesk by application control, the field-service portal), then the accounts in the same minute. **Call Mel** on his known mobile, disable and reset his account in the window, and give him a temporary one.",
      debrief: "Containment is a plan carried out in one window. Each action that runs alone warns the actor about the others.",
    },
    {
      kind: "report", id: "plan", xp: 40,
      prompt: "**The containment plan** the directors will approve: what you will do, in what order, who approves it, how you will know it worked, and what it costs.",
      slots: [{
        id: "containment", label: "Containment plan", maxWords: 200, placeholder: "Preserve, the window, hosts, blocks, accounts, approvals, validation, business cost",
        checks: [
          { label: "Preserve first", anyOf: ["memory", "investigation package", "re:(capture|preserve|collect).{0,30}(first|before)"] },
          { label: "One window", anyOf: ["window", "re:at the same time", "simultaneous", "coordinated", "re:all at once"] },
          { label: "Isolate KC-P2-SUP01", anyOf: ["SUP01"] },
          { label: "Isolate KC-FS02", anyOf: ["FS02"] },
          { label: "Isolate KC-BKP01", anyOf: ["BKP01"] },
          { label: "Block the ways in", anyOf: ["198.51.100.149", "198.51.100.163", "198.51.100.156", "re:anydesk.{0,40}(block|application control)", "re:block.{0,40}(address|ip)"] },
          { label: "Close the VPN portal gap", anyOf: ["re:(field[- ]service|vpn).{0,40}(portal|disable|mfa)"] },
          { label: "kc.support", anyOf: ["kc.support"] },
          { label: "svc_sqlbak", anyOf: ["svc_sqlbak"] },
          { label: "m.hesketh", anyOf: ["hesketh"] },
          { label: "Approvals", anyOf: ["approv", "re:plant 2 (operations )?manager", "re:sign[- ]off"] },
          { label: "How you know it worked", anyOf: ["re:(verify|validat|confirm|check)", "re:deny log", "re:no (new )?(logon|connection|session)"] },
          { label: "Business cost", anyOf: ["dashboard", "backup", "re:(downtime|impact|cost)"] },
        ],
        forbidden: [
          { pattern: "re:(?<!\\b(?:not|never|n't|no|without|avoid|avoiding)\\s)isolat\\w*.{0,30}\\b(KC-)?DC0[12]\\b", say: "Isolating a domain controller stops logons and DNS for a plant. Contain the accounts, not the DC." },
          { pattern: "re:(?<!\\b(?:not|never|n't|no|without|avoid|avoids|avoiding)\\s(?:an? |any |the )?)\\b(shut ?down|power(ed)? off|switch(ed)? off)\\b", say: "Powering off loses memory and stops nothing the actor holds." },
          { pattern: "re:(?<!(?:not|never|n't)\\s)delete\\w*.{0,20}kc\\.support", say: "Disable it and keep it as evidence." },
          { pattern: `re:${NEG}\\bkrbtgt\\b(?:(?!\\b(?:not|never|after|later)\\b)[^.]){0,40}\\b(now|first|immediately|in the (same )?window)\\b`, say: "KRBTGT belongs in eradication. In the containment window it only makes the window ten hours long." },
          { pattern: "re:\\b(do not|don't|no need to|will not|won't|need not|not)\\s+(disable|block)\\w*[^.]{0,30}(kc\\.support|svc_sqlbak|hesketh|portal|anydesk|vpn)", say: "The accounts the actor holds, AnyDesk and the field-service portal are the ways back in. Each stays open until it is disabled or blocked in the window." },
          { pattern: "re:\\bno approvals? (is |are )?(needed|required)|\\bapprovals? (is|are) not (needed|required)|\\bwithout (any )?approval", say: "Every action here has an owner who approves it (annex B). An action taken without its owner's approval costs the plant's trust in the next incident." },
          { pattern: "re:\\bportal (stays|remains|is kept|kept|is left|left) (enabled|open|on|up|available)", say: "The field-service portal is how the actor got in, and it still has no MFA. It is disabled in the window until MFA is on." },
        ],
      }],
      solution: { slots: { containment: "Preserve first: memory and MDE investigation packages from SUP01 and FS02 before anything changes. Then one coordinated window at 11:00, approved by the directors, with the Plant 2 operations manager's sign-off for SUP01 and 30 minutes' notice to the shift leaders. In the window: block 198.51.100.149, 198.51.100.163 and 198.51.100.156 at KC-FW01, block AnyDesk by application control, and disable the field-service VPN portal. In the same minute disable kc.support, svc_sqlbak (with the ERP owner) and m.hesketh, after a call to Mel. Isolate SUP01, FS02 and BKP01 with Defender. Verify: deny logs show the blocks, no new logon of the three accounts, no AnyDesk connection. Cost: Plant 2 dashboards down while SUP01 is isolated, tonight's backup paused, field engineers without VPN until MFA is on." } },
      hint: "Preserve, one window, hosts, blocks, accounts, approvals, how you check, what it costs.",
      where: "Your decisions in the last step, the RACI, the SUP01 note.",
      worked: "\"Preserve first: memory and MDE investigation packages from SUP01 and FS02. Then one coordinated window, approved by the directors, with the Plant 2 operations manager's sign-off and 30 minutes' notice to the shift leaders. In the window: block 198.51.100.149, 198.51.100.163 and 198.51.100.156 at KC-FW01, block AnyDesk by application control, disable the field-service VPN portal; disable kc.support, svc_sqlbak and m.hesketh (after a call to Mel); isolate SUP01, FS02 and BKP01. Verify: deny logs show the blocks, no new logon of the three accounts, no AnyDesk connection. Cost: Plant 2 dashboards down while SUP01 is isolated, tonight's backup paused, field engineers off the VPN until MFA is on.\"",
      debrief: "A containment plan states its objective, its actions in order, who approves each, how you will know it worked and what it costs. The directors approve the cost, not the technique.",
    },
  ],
};

// ─── M7. Eradication and recovery ─────────────────────────────────────────────

export const NIGHT_SHIFT_M7: MissionTask = {
  type: "mission",
  id: "ircap-m7",
  heading: "Eradication and Recovery",
  mentor: MENTOR,
  story: "The window ran at 11:00 on Wednesday. The blocks hold, the planned hosts are isolated, and the accounts are disabled. Gethin: \"Contained is not clean. How do we get every key back, and the plant back, without letting them in again?\"",
  objective: "Decide the credential resets, the rebuilds and the restore point, then write the eradication and recovery plans.",
  dataset: DATASET,
  console: CONSOLE,
  artifacts: [RESTORE_POINTS, KERBEROS_POLICY, SWEEP],
  steps: [
    {
      kind: "fields", id: "decide", xp: 40,
      prompt: "**The decisions.** The actor took every key. Each one you do not change is a way back.",
      artifactIds: ["restore", "kerberos", "sweep"],
      fields: [
        {
          id: "krbtgt_need", label: "Does KRBTGT need resetting?", format: "choice",
          options: ["Yes: the ntds.dit copy holds its key", "No: no forged ticket has been seen in the logs", "Only if a forged ticket appears in the next 30 days"], accept: ["Yes: the ntds.dit copy holds its key"],
          traps: [
            { value: "No: no forged ticket has been seen in the logs", say: "A ticket forged with the stolen key is signed with the real key, so the DC accepts it. Detections for forged tickets look for anomalies around the ticket and can miss a careful actor. Not seeing one proves little, and the key left at 23:09." },
            { value: "Only if a forged ticket appears in the next 30 days", say: "By then the actor has a ticket that outlives every password you reset." },
          ],
        },
        {
          id: "krbtgt_how", label: "How?", format: "choice",
          options: ["Twice, with full replication to KC-DC02 and at least the maximum ticket lifetime (10 hours) between the two resets", "Twice, one straight after the other, so that both old keys are gone before the window closes", "Once, on KC-DC01, and let replication carry the new key to KC-DC02"],
          accept: ["Twice, with full replication to KC-DC02 and at least the maximum ticket lifetime (10 hours) between the two resets"],
          traps: [
            { value: "Twice, one straight after the other, so that both old keys are gone before the window closes", say: "Both old keys are gone at once. Every ticket in the domain fails together, MES service sessions at both plants drop mid-shift, and KC-DC02 may not have the first new key yet." },
            { value: "Once, on KC-DC01, and let replication carry the new key to KC-DC02", say: "A DC still accepts the previous key, so tickets made with the stolen key keep working until the second reset." },
          ],
        },
        {
          id: "order", label: "The credential resets, in order", format: "choice",
          options: [
            "Actor-held accounts and every Domain Admin first, then service accounts with their owners (svc_sqlbak moved to a managed service account, Veeam's stored accounts), then KRBTGT twice, then every user account in waves",
            "Every user account first in waves, because most staff passwords are weak, then the Domain Admins and service accounts with their owners, then KRBTGT twice",
            "KRBTGT twice first, because it is the key to every ticket, then the actor-held accounts and every Domain Admin, then service accounts, then every user in waves",
          ],
          accept: ["Actor-held accounts and every Domain Admin first, then service accounts with their owners (svc_sqlbak moved to a managed service account, Veeam's stored accounts), then KRBTGT twice, then every user account in waves"],
          traps: [
            { value: "KRBTGT twice first, because it is the key to every ticket, then the actor-held accounts and every Domain Admin, then service accounts, then every user in waves", say: "While any account the actor holds still has admin rights, they can take the new KRBTGT key the way they took the old one: log on to a DC as a domain admin and copy the database again. Close the admin accounts first." },
            { value: "Every user account first in waves, because most staff passwords are weak, then the Domain Admins and service accounts with their owners, then KRBTGT twice", say: "1,140 users change passwords while the accounts with the most power stay as the actor knows them." },
          ],
        },
        {
          id: "rebuild", label: "KC-P2-SUP01 and KC-FS02", format: "choice",
          options: ["Rebuild both from known-good images, and reattach FS02's data volume after a scan", "Clean both: remove AnyDesk, the tools, the files and the accounts the sweep found, then scan", "Restore both from last night's backup, which is the newest copy of their data"],
          accept: ["Rebuild both from known-good images, and reattach FS02's data volume after a scan"],
          traps: [
            { value: "Clean both: remove AnyDesk, the tools, the files and the accounts the sweep found, then scan", say: "You can only remove what you found. The actor was a domain admin on both hosts for hours." },
            { value: "Restore both from last night's backup, which is the newest copy of their data", say: "RP-1111 was taken at 01:00 on Wednesday, after the actor had been on both hosts. It restores the actor's work." },
          ],
        },
        {
          id: "bkp_dc", label: "KC-BKP01 and KC-DC01", format: "choice",
          options: ["Rebuild KC-BKP01 from a known-good image and restore its Veeam configuration from the offsite copy; on KC-DC01 confirm the IFM folder is gone, sweep it, and either rebuild it as a new DC or keep it with a signed reason", "Keep both as they are: the sweep found nothing new on them", "Rebuild both domain controllers and the backup server before anything else"],
          accept: ["Rebuild KC-BKP01 from a known-good image and restore its Veeam configuration from the offsite copy; on KC-DC01 confirm the IFM folder is gone, sweep it, and either rebuild it as a new DC or keep it with a signed reason"],
          traps: [
            { value: "Keep both as they are: the sweep found nothing new on them", say: "You can only remove what you found. kc.support ran a script on KC-BKP01 that read Veeam's stored credentials, and the actor logged on to KC-DC01 as a domain admin. Nothing new found is not proof of clean." },
            { value: "Rebuild both domain controllers and the backup server before anything else", say: "Rebuilding both DCs first stops logons at both plants and gains nothing the admin and KRBTGT resets do not. Rebuild the backup server; decide KC-DC01 after its sweep." },
          ],
        },
        {
          id: "restore_point", label: "The newest restore point that predates the actor, for SUP01's application data", format: "choice",
          options: ["RP-1105", "RP-1108", "RP-1109", "RP-1110", "RP-1111"], accept: ["RP-1109"],
          traps: [
            { value: "RP-1110", say: "Taken on Tuesday at 01:00. The actor had been on SUP01 since Monday at 02:03." },
            { value: "RP-1108", say: "Clean, but a day older than it needs to be. Plant 2 loses a day of PLC program changes for nothing." },
            { value: "RP-1111", say: "Taken on Wednesday at 01:00, after the actor had been on SUP01 since Monday at 02:03, and it is local only." },
            { value: "RP-1105", say: "Clean, but days older than it needs to be. Plant 2 loses a week of PLC program changes for nothing." },
          ],
        },
        {
          id: "recovery_order", label: "Recovery order", format: "choice",
          options: [
            "Identity and the VPN fix (MFA on the field-service portal or retire it) first, then KC-BKP01 with new Veeam credentials and checked restore points, then KC-FS02, then KC-P2-SUP01 back to the line with the plant's sign-off, then a 30-day watch",
            "KC-P2-SUP01 first with the plant's sign-off, because the line needs it, then KC-FS02, then KC-BKP01, then identity and the VPN fix, then a 30-day watch",
            "KC-FS02 first from RP-1109, because staff need the shares, then identity and the VPN fix, then KC-BKP01 and KC-P2-SUP01, then a 30-day watch",
          ],
          accept: ["Identity and the VPN fix (MFA on the field-service portal or retire it) first, then KC-BKP01 with new Veeam credentials and checked restore points, then KC-FS02, then KC-P2-SUP01 back to the line with the plant's sign-off, then a 30-day watch"],
          traps: [
            { value: "KC-P2-SUP01 first with the plant's sign-off, because the line needs it, then KC-FS02, then KC-BKP01, then identity and the VPN fix, then a 30-day watch", say: "The plant wants it first. But a rebuilt host joined to a domain whose admin accounts and KRBTGT are not reset yet is a clean host handed back to the actor." },
            { value: "KC-FS02 first from RP-1109, because staff need the shares, then identity and the VPN fix, then KC-BKP01 and KC-P2-SUP01, then a 30-day watch", say: "The file server comes back into a domain the actor can still log on to." },
          ],
        },
      ],
      hint: "What did the actor take? Every key. What can they come back with? Any key you have not changed.",
      where: "The restore point table, the Kerberos policy, and the persistence sweep result.",
      worked: "KRBTGT: **yes**, **twice, with replication and at least 10 hours between**. Order: **actor-held accounts and every Domain Admin, then service accounts with their owners, then KRBTGT twice, then every user in waves**. **Rebuild** SUP01 and FS02 from known-good images. **Rebuild KC-BKP01** and restore its Veeam configuration from the offsite copy; sweep **KC-DC01** and rebuild it or keep it with a signed reason. Restore point **RP-1109** (Monday 01:00, before 01:58). Recovery: **identity and the VPN fix first, then KC-BKP01, KC-FS02, KC-P2-SUP01 with the plant's sign-off, then a 30-day watch**.",
      debrief: "Eradication follows the scope. Recovery follows dependencies: identity before the hosts that rely on it, and backups proven clean before anything is restored from them.",
    },
    {
      kind: "report", id: "plans", xp: 40,
      prompt: "**Eradication and recovery.** Two plans: how every foothold and key is removed, and how the plant comes back.",
      slots: [
        {
          id: "eradication", label: "Eradication plan", maxWords: 160, placeholder: "Persistence, KRBTGT, the service account, every user, rebuilds, the entry point",
          checks: [
            { label: "Removes AnyDesk", anyOf: ["anydesk"] },
            { label: "Removes or disables kc.support", anyOf: ["re:(remove|disable|delete)\\w*[^.]{0,60}kc\\.support|kc\\.support[^.]{0,60}(remove|disable|delete)"] },
            { label: "KRBTGT", anyOf: ["krbtgt"] },
            { label: "Reset twice", anyOf: ["re:twice|two (times|resets)|second reset"] },
            { label: "With a wait for replication or the ticket lifetime", anyOf: ["re:replicat|10 hours|ticket lifetime|wait"] },
            { label: "svc_sqlbak", anyOf: ["svc_sqlbak"] },
            { label: "Fixes the service account", anyOf: ["re:domain admins|managed service account|gmsa|least privilege|rotate|rc4|aes"] },
            { label: "Every user", anyOf: ["re:(all|every) (user|account)"] },
            { label: "Rebuild", anyOf: ["re:rebuild|reimage|known[- ]good"] },
            { label: "The backup server", anyOf: ["re:(bkp01|backup server)[^.]{0,60}(rebuil|reimag)|(rebuil|reimag)\w*[^.]{0,60}(bkp01|backup server)"] },
            { label: "MFA", anyOf: ["re:\\bmfa\\b"] },
            { label: "On the entry point", anyOf: ["re:field[- ]service|vpn|portal"] },
          ],
          forbidden: [
            { pattern: "re:\\bkrbtgt\\b(?:(?!\\btwice\\b)[^.]){0,30}(?<!\\b(?:not|never)\\s)\\bonce\\b(?! (?:we|the|it|they|replication|both))", say: "Once leaves the stolen key valid as the previous key." },
            { pattern: "re:(clean|remove).{0,30}(and|then).{0,20}(reconnect|back)", say: "Cleaning a domain-admin-owned host is not proving it clean. Rebuild." },
          ],
        },
        {
          id: "recovery", label: "Recovery plan", maxWords: 160, placeholder: "Order, clean restore point, plant sign-off, validation, watch",
          checks: [
            { label: "Identity first", anyOf: ["re:identity|krbtgt|accounts? first"] },
            { label: "Backup server before the file server", anyOf: ["re:(bkp01|backup)[\\s\\S]{0,400}(fs02|file server)"] },
            { label: "Clean restore point", anyOf: ["RP-1109"] },
            { label: "Why it is clean", anyOf: ["re:(before|predat)[^.]{0,40}(01:58|02:03|9 nov|first (actor )?(access|logon)|actor'?s first)"] },
            { label: "Plant sign-off", anyOf: ["re:plant 2|operations manager|sign[- ]off"] },
            { label: "Validation", anyOf: ["re:validat|verify|check"] },
            { label: "What you validate", anyOf: ["re:sensor|no (new )?logon|anydesk|watch"] },
            { label: "Watch period", anyOf: ["re:\\d+[- ]day|watch|monitor"] },
          ],
          forbidden: [
            { pattern: `re:${NEG}RP-111[01]`, say: "Taken after the actor was on the hosts." },
            { pattern: "re:(restore|bring)[^.]{0,40}sup01[^.]{0,10}\\bfirst\\b(?! (actor|logon|access))", say: "Identity first, or the actor walks back in." },
          ],
        },
      ],
      solution: {
        slots: {
          eradication: "Remove the AnyDesk service from SUP01 and disable kc.support, keeping both as evidence. Reset the actor-held accounts and every Domain Admin first. Take svc_sqlbak out of Domain Admins, move it to a gMSA and remove its RC4 setting; rotate Veeam's stored accounts. Reset KRBTGT twice, with replication to KC-DC02 and at least 10 hours between. Then reset every user account in waves. Rebuild SUP01, FS02 and KC-BKP01 from known-good images, KC-BKP01 with its Veeam configuration from the offsite copy. Sweep KC-DC01 and record a signed decision to rebuild or keep it. Turn on MFA for the field-service VPN portal or retire it.",
          recovery: "Identity first: accounts and KRBTGT done, MFA on the VPN. Then KC-BKP01 with new Veeam credentials and checked restore points, then KC-FS02, then KC-P2-SUP01 from RP-1109, taken before 01:58 on 9 Nov, back to the line with the Plant 2 operations manager's sign-off. Validate each host: sensor reporting, no new logon of the actor's accounts, no AnyDesk. Then a 30-day watch on the three accounts and the VPN.",
        },
      },
      hint: "Eradication: persistence, keys, the service account, every user, rebuilds, the entry point. Recovery: order, clean point, sign-off, validation, watch.",
      where: "Your decisions in the last step, the restore point table, the Kerberos policy and the sweep result.",
      worked: "Eradication: \"Remove AnyDesk and disable kc.support (kept as evidence). Reset actor-held accounts and every Domain Admin first; take svc_sqlbak out of Domain Admins, move it to a gMSA and drop its RC4 setting; rotate Veeam's stored accounts. Reset KRBTGT twice, with replication and at least 10 hours between. Reset every user account in waves. Rebuild SUP01, FS02 and KC-BKP01 from known-good images (KC-BKP01 with its Veeam configuration from the offsite copy); sweep KC-DC01 and record a signed decision to rebuild or keep it. MFA on the field-service VPN portal, or retire it.\"\nRecovery: \"Identity first. Then KC-BKP01 with new Veeam credentials, then KC-FS02, then KC-P2-SUP01 from RP-1109 (taken before 01:58 on 9 Nov) with the Plant 2 operations manager's sign-off. Validate each host: sensor reporting, no new logon, no AnyDesk. Then a 30-day watch.\"",
      debrief: "Eradication removes what the scope found and every key the actor could hold. Recovery brings systems back in the order they depend on each other, and proves each one before the next.",
    },
  ],
};

// ─── M8. Report and briefing ──────────────────────────────────────────────────

const BRIEFING_FORBIDDEN = [
  ...OVERCLAIMS,
  { pattern: "re:\\b(4624|4769|ntdsutil|lsass|kerberoast\\w*)\\b", say: "Technical words lose the room. Say \"stolen passwords for every account\", not the mechanism." },
  { pattern: "re:\\bwe (will|must) pay\\b|\\bransom\\b.{0,30}pay", say: "There is no ransom demand, and payment is not your decision to frame." },
];

export const NIGHT_SHIFT_M8: MissionTask = {
  type: "mission",
  id: "ircap-m8",
  heading: "The Report and the Briefing",
  mentor: MENTOR,
  story: "Thursday 12 November, 16:00. The window held for a day, the second KRBTGT reset ran at 22:00 on Wednesday, and no actor activity has been seen since. Gethin: \"Write it up. The directors meet at 17:00. I need the report for the file and five minutes for the room.\"",
  objective: "Write the incident report's four sections and the management briefing.",
  dataset: DATASET,
  console: CONSOLE,
  steps: [
    {
      kind: "report", id: "report", xp: 60,
      prompt: "**The incident report.** Four sections for the file. Facts with their evidence, the root cause and what let it happen, the impact in business terms, and recommendations with owners.",
      slots: [
        {
          id: "summary", label: "Executive summary", maxWords: 120, placeholder: "What happened, what left, caught before encryption, status, decisions",
          checks: [
            { label: "What happened", anyOf: ["re:unauthori[sz]ed access|intrusion|intruder|breach|attack|compromis|got in(to)?\\b|broke in|\\bentered\\b|gained access|outside (actor|criminal)"] },
            { label: "The amount that left", anyOf: ["re:3[45](\\.\\d)?\\s?(gb|gib)"] },
            { label: "The engineering data", anyOf: ["re:engineering|customer"] },
            { label: "The payroll data", anyOf: ["payroll"] },
            { label: "Caught before encryption", anyOf: ["re:(no|not|before).{0,20}encrypt"] },
            { label: "Status", anyOf: ["re:contain|eradicat|recover|isolat|shut (them )?out|locked (them )?out|ways in (were|are) (cut|closed)|\\breset\\b"] },
            { label: "Decisions", anyOf: ["re:decision|approv|notif"] },
          ],
          forbidden: OVERCLAIMS,
        },
        {
          id: "timeline", label: "Timeline and root cause", maxWords: 180, placeholder: "First access, vector, escalation, exfiltration, contributing factors",
          checks: [
            { label: "First access time", anyOf: ["01:58"] },
            { label: "First access date", anyOf: ["re:\\b0?9 nov|nov(ember)? 0?9\\b|2026-11-09|\\bmon(day)?\\b"] },
            { label: "Password spray", anyOf: ["re:spray"] },
            { label: "No MFA on the portal", anyOf: ["re:(no|without) mfa|single[- ]factor"] },
            { label: "Kerberoasting", anyOf: ["re:kerberoast|ticket[^.]{0,120}crack|crack[^.]{0,60}ticket"] },
            { label: "svc_sqlbak", anyOf: ["svc_sqlbak"] },
            { label: "Domain admin", anyOf: ["re:domain admin"] },
            { label: "The exfiltration window", anyOf: ["re:00:4\\d|03:5\\d|04:0\\d|11 nov"] },
            { label: "Contributing factor: the portal", anyOf: ["re:field[- ]service|portal"] },
            { label: "Contributing factor: the missed alert and no night cover", anyOf: ["re:7298|closed|missed|no (24|night)"] },
            { label: "Contributing factor: a privileged service account", anyOf: ["re:service account.{0,40}(domain admin|privileg)|(domain admin|privileged)[^.]{0,20}service account"] },
          ],
          forbidden: OVERCLAIMS,
        },
        {
          id: "impact", label: "Impact", maxWords: 160, placeholder: "Data classes, credentials, operations, known unknowns",
          checks: [
            { label: "Customer or engineering data", anyOf: ["re:customer|engineering"] },
            { label: "Payroll", anyOf: ["payroll"] },
            { label: "Personal data", anyOf: ["re:personal data|bank|national insurance|staff"] },
            { label: "Every credential exposed", anyOf: ["re:(all|every).{0,20}(password|credential|account)|ntds"] },
            { label: "Operations", anyOf: ["re:dashboard|plant 2|downtime|backup paused"] },
            { label: "Known unknowns", anyOf: ["re:file[- ]level|which files|not (yet )?known|unknown"] },
          ],
          forbidden: OVERCLAIMS,
        },
        {
          id: "recs", label: "Recommendations", maxWords: 160, placeholder: "Each with an owner or a date",
          checks: [
            { label: "MFA", anyOf: ["re:\\bmfa\\b"] },
            { label: "On all remote access", anyOf: ["re:vpn|portal|remote"] },
            { label: "Service accounts", anyOf: ["re:managed service account|gmsa|aes|long password|remove.{0,30}domain admins"] },
            { label: "Monitoring out of hours", anyOf: ["re:24/7|out[- ]of[- ]hours|night|mdr|mssp|managed detection|on[- ]call"] },
            { label: "Exfiltration detection", anyOf: ["re:per[- ]host|\\bsum\\b|total bytes|threshold|7305|egress|large (upload|transfer)|exfil"] },
            { label: "Closure discipline", anyOf: ["re:closure|clos(e|ing) (an )?incident|before clos|second (pair of eyes|review)|7298"] },
            OWNER_OR_DATE("Recommendations"),
          ],
          forbidden: OVERCLAIMS,
        },
      ],
      solution: {
        slots: {
          summary: "An intrusion at Kittering: an outsider used a stolen engineer's VPN password and took about 35.1 GB, customer engineering programs and payroll files. It was stopped before encryption. The incident is contained, the actor's accounts and the domain's master key have been reset, and the remaining password resets and rebuilds are under way. Directors' decisions are needed on notification and remediation.",
          timeline: "First access 01:58 UTC on 9 Nov: a password spray on the field-service VPN portal, which had no MFA, succeeded for m.hesketh. At 02:31 the actor used Kerberoasting to get svc_sqlbak, a domain admin. On 10 Nov they returned, created kc.support, copied the AD database and dumped LSASS. Exfiltration ran 00:41 to 03:52 on 11 Nov. Contributing factors: the field-service portal without MFA; spray incident 7298 closed as benign, with no night cover; a service account with domain admin rights and an RC4 setting.",
          impact: "Customer engineering programs and HR payroll files left Kittering: payroll is staff personal data, including bank details. Every domain password was exposed through the AD database copy. Operations: Plant 2 dashboards were down during isolation and one night's backup was paused. Known unknown: which files were in the archives; we know it at folder level only.",
          recs: "1. MFA on all VPN and remote access, owner IT infrastructure lead, by 30 Nov. 2. Move service accounts to a gMSA and remove them from Domain Admins, owner IT infrastructure lead, within 30 days. 3. Out of hours monitoring through an MDR service, owner IT security lead, by Q1. 4. Exfiltration rule on total bytes per host, owner IT security lead, within two weeks. 5. Closure needs a second review of the success events, owner IT security lead, now.",
        },
      },
      hint: "Facts, then what they mean for the business, then what you need from them.",
      where: "Your own scope statement (m5) and plans (m6, m7). Reading 1's case file section shows the parts of the report.",
      worked: "Summary: \"An intrusion at Kittering: an outsider used a stolen engineer's VPN password and took about 35.1 GB, customer engineering programs and payroll files. It was stopped before encryption. Contained, eradication complete, recovery under way. Decisions needed on notification and remediation.\"\nTimeline: \"First access 01:58 UTC on 9 Nov by a password spray on the field-service portal, which had no MFA. Kerberoasting at 02:31 gave the actor svc_sqlbak, a domain admin. Exfiltration 00:41 to 03:52 on 11 Nov. Contributing factors: the portal without MFA; 7298 closed as benign, with no night cover; a service account with domain admin rights.\"\nImpact: \"Customer engineering programs and payroll (staff personal data) left. Every domain password exposed. Plant 2 dashboards down during isolation. Known unknown: file-level content.\"\nRecommendations: MFA on all remote access, service accounts to gMSA, out of hours monitoring, exfiltration rule on total bytes per host, a second review before closure, each with an owner and a date.",
      debrief: "The report is for the file and holds every fact with its evidence. It names the behavior as consistent with published Akira affiliate tradecraft, never as a named actor, and keeps what is known apart from what is not.",
    },
    {
      kind: "report", id: "briefing", xp: 60,
      prompt: "**The management briefing.** The five minutes you will say to the directors: bottom line first, then what it means for the business, then the decisions you need from them.",
      slots: [{
        id: "briefing", label: "Briefing", maxWords: 200, placeholder: "Bottom line, business impact, three decisions, risk and unknowns, next update",
        checks: [
          // The first sentence ends at ". " or a line break; "Ltd." and "Co." do not end it.
          { label: "Bottom line first: the first sentence states it", anyOf: ["re:^(?:(?:ltd|co|inc|plc|no)\\.\\s|(?![.!?](?:\\s|$))[^\\n]){0,250}?(intrusion|intruder|breach|attack|unauthori[sz]ed|broke in|got in|\\bentered\\b|gained access|compromis|outside (actor|criminal|group))"] },
          { label: "Customers", anyOf: ["re:customer"] },
          { label: "Staff", anyOf: ["re:payroll|staff|employees"] },
          { label: "The plant", anyOf: ["re:plant|production|line"] },
          { label: "Decision 1: notify the regulator", anyOf: ["re:\\bico\\b|information commissioner|regulator|reportable|duty to report"] },
          { label: "Decision 1: by when", anyOf: ["re:72[- ]hours?|14 nov|by (saturday|friday)"] },
          { label: "Decision 2: tell staff and customers", anyOf: ["re:(tell|inform|notify).{0,40}(staff|employees|customers)"] },
          { label: "Decision 3: approve the remediation", anyOf: ["re:(approv|fund)\\w*.{0,60}(mfa|second factor|budget|cost|downtime|24/7|monitoring|out[- ]of[- ]hours|cover)"] },
          { label: "Risk and unknowns", anyOf: ["re:unknown|not yet known|still watching|watch|\\brisks?\\b"] },
          { label: "Next update", anyOf: ["re:next update|update (you|the board)|report back|tomorrow at|\\b\\d{1,2}:\\d{2}\\b.{0,30}(update|brief)"] },
        ],
        forbidden: BRIEFING_FORBIDDEN,
      }],
      solution: { slots: { briefing: "We had an intrusion: an outsider got in through an engineers' VPN with no second factor, took copies of customer part programs and the payroll files, and was removed before anything was encrypted. For the business: customers' programs are in someone else's hands, staff payroll and bank details left, and Plant 2 lost its dashboards for a day. We need three decisions today. First, notify the ICO, our regulator, by 09:30 on Saturday 14 Nov, within 72 hours. Second, tell staff and the affected customers this week. Third, approve the cost of MFA on all remote access and out of hours monitoring. Risk: which files were inside the archives is still unknown, and we are still watching for the actor for 30 days. Next update tomorrow at 10:00." } },
      hint: "Bottom line, impact, three decisions, risk and unknowns, next update.",
      where: "Your scope statement, the report you just wrote, and reading 1's order of an executive briefing.",
      worked: "\"We had an intrusion: an outsider got in through an engineers' VPN with no second factor, took copies of customer part programs and the payroll files, and was removed before anything was encrypted. For the business: customers' programs are out, staff payroll and bank details left, and Plant 2 lost its dashboards for a day. Three decisions: notify the ICO by Saturday 14 November (72 hours); tell staff and the affected customers; approve the cost of MFA on all remote access and out of hours monitoring. Risk: which files were in the archives is not yet known, and we are watching for 30 days. Next update tomorrow at 10:00.\"",
      debrief: "The report is for the file and holds every fact with its evidence. The briefing is for the decision: three asks, the risk, and the next update. The actor was caught at the point responders most often meet this pattern: after the data left, before encryption, and with the endpoint sensors still running, which is why the alerts fired at all.",
    },
  ],
};

/** The room's missions, in room order. */
export const NIGHT_SHIFT_MISSIONS = [NIGHT_SHIFT_M1, NIGHT_SHIFT_M2, NIGHT_SHIFT_M3, NIGHT_SHIFT_M4, NIGHT_SHIFT_M5, NIGHT_SHIFT_M6, NIGHT_SHIFT_M7, NIGHT_SHIFT_M8];
