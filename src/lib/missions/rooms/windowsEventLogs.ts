/**
 * windows-event-logs, rule-1 production task (room review wave 2): "Saturday Night on MB-DC-03".
 * The learner reads raw Security events from the RD Gateway and a domain controller (Winlogbeat
 * export), finds the account the spray broke, the privilege change it made, the cleared log, and
 * whether the forwarded copy survived, then writes the escalation ticket note for the on-call IR
 * lead. Replaces win-evtlogs-q1 (type 3 recall), win-evtlogs-q4 (which type is RDP) and
 * win-evtlogs-flag1 (an Event ID named from the prompt text).
 *
 * Sources: Microsoft Learn, "Audit Logon" and "Audit Security Group Management" (4624, 4625,
 * 4672, 4728 fields: SubjectUserName, MemberName, TargetUserName, PrivilegeList), "Event 1102:
 * The audit log was cleared"; Microsoft Learn, Windows Event Forwarding for intrusion detection;
 * NIST SP 800-61r3 (escalation and incident reporting with scope and requested actions).
 */
import type { MissionTask } from "../types";

const GW = `"host.name":"MB-RDGW-01.corp.morrowbank.example","winlog.channel":"Security","winlog.provider_name":"Microsoft-Windows-Security-Auditing"`;
const DC = `"host.name":"MB-DC-03.corp.morrowbank.example","winlog.channel":"Security","winlog.provider_name":"Microsoft-Windows-Security-Auditing"`;

export const WIN_EVT_ESCALATION: MissionTask = {
  type: "mission",
  id: "win-evtlogs-m1",
  heading: "Saturday Night on MB-DC-03",
  mentor: "Rhea Kapoor",
  story: "Saturday, 2024-11-23. The spray alert on the RD Gateway fired at 23:20 and sat in the queue. At 23:47 a second alert came in: the Security log on domain controller MB-DC-03 was cleared. Rhea is on call and away from a keyboard. \"Pull the gateway and MB-DC-03 Security events into one view and tell me what happened, in order. Then write me the escalation note I can act on from my phone.\"",
  objective: "Read the raw events, find what the attacker reached and changed, and write the escalation ticket note.",
  artifacts: [
    {
      id: "wel-m1-sum", title: "SIEM summary: event.code 4625 on MB-RDGW-01, 2024-11-23 23:14-23:27 UTC", format: "mono",
      body: [
        "source.ip        events  distinct TargetUserName  SubStatus counts                      LogonType",
        "203.0.113.45     212     61                       0xC000006A: 198 | 0xC0000064: 14     3",
        "10.20.4.17       2       1                        0xC000006A: 2                        3",
      ].join("\n"),
    },
    {
      id: "wel-m1-raw", title: "Winlogbeat export (Security, MB-RDGW-01 and MB-DC-03), sorted by @timestamp", format: "mono",
      body: [
        `{"@timestamp":"2024-11-23T19:05:11.284Z",${DC},"event.code":"4728","winlog.event_data.SubjectUserName":"adm-a.lindgren","winlog.event_data.MemberName":"CN=Jo Okafor,OU=Staff,DC=corp,DC=morrowbank,DC=example","winlog.event_data.TargetUserName":"Helpdesk Operators"}`,
        `{"@timestamp":"2024-11-23T23:26:48.517Z",${GW},"event.code":"4625","winlog.event_data.TargetUserName":"j.whitlock","winlog.event_data.LogonType":"3","winlog.event_data.SubStatus":"0xc000006a","winlog.event_data.IpAddress":"203.0.113.45"}`,
        `{"@timestamp":"2024-11-23T23:27:14.402Z",${GW},"event.code":"4624","winlog.event_data.TargetUserName":"svc_scanbridge","winlog.event_data.LogonType":"3","winlog.event_data.LogonProcessName":"NtLmSsp","winlog.event_data.AuthenticationPackageName":"NTLM","winlog.event_data.IpAddress":"203.0.113.45"}`,
        `{"@timestamp":"2024-11-23T23:29:40.077Z",${GW},"event.code":"4624","winlog.event_data.TargetUserName":"m.alvarez","winlog.event_data.LogonType":"3","winlog.event_data.LogonProcessName":"Kerberos","winlog.event_data.AuthenticationPackageName":"Kerberos","winlog.event_data.IpAddress":"10.20.4.17"}`,
        `{"@timestamp":"2024-11-23T23:39:52.913Z",${DC},"event.code":"4728","winlog.event_data.SubjectUserName":"svc_scanbridge","winlog.event_data.MemberName":"CN=svc_scanbridge,OU=Service Accounts,DC=corp,DC=morrowbank,DC=example","winlog.event_data.TargetUserName":"Domain Admins","winlog.event_data.TargetSid":"S-1-5-21-3390218845-1170622473-2810094531-512"}`,
        `{"@timestamp":"2024-11-23T23:41:03.155Z",${DC},"event.code":"4624","winlog.event_data.TargetUserName":"svc_scanbridge","winlog.event_data.LogonType":"3","winlog.event_data.IpAddress":"10.30.0.21","winlog.event_data.TargetLogonId":"0x9f3a21"}`,
        `{"@timestamp":"2024-11-23T23:41:03.156Z",${DC},"event.code":"4672","winlog.event_data.SubjectUserName":"svc_scanbridge","winlog.event_data.SubjectLogonId":"0x9f3a21","winlog.event_data.PrivilegeList":"SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege SeTakeOwnershipPrivilege"}`,
        `{"@timestamp":"2024-11-23T23:47:18.640Z",${DC},"event.code":"1102","winlog.user_data.SubjectUserName":"svc_scanbridge","winlog.user_data.SubjectLogonId":"0x9f3a21"}`,
      ].join("\n"),
    },
    {
      id: "wel-m1-ref", title: "Context: asset list and forwarding status", format: "text",
      body: [
        "10.30.0.21: MB-RDGW-01, internal interface of the RD Gateway.",
        "10.20.4.17: MB-ADM-04, IT jump host. m.alvarez is the on-call Windows admin this weekend.",
        "svc_scanbridge: scanner-to-share service account. Owner: Facilities IT. Not expected to log on through the RD Gateway.",
        "Windows Event Forwarding: subscription DC-Security on MB-DC-03 forwards to collector MB-WEC-01, then to the SIEM. Last MB-DC-03 Security event received before the clear: 23:47:16 UTC.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "read", xp: 30,
      prompt: "1. Start with the SIEM summary: which source is spraying, and is it guessing real accounts?\n2. In the raw export, find the first 4624 from that source after the burst.\n3. Follow that account to MB-DC-03: what did it change, and when?\n4. Read the 1102 and the forwarding status: is the activity before the clear gone?",
      artifactIds: ["wel-m1-sum", "wel-m1-raw", "wel-m1-ref"],
      fields: [
        { id: "acct", label: "Account the spray broke", format: "text", placeholder: "account name", accept: ["svc_scanbridge", "corp\\svc_scanbridge"], coach: "Look for a 4624 whose IpAddress is the spraying source.", traps: [{ value: "m.alvarez", say: "m.alvarez logged on with Kerberos from 10.20.4.17, the IT jump host, and is the weekend on-call admin. The spraying source is 203.0.113.45." }, { value: "j.whitlock", say: "That is the last failed guess (4625). Find the success that follows it." }] },
        { id: "inTime", label: "Time the attacker got in (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["23:27:14"], coach: "The 4624 from the spraying IP." },
        { id: "group", label: "Group the broken account added itself to", format: "choice", options: ["Helpdesk Operators", "Domain Admins", "Administrators (Builtin)", "Remote Desktop Users"], accept: ["Domain Admins"], coach: "Read TargetUserName on the 4728 where the subject is the broken account. On 4728, TargetUserName is the group, MemberName is who was added. The 19:05 change was made by adm-a.lindgren, hours before the spray." },
        { id: "grpTime", label: "Time of that group change (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["23:39:52"], coach: "The 4728 whose SubjectUserName is the broken account.", traps: [{ value: "19:05", say: "That is the earlier, unrelated group change by adm-a.lindgren." }] },
        {
          id: "lost", label: "Is the activity before the log clear lost?", format: "choice",
          options: [
            "Yes: the 1102 erased the Security log, so the earlier events are gone everywhere",
            "No: MB-DC-03 forwards to MB-WEC-01, and the SIEM holds its events up to 23:47:16",
            "Only on the gateway: MB-RDGW-01 events were cleared too",
          ],
          accept: ["No: MB-DC-03 forwards to MB-WEC-01, and the SIEM holds its events up to 23:47:16"],
          coach: "A clear erases the local file. Check the forwarding line in the context.",
        },
      ],
      hint: "Same IP, then same account, then same logon ID: 0x9f3a21 ties the privileged logon to the log clear.",
      where: "The 4624 with IpAddress 203.0.113.45, the 4728 rows on MB-DC-03, and the forwarding line in the context.",
      worked: "203.0.113.45 sprayed 61 accounts (mostly 0xC000006A, so the accounts exist) and got in as svc_scanbridge at 23:27:14 over NTLM. At 23:39:52 svc_scanbridge added itself to Domain Admins on MB-DC-03 (4728). Its next logon at 23:41:03 carried admin rights (4672, logon ID 0x9f3a21), and that same logon cleared the Security log at 23:47:18 (1102). The local log is gone, but forwarding delivered every event up to 23:47:16, so the SIEM still has the story.",
      debrief: "Event logs tell a story only when you chain them: the source IP links the spray to the success, the account links the gateway to the domain controller, and the logon ID links the privileged session to the clear. A 1102 is loud on purpose; with forwarding in place it erases the local copy, not the evidence.",
    },
    {
      kind: "report", id: "ticket", xp: 35,
      prompt: "Write the escalation note for Rhea. Keep each slot short; she reads it on her phone.\n1. What happened: the chain in order, with times in UTC.\n2. Impact: how bad, and why.\n3. Actions requested now: what to do to which account and which source.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Spray, entry, change, clear",
          checks: [
            { label: "Names the spray source", anyOf: ["203.0.113.45"] },
            { label: "Names the broken account", anyOf: ["svc_scanbridge", "scanbridge"] },
            { label: "Names the Domain Admins change", anyOf: ["domain admins", "4728", "domain admin"] },
            { label: "Mentions the cleared log", anyOf: ["1102", "clear", "wiped", "erased"] },
          ],
        },
        {
          id: "impact", label: "Impact", maxWords: 40, placeholder: "Severity and why",
          checks: [
            { label: "Rates it critical or P1", anyOf: ["p1", "critical", "sev 1", "sev1", "severity 1", "high"] },
            { label: "Says why: domain admin rights held by an attacker", anyOf: ["domain admin", "domain-wide", "whole domain", "entire domain", "full control", "privilege"] },
          ],
          forbidden: [
            { pattern: "re:false\\s+positive", say: "A sprayed account added itself to Domain Admins and then cleared the log. Nothing here is benign." },
          ],
        },
        {
          id: "actions", label: "Actions requested now", maxWords: 60, placeholder: "Account, group, source",
          checks: [
            { label: "Disables svc_scanbridge or resets its password", anyOf: ["disable", "reset", "lock"] },
            { label: "Removes it from Domain Admins", anyOf: ["remove", "revoke", "take out", "pull"] },
            { label: "Blocks 203.0.113.45", anyOf: ["block", "deny", "blacklist", "blocklist"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "23:14-23:27 UTC 203.0.113.45 sprayed 61 accounts on MB-RDGW-01; 23:27:14 got in as svc_scanbridge (NTLM). 23:39:52 svc_scanbridge added itself to Domain Admins on MB-DC-03 (4728). 23:47:18 the same session cleared the DC Security log (1102). SIEM copy survives to 23:47:16.",
          impact: "P1 critical: an outside attacker holds domain admin rights and is erasing evidence on a domain controller.",
          actions: "Disable svc_scanbridge and reset its password, remove it from Domain Admins, block 203.0.113.45 at the edge and on the RD Gateway, and pull MB-DC-03 activity after 23:41 from the SIEM.",
        },
      },
      hint: "Rhea needs order, severity and three actions she can approve. Times and names, no theory.",
      where: "Your answers from the first step, in time order.",
      worked: "What: 203.0.113.45 sprayed MB-RDGW-01 from 23:14 and got in as svc_scanbridge at 23:27:14; svc_scanbridge added itself to Domain Admins at 23:39:52 and cleared MB-DC-03's Security log at 23:47:18. Forwarded copy up to 23:47:16 is in the SIEM.\nImpact: P1, an outside attacker with domain admin rights on a DC, covering tracks.\nActions: disable svc_scanbridge and reset it, remove it from Domain Admins, block 203.0.113.45, then review everything logon ID 0x9f3a21 did.",
      debrief: "An escalation note is read under pressure. Order by time, name the account and the source exactly, give the severity with its reason, and ask for actions that can be approved in one reply. Rhea can act on this without opening the SIEM.",
    },
  ],
};
