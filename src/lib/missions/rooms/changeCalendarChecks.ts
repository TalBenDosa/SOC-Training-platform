/**
 * "Find the change that covers it": the step before a benign-true-positive verdict in
 * the rooms whose rule fires on approved work (room review wave 2, roadmap item 1).
 *
 * The rooms used to hand the learner the change record in the scenario ("CHG-... covers
 * this"), so the verdict was read, not reached. Here the learner gets the change
 * calendar export as evidence, with one near miss (another source, window, host,
 * account, resource or a fix that is not in effect yet), names the record that really
 * covers the alert, and says what rules the near miss out. The verdict task follows.
 *
 * One mission per room, one fields step each; every record is fictional.
 */
import type { MissionTask, MissionField } from "../types";

const CHOICES_WHY = [
  "Another source address or scanner",
  "Another time window",
  "Another host or server",
  "Another account or identity",
  "Another resource",
  "It is not in effect yet: it describes a fix still to come",
];

const RULE = "A change record covers an alert only when **all four** match: the **host or resource**, the **account or identity**, the **time window**, and the **action** the rule saw. One field off and the record covers some other work.";

function whyField(nearMiss: string, accept: string, coach: string): MissionField {
  return {
    id: "why", label: `What rules ${nearMiss} out`, format: "choice", options: CHOICES_WHY, accept: [accept],
    coach,
  };
}

function recordField(accept: string, re: string, coach: string, traps: { value: string; say: string }[]): MissionField {
  return { id: "record", label: "The change record that covers this alert", format: "text", placeholder: "CHG...", accept: [accept, `re:^\\s*${re}\\s*$`], coach, traps };
}

// ─── web-attacks-practice: the ASV scan ─────────────────────────────────────

export const WEB_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "web-chg",
  heading: "Find the Change That Covers the Scan",
  mentor: "Orbitline SOC",
  story: "The burst of blocked SQL injection from 203.0.113.190 looks like a scanner, and the PCI team runs scanners. Looking like approved work is not the same as being approved work. Before you give a verdict, find the change record yourself.\n\n" + RULE,
  objective: "Name the change record that covers the blocked burst, and say why the closest other record does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (AWS WAF, managed SQLi rule group)", format: "mono",
      body: "Rule:        AWS-AWSManagedRulesSQLiRuleSet (BLOCK)\nTarget:      Orbitline storefront (ALB orbitline-prod-alb, WEB-ORB03)\nSource:      203.0.113.190\nUser-Agent:  Qualys-Scanner/9.5\nFirst seen:  2026-06-14 09:41:55 UTC\nLast seen:   2026-06-14 10:27:40 UTC\nRequests:    1,874 blocked, 0 allowed",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,short_description,cmdb_ci,u_source,start_date,end_date,state\nCHG-70088,External penetration test (Harbor Lane Security),orbitline-storefront,198.51.100.64/29,2026-06-07 08:00:00,2026-06-11 18:00:00,Closed\nCHG-70102,Internal authenticated vulnerability scan (Qualys scanner appliance),WEB-ORB01;WEB-ORB02;WEB-ORB03,10.20.4.15,2026-06-14 08:00:00,2026-06-14 11:00:00,Implement\nCHG-70119,Quarterly external PCI ASV scan (Qualys cloud scanners),orbitline-storefront,203.0.113.176/28,2026-06-14 09:00:00,2026-06-14 12:00:00,Implement\nCHG-70131,Renew TLS certificate on orbitline-prod-alb,orbitline-prod-alb,-,2026-06-14 22:00:00,2026-06-14 22:30:00,Scheduled",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: target, **source address**, first and last seen.\n2. Check each change record against it: host or site, source, window.\n3. Type the number of the record that covers the burst.\n4. Say what rules **CHG-70102** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG-70119", "chg-?0*70119", "Check the source column against 203.0.113.190: a /28 holds sixteen addresses, .176 to .191. Then check the window against first and last seen.", [
          { value: "CHG-70102", say: "CHG-70102 is a scan of the same servers in the same morning, but from the internal appliance 10.20.4.15. This burst came from 203.0.113.190 on the internet side." },
          { value: "CHG-70088", say: "CHG-70088 is an external test of the same site, but it closed on 11 June, three days before this burst, and its testers used 198.51.100.64/29." },
        ]),
        whyField("CHG-70102", "Another source address or scanner", "Compare the u_source column with the alert's Source."),
      ],
      hint: "Match the source first: it is the field a scan record names and an attacker cannot borrow.",
      where: "203.0.113.176/28 runs from .176 to .191. The window 09:00 to 12:00 holds 09:41 to 10:27.",
      worked: "**CHG-70119**: the external ASV scan names 203.0.113.176/28 (it holds .190), the storefront and 09:00 to 12:00, which holds the whole burst. **CHG-70102** names the same servers and morning, but from the internal appliance 10.20.4.15: another source. CHG-70088 had ended on 11 June.",
      debrief: "Two records named a scan of the same servers that morning; only one named this source. If the burst had come from an address outside every approved range, the scanner User-Agent would prove nothing: anyone can type it. That is why the source range, not the tool name, decides.",
    },
  ],
};

// ─── credential-attacks-practice: the password rotation ─────────────────────

export const CRED_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "cred-chg",
  heading: "Find the Change That Covers the Failures",
  mentor: "Vantree SOC",
  story: "Six of Vantree's own application servers are failing logons for svc_reportgen. Someone on the team says, \"That account gets rotated, there is a ticket for it.\" There is more than one. Before you give a verdict, find the one that covers these failures.\n\n" + RULE,
  objective: "Name the change record that covers the 4625 burst, and say why the closest other record does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (repeated 4625 for one account)", format: "mono",
      body: "Rule:        Repeated failed logons for one account (4625)\nAccount:     VANTREE\\svc_reportgen\nSources:     APP-RPT03, APP-RPT04, APP-RPT05, APP-RPT06, APP-RPT07, APP-RPT08 (LogonType 5, service)\nSubStatus:   0xC000006A (wrong password)\nFirst seen:  2026-06-08 09:12:40 UTC\nLast seen:   2026-06-08 09:21:58 UTC\nFailures:    37",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,short_description,cmdb_ci,u_account,start_date,end_date,state\nCHG-55174,Rotate svc_reportgen password in vault and push to reporting servers,APP-RPT03..APP-RPT08,svc_reportgen,2026-06-01 09:00:00,2026-06-01 10:00:00,Closed\nCHG-55203,Rotate svc_batchexport password in vault,APP-BAT01;APP-BAT02,svc_batchexport,2026-06-08 08:00:00,2026-06-08 08:30:00,Closed\nCHG-55210,Rotate svc_reportgen password in vault and push to reporting servers,APP-RPT03..APP-RPT08,svc_reportgen,2026-06-08 09:00:00,2026-06-08 10:00:00,Implement\nCHG-55226,Patch APP-RPT servers (monthly),APP-RPT03..APP-RPT08,-,2026-06-10 22:00:00,2026-06-11 02:00:00,Scheduled",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: account, source servers, first and last seen.\n2. Check each change record against it: servers, account, window.\n3. Type the number of the record that covers the failures.\n4. Say what rules **CHG-55174** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG-55210", "chg-?0*55210", "Same account and servers appear in two records. Which one's window holds 09:12 to 09:21 on 8 June?", [
          { value: "CHG-55174", say: "CHG-55174 is the same rotation for the same account and servers, but last week: 1 June, closed. It explains nothing that happened on 8 June." },
          { value: "CHG-55203", say: "CHG-55203 rotated svc_batchexport on two other servers. The failing account is svc_reportgen." },
          { value: "CHG-55226", say: "CHG-55226 is the patch window on 10 June, two days later, and it changes no password." },
        ]),
        whyField("CHG-55174", "Another time window", "CHG-55174 names the right account and servers. Read its dates."),
      ],
      hint: "A recurring change is a new record every time. Match the date, not only the title.",
      where: "Two rows share the title. Compare their start_date and end_date with 2026-06-08 09:12 to 09:21.",
      worked: "**CHG-55210** (8 June, 09:00 to 10:00, svc_reportgen, APP-RPT03 to APP-RPT08) holds every failure. **CHG-55174** is last week's rotation of the same account: another window.",
      debrief: "Rotations recur, so the calendar is full of records with the same title. A failure burst a week after the last rotation, with no record for today, would be a very different alert: someone trying an old or guessed password.",
    },
  ],
};

// ─── lateral-movement-practice: the agent redeployment ──────────────────────

export const LAT_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "lat-chg",
  heading: "Find the Change That Covers the Service Install",
  mentor: "Kestrel SOC",
  story: "The same mechanism you just traced on SRV-FIL02 (sysmgr_svc over IPC$ and svcctl, then a new service) has fired again, this time on SRV-APP11 from the IT jump host. IT says agent redeployments are ticketed. Find the ticket before you give a verdict.\n\n" + RULE,
  objective: "Name the change record that covers the service install on SRV-APP11, and say why the closest other record does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (remote service creation)", format: "mono",
      body: "Rule:        IPC$/svcctl access followed by a new service\nTarget:      SRV-APP11.kestrel.local\nSource:      JMP-ITSUPPORT01 (10.30.1.12), account KESTREL\\sysmgr_svc, LogonType 3\nService:     KestrelMonitorAgent  C:\\ProgramData\\KestrelIT\\monitor_agent.exe  (7045)\nTime:        2026-07-03 11:20:09 UTC",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,short_description,cmdb_ci,u_account,start_date,end_date,state\nCHG-61812,Monthly patching and agent refresh,SRV-APP09;SRV-APP10;SRV-APP11;SRV-APP12,sysmgr_svc,2026-07-05 22:00:00,2026-07-06 02:00:00,Scheduled\nCHG-61827,Redeploy KestrelMonitorAgent from JMP-ITSUPPORT01,SRV-DB01;SRV-DB02;SRV-DB03,sysmgr_svc,2026-07-02 10:00:00,2026-07-02 14:00:00,Closed\nCHG-61840,Redeploy KestrelMonitorAgent from JMP-ITSUPPORT01,SRV-APP09;SRV-APP10;SRV-APP11;SRV-APP12,sysmgr_svc,2026-07-03 10:00:00,2026-07-03 14:00:00,Implement\nCHG-61846,Replace UPS batteries (server room B),UPS-B1,-,2026-07-03 08:00:00,2026-07-03 09:00:00,Closed",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: target, source, account, service, time.\n2. Check each change record against it: servers, account, window.\n3. Type the number of the record that covers the install.\n4. Say what rules **CHG-61812** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG-61840", "chg-?0*61840", "Find the record whose servers include SRV-APP11 AND whose window holds 11:20 on 3 July.", [
          { value: "CHG-61812", say: "CHG-61812 names SRV-APP11 and sysmgr_svc, but its window opens on 5 July at 22:00, two days after this install." },
          { value: "CHG-61827", say: "CHG-61827 is the same redeployment, but to the database servers, and it ended on 2 July." },
        ]),
        whyField("CHG-61812", "Another time window", "CHG-61812 names the right server and account. Read its dates."),
      ],
      hint: "Two records name SRV-APP11. Only one of them was open at 11:20 on 3 July.",
      where: "List the rows whose cmdb_ci includes SRV-APP11, then keep the one whose start_date and end_date hold 2026-07-03 11:20.",
      worked: "**CHG-61840**: the redeployment of KestrelMonitorAgent from JMP-ITSUPPORT01 with sysmgr_svc to SRV-APP09 to SRV-APP12, 3 July 10:00 to 14:00. **CHG-61812** names the same server but opens on 5 July: another window.",
      debrief: "The service name matches the ticket, but an attacker can name a service anything. The record covers this install because the target, the source host, the account and the window all match. The SRV-FIL02 chain matched none of them.",
    },
  ],
};

// ─── windows-event-logs-at-scale: the ETW capture ───────────────────────────

export const WLS_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "wls-chg",
  heading: "Find the Change That Covers the Capture",
  mentor: "Corvane SOC",
  story: "logman ran on the print server CVS-PRT-02 and started an ETW session. Network Engineering often runs captures there. Before you give a verdict, find the record that covers this one.\n\n" + RULE,
  objective: "Name the change record that covers the logman session, and say why the closest other record does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (ETW session created or changed with logman)", format: "mono",
      body: "Rule:        ETW session created or changed with logman\nHost:        CVS-PRT-02.corvane.local\nUser:        CORVANE\\adm-r.ishikawa (elevated)\nCommand:     logman create trace NetDiag-DNS -p Microsoft-Windows-DNS-Client 0xffffffffffffffff 0x5 -o C:\\PerfLogs\\NetDiag\\dns.etl -ets\nTime:        2026-11-12 10:05:31 UTC",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,short_description,cmdb_ci,assigned_to,start_date,end_date,state\nCHG-40870,Update print drivers (Kyocera universal),CVS-PRT-02,adm-l.okoro,2026-11-09 20:00:00,2026-11-09 21:00:00,Closed\nCHG-40911,DNS-Client ETW capture for name-resolution failures,CVS-PRT-02,adm-k.moreau,2026-11-12 09:00:00,2026-11-12 17:00:00,Implement\nCHG-40917,DNS-Client ETW capture for name-resolution failures (24 h),CVS-PRT-02,adm-r.ishikawa,2026-11-12 10:00:00,2026-11-13 10:00:00,Implement\nCHG-40925,DNS-Client ETW capture for name-resolution failures (24 h),CVS-PRT-01,adm-r.ishikawa,2026-11-12 10:00:00,2026-11-13 10:00:00,Scheduled",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: host, user, command, time.\n2. Check each change record against it: host, assigned engineer, window, work.\n3. Type the number of the record that covers the session.\n4. Say what rules **CHG-40911** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG-40917", "chg-?0*40917", "Three records describe a DNS-Client capture. Only one matches the host, the engineer and the window together.", [
          { value: "CHG-40911", say: "CHG-40911 is the same capture on the same host and day, but assigned to adm-k.moreau. The session was created by adm-r.ishikawa." },
          { value: "CHG-40925", say: "CHG-40925 is R. Ishikawa's capture on CVS-PRT-01, the other print server. This session ran on CVS-PRT-02." },
        ]),
        whyField("CHG-40911", "Another account or identity", "CHG-40911 names the right host and window. Compare assigned_to with the alert's User."),
      ],
      hint: "Read the alert's User and Host, then find the one row that names both.",
      where: "Keep the rows with cmdb_ci CVS-PRT-02, then the one whose assigned_to is the alert's User, then check its window holds 10:05 on 12 November.",
      worked: "**CHG-40917**: CVS-PRT-02, adm-r.ishikawa, 12 Nov 10:00 to 13 Nov 10:00. **CHG-40911** names the right host and day but another engineer, adm-k.moreau: another account. CHG-40925 is the same work on CVS-PRT-01.",
      debrief: "An admin account belongs to one person, so the record should name that person. When the account in the log is not the one on the record, ask the engineer named on the record before you close the alert.",
    },
  ],
};

// ─── ad-weak-spots: the decoy read at 01:00 ─────────────────────────────────

export const ADW_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "adw-chg",
  heading: "Find the Change That Covers the Decoy Read",
  mentor: "Marlowe SOC",
  story: "The decoy account's description was read on MCU-DC02 at 01:00 by svc-idsync. Decoy alerts are usually high-fidelity, so a covering record must match exactly. Find it before you give a verdict.\n\n" + RULE,
  objective: "Name the change record that authorizes the read, and say why the record that mentions the decoy does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (decoy attribute read, 4662)", format: "mono",
      body: "Rule:        Read of decoy account attribute (SACL on description)\nDC:          MCU-DC02.marlowecu.local\nObject:      CN=svc-backup-old,OU=Staff,DC=marlowecu,DC=local\nReader:      MARLOWECU\\svc-idsync (logon from MCU-IGA01)\nAccess:      Read Property, description\nTime:        2026-11-18 01:00:14 UTC",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,type,short_description,cmdb_ci,u_account,start_date,end_date,state\nCHG-47310,Standard,IGA nightly full import of OU=Staff (description; title; manager),MCU-IGA01,svc-idsync,2026-03-02 01:00:00 daily,2026-03-02 02:30:00 daily,Implement\nCHG-49962,Normal,IGA test connector import of OU=Staff,MCU-IGA02,svc-idsync-test,2026-11-17 02:00:00,2026-11-17 04:00:00,Closed\nCHG-51204,Normal,Move decoy svc-backup-old from OU=Staff to OU=Decoys,MCU-DC01,adm-p.hale,2026-11-19 09:00:00,2026-11-19 10:00:00,Scheduled",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: object, reader account, source server, time.\n2. Check each change record against it: server, account, window, work.\n3. Type the number of the record that authorizes this read.\n4. Say what rules **CHG-51204** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG-47310", "chg-?0*47310", "Find the record whose account is the reader, whose server is where the logon came from, and whose window holds 01:00.", [
          { value: "CHG-51204", say: "CHG-51204 names the decoy, but it is the fix: it moves the account on 19 November. On 18 November it was not in effect, and it does not authorize anyone to read the attribute." },
          { value: "CHG-49962", say: "CHG-49962 is the test connector, svc-idsync-test on MCU-IGA02, and it closed on 17 November. The reader here is svc-idsync from MCU-IGA01." },
        ]),
        whyField("CHG-51204", "It is not in effect yet: it describes a fix still to come", "Read CHG-51204's short description and its dates: what does it do, and when?"),
      ],
      hint: "A standard change can be a standing, daily record. Look for the account named in the alert.",
      where: "Match u_account to the Reader and cmdb_ci to the server the logon came from; a daily window repeats every night from its start date.",
      worked: "**CHG-47310**, the standard change for the IGA nightly import: svc-idsync on MCU-IGA01, daily 01:00 to 02:30, reading description in OU=Staff, where the decoy sits. **CHG-51204** mentions the decoy but is the fix still to come (19 November): it explains why the alert will stop, not why the read was allowed.",
      debrief: "A record that mentions the right object is not always the one that covers the event. Here the standing import authorizes the read, and the fix record tells you the alert has a known end date. Until then, keep the exclusion narrow: svc-idsync, from MCU-IGA01, in that window only.",
    },
  ],
};

// ─── azure-security: listKeys at 06:00 ──────────────────────────────────────

export const AZURE_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "azure-chg",
  heading: "Find the Change That Covers the Key Listing",
  mentor: "NexaCorp Cloud SOC",
  story: "A listKeys call on a production storage account hands its caller full access to the data. The caller is an automation service principal, and automation is usually ticketed. Before you give a verdict, find the record that covers this exact call.\n\n" + RULE,
  objective: "Name the change record that covers the listKeys call, and say why the closest other record does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (storage account keys listed)", format: "mono",
      body: "Rule:        Storage account keys listed (listKeys)\nOperation:   MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION\nResource:    /subscriptions/8f3a9c2e-4b1d-4e7a-9c6f-1a2b3c4d5e6f/resourceGroups/nexacorp-backup-rg/providers/Microsoft.Storage/storageAccounts/nexacorpbackupsa\nCaller:      sp-nightly-backup (ServicePrincipal, appId c3d4e5f6-a7b8-4c9d-0e1f-2a3b4c5d6e7f)\nCaller IP:   198.51.100.27\nTime:        2026-06-15 06:00:09 UTC",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,type,short_description,cmdb_ci,u_identity,start_date,end_date,state\nCHG0041790,Standard,Nightly log archive automation (listKeys then copy),nexacorplogsa,sp-nightly-backup,2026-01-12 06:00:00 daily,2026-01-12 06:30:00 daily,Implement\nCHG0041823,Standard,Nightly backup automation (listKeys then AzCopy),nexacorpbackupsa,sp-nightly-backup,2026-02-03 06:00:00 daily,2026-02-03 06:30:00 daily,Implement\nCHG0041855,Normal,Rotate access keys on nexacorpbackupsa,nexacorpbackupsa,adm-cloudops,2026-06-20 18:00:00,2026-06-20 19:00:00,Scheduled",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: operation, the storage account at the end of the Resource path, caller, time.\n2. Check each change record against it: resource, identity, window.\n3. Type the number of the record that covers the call.\n4. Say what rules **CHG0041790** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG0041823", "chg-?0*41823", "Two standing records name sp-nightly-backup at 06:00. Read the storage account name at the end of the Resource path.", [
          { value: "CHG0041790", say: "CHG0041790 is the same service principal at the same time, but for nexacorplogsa. The keys listed were nexacorpbackupsa's." },
          { value: "CHG0041855", say: "CHG0041855 is a key rotation by adm-cloudops on 20 June. The call here was made by the service principal on 15 June." },
        ]),
        whyField("CHG0041790", "Another resource", "CHG0041790 names the right identity and window. Compare its cmdb_ci with the Resource path."),
      ],
      hint: "The resource ID ends with the storage account's name.",
      where: "Compare the last segment of the Resource path (after storageAccounts/) with the cmdb_ci column.",
      worked: "**CHG0041823**: the nightly backup automation, sp-nightly-backup, nexacorpbackupsa, daily 06:00 to 06:30. **CHG0041790** is the same identity and time for another storage account, nexacorplogsa.",
      debrief: "One service principal often runs several jobs. If its keys were stolen, the attacker's calls would come from the same identity, so the resource, the source address and the time are what tell the job from the thief.",
    },
  ],
};

// ─── unsecured-credentials-practice: the rotation job ───────────────────────

export const UC_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "uc-chg",
  heading: "Find the Change That Covers the Bulk Read",
  mentor: "BrightLoop SOC",
  story: "A role read 42 secrets at 03:00, the same shape as the attack you just traced. BrightLoop rotates secrets every night under a standing change. Find the record that covers this read before you give a verdict.\n\n" + RULE,
  objective: "Name the change record that covers the bulk secret read, and say why the closest other record does not.",
  artifacts: [
    {
      id: "alert", title: "The alert (bulk secret read)", format: "mono",
      body: "Rule:        Bulk Secrets Manager read (more than 20 secrets in 5 minutes)\nCall:        BatchGetSecretValue (filter tag-key=auto-rotate), 3 pages, 42 secrets\nIdentity:    arn:aws:sts::719044852201:assumed-role/secrets-rotation-lambda/brightloop-secrets-rotation\nSource:      10.44.2.17 via vpce-0a7c31e9d2b4f6018\nAccount:     719044852201 (brightloop-prod)\nTime:        2026-07-09 03:00:12 UTC",
    },
    {
      id: "calendar", title: "Change calendar export (ServiceNow change_request, times UTC)", format: "mono",
      body: "number,type,short_description,u_aws_account,u_identity,start_date,end_date,state\nCHG-4471,Standard,Nightly secrets rotation (tag auto-rotate),719044852201,role/secrets-rotation-lambda,2026-04-01 03:00:00 daily,2026-04-01 03:30:00 daily,Implement\nCHG-4489,Standard,Nightly secrets rotation (tag auto-rotate),302518846190,role/secrets-rotation-lambda-staging,2026-04-15 03:00:00 daily,2026-04-15 03:30:00 daily,Implement\nCHG-4517,Normal,Migrate reporting secrets to new KMS key,719044852201,role/platform-admin,2026-07-11 21:00:00,2026-07-11 23:00:00,Scheduled",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 30,
      prompt: "1. Read the alert: the role in the Identity ARN, the AWS account, time.\n2. Check each change record against it: account, identity, window.\n3. Type the number of the record that covers the read.\n4. Say what rules **CHG-4489** out.",
      artifactIds: ["alert", "calendar"],
      fields: [
        recordField("CHG-4471", "chg-?0*4471", "Two records describe the same nightly rotation. Compare the AWS account and the role name with the Identity ARN.", [
          { value: "CHG-4489", say: "CHG-4489 is the staging copy of the job: role secrets-rotation-lambda-staging in account 302518846190. The read came from secrets-rotation-lambda in 719044852201." },
          { value: "CHG-4517", say: "CHG-4517 is a key migration by platform-admin on 11 July. This read was by the rotation role on 9 July." },
        ]),
        whyField("CHG-4489", "Another account or identity", "CHG-4489 has the right window and a similar role name. Read the role and the account number closely."),
      ],
      hint: "The role name sits between assumed-role/ and the session name in the ARN.",
      where: "Compare u_aws_account with the Account line and u_identity with the role in the Identity ARN, letter by letter.",
      worked: "**CHG-4471**: role secrets-rotation-lambda in 719044852201, daily 03:00 to 03:30. **CHG-4489** is the staging job: role secrets-rotation-lambda-staging in another AWS account.",
      debrief: "Names that differ by one suffix are where a hurried analyst closes the wrong alert. Read the whole ARN and the account number: a staging role reading production secrets would be a finding, not a rotation.",
    },
  ],
};
