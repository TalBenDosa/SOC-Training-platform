/**
 * Room "asset-context-prioritisation": two practical missions.
 *
 *   asset-chg1  the change calendar: which record, if any, covers the SANDBOX-DET04 burst   (fields)
 *   asset-mx1   join the queue to the inventory: work order, the host the CMDB does not
 *               know and its owner, then the priority note for the ticket                  (fields, report)
 *
 * Everything the learner needs is in the artifacts (a ServiceNow change_request export, a
 * Microsoft Sentinel incident queue export, a ServiceNow cmdb_ci_computer export and a
 * Defender for Endpoint DeviceInfo / Entra ID sign-in lookup). Answers are server-side.
 */
import type { MissionTask } from "../types";

const MENTOR = "Jonas Mbeki, SOC Manager";

// ─── asset-chg1: does the paperwork cover this host, this window, this source? ───

const CHANGE_EXPORT = [
  `"number","short_description","cmdb_ci","requested_by","start_date","end_date","state","approval"`,
  `"CHG-90995","Firewall: open TCP 8443 from DMZ-WEB to APP-PAY01","FW-EDGE01","r.hale","2026-05-19 22:00:00","2026-05-19 23:30:00","Closed","Approved"`,
  `"CHG-91004","Nightly detonation credential-reaction test, 02:55-03:15 UTC, from DET-CTRL01 (172.31.9.5) against local test accounts","SANDBOX-DET04","a.novak","2026-05-01 00:00:00","2026-06-30 23:59:59","Implement","Approved"`,
  `"CHG-91010","Monthly patching and reboot, domain controllers","DC02","p.ward","2026-05-24 01:00:00","2026-05-24 04:00:00","Scheduled","Approved"`,
  `"CHG-91017","Nightly detonation credential-reaction test, 02:55-03:15 UTC, from DET-CTRL01 (172.31.9.5) against local test accounts","SANDBOX-DET02","a.novak","2026-05-01 00:00:00","2026-06-30 23:59:59","Implement","Approved"`,
  `"CHG-91022","Replace RAID controller battery","BKP-VAULT01","p.ward","2026-05-21 14:00:00","2026-05-21 15:00:00","Scheduled","Requested"`,
].join("\n");

export const ASSET_CHG1: MissionTask = {
  type: "mission",
  id: "asset-chg1",
  heading: "Check the Paperwork Before the Verdict",
  mentor: MENTOR,
  story: "The DC02 spray rule fired again at 03:00:11 UTC on 2026-05-21, this time on **SANDBOX-DET04**: nine failed logons against local test accounts in three minutes, from 172.31.9.5. Jonas pastes the week's change calendar into the ticket. \"Somebody always says 'there's a change for that'. Show me which one, and show me it covers this host, this time and this source. A record for the box next door covers nothing.\"",
  objective: "Name the change record that covers this burst, and the source system it allows.",
  artifacts: [
    {
      id: "alert", title: "The alert (Windows Security 4625, first and last of the burst)", format: "mono",
      body: [
        "TimeCreated (UTC)      Computer                      EventID  TargetUserName  LogonType  Status      SubStatus   WorkstationName  IpAddress",
        "2026-05-21 03:00:11    SANDBOX-DET04.meridian.local  4625     test_operator   3          0xC000006D  0xC000006A  DET-CTRL01       172.31.9.5",
        "...7 more, 9 local test accounts in total...",
        "2026-05-21 03:02:58    SANDBOX-DET04.meridian.local  4625     svc_test_sql    3          0xC000006D  0xC000006A  DET-CTRL01       172.31.9.5",
      ].join("\n"),
    },
    { id: "changes", title: "ServiceNow change_request export (times in UTC)", format: "mono", body: CHANGE_EXPORT },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 25,
      prompt: "1. Read the alert: host, time and source.\n2. Find the change record whose configuration item, window and description match all three.\n3. Type its number, and the source system it allows (name or IP).",
      artifactIds: ["alert", "changes"],
      fields: [
        {
          id: "record", label: "Covering change record", format: "text", placeholder: "CHG-", accept: ["CHG-91004"],
          coach: "Check three things for each candidate: the cmdb_ci is the alerting host, the alert time sits inside start_date to end_date (and the daily window in the description), and the source in the description is the source in the event.",
          traps: [
            { value: "CHG-91017", say: "Same test, same window, same controller, but its configuration item is SANDBOX-DET02. A record for another host covers nothing on this one." },
            { value: "CHG-91010", say: "That is patching on DC02, three days later. It has nothing to do with the sandbox." },
            { value: "CHG-91022", say: "That is hardware work on the backup server, in the afternoon, and not yet approved." },
            { value: "CHG-90995", say: "That is a firewall rule for the payment application, two days earlier." },
          ],
        },
        {
          id: "source", label: "Source system the record allows", format: "text", placeholder: "host name or IP",
          accept: ["DET-CTRL01", "172.31.9.5", "DET-CTRL01.meridian.local"],
          coach: "The record's description names the controller and its address. Compare it with WorkstationName and IpAddress in the event.",
          traps: [{ value: "SANDBOX-DET04", say: "That is the target. The record also says who is allowed to send the test logons." }],
        },
      ],
      hint: "Two records describe the same nightly test. Only one is filed against the host in the alert.",
      where: "Compare the cmdb_ci column with the Computer column, then the dates with TimeCreated, then the description's source with IpAddress.",
      worked: "**CHG-91004**: cmdb_ci SANDBOX-DET04, approved, in Implement, open from 2026-05-01 to 2026-06-30, daily window 02:55-03:15 UTC, source DET-CTRL01 (172.31.9.5). The burst ran 03:00:11 to 03:02:58 from DET-CTRL01 at 172.31.9.5: host, window and source all match. **CHG-91017** is the near miss: the same test text, but filed for SANDBOX-DET02.",
      debrief: "A change record covers an alert only when the host, the window and the actor all match. Copy-pasted records for neighboring systems are common, so read the configuration item, not only the description. Cite the record number in the ticket so the next analyst can check it in seconds.",
    },
  ],
};

// ─── asset-mx1: join the queue to the inventory ───────────────────────────────

const QUEUE = [
  "IncidentNumber  CreatedTime (UTC)     Severity  Status  Title                                                        Host (entity)",
  "4411            2026-05-21 07:41:09   High      New     Ransomware behavior blocked: mass rename prevented by Defender    KIOSK-LOBBY02.meridian.local",
  "4412            2026-05-21 07:43:52   Medium    New     Suspicious access to LSASS process memory                      BKP-VAULT01.meridian.local",
  "4413            2026-05-21 07:44:30   High      New     Malware detected and quarantined: Trojan:Win32/Wacatac         FS-ARCHIVE-OLD.meridian.local",
  "4414            2026-05-21 07:46:02   Low       New     Connection to package mirror on non-standard port 8081         LNX-BUILD-22.meridian.local",
  "4415            2026-05-21 07:48:17   Medium    New     Outdated browser with known exploited vulnerability            WS-FIN-031.meridian.local",
  "4416            2026-05-21 07:50:44   Low       New     Multiple failed sign-ins, then success (user typo pattern)      WS-HR-012.meridian.local",
].join("\n");

const QUEUE_DETAIL = [
  "4411  Defender for Endpoint: remediation status Prevented; process blocked before any file changed; device risk Low after action.",
  "4412  Defender for Endpoint: remediation status None; rundll32.exe opened lsass.exe with PROCESS_VM_READ under a service account; detection still active.",
  "4413  Defender Antivirus: file quarantined on write; no execution recorded.",
  "4414  Defender for Endpoint (Linux sensor): curl to 10.20.9.40:8081; first seen today.",
  "4415  Defender Vulnerability Management: Chrome 124 on WS-FIN-031; patch available.",
  "4416  Entra ID: 3 failures then success, same IP, same device, compliant.",
].join("\n");

const CMDB = [
  `"name","u_tier","owned_by","u_exposure","u_data_class","install_status"`,
  `"KIOSK-LOBBY02","Tier 3","Facilities","Internal, visitor VLAN","None","Installed"`,
  `"BKP-VAULT01","Tier 0","Infrastructure","Management VLAN only","Backups of all file shares (only offline copy)","Installed"`,
  `"FS-ARCHIVE-OLD","Tier 3","Infrastructure","Internal","Archive (migrated 2025)","Retired"`,
  `"WS-FIN-031","Tier 2","Finance","Internal","Finance documents","Installed"`,
  `"WS-HR-012","Tier 2","HR","Internal","Personnel files","Installed"`,
  `"DC02","Tier 0","Infrastructure","Internal","Directory","Installed"`,
  `"WEB-PORTAL01","Tier 1","E-commerce","Internet-facing","Customer orders","Installed"`,
].join("\n");

const DEVICE = [
  "// Defender for Endpoint, DeviceInfo, latest row per device (Advanced hunting)",
  "Timestamp             DeviceName                    OSPlatform  OnboardingStatus  JoinType  LoggedOnUsers",
  `2026-05-21 07:40:12   lnx-build-22.meridian.local   Linux       Onboarded         (none)    [{"UserName":"t.varga","DomainName":""}]`,
  "",
  "// Entra ID SigninLogs, same morning, device name match",
  "TimeGenerated         UserPrincipalName            AppDisplayName          DeviceDetail.displayName  IPAddress",
  "2026-05-21 06:58:31   t.varga@meridian.example     Azure DevOps            lnx-build-22              10.20.14.77",
  "2026-05-21 07:12:05   t.varga@meridian.example     GitHub Enterprise       lnx-build-22              10.20.14.77",
  "",
  "// DHCP server, first lease for the address",
  "2026-04-02 09:14:40  Assign  10.20.14.77  lnx-build-22  00:15:5d:4a:22:07",
].join("\n");

const ORDER = ["4411", "4412", "4413", "4414", "4415", "4416"];

export const ASSET_MX1: MissionTask = {
  type: "mission",
  id: "asset-mx1",
  heading: "Join the Queue to the Inventory",
  mentor: MENTOR,
  story: "07:51 UTC, one analyst on shift. Six incidents in the Microsoft Sentinel queue, and the product's severity is all the queue shows. Jonas: \"Severity is the product's opinion. Pull the CMDB export and the device data beside it, and tell me which one you open first, and which host on this list nobody has ever written down.\"",
  objective: "Rank by severity, criticality and confidence; find the host missing from the inventory and its likely owner; write the priority note.",
  artifacts: [
    { id: "queue", title: "Microsoft Sentinel incident queue (export)", format: "mono", body: QUEUE },
    { id: "detail", title: "What each alert says about itself", format: "mono", body: QUEUE_DETAIL },
    { id: "cmdb", title: "ServiceNow cmdb_ci_computer export", format: "mono", body: CMDB },
    { id: "device", title: "Device and sign-in lookup for the hosts with no CMDB row", format: "mono", body: DEVICE },
  ],
  steps: [
    {
      kind: "fields", id: "join", xp: 40,
      prompt: "1. For each incident, find the host's row in the CMDB export (the alert shows the full name, the CMDB the short name).\n2. Weigh severity, asset criticality and confidence (is the threat live, or already blocked or quarantined?).\n3. Type the incident you work first, the alerting host with no CMDB row, and the account that most likely owns that host.",
      artifactIds: ["queue", "detail", "cmdb", "device"],
      fields: [
        {
          id: "first", label: "Incident to work first", format: "choice", options: ORDER, accept: ["4412"],
          coach: "Two High incidents were already stopped by the product. Which incident is live on the asset with the largest reach?",
          traps: [
            { value: "4411", say: "High, but Defender prevented it before any file changed, on a Tier 3 kiosk on the visitor VLAN. Contained and low reach: it ranks low." },
            { value: "4413", say: "The file was quarantined on write and never ran, on a host the CMDB marks Retired. Close it after a check; do not open it first." },
            { value: "4414", say: "The unknown host is a real finding, but this alert is Low and the threat is not confirmed. It gets chased, not worked first." },
            { value: "4415", say: "A missing patch is a vulnerability, not activity. Schedule it." },
          ],
        },
        {
          id: "unknown", label: "Alerting host with no CMDB row", format: "host", accept: ["LNX-BUILD-22", "lnx-build-22.meridian.local"],
          coach: "Take each host in the queue and look for its short name in the name column of the CMDB export.",
          traps: [{ value: "WEB-PORTAL01", say: "WEB-PORTAL01 is in the CMDB but has no alert in this queue. The question is about an alerting host." }],
        },
        {
          id: "owner", label: "Its likely owner (account)", format: "text",
          accept: ["t.varga", "t.varga@meridian.example", "MERIDIAN\\t.varga"],
          coach: "With no CMDB row, ask the device itself and the identity provider who uses it.",
        },
      ],
      hint: "Severity is one of three inputs. Check what each alert says happened (blocked, quarantined, still active) and how far the asset reaches.",
      where: "4412's detail line says the detection is still active; BKP-VAULT01 is Tier 0 and holds the only offline backup copies. For the unknown host, compare every alert host with the CMDB names, then read LoggedOnUsers and the sign-ins.",
      worked: "**4412** first: Medium, but live (remediation None, detection active), on BKP-VAULT01, Tier 0, the only offline copy of the file shares, with an LSASS read under a service account. 4411 and 4413 are High but already blocked or quarantined on Tier 3 or retired hosts. **LNX-BUILD-22** has no CMDB row; DeviceInfo shows t.varga logged on, the sign-ins from the same device name are **t.varga@meridian.example**, and DHCP first leased it on 2026-04-02.",
      debrief: "Severity, criticality and confidence each change the order. The product called 4412 Medium because one LSASS read is ambiguous on its own; the CMDB says what that server holds. An alerting host with no record is not low priority by default: you now have a name to call and a first-seen date for the infrastructure team.",
    },
    {
      kind: "report", id: "note", xp: 40,
      prompt: "Write the priority note Jonas will paste into incident 4412, so the next shift sees why a Medium went first. One slot at a time, short sentences, every claim from the exports.",
      slots: [
        {
          id: "priority", label: "Priority and the one-line reason", maxWords: 40, placeholder: "Incident, priority, why",
          checks: [
            { label: "Names the incident or the host", anyOf: ["4412", "BKP-VAULT01"] },
            { label: "Says it goes first / top priority", anyOf: ["first", "top", "highest", "p1", "priority 1", "urgent"] },
          ],
        },
        {
          id: "context", label: "Asset context (criticality and exposure)", maxWords: 40, placeholder: "Tier, what it holds",
          checks: [
            { label: "Gives the tier", anyOf: ["tier 0", "tier0", "tier-0"] },
            { label: "Says what it holds (the only offline backup copies)", anyOf: ["backup", "offline cop"] },
          ],
        },
        {
          id: "confidence", label: "Confidence: why it is live", maxWords: 40, placeholder: "What the detection shows",
          checks: [
            { label: "Names the LSASS access", anyOf: ["lsass"] },
            { label: "Says it is not remediated / still active", anyOf: ["not remediated", "remediation none", "no remediation", "still active", "active", "live", "not blocked"] },
          ],
          forbidden: [{ pattern: "re:\\b(blocked|quarantined|prevented)\\b(?!.*\\b(4411|4413|kiosk|archive)\\b)", say: "Nothing blocked or quarantined the 4412 activity. Blocked and quarantined describe 4411 and 4413." }],
        },
        {
          id: "deprioritized", label: "What you ranked lower than its severity, and why", maxWords: 50, placeholder: "The High ones, and the unknown host",
          checks: [
            { label: "Explains a High that went lower (prevented, quarantined, retired or Tier 3)", anyOf: ["4411", "4413", "kiosk", "fs-archive", "prevented", "quarantined", "retired"] },
            { label: "Raises the host with no CMDB row as a finding", anyOf: ["lnx-build-22", "no cmdb", "not in the cmdb", "missing from", "unknown host"] },
          ],
        },
      ],
      solution: {
        slots: {
          priority: "Incident 4412 on BKP-VAULT01 goes first, ahead of two High incidents.",
          context: "BKP-VAULT01 is Tier 0 and holds the only offline backup copies of the file shares.",
          confidence: "rundll32 read LSASS memory under a service account; remediation none, the detection is still active.",
          deprioritized: "4411 was prevented on a Tier 3 kiosk and 4413 was quarantined on a retired archive host. LNX-BUILD-22 has no CMDB row: owner t.varga, chase it with infrastructure.",
        },
      },
      hint: "Reading 7: when you rank something below its severity label, write which asset-context factor drove it and the evidence.",
      where: "Use your answers from the step before: the tier and data class from the CMDB, the remediation status from the detail lines, the host with no row.",
      worked: "Priority: incident 4412 on BKP-VAULT01 goes first, ahead of two Highs.\nContext: Tier 0, holds the only offline backup copies of the file shares.\nConfidence: rundll32 read LSASS memory under a service account, remediation none, detection still active.\nDeprioritized: 4411 prevented on a Tier 3 kiosk; 4413 quarantined on a retired archive host. LNX-BUILD-22 has no CMDB row (likely owner t.varga): chase it with infrastructure as a finding.",
      debrief: "A priority note turns a judgment into something the next shift and an auditor can check. Name the factor (tier, data, exposure, confidence) and the evidence for each choice, including the alerts you pushed down.",
    },
  ],
};
