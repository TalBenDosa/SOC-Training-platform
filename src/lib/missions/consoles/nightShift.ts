/**
 * Room "ir-capstone-case-file" ("Operation Night Shift"): Kittering Components' investigation
 * console, on top of the "night-shift" mission dataset. Microsoft products only (Defender for
 * Endpoint and Sentinel analytics); the console itself is our own design. Every alert, incident,
 * detection and hunt query below runs in the KQL engine and finds rows (consoles.test.ts).
 *
 * The queue at 08:00 on Wednesday 11 November 2026:
 *   7302 High   New     Credential dumping on one endpoint (KC-FS02, kc.support): the brief
 *   7301 High   New     User added to sensitive group + ntdsutil IFM on KC-DC01: same intrusion
 *   7303 Low    New     AnyDesk installed as a service on KC-P2-SUP01: same intrusion
 *   7304 Medium New     Internal sweep from KC-SCAN01 (svc_vulnscan) on Tuesday 21:12: the weekly authenticated scan
 *   7305 Low    New     Large upload from KC-BKP01 to 192.0.2.157: the Veeam offsite copy
 *   7298 Medium Closed  Password spray against the VPN portal, closed by G. Pryor as Benign Positive:
 *                       wrongly (m.hesketh's tunnel came up at 01:58)
 *   7291, 7299, 7300 Closed: the Veeam offsite copy on the earlier nights, Benign Positive
 *
 * Detection gaps the room names: the large-upload rule counts bytes per SESSION (3 GB), so the 16
 * rclone sessions of about 2.2 GB each never fired; the sweep rule needs more than 50 hosts in ten
 * minutes, so NetScan's 38 hosts stayed silent.
 */
import type { AnalyticsRule, HuntingQuery, IncidentState, SentinelAlert, SentinelEntity, SentinelIncident } from "@/lib/sentinel/types";
import { NIGHT_SHIFT_FACTS } from "../datasets/nightShift";
import type { MissionTable } from "../types";
import type { MissionConsole } from "./types";

const { at, fqdn, sprayIp, sprayNames, sprayFake, veeamIp } = NIGHT_SHIFT_FACTS;

const entity = (kind: SentinelEntity["kind"], name: string, info: Record<string, string>): SentinelEntity =>
  ({ id: `${kind}:${name.toLowerCase()}`, kind, name, info });
const E = (kind: SentinelEntity["kind"], name: string) => `${kind}:${name.toLowerCase()}`;

const host = (name: string, ip: string, role: string) => entity("host", name, { "Host name": name, "FQDN": fqdn(name), "IP address": ip, Role: role, "Onboarded to Defender": "Yes" });
const acct = (name: string, info: Record<string, string>) => entity("account", name, { "Account name": name, Domain: "KITTERING", ...info });

const ENTITIES: SentinelEntity[] = [
  host("KC-FS02", "10.73.1.22", "File server (Engineering, Quality, HR, Finance shares)"),
  host("KC-DC01", "10.73.1.10", "Domain controller, Coventry (PDC emulator)"),
  host("KC-P2-SUP01", "10.73.32.14", "Plant 2 line-side support server"),
  host("KC-SCAN01", "10.73.1.25", "Vulnerability scanner"),
  host("KC-BKP01", "10.73.1.30", "Backup server (Veeam)"),
  acct("kc.support", { "Created": "2026-11-10 23:02 UTC" }),
  acct("svc_sqlbak", { Description: "SQL backup agent service account", "Service principal name": "MSSQLSvc/KC-SQL01.kittering.example:1433" }),
  acct("m.hesketh", { "Display name": "Mel Hesketh", Department: "Field Service", Groups: "VPN-FieldService" }),
  acct("svc_vulnscan", { Description: "Authenticated vulnerability scan account" }),
  entity("process", "rundll32.exe", { "Process name": "rundll32.exe", "Command line": "rundll32.exe  C:\\Windows\\System32\\comsvcs.dll, MiniDump 708 C:\\ProgramData\\lsass.dmp full" }),
  entity("file", "lsass.dmp", { "File name": "lsass.dmp", Path: "C:\\ProgramData\\lsass.dmp" }),
  entity("process", "ntdsutil.exe", { "Process name": "ntdsutil.exe" }),
  entity("file", "AnyDesk.exe", { "File name": "AnyDesk.exe", Path: "C:\\ProgramData\\AnyDesk\\AnyDesk.exe", "Service name": "AnyDesk" }),
  entity("ip", sprayIp, { Address: sprayIp }),
  entity("ip", veeamIp, { Address: veeamIp }),
  ...sprayNames.filter(n => !sprayFake.includes(n)).map(n => acct(n, {})),
  ...sprayFake.map(n => entity("account", n, { "User name tried": n, "In Active Directory": "No" })),
];

// ─── Detections ──────────────────────────────────────────────────────────────

const RULES: AnalyticsRule[] = [
  {
    id: "rule-vpn-spray", name: "Password spray against VPN portal", severity: "Medium",
    tactics: ["CredentialAccess"], techniques: ["T1110.003"],
    description: "One remote address failed to log in to the SSL VPN with 10 or more different user names within one hour.",
    query: [
      "CommonSecurityLog",
      "| where DeviceVendor == \"Fortinet\" and DeviceEventClassID == \"39426\"",
      "| parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" *",
      "| summarize Users = dcount(DestinationUserName), Attempts = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by RemoteAddr, bin(TimeGenerated, 1h)",
      "| where Users >= 10",
    ].join("\n"),
    frequency: "1 hour", lookback: "1 hour", dataSources: ["CommonSecurityLog"],
    falsePositives: ["A portal misconfiguration after a change, failing many real users from one address"],
  },
  {
    id: "rule-sensitive-group", name: "User added to sensitive group", severity: "Medium",
    tactics: ["Persistence", "PrivilegeEscalation"], techniques: ["T1098"],
    description: "A member was added to Domain Admins, Enterprise Admins, Administrators or Backup Operators.",
    query: [
      "SecurityEvent",
      "| where EventID in (4728, 4732, 4756)",
      "| where TargetUserName in (\"Domain Admins\", \"Enterprise Admins\", \"Administrators\", \"Backup Operators\")",
      "| project TimeGenerated, Computer, SubjectUserName, TargetUserName, MemberName, MemberSid",
    ].join("\n"),
    frequency: "5 minutes", lookback: "5 minutes", dataSources: ["SecurityEvent"],
    falsePositives: ["A planned change by the infrastructure team (check the change record)"],
  },
  {
    id: "rule-ntds-ifm", name: "ntdsutil install-from-media copy on a domain controller", severity: "High",
    tactics: ["CredentialAccess"], techniques: ["T1003.003"],
    description: "ntdsutil.exe ran with an IFM command on a domain controller: it writes a copy of the AD database and the registry hives that hold its key.",
    query: [
      "DeviceProcessEvents",
      "| where DeviceName startswith \"kc-dc\"",
      "| where FileName =~ \"ntdsutil.exe\" and ProcessCommandLine has \"ifm\"",
      "| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName",
    ].join("\n"),
    frequency: "10 minutes", lookback: "10 minutes", dataSources: ["DeviceProcessEvents"],
    falsePositives: ["A planned new domain controller built from media (rare; always with a change record)"],
  },
  {
    id: "rule-remote-tool", name: "Unsanctioned remote tool installed", severity: "Low",
    tactics: ["Persistence", "CommandAndControl"], techniques: ["T1219", "T1543.003"],
    description: "A service was installed whose binary is a remote access tool not approved at Kittering.",
    query: [
      "SecurityEvent",
      "| where EventID == 4697",
      "| where ServiceFileName has_any (\"AnyDesk\", \"ScreenConnect\", \"Atera\", \"RustDesk\", \"Splashtop\", \"TeamViewer\")",
      "| project TimeGenerated, Computer, SubjectUserName, ServiceName, ServiceFileName, ServiceStartType",
    ].join("\n"),
    frequency: "1 hour", lookback: "1 hour", dataSources: ["SecurityEvent"],
    falsePositives: ["A vendor tool installed with an approved change (none is approved today)"],
  },
  {
    id: "rule-internal-sweep", name: "Internal host sweeping many hosts", severity: "Medium",
    tactics: ["Discovery"], techniques: ["T1046"],
    description: "One device connected to more than 50 different internal addresses within ten minutes.",
    query: [
      "DeviceNetworkEvents",
      "| where RemoteIP startswith \"10.\"",
      "| summarize Hosts = dcount(RemoteIP), Ports = make_set(RemotePort) by DeviceName, bin(Timestamp, 10m)",
      "| where Hosts > 50",
    ].join("\n"),
    frequency: "3 hours", lookback: "3 hours", dataSources: ["DeviceNetworkEvents"],
    falsePositives: ["The weekly authenticated scan from KC-SCAN01 (Tuesday evening)"],
  },
  {
    id: "rule-large-upload", name: "Large upload to an external address", severity: "Low",
    tactics: ["Exfiltration"], techniques: ["T1048"],
    description: "A single firewall session sent more than 3 GB to one external address.",
    query: [
      "CommonSecurityLog",
      "| where DeviceVendor == \"Fortinet\" and DeviceEventClassID == \"00013\"",
      "| where SentBytes > 3000000000",
      "| project TimeGenerated, SourceIP, DestinationIP, DestinationPort, SentBytes, AdditionalExtensions",
    ].join("\n"),
    frequency: "1 hour", lookback: "1 hour", dataSources: ["CommonSecurityLog"],
    falsePositives: ["The nightly Veeam offsite copy from KC-BKP01 to the contracted repository"],
  },
];

const HUNTS: HuntingQuery[] = [
  {
    id: "hunt-vpn-sources", name: "VPN tunnels by user and remote address",
    description: "Every SSL VPN tunnel, by user and the public address it came from, with the first and last time seen. New addresses for a user stand out; hosting providers look like any other address here.",
    tactics: ["InitialAccess"], techniques: ["T1133", "T1078"], dataSources: ["CommonSecurityLog"],
    query: [
      "CommonSecurityLog",
      "| where DeviceVendor == \"Fortinet\" and DeviceEventClassID == \"39947\"",
      "| parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" *",
      "| summarize Tunnels = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by DestinationUserName, RemoteAddr",
      "| sort by DestinationUserName asc, First asc",
    ].join("\n"),
  },
  {
    id: "hunt-rc4-tickets", name: "RC4 service tickets",
    description: "Kerberos service tickets issued with RC4 (0x17). Since the 2026 hardening a domain controller issues RC4 only to accounts set to ask for it.",
    tactics: ["CredentialAccess"], techniques: ["T1558.003"], dataSources: ["SecurityEvent"],
    query: [
      "SecurityEvent",
      "| where EventID == 4769 and TicketEncryptionType == \"0x17\"",
      "| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, TicketOptions",
    ].join("\n"),
  },
  {
    id: "hunt-service-logons", name: "Service account logons by type and host",
    description: "Every logon of an account whose name starts with svc_, by logon type and host. Service accounts usually log on one way, on a few hosts.",
    tactics: ["LateralMovement", "DefenseEvasion"], techniques: ["T1078.002"], dataSources: ["SecurityEvent"],
    query: [
      "SecurityEvent",
      "| where EventID == 4624 and TargetUserName startswith \"svc_\"",
      "| summarize Logons = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by TargetUserName, LogonType, Computer",
      "| sort by TargetUserName asc, LogonType asc",
    ].join("\n"),
  },
  {
    id: "hunt-archivers", name: "Archivers and sync tools on servers",
    description: "Archive and file sync tools started on a server. Many are routine (log rotation, backups); read the command lines.",
    tactics: ["Collection", "Exfiltration"], techniques: ["T1560.001", "T1567.002"], dataSources: ["DeviceProcessEvents"],
    query: [
      "DeviceProcessEvents",
      "| where FileName in~ (\"rar.exe\", \"winrar.exe\", \"7z.exe\", \"rclone.exe\", \"winscp.exe\", \"filezilla.exe\")",
      "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine",
      "| sort by Timestamp asc",
    ].join("\n"),
  },
];

// ─── Alerts ──────────────────────────────────────────────────────────────────

const SENTINEL = "Azure Sentinel";
const MDE = "Microsoft Defender Advanced Threat Protection";
const veeamQuery = (d: number) => `CommonSecurityLog\n| where DeviceEventClassID == "00013" and SourceIP == "10.73.1.30" and SentBytes > 3000000000\n| where TimeGenerated between (datetime(2026-11-${String(d).padStart(2, "0")}T00:00:00Z) .. 1d)\n| project TimeGenerated, SourceIP, DestinationIP, DestinationPort, SentBytes, AdditionalExtensions`;
const veeamAlert = (id: string, d: number): SentinelAlert => ({
  id, name: "Large upload to an external address", severity: "Low", product: SENTINEL,
  description: `A single firewall session from 10.73.1.30 (KC-BKP01) sent more than 3 GB to ${veeamIp}.`,
  time: at(d, 3, 6, [41, 17, 53, 29][d - 8]), tactics: ["Exfiltration"], techniques: ["T1048"],
  entityIds: [E("host", "KC-BKP01"), E("ip", veeamIp)], ruleId: "rule-large-upload", query: veeamQuery(d),
});

const ALERTS: SentinelAlert[] = [
  {
    id: "a7302001-0b4e-4d1c-9e5a-7302000000a1", name: "Suspicious access to LSASS service", severity: "High", product: MDE,
    description: "A process on KC-FS02 created a memory dump of the LSASS process, which holds the credentials of signed-in users. The attack surface reduction rule that blocks credential theft from LSASS is in audit mode on this server: the activity was detected, not blocked.",
    time: at(10, 23, 59, 2), tactics: ["CredentialAccess"], techniques: ["T1003.001"],
    entityIds: [E("host", "KC-FS02"), E("account", "kc.support"), E("process", "rundll32.exe"), E("file", "lsass.dmp")],
    query: "DeviceProcessEvents\n| where DeviceName startswith \"kc-fs02\" and FileName =~ \"rundll32.exe\" and ProcessCommandLine has \"MiniDump\"\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName",
  },
  {
    id: "a7301001-2c5f-4e2d-8f6b-7301000000a2", name: "User added to sensitive group", severity: "Medium", product: SENTINEL,
    description: "svc_sqlbak added kc.support to Domain Admins on KC-DC01.",
    time: at(10, 23, 5, 12), tactics: ["Persistence", "PrivilegeEscalation"], techniques: ["T1098"],
    entityIds: [E("host", "KC-DC01"), E("account", "svc_sqlbak"), E("account", "kc.support")], ruleId: "rule-sensitive-group",
    query: "SecurityEvent\n| where Computer startswith \"KC-DC01\" and EventID == 4728 and TargetUserName == \"Domain Admins\"\n| project TimeGenerated, Computer, SubjectUserName, TargetUserName, MemberName, MemberSid",
  },
  {
    id: "a7301002-2c5f-4e2d-8f6b-7301000000a3", name: "ntdsutil install-from-media copy on a domain controller", severity: "High", product: SENTINEL,
    description: "ntdsutil.exe ran an IFM create command on KC-DC01 as svc_sqlbak.",
    time: at(10, 23, 9, 50), tactics: ["CredentialAccess"], techniques: ["T1003.003"],
    entityIds: [E("host", "KC-DC01"), E("account", "svc_sqlbak"), E("process", "ntdsutil.exe")], ruleId: "rule-ntds-ifm",
    query: "DeviceProcessEvents\n| where DeviceName startswith \"kc-dc01\" and FileName =~ \"ntdsutil.exe\"\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName",
  },
  {
    id: "a7303001-3d6a-4f3e-907c-7303000000a4", name: "Unsanctioned remote tool installed", severity: "Low", product: SENTINEL,
    description: "A service named AnyDesk was installed on KC-P2-SUP01 by m.hesketh, starting automatically.",
    time: at(11, 0, 5, 12), tactics: ["Persistence", "CommandAndControl"], techniques: ["T1219", "T1543.003"],
    entityIds: [E("host", "KC-P2-SUP01"), E("account", "m.hesketh"), E("file", "AnyDesk.exe")], ruleId: "rule-remote-tool",
    query: "SecurityEvent\n| where EventID == 4697 and ServiceFileName has \"AnyDesk\"\n| project TimeGenerated, Computer, SubjectUserName, ServiceName, ServiceFileName, ServiceType, ServiceStartType, ServiceAccount",
  },
  {
    id: "a7304001-4e7b-4a4f-a18d-7304000000a5", name: "Internal host sweeping many hosts", severity: "Medium", product: SENTINEL,
    description: "KC-SCAN01 connected to more than 50 different internal addresses within ten minutes.",
    time: at(10, 21, 11, 30), tactics: ["Discovery"], techniques: ["T1046"],
    entityIds: [E("host", "KC-SCAN01"), E("account", "svc_vulnscan")], ruleId: "rule-internal-sweep",
    query: "DeviceNetworkEvents\n| where DeviceName startswith \"kc-scan01\" and RemoteIP startswith \"10.\"\n| summarize Hosts = dcount(RemoteIP), Ports = make_set(RemotePort), First = min(Timestamp), Last = max(Timestamp) by DeviceName, InitiatingProcessFileName",
  },
  veeamAlert("a7305001-5f8c-4b50-b29e-7305000000a6", 11),
  {
    id: "a7298001-6a9d-4c61-83af-7298000000a7", name: "Password spray against VPN portal", severity: "Medium", product: SENTINEL,
    description: `${sprayIp} failed to log in to the SSL VPN with 10 or more different user names within one hour.`,
    time: at(9, 1, 25, 7), tactics: ["CredentialAccess"], techniques: ["T1110.003"],
    entityIds: [E("ip", sprayIp), ...sprayNames.map(n => E("account", n))], ruleId: "rule-vpn-spray",
    query: `CommonSecurityLog\n| where DeviceEventClassID == "39426" and AdditionalExtensions has "FTNTFGTremip=${sprayIp}"\n| project TimeGenerated, DeviceEventClassID, Activity, DestinationUserName, Message, AdditionalExtensions`,
  },
  veeamAlert("a7291001-7bae-4d72-94b0-7291000000a8", 8),
  veeamAlert("a7299001-8cbf-4e83-a5c1-7299000000a9", 9),
  veeamAlert("a7300001-9dc0-4f94-b6d2-7300000000aa", 10),
];
const A = (prefix: string) => ALERTS.find(a => a.id.startsWith(prefix))!;

// ─── Incidents ───────────────────────────────────────────────────────────────

const incident = (number: number, title: string, severity: SentinelIncident["severity"], created: string, alerts: SentinelAlert[], description: string, eventsQuery: string, eventCount: number): SentinelIncident => ({
  number, id: `inc-${number}`, title, severity, created, lastUpdate: alerts.reduce((m, a) => (a.time > m ? a.time : m), created),
  alertIds: alerts.map(a => a.id), entityIds: [...new Set(alerts.flatMap(a => a.entityIds))],
  tactics: [...new Set(alerts.flatMap(a => a.tactics))], techniques: [...new Set(alerts.flatMap(a => a.techniques))],
  products: [...new Set(alerts.map(a => a.product))], description, eventsQuery, eventCount,
});

const veeamCreated = (d: number) => at(d, 3, 9, [58, 34, 12, 47][d - 8]);
const veeamIncident = (number: number, d: number, alert: SentinelAlert) => incident(number, "Large outbound transfer from a server", "Low", veeamCreated(d), [alert],
  "One firewall session sent more than 3 GB to one external address.", veeamQuery(d), 5);

const INCIDENTS: SentinelIncident[] = [
  incident(7302, "Credential dumping on one endpoint", "High", at(10, 23, 59, 31), [A("a7302001")],
    "Defender for Endpoint detected a memory dump of LSASS on KC-FS02.",
    "DeviceProcessEvents\n| where DeviceName startswith \"kc-fs02\" and Timestamp between (datetime(2026-11-10T23:50:00Z) .. datetime(2026-11-11T00:00:00Z))\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine", 2),
  incident(7301, "Possible theft of the Active Directory database", "High", at(10, 23, 10, 4), [A("a7301001"), A("a7301002")],
    "Two detections on KC-DC01 within five minutes: a member added to Domain Admins, and an ntdsutil install-from-media copy.",
    "union (SecurityEvent | where Computer startswith \"KC-DC01\" and EventID in (4720, 4728)), (DeviceProcessEvents | where DeviceName startswith \"kc-dc01\" and FileName =~ \"ntdsutil.exe\")\n| project TimeGenerated, Computer, DeviceName, EventID, SubjectUserName, TargetUserName, ProcessCommandLine", 3),
  incident(7303, "Remote access software installed as a service", "Low", at(11, 0, 5, 40), [A("a7303001")],
    "A remote access tool not approved at Kittering was installed as a service.",
    "SecurityEvent\n| where EventID == 4697 and ServiceFileName has \"AnyDesk\"", 1),
  incident(7304, "Port sweep from an internal host", "Medium", at(10, 21, 12, 4), [A("a7304001")],
    "One internal device connected to more than 50 internal addresses within ten minutes.",
    "DeviceNetworkEvents\n| where DeviceName startswith \"kc-scan01\" and RemoteIP startswith \"10.\"\n| project Timestamp, DeviceName, RemoteIP, RemotePort, ActionType, InitiatingProcessFileName", 56),
  veeamIncident(7305, 11, A("a7305001")),
  incident(7298, "Multiple failed VPN sign-ins from one address", "Medium", at(9, 1, 25, 40), [A("a7298001")],
    "One remote address failed to log in to the SSL VPN with many user names.",
    `CommonSecurityLog\n| where DeviceEventClassID == "39426" and AdditionalExtensions has "FTNTFGTremip=${sprayIp}"\n| project TimeGenerated, DestinationUserName, Activity, Message`, 44),
  veeamIncident(7291, 8, A("a7291001")),
  veeamIncident(7299, 9, A("a7299001")),
  veeamIncident(7300, 10, A("a7300001")),
];

const backupClosed = (d: number, comment: string): IncidentState => ({
  status: "Closed", owner: "G. Pryor", severity: "Low",
  classification: "Benign Positive - suspicious but expected",
  closingComment: comment,
  comments: [], bookmarks: [], tasks: [],
  activity: [
    { at: veeamCreated(d), actor: "XDR", text: "Incident created" },
    { at: at(d === 8 ? 9 : d, 8, 12), actor: "G. Pryor", text: "Closed as Benign Positive - suspicious but expected" },
  ],
});

const STATES: Record<string, IncidentState> = {
  "inc-7298": {
    status: "Closed", owner: "G. Pryor", severity: "Medium",
    classification: "Benign Positive - suspicious but expected",
    closingComment: "No successful logon from the address, blocked by lockout policy.",
    comments: [], bookmarks: [], tasks: [],
    activity: [
      { at: at(9, 1, 25, 40), actor: "XDR", text: "Incident created" },
      { at: at(9, 9, 31), actor: "G. Pryor", text: "Assigned to G. Pryor, status Active" },
      { at: at(9, 9, 40), actor: "G. Pryor", text: "Closed as Benign Positive - suspicious but expected" },
    ],
  },
  "inc-7291": backupClosed(8, "Veeam offsite copy to Cobbold Hosting (192.0.2.157), per the backup policy. Same destination and size every night."),
  "inc-7299": backupClosed(9, "Veeam offsite copy to Cobbold Hosting, per the backup policy."),
  "inc-7300": backupClosed(10, "Veeam offsite copy to Cobbold Hosting, per the backup policy."),
};

// ─── Tables the console adds ─────────────────────────────────────────────────

const entityJson = (ids: string[]) => JSON.stringify(ids.map(id => ENTITIES.find(e => e.id === id)).filter(Boolean).map(e => {
  const x = e as SentinelEntity;
  if (x.kind === "account") return { Type: "account", Name: x.name, NTDomain: "KITTERING" };
  if (x.kind === "ip") return { Type: "ip", Address: x.name };
  if (x.kind === "host") return { Type: "host", HostName: x.name, DnsDomain: "kittering.example" };
  return { Type: x.kind, Name: x.name };
}));

const ALERT_TABLE: MissionTable = {
  name: "SecurityAlert",
  columns: [
    { name: "TimeGenerated", type: "datetime" }, { name: "AlertName", type: "string" }, { name: "AlertSeverity", type: "string" },
    { name: "ProductName", type: "string" }, { name: "ProviderName", type: "string" }, { name: "SystemAlertId", type: "string" },
    { name: "Description", type: "string" }, { name: "Tactics", type: "string" }, { name: "Techniques", type: "string" },
    { name: "Entities", type: "string" }, { name: "Status", type: "string" },
  ],
  rows: ALERTS.map(a => ({
    TimeGenerated: a.time, AlertName: a.name, AlertSeverity: a.severity, ProductName: a.product, ProviderName: a.product === MDE ? "MDATP" : "ASI Scheduled Alerts",
    SystemAlertId: a.id, Description: a.description, Tactics: a.tactics.join(", "), Techniques: JSON.stringify(a.techniques),
    Entities: entityJson(a.entityIds), Status: "New",
  })),
};

const INCIDENT_TABLE: MissionTable = {
  name: "SecurityIncident",
  columns: [
    { name: "TimeGenerated", type: "datetime" }, { name: "IncidentNumber", type: "int" }, { name: "Title", type: "string" },
    { name: "Severity", type: "string" }, { name: "Status", type: "string" }, { name: "Classification", type: "string" },
    { name: "Owner", type: "dynamic" }, { name: "AlertIds", type: "dynamic" }, { name: "CreatedTime", type: "datetime" },
    { name: "LastModifiedTime", type: "datetime" },
  ],
  rows: INCIDENTS.map(i => {
    const s = STATES[i.id];
    return {
      TimeGenerated: i.created, IncidentNumber: i.number, Title: i.title, Severity: i.severity, Status: s?.status ?? "New",
      Classification: s?.classification?.split(" - ")[0].replace(/\s+/g, "") ?? "", Owner: { assignedTo: s?.owner ?? null },
      AlertIds: i.alertIds, CreatedTime: i.created, LastModifiedTime: i.lastUpdate,
    };
  }),
};

export const NIGHT_SHIFT_CONSOLE: MissionConsole = {
  id: "night-shift",
  dataset: "night-shift",
  name: "kittering-sentinel-prod",
  tables: [ALERT_TABLE, INCIDENT_TABLE],
  alerts: ALERTS,
  incidents: INCIDENTS,
  entities: Object.fromEntries(ENTITIES.map(e => [e.id, e])),
  rules: RULES,
  hunting: HUNTS,
  states: STATES,
  people: ["G. Pryor", "R. Okonedo", "K. Lisle"],
};
