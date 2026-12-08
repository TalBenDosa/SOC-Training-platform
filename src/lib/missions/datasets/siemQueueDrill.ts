/**
 * Field drill "siem-queue-drill": NexaCorp's Microsoft Sentinel workspace on a Monday
 * morning, after a weekend of alerts. Native Log Analytics tables and column names:
 * SecurityIncident (one row per incident CHANGE: created, alert added, assigned,
 * closed, reopened), SecurityAlert (one row per alert) and SigninLogs (Entra ID
 * sign-ins). Fictional values only (nexacorp.example, documentation addresses).
 *
 * Two copies from one generator: VISIBLE (the evidence) and SHADOW (same tables and
 * shape, other incident states, another spray address and another noisy rule). A query
 * that answers by behaviour passes both; one that types in a value read from the
 * screen fails the shadow.
 *
 * Planted (visible copy):
 *  - 32 incidents over the weekend, 6 still New; one of them High (the spray). Another
 *    High incident is already Active with an owner.
 *  - One incident was closed as FalsePositive, then reopened (its last row is Active):
 *    counting rows instead of latest states overcounts both New and FalsePositive.
 *  - Sunday 23:12-23:49: one address fails against 23 accounts (mostly 50126, some
 *    50053 and 50034) and signs in to a 24th. Monday 08:0x: the office NAT shows a
 *    shift-change rush of mistypes followed by successes.
 *  - "Multiple failed sign-ins for one account" is the noisiest analytics rule.
 */
import type { MissionDataset, MissionTable } from "../types";

const NOW = "2026-11-23T08:30:00Z";
const NOW_MS = Date.parse(NOW);
const DOMAIN = "nexacorp.example";
const TENANT = "6f2c9d14-58a1-4e0b-9b7d-2a6e4f81c3d5";
const WORKSPACE = "b1e7c3a9-0d42-4f6e-8a15-7c9e2d4b6f03";

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const isoAt = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");
/** A UTC wall-clock moment in November 2026. */
const T = (day: number, hh: number, mm: number, ss = 0) => Date.UTC(2026, 10, day, hh, mm, ss);
const u = (name: string) => `${name}@${DOMAIN}`;

function guid(r: () => number): string {
  const h = () => Math.floor(r() * 16).toString(16);
  const s = (n: number) => Array.from({ length: n }, h).join("");
  return `${s(8)}-${s(4)}-4${s(3)}-${"89ab"[Math.floor(r() * 4)]}${s(3)}-${s(12)}`;
}

const STAFF = [
  "a.whitfield", "b.carvalho", "c.mbatha", "d.novak", "e.lindahl", "f.achterberg", "g.oyelowo", "h.sato", "i.marchetti", "j.kowalczyk",
  "k.osei", "l.brennan", "m.haddad", "n.petrova", "o.dubois", "p.akhtar", "q.nyberg", "r.lindqvist", "s.okafor", "t.varga",
  "u.fontaine", "v.rahman", "w.castillo", "x.holm", "y.tanaka", "z.ward", "a.moreau", "b.ilunga", "c.ferreira", "d.ahmadi",
  "e.kruger", "f.navarro", "g.iversen", "h.quinn",
];

// ─── Analytics rules ──────────────────────────────────────────────────────────

interface Rule { key: string; name: string; sev: "High" | "Medium" | "Low"; tactic: string; tech: string; desc: string }
const RULES: Record<string, Rule> = {
  spray: { key: "spray", name: "Password spray against Entra ID accounts", sev: "High", tactic: "CredentialAccess", tech: "T1110", desc: "One address failed to sign in to many different accounts within a short window." },
  fails: { key: "fails", name: "Multiple failed sign-ins for one account", sev: "Low", tactic: "CredentialAccess", tech: "T1110", desc: "Five or more failed sign-ins for one account within 10 minutes." },
  travel: { key: "travel", name: "Impossible travel between two sign-ins", sev: "Medium", tactic: "InitialAccess", tech: "T1078", desc: "Two successful sign-ins for one account from places too far apart for the time between them." },
  newCountry: { key: "newCountry", name: "Sign-in from a new country after failed attempts", sev: "Medium", tactic: "InitialAccess", tech: "T1078", desc: "A successful sign-in from a country not seen for the account in 30 days, after failed attempts." },
  forward: { key: "forward", name: "Mailbox forwarding rule to an external address", sev: "Medium", tactic: "Collection", tech: "T1114", desc: "An inbox rule or mailbox setting forwards mail outside the organization." },
  adminTool: { key: "adminTool", name: "Rare administration tool run on a server", sev: "Medium", tactic: "Execution", tech: "T1569", desc: "A remote administration tool ran on a server where it has not run in 30 days." },
  download: { key: "download", name: "Mass download from SharePoint", sev: "Medium", tactic: "Collection", tech: "T1530", desc: "One account downloaded an unusual number of files from SharePoint Online in one hour." },
  appCred: { key: "appCred", name: "Credential added to an application", sev: "High", tactic: "Persistence", tech: "T1098", desc: "A secret or certificate was added to an application registration." },
};

type Fate =
  | { kind: "new" }
  | { kind: "active"; owner: string; afterMin: number }
  | { kind: "closed"; owner: string; afterMin: number; cls: "TruePositive" | "FalsePositive" | "BenignPositive"; reason: string; comment: string }
  | { kind: "reopened"; owner: string; afterMin: number; reopenAfterMin: number };

interface IncidentSpec { num: number; rule: string; created: number; alerts: number; entity: string; fate: Fate }

interface Cast {
  seed: number;
  incidents: IncidentSpec[];
  spray: { ip: string; loc: string; victim: string; tried: string[] };
}

const ANALYST: Record<string, { name: string; upn: string }> = {
  oduya: { name: "Mira Oduya", upn: u("m.oduya") },
  brandvold: { name: "Tomas Brandvold", upn: u("t.brandvold") },
  ilunga: { name: "Benoit Ilunga", upn: u("b.ilunga.soc") },
};

const FP = (owner: string, afterMin: number, comment: string): Fate => ({ kind: "closed", owner, afterMin, cls: "FalsePositive", reason: "IncorrectAlertLogic", comment });
/** A false positive caused by wrong input data (here a carrier address the geolocation feed places abroad). */
const FP_DATA = (owner: string, afterMin: number, comment: string): Fate => ({ kind: "closed", owner, afterMin, cls: "FalsePositive", reason: "InaccurateData", comment });
const BP = (owner: string, afterMin: number, comment: string): Fate => ({ kind: "closed", owner, afterMin, cls: "BenignPositive", reason: "SuspiciousButExpected", comment });

const LOCKOUT_FP = "User mistyped after a password change; sign-ins from their usual device and address.";
const TRAVEL_FP = "Second location is the corporate VPN egress; same device id on both sign-ins.";

// ─── The two casts ───────────────────────────────────────────────────────────

const VISIBLE: Cast = {
  seed: 7001,
  spray: {
    ip: "203.0.113.58", loc: "NL", victim: "r.lindqvist",
    tried: ["a.whitfield", "b.carvalho", "c.mbatha", "d.novak", "e.lindahl", "g.oyelowo", "h.sato", "i.marchetti", "j.kowalczyk", "k.osei", "l.brennan", "m.haddad", "n.petrova", "o.dubois", "p.akhtar", "q.nyberg", "s.okafor", "t.varga", "admin", "helpdesk", "it.support", "v.rahman", "w.castillo"],
  },
  incidents: [
    { num: 4810, rule: "fails", created: T(20, 17, 12), alerts: 3, entity: "d.novak", fate: FP("oduya", 55, LOCKOUT_FP) },
    { num: 4811, rule: "adminTool", created: T(20, 18, 40), alerts: 1, entity: "NX-SRV-FS02", fate: BP("oduya", 80, "PsExec run by the server team under change CHG-20114.") },
    { num: 4812, rule: "travel", created: T(20, 21, 5), alerts: 1, entity: "p.akhtar", fate: FP("oduya", 40, TRAVEL_FP) },
    { num: 4813, rule: "fails", created: T(20, 23, 48), alerts: 4, entity: "h.sato", fate: FP("oduya", 70, LOCKOUT_FP) },
    { num: 4814, rule: "newCountry", created: T(21, 2, 17), alerts: 1, entity: "c.ferreira", fate: FP_DATA("oduya", 210, "Geolocation wrong: the new country is the mobile carrier's egress address; the user never left the UK and signed in from their usual phone.") },
    { num: 4815, rule: "fails", created: T(21, 6, 30), alerts: 2, entity: "y.tanaka", fate: FP("oduya", 60, LOCKOUT_FP) },
    { num: 4816, rule: "download", created: T(21, 9, 14), alerts: 1, entity: "w.castillo", fate: BP("oduya", 95, "Quarter-end archive copied to the team site by the records manager.") },
    { num: 4817, rule: "fails", created: T(21, 10, 2), alerts: 5, entity: "l.brennan", fate: FP("oduya", 45, LOCKOUT_FP) },
    { num: 4818, rule: "forward", created: T(21, 11, 37), alerts: 1, entity: "g.iversen", fate: { kind: "closed", owner: "oduya", afterMin: 150, cls: "TruePositive", reason: "SuspiciousActivity", comment: "Rule forwarded invoices to an outside mailbox after a phishing sign-in. Rule removed, sessions revoked, password reset." } },
    { num: 4819, rule: "fails", created: T(21, 13, 20), alerts: 3, entity: "f.navarro", fate: { kind: "reopened", owner: "oduya", afterMin: 35, reopenAfterMin: 1290 } },
    { num: 4820, rule: "travel", created: T(21, 14, 51), alerts: 2, entity: "e.kruger", fate: BP("oduya", 65, "Commuter on a train; mobile network egress in another region.") },
    { num: 4821, rule: "adminTool", created: T(21, 16, 3), alerts: 1, entity: "NX-SRV-SQL01", fate: BP("oduya", 50, "DBA ran the vendor's support tool during the maintenance window.") },
    { num: 4822, rule: "fails", created: T(21, 18, 25), alerts: 4, entity: "b.ilunga", fate: FP("oduya", 30, LOCKOUT_FP) },
    { num: 4823, rule: "newCountry", created: T(21, 20, 44), alerts: 1, entity: "x.holm", fate: FP_DATA("oduya", 85, "Geolocation wrong: carrier egress. The address belongs to the user's mobile carrier and is placed abroad by the geolocation feed; the user was at home on their own phone.") },
    { num: 4824, rule: "travel", created: T(21, 23, 9), alerts: 1, entity: "u.fontaine", fate: FP("brandvold", 520, TRAVEL_FP) },
    { num: 4825, rule: "fails", created: T(22, 2, 41), alerts: 3, entity: "z.ward", fate: FP("brandvold", 390, LOCKOUT_FP) },
    { num: 4826, rule: "appCred", created: T(22, 6, 18), alerts: 1, entity: "NexaCorp-Payroll-Connector", fate: { kind: "active", owner: "brandvold", afterMin: 25 } },
    { num: 4827, rule: "adminTool", created: T(22, 8, 52), alerts: 1, entity: "NX-SRV-APP03", fate: BP("brandvold", 70, "Scheduled patch job used the remote installer; matches the patch calendar.") },
    { num: 4828, rule: "fails", created: T(22, 10, 33), alerts: 5, entity: "a.moreau", fate: FP("brandvold", 40, LOCKOUT_FP) },
    { num: 4829, rule: "forward", created: T(22, 12, 6), alerts: 1, entity: "n.petrova", fate: { kind: "new" } },
    { num: 4830, rule: "download", created: T(22, 13, 47), alerts: 2, entity: "q.nyberg", fate: BP("brandvold", 60, "Migration of the project archive, ticket REQ-88213.") },
    { num: 4831, rule: "fails", created: T(22, 15, 19), alerts: 3, entity: "d.ahmadi", fate: { kind: "new" } },
    { num: 4832, rule: "travel", created: T(22, 16, 40), alerts: 1, entity: "o.dubois", fate: FP("brandvold", 35, TRAVEL_FP) },
    { num: 4833, rule: "forward", created: T(22, 18, 2), alerts: 1, entity: "j.kowalczyk", fate: { kind: "active", owner: "brandvold", afterMin: 20 } },
    { num: 4834, rule: "adminTool", created: T(22, 19, 30), alerts: 1, entity: "NX-SRV-FS02", fate: BP("brandvold", 45, "Backup operator restored a share with the vendor tool, ticket REQ-88240.") },
    { num: 4835, rule: "spray", created: T(22, 23, 20), alerts: 3, entity: "", fate: { kind: "new" } },
    { num: 4836, rule: "download", created: T(23, 0, 41), alerts: 1, entity: "m.haddad", fate: { kind: "active", owner: "brandvold", afterMin: 15 } },
    { num: 4837, rule: "travel", created: T(23, 2, 8), alerts: 1, entity: "i.marchetti", fate: BP("brandvold", 50, "Traveler on a night flight; second sign-in from the airline Wi-Fi.") },
    { num: 4838, rule: "fails", created: T(23, 4, 55), alerts: 4, entity: "k.osei", fate: { kind: "new" } },
    { num: 4839, rule: "fails", created: T(23, 5, 44), alerts: 2, entity: "t.varga", fate: FP("brandvold", 30, LOCKOUT_FP) },
    { num: 4840, rule: "travel", created: T(23, 6, 31), alerts: 1, entity: "h.quinn", fate: { kind: "new" } },
    { num: 4841, rule: "fails", created: T(23, 7, 48), alerts: 3, entity: "s.okafor", fate: { kind: "new" } },
  ],
};

/** The shadow: same shape, other states, another spray, and the travel rule as the noisy one. */
function shadowIncidents(): IncidentSpec[] {
  const out = VISIBLE.incidents.map(i => ({ ...i }));
  const set = (num: number, patch: Partial<IncidentSpec>) => Object.assign(out.find(i => i.num === num)!, patch);
  set(4829, { fate: FP("brandvold", 40, "Forward to the user's own second mailbox, approved exception EXC-311.") });
  set(4831, { fate: FP("brandvold", 25, LOCKOUT_FP) });
  set(4827, { fate: { kind: "new" } });
  set(4832, { fate: { kind: "new" } });
  set(4839, { fate: { kind: "new" } });
  // The travel rule fires in bursts in this copy; the lockout rule is quieter.
  for (const i of out) {
    if (i.rule === "travel") i.alerts = 6 + (i.num % 4);
    if (i.rule === "fails") i.alerts = 1;
  }
  return out;
}
const SHADOW: Cast = {
  seed: 9113,
  spray: {
    ip: "198.51.100.177", loc: "DE", victim: "f.achterberg",
    tried: ["a.whitfield", "c.mbatha", "e.lindahl", "g.oyelowo", "i.marchetti", "k.osei", "m.haddad", "o.dubois", "q.nyberg", "s.okafor", "u.fontaine", "w.castillo", "y.tanaka", "a.moreau", "c.ferreira", "e.kruger", "g.iversen", "root", "administrator", "x.holm", "z.ward", "b.carvalho", "d.novak"],
  },
  incidents: shadowIncidents(),
};

// ─── SigninLogs ───────────────────────────────────────────────────────────────

const SIGNIN_COLUMNS: MissionTable["columns"] = [
  { name: "TimeGenerated", type: "datetime" },
  { name: "UserPrincipalName", type: "string" },
  { name: "AppDisplayName", type: "string" },
  { name: "IPAddress", type: "string" },
  { name: "Location", type: "string" },
  { name: "ResultType", type: "string" },
  { name: "ResultDescription", type: "string" },
  { name: "ClientAppUsed", type: "string" },
  { name: "AuthenticationRequirement", type: "string" },
  { name: "ConditionalAccessStatus", type: "string" },
  { name: "DeviceDetail", type: "dynamic" },
  { name: "UserAgent", type: "string" },
  { name: "CorrelationId", type: "string" },
];

const APPS = ["Office 365 Exchange Online", "Microsoft Teams", "Office 365 SharePoint Online", "Microsoft Office", "My Apps"];
const UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";
const UA_SPRAY = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36";
const RESULT: Record<string, string> = {
  "0": "",
  "50126": "Error validating credentials due to invalid username or password.",
  // 50053 has two documented causes; one attempt per account cannot lock it, so here it is Entra's
  // default protection refusing an address with malicious activity, whatever the password.
  "50053": "Sign-in was blocked because it came from an IP address with malicious activity.",
  "50034": "The user account does not exist in the directory. To sign into this application, the account must be added to the directory.",
};

function signins(c: Cast): Record<string, unknown>[] {
  const r = rng(c.seed);
  const int = (a: number, b: number) => a + Math.floor(r() * (b - a + 1));
  const rows: Record<string, unknown>[] = [];
  const devices = new Map<string, string>();
  const deviceOf = (who: string) => { if (!devices.has(who)) devices.set(who, guid(r)); return devices.get(who)!; };
  const row = (ms: number, who: string, ip: string, loc: string, result: keyof typeof RESULT, o: Partial<Record<string, unknown>> = {}) => rows.push({
    TimeGenerated: isoAt(ms), UserPrincipalName: u(who), AppDisplayName: APPS[Math.floor(r() * APPS.length)], IPAddress: ip, Location: loc,
    ResultType: result, ResultDescription: RESULT[result], ClientAppUsed: "Browser",
    AuthenticationRequirement: result === "0" ? "multiFactorAuthentication" : "singleFactorAuthentication",
    ConditionalAccessStatus: result === "0" ? "success" : "notApplied",
    DeviceDetail: { deviceId: deviceOf(who), operatingSystem: "Windows 11", browser: "Edge 131.0.0", isCompliant: true },
    UserAgent: UA_EDGE, CorrelationId: guid(r), ...o,
  });

  // Weekend background: people on their laptops from home and from the office.
  for (const who of STAFF) {
    const n = int(2, 6);
    for (let i = 0; i < n; i++) {
      const ms = T(20, 17, 0) + int(0, 60 * 62) * 60_000;
      const home = r() < 0.6;
      row(ms, who, home ? `198.51.100.${20 + int(0, 40)}` : "198.51.100.10", "GB", "0");
    }
  }
  // A few honest mistakes over the weekend, each followed by a success.
  for (let i = 0; i < 9; i++) {
    const who = STAFF[int(0, STAFF.length - 1)];
    const ms = T(21, 8, 0) + int(0, 40 * 60) * 60_000;
    const ip = `198.51.100.${20 + int(0, 40)}`;
    row(ms, who, ip, "GB", "50126");
    row(ms + int(20, 90) * 1000, who, ip, "GB", "0");
  }
  // Monday 08:0x at the office: the shift change, mistypes then successes, from the office NAT.
  STAFF.slice(5, 16).forEach((who, i) => {
    const ms = T(23, 8, i % 9, 10 + i * 3);
    row(ms, who, "198.51.100.10", "GB", "50126");
    row(ms + int(30, 80) * 1000, who, "198.51.100.10", "GB", "0");
    row(ms + int(400, 900) * 1000, who, "198.51.100.10", "GB", "0");
  });

  // Sunday night: the spray. One attempt per name, a few seconds to a minute apart.
  const s = c.spray;
  let ms = T(22, 23, 12, 7);
  const sprayRow = (who: string, result: keyof typeof RESULT) => row(ms, who, s.ip, s.loc, result, {
    AppDisplayName: "Office 365 Exchange Online", ClientAppUsed: "Browser", UserAgent: UA_SPRAY,
    DeviceDetail: { deviceId: "", operatingSystem: "Windows 10", browser: "Chrome 118.0.0", isCompliant: false },
  });
  s.tried.forEach((who, i) => {
    const exists = STAFF.includes(who);
    sprayRow(who, !exists ? "50034" : i % 7 === 3 ? "50053" : "50126");
    ms += int(40, 110) * 1000;
  });
  sprayRow(s.victim, "0");
  rows[rows.length - 1].AuthenticationRequirement = "singleFactorAuthentication";
  rows[rows.length - 1].ConditionalAccessStatus = "notApplied";

  return rows.sort((a, b) => String(a.TimeGenerated).localeCompare(String(b.TimeGenerated)));
}

// ─── SecurityAlert and SecurityIncident ──────────────────────────────────────

const ALERT_COLUMNS: MissionTable["columns"] = [
  { name: "TimeGenerated", type: "datetime" },
  { name: "DisplayName", type: "string" },
  { name: "AlertName", type: "string" },
  { name: "AlertSeverity", type: "string" },
  { name: "Description", type: "string" },
  { name: "ProviderName", type: "string" },
  { name: "VendorName", type: "string" },
  { name: "ProductName", type: "string" },
  { name: "SystemAlertId", type: "string" },
  { name: "Status", type: "string" },
  { name: "CompromisedEntity", type: "string" },
  { name: "Tactics", type: "string" },
  { name: "Techniques", type: "string" },
  { name: "StartTime", type: "datetime" },
  { name: "EndTime", type: "datetime" },
  { name: "IsIncident", type: "bool" },
];

const INCIDENT_COLUMNS: MissionTable["columns"] = [
  { name: "TimeGenerated", type: "datetime" },
  { name: "IncidentName", type: "string" },
  { name: "IncidentNumber", type: "int" },
  { name: "Title", type: "string" },
  { name: "Description", type: "string" },
  { name: "Severity", type: "string" },
  { name: "Status", type: "string" },
  { name: "Classification", type: "string" },
  { name: "ClassificationReason", type: "string" },
  { name: "ClassificationComment", type: "string" },
  { name: "Owner", type: "dynamic" },
  { name: "ProviderName", type: "string" },
  { name: "ProviderIncidentId", type: "string" },
  { name: "CreatedTime", type: "datetime" },
  { name: "FirstActivityTime", type: "datetime" },
  { name: "LastActivityTime", type: "datetime" },
  { name: "FirstModifiedTime", type: "datetime" },
  { name: "LastModifiedTime", type: "datetime" },
  { name: "ClosedTime", type: "datetime" },
  { name: "AlertIds", type: "dynamic" },
  { name: "RelatedAnalyticRuleIds", type: "dynamic" },
  { name: "AdditionalData", type: "dynamic" },
  { name: "IncidentUrl", type: "string" },
];

function alertsAndIncidents(c: Cast, spray: { start: number; end: number }) {
  const r = rng(c.seed + 1);
  const int = (a: number, b: number) => a + Math.floor(r() * (b - a + 1));
  const ruleIds = Object.fromEntries(Object.keys(RULES).map(k => [k, guid(r)]));
  const alerts: Record<string, unknown>[] = [];
  const incidents: Record<string, unknown>[] = [];
  const noOwner = { objectId: null, email: null, assignedTo: null, userPrincipalName: null };
  const ownerOf = (key: string) => ({ objectId: guid(rng(key.length * 977)), email: ANALYST[key].upn, assignedTo: ANALYST[key].name, userPrincipalName: ANALYST[key].upn });

  for (const inc of c.incidents) {
    const rule = RULES[inc.rule];
    const name = guid(r);
    // The alerts, a few minutes to an hour apart; the incident is created with the first.
    const alertTimes: number[] = [];
    // The spray rule runs every 10 minutes over the last 10 minutes, so its alerts fall inside the
    // spray and each one's StartTime/EndTime is the first/last spray sign-in it saw. (The generator is
    // still drawn from the same way for it, so every other incident keeps its values.)
    const isSpray = inc.rule === "spray";
    let at = inc.created - int(20, 90) * 1000;
    for (let i = 0; i < inc.alerts; i++) { if (at < NOW_MS - 120_000) alertTimes.push(at); const step = int(4, 55); at += (isSpray ? 10 : step) * 60_000; }
    const ids = alertTimes.map(t => {
      const id = guid(r);
      let start = t - int(5, 30) * 60_000, end = t - int(0, 4) * 60_000;
      if (isSpray) { start = Math.max(spray.start, t - 10 * 60_000); end = Math.min(spray.end, end); }
      alerts.push({
        TimeGenerated: isoAt(t), DisplayName: rule.name, AlertName: rule.name, AlertSeverity: rule.sev, Description: rule.desc,
        ProviderName: "ASI Scheduled Alerts", VendorName: "Microsoft", ProductName: "Azure Sentinel", SystemAlertId: id, Status: "New",
        CompromisedEntity: inc.entity ? (inc.entity.includes(".") && !inc.entity.startsWith("NX-") ? u(inc.entity) : inc.entity) : "",
        Tactics: rule.tactic, Techniques: `["${rule.tech}"]`, StartTime: isoAt(start), EndTime: isoAt(end), IsIncident: false,
      });
      return id;
    });
    const firstActivity = isoAt(Date.parse(String(alerts[alerts.length - ids.length].StartTime)));
    // FirstModifiedTime is the first change someone made (Microsoft's time-to-triage metric is
    // FirstModifiedTime - CreatedTime), so it stays empty until the incident is first assigned.
    // Computed here without drawing from the generator, so every other value keeps its place.
    let firstModified: number | null = null;
    const base = (t: number, n: number) => ({
      IncidentName: name, IncidentNumber: inc.num, Title: rule.name, Description: rule.desc, Severity: rule.sev,
      ProviderName: "Azure Sentinel", ProviderIncidentId: String(inc.num), CreatedTime: isoAt(inc.created), FirstActivityTime: firstActivity,
      LastActivityTime: String(alerts[alerts.length - ids.length + n - 1].EndTime), FirstModifiedTime: firstModified === null || t < firstModified ? null : isoAt(firstModified), LastModifiedTime: isoAt(t),
      AlertIds: ids.slice(0, n), RelatedAnalyticRuleIds: [ruleIds[inc.rule]],
      IncidentUrl: `https://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/subscriptions/0d7e5b21-93c4-4a8f-b6e2-1f0c9a7d3e58/resourceGroups/rg-nx-soc/providers/Microsoft.OperationalInsights/workspaces/law-nx-sentinel/providers/Microsoft.SecurityInsights/Incidents/${name}`,
    });
    const extra = (n: number) => ({ alertsCount: n, bookmarksCount: 0, commentsCount: 0, alertProductNames: ["Azure Sentinel"], tactics: [rule.tactic], techniques: [rule.tech] });
    const push = (t: number, n: number, o: Record<string, unknown>) => {
      if (t > NOW_MS) return;
      incidents.push({ TimeGenerated: isoAt(t), ...base(t, n), Status: "New", Classification: "", ClassificationReason: "", ClassificationComment: "", Owner: noOwner, ClosedTime: null, AdditionalData: extra(n), ...o });
    };
    // Created, then one row per alert added.
    alertTimes.forEach((t, i) => push(i === 0 ? inc.created : t + int(20, 90) * 1000, i + 1, {}));
    const n = alertTimes.length;
    const lastAlert = alertTimes[n - 1] + 120_000;
    const f = inc.fate;
    if (f.kind === "active" || f.kind === "closed" || f.kind === "reopened") {
      const tAssign = Math.max(inc.created + f.afterMin * 30_000, lastAlert);
      firstModified = tAssign;
      push(tAssign, n, { Status: "Active", Owner: ownerOf(f.owner) });
      if (f.kind === "closed" || f.kind === "reopened") {
        const tClose = Math.max(inc.created + f.afterMin * 60_000, tAssign + 300_000);
        const cls = f.kind === "closed" ? f : { cls: "FalsePositive", reason: "IncorrectAlertLogic", comment: LOCKOUT_FP };
        push(tClose, n, { Status: "Closed", Owner: ownerOf(f.owner), Classification: cls.cls, ClassificationReason: cls.reason, ClassificationComment: cls.comment, ClosedTime: isoAt(tClose) });
        if (f.kind === "reopened") {
          // Reopened by an analyst: Active again with no classification. ClosedTime keeps the last
          // closure ("when the incident was last closed", SecurityIncident schema).
          const tRe = inc.created + f.reopenAfterMin * 60_000;
          push(tRe, n, { Status: "Active", Owner: ownerOf("brandvold"), ClosedTime: isoAt(tClose) });
        }
      }
    }
  }
  const byTime = (a: Record<string, unknown>, b: Record<string, unknown>) => String(a.TimeGenerated).localeCompare(String(b.TimeGenerated));
  return { alerts: alerts.sort(byTime), incidents: incidents.sort(byTime) };
}

function build(c: Cast): MissionDataset {
  const signinRows = signins(c);
  const sprayTimes = signinRows.filter(x => x.IPAddress === c.spray.ip).map(x => Date.parse(String(x.TimeGenerated)));
  const { alerts, incidents } = alertsAndIncidents(c, { start: Math.min(...sprayTimes), end: Math.max(...sprayTimes) });
  const tenant = (rows: Record<string, unknown>[]) => rows.map(x => ({ TenantId: TENANT, ...x }));
  return {
    now: NOW,
    tables: [
      { name: "SecurityIncident", columns: [{ name: "TenantId", type: "string" }, ...INCIDENT_COLUMNS], rows: tenant(incidents) },
      { name: "SecurityAlert", columns: [{ name: "TenantId", type: "string" }, ...ALERT_COLUMNS], rows: tenant(alerts) },
      { name: "SigninLogs", columns: SIGNIN_COLUMNS, rows: signinRows },
    ],
  };
}

export const SIEM_QUEUE_DRILL = { visible: () => build(VISIBLE), shadow: () => build(SHADOW) };

/** The planted values, for the room's tests. Visible copy unless named. */
export const SIEM_QUEUE_DRILL_FACTS = { spray: VISIBLE.spray, shadowSpray: SHADOW.spray, workspace: WORKSPACE, u };
