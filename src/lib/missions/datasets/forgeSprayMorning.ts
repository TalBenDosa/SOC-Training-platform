/**
 * Detection Forge, room "forge-spray-morning" (NexaCorp, fictional): one day of Entra ID sign-ins
 * in Microsoft Sentinel. Native Log Analytics tables and columns: SigninLogs (interactive),
 * AADNonInteractiveUserSignInLogs (token refreshes; DeviceDetail is a string in that table) and
 * AuditLogs. ResultType is a string, as in Sentinel. Fictional values only (nexacorp.example,
 * RFC 5737 addresses).
 *
 * The noise is a helpdesk reset morning: a password-age policy forced resets, and the helpdesk
 * reset accounts by phone from 07:00. After a reset, every refresh token issued before it is
 * revoked, so devices fail token refreshes (50173, non-interactive) and browser sessions are
 * rejected (50133, interactive); people type the old password (50126) and then get in (0).
 *
 * Two copies from one generator. VISIBLE: the purple team's replay (27 accounts, one gets in, the last
 * two answered 50053 once Microsoft refused the address) and a slow spray nobody knew about (14 accounts). Look-alikes: the HQ and
 * warehouse egress (many accounts fail, nearly all then get in), the VPN (fewer than 10 accounts),
 * one mobile carrier address where 12 phone users hit 50133 and only one gets in from there.
 * SHADOW (the hidden day the grader also runs): other addresses and people; a spray answered mostly
 * with 50053 (Microsoft blocked the address), a spray that tries two passwords per account, a spray
 * with one success, a VPN with 12 failing accounts that all get in, and another carrier address.
 */
import type { MissionDataset, MissionTable } from "../types";

const DOMAIN = "nexacorp.example";
const u = (n: string) => `${n}@${DOMAIN}`;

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

const FIRST = ["amara", "ben", "chloe", "dev", "elena", "farid", "grace", "hiro", "isla", "jonas", "kemi", "liam", "maya", "nils", "olu", "priya", "quinn", "rosa", "sami", "tara", "umar", "vera", "wes", "xena", "yusuf", "zoe"];
const LAST = ["adeyemi", "brandt", "costa", "dubois", "evans", "farah", "gill", "hughes", "ito", "jensen", "khan", "lowe", "mensah", "novak", "obi", "patel", "reyes", "silva"];

const R = {
  ok: "",
  bad: "Error validating credentials due to invalid username or password.",
  locked: "Account is locked because user tried to sign in too many times with an incorrect user ID or password.",
  blockedIp: "Sign-in was blocked because it came from an IP address with malicious activity",
  session: "Session is invalid due to expiration or recent password change.",
  grant: "The provided grant has expired due to it being revoked, a fresh auth token is needed. The user might have changed or reset their password.",
};

const UA = {
  edge: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
  outlook: "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)",
  ios: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
  android: "Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
  firefox: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
  py: "python-requests/2.32.3",
  go: "Go-http-client/1.1",
  curl: "curl/8.9.1",
};

interface Spray {
  ip: string; loc: string; ua: string;
  /** Accounts tried, in the order tried. */
  count: number;
  /** Attempts per account (passwords tried). */
  tries: number;
  start: [number, number]; gapMin: number;
  /** How many of the accounts answered 50053 instead of 50126. */
  locked: number; lockedReason: "locked" | "blockedIp";
  /** Index of the account whose password worked (its last try is a success), or -1. */
  success: number;
}

interface Cast {
  seed: number;
  day: string;
  hq: string; branch: string; vpn: string;
  carriers: string[];
  /** The carrier address where a dozen phone users land after the resets. */
  carrierBusy: string;
  busyPhones: number;
  vpnResetUsers: number;
  resets: number;
  helpdesk: string[];
  sprays: Spray[];
  /** The account the first spray gets into (a service account with a weak password). */
  weak: string;
}

const VISIBLE: Cast = {
  seed: 17111, day: "2026-11-17",
  hq: "203.0.113.10", branch: "203.0.113.74", vpn: "198.51.100.20",
  carriers: ["198.51.100.161", "198.51.100.143", "198.51.100.152", "203.0.113.230"],
  carrierBusy: "198.51.100.161", busyPhones: 12, vpnResetUsers: 8, resets: 64,
  helpdesk: ["hd.okafor", "hd.lindgren"],
  weak: "svc.scanner",
  sprays: [
    { ip: "203.0.113.45", loc: "NL", ua: UA.firefox, count: 27, tries: 1, start: [6, 52], gapMin: 1.4, locked: 2, lockedReason: "blockedIp", success: 17 },
    { ip: "198.51.100.77", loc: "US", ua: UA.py, count: 14, tries: 1, start: [13, 10], gapMin: 11, locked: 0, lockedReason: "locked", success: -1 },
  ],
};

const SHADOW: Cast = {
  seed: 71117, day: "2026-11-17",
  hq: "203.0.113.12", branch: "203.0.113.80", vpn: "198.51.100.24",
  carriers: ["198.51.100.170", "198.51.100.133", "203.0.113.222", "203.0.113.241"],
  carrierBusy: "198.51.100.170", busyPhones: 13, vpnResetUsers: 12, resets: 71,
  helpdesk: ["hd.moreau", "hd.adeyemi"],
  weak: "svc.kiosk",
  sprays: [
    { ip: "203.0.113.140", loc: "DE", ua: UA.go, count: 12, tries: 1, start: [5, 40], gapMin: 2, locked: 9, lockedReason: "blockedIp", success: -1 },
    { ip: "198.51.100.230", loc: "US", ua: UA.py, count: 11, tries: 2, start: [10, 5], gapMin: 6, locked: 0, lockedReason: "locked", success: -1 },
    { ip: "203.0.113.201", loc: "FR", ua: UA.curl, count: 15, tries: 1, start: [15, 20], gapMin: 3, locked: 0, lockedReason: "locked", success: 9 },
  ],
};

function guid(r: () => number): string {
  const h = () => Math.floor(r() * 16).toString(16);
  const s = (n: number) => Array.from({ length: n }, h).join("");
  return `${s(8)}-${s(4)}-4${s(3)}-${"89ab"[Math.floor(r() * 4)]}${s(3)}-${s(12)}`;
}

function build(c: Cast): MissionDataset {
  const r = rng(c.seed);
  const t0 = Date.parse(`${c.day}T00:00:00Z`);
  const iso = (min: number) => new Date(t0 + Math.round(min * 60_000)).toISOString().replace(/\.\d{3}Z$/, "Z");

  // Staff: first.last, shuffled per copy so the same names do different things.
  const staff: string[] = [];
  for (const f of FIRST) for (const l of LAST) if (r() < 0.47) staff.push(`${f}.${l}`);
  for (let i = staff.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [staff[i], staff[j]] = [staff[j], staff[i]]; }

  const devices = new Map<string, string>();
  const dev = (who: string) => { if (!devices.has(who)) devices.set(who, guid(r)); return devices.get(who)!; };

  const signins: Record<string, unknown>[] = [];
  const tokens: Record<string, unknown>[] = [];
  const audit: Record<string, unknown>[] = [];

  type Kind = keyof typeof R;
  const code: Record<Kind, string> = { ok: "0", bad: "50126", locked: "50053", blockedIp: "50053", session: "50133", grant: "50173" };
  const si = (min: number, who: string, ip: string, kind: Kind, o: Record<string, unknown> = {}) => signins.push({
    TimeGenerated: iso(min), UserPrincipalName: u(who), AppDisplayName: "Office 365 Exchange Online", IPAddress: ip, Location: "GB",
    ResultType: code[kind], ResultDescription: R[kind], ClientAppUsed: "Browser", IsInteractive: true,
    AuthenticationRequirement: kind === "ok" ? "multiFactorAuthentication" : "singleFactorAuthentication",
    ConditionalAccessStatus: kind === "ok" ? "success" : "notApplied",
    DeviceDetail: { deviceId: dev(who), operatingSystem: "Windows 11", browser: "Edge 130.0.0", isCompliant: true, trustType: "Hybrid Azure AD joined" },
    UserAgent: UA.edge, CorrelationId: guid(r), ...o,
  });
  const tk = (min: number, who: string, ip: string, kind: Kind, o: Record<string, unknown> = {}) => tokens.push({
    TimeGenerated: iso(min), UserPrincipalName: u(who), AppDisplayName: "Microsoft Outlook", IPAddress: ip, Location: "GB",
    ResultType: code[kind], ResultDescription: R[kind], ClientAppUsed: "Mobile Apps and Desktop clients", IsInteractive: false,
    DeviceDetail: JSON.stringify({ deviceId: dev(who), operatingSystem: "Windows 11", isCompliant: true }),
    UserAgent: UA.outlook, CorrelationId: guid(r), ...o,
  });
  const phone = (who: string) => {
    const ios = r() < 0.6;
    return {
      UserAgent: ios ? UA.ios : UA.android, AppDisplayName: "Microsoft Outlook", ClientAppUsed: "Mobile Apps and Desktop clients",
      DeviceDetail: { deviceId: "", operatingSystem: ios ? "Ios 18.1" : "Android 14", browser: "", isCompliant: false },
      _dev: dev(who),
    };
  };
  const withoutDev = (o: Record<string, unknown>) => { const { _dev: _x, ...rest } = o; return rest; };

  // 1. An ordinary day: two to four good sign-ins each, from the offices, the VPN or home.
  for (const who of staff) {
    const n = 2 + Math.floor(r() * 3);
    for (let i = 0; i < n; i++) {
      const where = r();
      const ip = where < 0.55 ? c.hq : where < 0.75 ? c.branch : where < 0.88 ? c.vpn : `198.51.100.${100 + Math.floor(r() * 30)}`;
      si(7 * 60 + r() * 10 * 60, who, ip, "ok");
    }
    // Background token refreshes that just work.
    tk(6 * 60 + r() * 11 * 60, who, r() < 0.7 ? c.hq : c.branch, "ok");
  }

  // 2. Everyday typos: a handful of people mistype once and get in.
  for (const who of staff.slice(0, 9)) {
    const m = 8 * 60 + r() * 8 * 60;
    si(m, who, c.hq, "bad");
    si(m + 0.5, who, c.hq, "ok");
  }

  // 3. The reset morning. The helpdesk resets accounts by phone from 07:00.
  const resetUsers = staff.slice(20, 20 + c.resets);
  resetUsers.forEach((who, i) => {
    const at = 7 * 60 + i * (95 / c.resets) + r();
    audit.push({
      TimeGenerated: iso(at), OperationName: "Reset user password", Category: "UserManagement", Result: "success", ResultReason: "",
      InitiatedBy: { user: { userPrincipalName: u(c.helpdesk[i % c.helpdesk.length]), ipAddress: c.hq } },
      TargetResources: [{ userPrincipalName: u(who), type: "User", id: guid(r) }],
      LoggedByService: "Core Directory", CorrelationId: guid(r),
    });
    const site = i < c.vpnResetUsers ? c.vpn : i % 4 === 0 ? c.branch : c.hq;
    // Outlook on the laptop: its refresh token is revoked.
    for (let k = 0; k < 1 + Math.floor(r() * 3); k++) tk(at + 2 + k * 4 + r(), who, site, "grant");
    // The browser session is rejected, the old password is typed once or twice, then the new one works.
    si(at + 9 + r(), who, site, "session");
    const typos = site === c.vpn ? 1 + Math.floor(r() * 2) : Math.floor(r() * 3);
    for (let k = 0; k < typos; k++) si(at + 10 + k + r(), who, site, "bad");
    si(at + 13 + r(), who, site, "ok");
  });

  // 4. Phones. Most reset users carry Outlook mobile; it keeps refreshing a revoked token, then
  // the app asks the user to sign in again. A dozen of them sit behind one carrier address.
  const phoneUsers = resetUsers.slice(c.vpnResetUsers, c.vpnResetUsers + c.busyPhones + 24);
  phoneUsers.forEach((who, i) => {
    const ip = i < c.busyPhones ? c.carrierBusy : c.carriers[1 + (i % (c.carriers.length - 1))];
    const p = phone(who);
    const start = 7 * 60 + 20 + r() * 150;
    for (let k = 0; k < 3 + Math.floor(r() * 6); k++) {
      tk(start + k * (7 + r() * 5), who, ip, "grant", { ...withoutDev(p), DeviceDetail: JSON.stringify(p.DeviceDetail) });
    }
    si(start + 50 + r() * 20, who, ip, "session", withoutDev(p));
    if (r() < 0.4) si(start + 52 + r() * 20, who, ip, "session", withoutDev(p));
    // Only the first phone behind the busy address finishes signing in from there; the rest do it later on office Wi-Fi.
    if (i === 0) si(start + 75, who, ip, "ok", { ...withoutDev(p), AuthenticationRequirement: "multiFactorAuthentication", ConditionalAccessStatus: "success" });
    else si(start + 240 + r() * 120, who, c.hq, "ok");
  });

  // 5. The sprays: one source, many accounts, one or two tries each, ROPC from a script.
  const targets = staff.slice(110).concat(staff.slice(0, 110));
  let offset = 0;
  c.sprays.forEach((s, n) => {
    const list = targets.slice(offset, offset + s.count);
    offset += s.count + 3;
    if (s.success >= 0) list[s.success] = n === 0 ? c.weak : list[s.success];
    list.forEach((who, i) => {
      for (let t = 0; t < s.tries; t++) {
        const min = s.start[0] * 60 + s.start[1] + (i * s.tries + t) * s.gapMin + r() * 0.4;
        const last = t === s.tries - 1;
        const kind: Kind = last && i === s.success ? "ok" : i >= s.count - s.locked ? s.lockedReason : "bad";
        si(min, who, s.ip, kind, {
          Location: s.loc, AppDisplayName: "Microsoft Office", ClientAppUsed: "Mobile Apps and Desktop clients", UserAgent: s.ua,
          AuthenticationRequirement: "singleFactorAuthentication", ConditionalAccessStatus: kind === "ok" ? "success" : "notApplied",
          DeviceDetail: { deviceId: "", operatingSystem: "", browser: "", isCompliant: false },
        });
      }
    });
  });

  const byTime = (a: Record<string, unknown>, b: Record<string, unknown>) => String(a.TimeGenerated).localeCompare(String(b.TimeGenerated));
  return {
    now: `${c.day}T18:00:00Z`,
    tables: [
      { name: "SigninLogs", columns: SIGNIN_COLUMNS, rows: signins.sort(byTime) },
      { name: "AADNonInteractiveUserSignInLogs", columns: TOKEN_COLUMNS, rows: tokens.sort(byTime) },
      { name: "AuditLogs", columns: AUDIT_COLUMNS, rows: audit.sort(byTime) },
    ],
  };
}

const SIGNIN_COLUMNS: MissionTable["columns"] = [
  { name: "TimeGenerated", type: "datetime" }, { name: "UserPrincipalName", type: "string" }, { name: "AppDisplayName", type: "string" },
  { name: "IPAddress", type: "string" }, { name: "Location", type: "string" }, { name: "ResultType", type: "string" },
  { name: "ResultDescription", type: "string" }, { name: "ClientAppUsed", type: "string" }, { name: "IsInteractive", type: "bool" },
  { name: "AuthenticationRequirement", type: "string" }, { name: "ConditionalAccessStatus", type: "string" },
  { name: "DeviceDetail", type: "dynamic" }, { name: "UserAgent", type: "string" }, { name: "CorrelationId", type: "string" },
];

const TOKEN_COLUMNS: MissionTable["columns"] = [
  { name: "TimeGenerated", type: "datetime" }, { name: "UserPrincipalName", type: "string" }, { name: "AppDisplayName", type: "string" },
  { name: "IPAddress", type: "string" }, { name: "Location", type: "string" }, { name: "ResultType", type: "string" },
  { name: "ResultDescription", type: "string" }, { name: "ClientAppUsed", type: "string" }, { name: "IsInteractive", type: "bool" },
  { name: "DeviceDetail", type: "string" }, { name: "UserAgent", type: "string" }, { name: "CorrelationId", type: "string" },
];

const AUDIT_COLUMNS: MissionTable["columns"] = [
  { name: "TimeGenerated", type: "datetime" }, { name: "OperationName", type: "string" }, { name: "Category", type: "string" },
  { name: "Result", type: "string" }, { name: "ResultReason", type: "string" }, { name: "InitiatedBy", type: "dynamic" },
  { name: "TargetResources", type: "dynamic" }, { name: "LoggedByService", type: "string" }, { name: "CorrelationId", type: "string" },
];

export const FORGE_SPRAY_MORNING = { visible: () => build(VISIBLE), shadow: () => build(SHADOW) };

/** Facts the room's study step and tests rely on (visible copy). */
export const FORGE_SPRAY_FACTS = {
  replayIp: VISIBLE.sprays[0].ip,
  replayAccounts: VISIBLE.sprays[0].count,
  /** Accounts the replay got a wrong-password answer (50126) for: not the locked or refused ones, not the one that got in. */
  replayWrongPassword: VISIBLE.sprays[0].count - VISIBLE.sprays[0].locked - (VISIBLE.sprays[0].success >= 0 ? 1 : 0),
  weak: u(VISIBLE.weak),
  resets: VISIBLE.resets,
  sprayIps: VISIBLE.sprays.map(s => s.ip),
  shadowSprayIps: SHADOW.sprays.map(s => s.ip),
  busyCarrier: VISIBLE.carrierBusy,
  shadowBusyCarrier: SHADOW.carrierBusy,
};
