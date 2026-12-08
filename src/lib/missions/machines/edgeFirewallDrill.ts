/**
 * Drill image "edge-firewall-drill": one night of forward-traffic logs from
 * GlobalLogis's edge FortiGate (FGT-GL-EDGE01, FortiOS 7.4), mounted read-only on
 * the analysis workstation at /cases/edge-firewall-drill. EVIDENCE ONLY: it ships to
 * the browser, so nothing here names an answer; the questions live in
 * src/lib/missions/rooms/edgeFirewallDrill.ts.
 *
 * Format: FortiOS's own key=value log lines as the unit writes them (header
 * date/time/devname/devid/eventtime/tz/logid/type/subtype/level/vd, then the
 * traffic/forward body). Strings are double-quoted, integers and addresses are not,
 * and keys with no value are left out (docs/log-schemas/fw-fortigate.md). One line
 * per session, written when the session ends, so the file is in end-time order.
 *
 * The night (local time, tz +0100), 23 Nov 20:00 to 24 Nov 06:30:
 *  - background: night-shift warehouse and dispatch PCs on the web, the domain
 *    controllers' DNS and NTP, the WMS calling partner APIs, the customer tracking
 *    portal and the mail relay in the DMZ, an IT admin on a vendor portal at 20:3x,
 *    the scheduled offsite backup at 01:00 (the README names it), and the internet's
 *    usual knocking on the DMZ addresses, denied by policy 99.
 *  - 23:3x: one internet address sweeps the portal's address across many ports
 *    (some twice); one port answers; later a real HTTPS request from it.
 *  - 01:0x: a warehouse PC tries SMB (tcp/445) to many internet addresses; policy 7 denies.
 *  - all night: a dispatch PC calls one internet address on tcp/8443 about every
 *    ten minutes; at 03:1x the same PC sends one long upload to another address.
 */
import type { MachineFile, MachineImage } from "@/lib/machine/types";

const BASE = "/cases/edge-firewall-drill";
const DEV = { name: "FGT-GL-EDGE01", id: "FG100FTK23011587" };
const TZ = "+0100";
const OFF_MS = 60 * 60_000;

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** A local (+0100) wall-clock moment as epoch ms (UTC). */
const L = (day: number, hh: number, mm: number, ss = 0) => Date.UTC(2026, 10, day, hh, mm, ss) - OFF_MS;
const START = L(23, 20, 0);
const END = L(24, 6, 30);
const p2 = (n: number) => String(n).padStart(2, "0");

// ─── Policies (see firewall-policy.conf in the image) ──────────────────────────

interface Policy { id: number; name: string; uuid: string }
const POL: Record<string, Policy> = {
  smbOut: { id: 7, name: "Block-SMB-Outbound", uuid: "3e1f9a42-8b6d-51ef-2c7a-9d04b6e1f357" },
  lanOut: { id: 12, name: "LAN-to-Internet", uuid: "5c0e7b1a-8b6d-51ef-8a6c-3d9b1e4f7a20" },
  portal: { id: 21, name: "WAN-to-Portal", uuid: "91b7c0de-8b6d-51ef-6e0a-1f5c8d3b7a44" },
  mailIn: { id: 22, name: "WAN-to-MailRelay", uuid: "a4d2e917-8b6d-51ef-0b3c-5e7f9a1c2d68" },
  mailOut: { id: 23, name: "MailRelay-to-Internet", uuid: "b83c5f06-8b6d-51ef-7d19-0a2e4c6f8b13" },
  backup: { id: 30, name: "Backup-Offsite", uuid: "c61a0b8e-8b6d-51ef-9f42-6b1d3e5a7c90" },
  denyIn: { id: 99, name: "Block-Inbound-Any", uuid: "7a9e3c52-8b6d-51ef-4b1d-8c0a6e2f9d13" },
};

// ─── Hosts ───────────────────────────────────────────────────────────────────

interface LanHost { ip: string; name: string; mac: string; os?: string }
const lan = (ip: string, name: string, mac: string, os?: string): LanHost => ({ ip, name, mac, os });
const WAREHOUSE = [
  lan("10.50.2.21", "GL-WS-0121", "00:0c:29:4b:21:7e", "Windows"), lan("10.50.2.24", "GL-WS-0124", "00:0c:29:4b:24:19", "Windows"),
  lan("10.50.2.33", "GL-WS-0133", "00:0c:29:4b:33:c2", "Windows"), lan("10.50.2.37", "GL-WS-0137", "00:0c:29:4b:37:a5", "Windows"),
  lan("10.50.2.41", "GL-WS-0141", "00:0c:29:4b:41:0d", "Windows"), lan("10.50.2.48", "GL-WS-0148", "00:0c:29:4b:48:6f", "Windows"),
];
const DISPATCH = [
  lan("10.50.3.11", "GL-WS-0211", "f4:39:09:1a:11:8c", "Windows"), lan("10.50.3.14", "GL-WS-0214", "f4:39:09:1a:14:e3", "Windows"),
  lan("10.50.3.17", "GL-WS-0217", "f4:39:09:1a:17:52", "Windows"), lan("10.50.3.19", "GL-WS-0219", "f4:39:09:1a:19:2b", "Windows"),
  lan("10.50.3.22", "GL-WS-0222", "f4:39:09:1a:22:d7", "Windows"),
];
const IT_ADMIN = lan("10.50.1.12", "GL-IT-0012", "3c:52:82:7e:12:4a", "Windows");
const DC1 = lan("10.50.5.5", "GL-DC-01", "00:50:56:a1:05:05");
const DC2 = lan("10.50.5.6", "GL-DC-02", "00:50:56:a1:05:06");
const BKP = lan("10.50.5.20", "GL-BKP-01", "00:50:56:a1:05:20");
const WMS = lan("10.50.5.30", "GL-WMS-01", "00:50:56:a1:05:30");

const SNAT = "203.0.113.17";
const PORTAL = "203.0.113.21";
const RELAY = "203.0.113.22";

const SCANNER = "198.51.100.73";
const LOUD = "192.0.2.201";
const SMB_HOST = WAREHOUSE[3];
const CALLER = DISPATCH[2];
const CALLED = "198.51.100.214";
const UPLOAD_TO = "203.0.113.188";
const VENDOR = "192.0.2.60";
const BACKUP_TO = "192.0.2.80";

/** Country by address, as FortiGuard's geo database would label it (fixed per address). */
const COUNTRIES = ["Germany", "Netherlands", "France", "United States", "Poland", "Belgium", "Austria", "Switzerland", "Czech Republic", "Sweden", "United Kingdom", "Ireland", "Italy", "Spain", "Denmark"];
const FIXED_COUNTRY: Record<string, string> = {
  [SCANNER]: "Romania", [LOUD]: "Hong Kong", [CALLED]: "Bulgaria", [UPLOAD_TO]: "Latvia", [VENDOR]: "Germany", [BACKUP_TO]: "Germany",
  "192.0.2.53": "Germany", "192.0.2.54": "Germany", "192.0.2.123": "Germany",
};
function country(ip: string): string {
  const last = Number(ip.split(".")[3]);
  if (/^10\./.test(ip) || ip.startsWith("203.0.113.") && last >= 16 && last <= 31) return "Reserved";
  if (FIXED_COUNTRY[ip]) return FIXED_COUNTRY[ip];
  let h = 0;
  for (const c of ip) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return COUNTRIES[h % COUNTRIES.length];
}

// FortiOS predefined service names for the TCP and UDP ports in this log; anything else is "tcp/PORT" or "udp/PORT".
// The log names the predefined service whose port range holds the destination port, so a port is only left
// as "tcp/PORT" when no predefined service covers it (SNMP covers tcp/161-162 as well as udp; the 7000-7010
// range belongs to predefined services, which is why the sweep below has no port there).
const TCP_SERVICE: Record<number, string> = {
  21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "DCE-RPC", 139: "SAMBA", 143: "IMAP", 161: "SNMP",
  389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 993: "IMAPS", 995: "POP3S", 1433: "MS-SQL", 1723: "PPTP",
  3306: "MYSQL", 3389: "RDP", 5900: "VNC",
};
const UDP_SERVICE: Record<number, string> = { 53: "DNS", 123: "NTP" };
const service = (port: number, proto: number) => (proto === 17 ? UDP_SERVICE[port] : TCP_SERVICE[port]) ?? `${proto === 17 ? "udp" : "tcp"}/${port}`;

// ─── Sessions ────────────────────────────────────────────────────────────────

type Action = "close" | "accept" | "deny" | "timeout" | "client-rst" | "server-rst";
interface Sess {
  start: number; dur: number; seq: number;
  src: string; srcHost?: LanHost; srcport: number; srcintf: "port1" | "port2" | "port3";
  dst: string; dstport: number; dstintf: "port1" | "port2" | "port3";
  proto: number; action: Action; pol: Policy;
  sent: number; rcvd: number; spkt: number; rpkt: number;
  snat?: boolean;
}

const ROLE = { port1: "wan", port2: "lan", port3: "dmz" } as const;

function build(seed: number) {
  const rnd = mulberry32(seed);
  const int = (a: number, b: number) => a + Math.floor(rnd() * (b - a + 1));
  const pick = <X,>(xs: readonly X[]) => xs[Math.floor(rnd() * xs.length)];
  const eph = () => int(49152, 65535);
  const out: Sess[] = [];
  let seq = 0;
  const add = (s: Omit<Sess, "seq">) => { if (s.start >= START && s.start + s.dur * 1000 < END) out.push({ ...s, seq: seq++ }); };

  const web = (h: LanHost, at: number, dst: string, port = 443, big = false) => {
    const dur = int(1, big ? 240 : 95);
    const sent = int(600, big ? 90_000 : 24_000), rcvd = int(1_800, big ? 2_400_000 : 380_000);
    add({ start: at, dur, src: h.ip, srcHost: h, srcport: eph(), srcintf: "port2", dst, dstport: port, dstintf: "port1", proto: 6,
      action: rnd() < 0.04 ? "server-rst" : rnd() < 0.03 ? "timeout" : "close", pol: POL.lanOut, sent, rcvd,
      spkt: Math.max(4, Math.round(sent / 700)), rpkt: Math.max(4, Math.round(rcvd / 1300)), snat: true });
  };

  // Benign internet destinations (SaaS, update services, partner APIs).
  const SAAS = Array.from({ length: 30 }, (_x, i) => `192.0.2.${10 + i * 3}`).filter(ip => ip !== VENDOR && ip !== BACKUP_TO && ip !== "192.0.2.53" && ip !== "192.0.2.54");
  const PARTNER = ["192.0.2.91", "192.0.2.94", "192.0.2.97"];

  // ── Night-shift PCs browsing and working (dispatch boards, carrier portals, updates) ──
  for (const h of [...WAREHOUSE, ...DISPATCH]) {
    let t = START + int(0, 40) * 60_000;
    while (t < END) {
      const busy = int(1, 4);
      for (let i = 0; i < busy; i++) web(h, t + int(0, 50) * 1000, pick(SAAS), rnd() < 0.08 ? 80 : 443);
      t += int(12, 36) * 60_000;
    }
  }
  // IT admin in the evening, including a vendor support portal on tcp/8443.
  for (let i = 0; i < 18; i++) web(IT_ADMIN, L(23, 20, 2) + int(0, 70) * 60_000, pick(SAAS));
  [L(23, 20, 31, 12), L(23, 20, 37, 40), L(23, 20, 49, 3)].forEach(t => {
    const dur = int(120, 420), sent = int(40_000, 160_000), rcvd = int(300_000, 2_100_000);
    add({ start: t, dur, src: IT_ADMIN.ip, srcHost: IT_ADMIN, srcport: eph(), srcintf: "port2", dst: VENDOR, dstport: 8443, dstintf: "port1", proto: 6, action: "close", pol: POL.lanOut, sent, rcvd, spkt: Math.round(sent / 600), rpkt: Math.round(rcvd / 1300), snat: true });
  });

  // ── Domain controllers: DNS forwarding and NTP ──
  for (const dc of [DC1, DC2]) {
    for (let t = START + int(0, 30) * 1000; t < END; t += int(150, 420) * 1000) {
      const dur = 180;
      add({ start: t, dur, src: dc.ip, srcHost: dc, srcport: eph(), srcintf: "port2", dst: pick(["192.0.2.53", "192.0.2.54"]), dstport: 53, dstintf: "port1", proto: 17, action: "accept", pol: POL.lanOut, sent: int(60, 240), rcvd: int(90, 620), spkt: int(1, 3), rpkt: int(1, 3), snat: true });
    }
    for (let t = START + int(0, 600) * 1000; t < END; t += 1024 * 1000) {
      add({ start: t, dur: 180, src: dc.ip, srcHost: dc, srcport: 123, srcintf: "port2", dst: "192.0.2.123", dstport: 123, dstintf: "port1", proto: 17, action: "accept", pol: POL.lanOut, sent: 76, rcvd: 76, spkt: 1, rpkt: 1, snat: true });
    }
  }
  // ── The WMS calls the carriers' APIs every few minutes ──
  for (let t = START + 40_000; t < END; t += int(150, 330) * 1000) web(WMS, t, pick(PARTNER));

  // ── Scheduled offsite backup (01:00 local, four streams) ──
  [[L(24, 1, 0, 4), 2_871_405_113], [L(24, 1, 0, 9), 3_412_960_778], [L(24, 1, 0, 15), 1_902_337_406], [L(24, 1, 0, 22), 2_255_018_640]].forEach(([t, sent]) => {
    const dur = Math.round(sent / int(1_150_000, 1_450_000));
    add({ start: t, dur, src: BKP.ip, srcHost: BKP, srcport: eph(), srcintf: "port2", dst: BACKUP_TO, dstport: 443, dstintf: "port1", proto: 6, action: "close", pol: POL.backup, sent, rcvd: Math.round(sent / int(120, 180)), spkt: Math.round(sent / 1380), rpkt: Math.round(sent / 5200), snat: true });
  });

  // ── DMZ: the customer tracking portal and the mail relay ──
  const CUSTOMERS = [...Array.from({ length: 35 }, (_x, i) => `192.0.2.${130 + i * 2}`), ...Array.from({ length: 40 }, (_x, i) => `198.51.100.${120 + i * 2}`)];
  for (let i = 0; i < 230; i++) {
    const t = START + int(0, (END - START) / 1000 - 400) * 1000;
    const sent = int(700, 9_000), rcvd = int(4_000, 180_000);
    add({ start: t, dur: int(1, 40), src: pick(CUSTOMERS), srcport: eph(), srcintf: "port1", dst: PORTAL, dstport: 443, dstintf: "port3", proto: 6, action: rnd() < 0.05 ? "client-rst" : "close", pol: POL.portal, sent, rcvd, spkt: Math.max(5, Math.round(sent / 600)), rpkt: Math.max(5, Math.round(rcvd / 1300)) });
  }
  const SENDERS = Array.from({ length: 30 }, (_x, i) => `198.51.100.${221 + i}`);
  for (let i = 0; i < 60; i++) {
    const t = START + int(0, (END - START) / 1000 - 400) * 1000;
    const sent = int(2_500, 260_000);
    add({ start: t, dur: int(1, 12), src: pick(SENDERS), srcport: eph(), srcintf: "port1", dst: RELAY, dstport: 25, dstintf: "port3", proto: 6, action: "close", pol: POL.mailIn, sent, rcvd: int(900, 2_400), spkt: Math.max(8, Math.round(sent / 1200)), rpkt: int(8, 20) });
  }
  for (let i = 0; i < 40; i++) {
    const t = START + int(0, (END - START) / 1000 - 400) * 1000;
    const sent = int(2_500, 400_000);
    add({ start: t, dur: int(1, 9), src: RELAY, srcport: eph(), srcintf: "port3", dst: pick(SENDERS), dstport: 25, dstintf: "port1", proto: 6, action: "close", pol: POL.mailOut, sent, rcvd: int(900, 2_400), spkt: Math.max(8, Math.round(sent / 1200)), rpkt: int(8, 20) });
  }

  // ── The internet knocking on the DMZ addresses (denied by policy 99) ──
  const deny = (t: number, src: string, dst: string, port: number) =>
    add({ start: t, dur: 0, src, srcport: eph(), srcintf: "port1", dst, dstport: port, dstintf: "port3", proto: 6, action: "deny", pol: POL.denyIn, sent: 0, rcvd: 0, spkt: 0, rpkt: 0 });
  const KNOCK_PORTS = [22, 23, 3389, 445, 5900, 8080, 1433, 3306, 21, 8443, 2222, 6379, 9200, 5985];
  const NOISE = [...Array.from({ length: 22 }, (_x, i) => `198.51.100.${4 + i * 2}`), ...Array.from({ length: 18 }, (_x, i) => `192.0.2.${205 + i * 2}`)];
  for (const ip of NOISE) {
    const n = int(1, 6);
    let t = START + int(0, (END - START) / 1000 - 3600) * 1000;
    for (let i = 0; i < n; i++) { deny(t, ip, pick([PORTAL, RELAY, "203.0.113.18", "203.0.113.25"]), pick(KNOCK_PORTS)); t += int(1, 900) * 1000; }
  }
  // One address hammering RDP all evening.
  for (let i = 0, t = L(23, 21, 4, 17); i < 22; i++, t += int(240, 1500) * 1000) deny(t, LOUD, PORTAL, 3389);

  // ── 23:3x: the sweep of the portal's address ──
  const SWEEP = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161, 389, 443, 445, 465, 587, 993, 995, 1433, 1521, 1723, 2222, 3000, 3306, 3389, 5000, 5432, 5601, 5900, 5985, 6379, 8000, 8080, 8443, 8888, 9090, 9200, 9443, 10000, 27017];
  {
    let t = L(23, 23, 36, 41);
    for (const port of SWEEP) {
      t += int(150, 900);
      if (port === 443) {
        add({ start: t, dur: 0, src: SCANNER, srcport: eph(), srcintf: "port1", dst: PORTAL, dstport: 443, dstintf: "port3", proto: 6, action: "client-rst", pol: POL.portal, sent: 84, rcvd: 44, spkt: 2, rpkt: 1 });
      } else deny(t, SCANNER, PORTAL, port);
    }
    // Retries of the ports that never answered.
    t = L(23, 23, 39, 2);
    for (const port of [22, 3389, 445, 8080, 23, 5900, 1433]) { t += int(300, 1200); deny(t, SCANNER, PORTAL, port); }
    // Then a real request to the one service that answered.
    add({ start: L(23, 23, 58, 26), dur: 3, src: SCANNER, srcport: eph(), srcintf: "port1", dst: PORTAL, dstport: 443, dstintf: "port3", proto: 6, action: "close", pol: POL.portal, sent: 1_184, rcvd: 6_920, spkt: 9, rpkt: 8 });
  }

  // ── 01:0x: a warehouse PC tries SMB to the internet (policy 7) ──
  {
    const targets = Array.from({ length: 27 }, (_x, i) => `203.0.113.${34 + i * 3}`);
    let t = L(24, 1, 6, 12);
    targets.forEach((ip, i) => {
      const tries = i % 4 === 0 ? 2 : 1;
      for (let k = 0; k < tries; k++) {
        t += int(2, 35) * 1000;
        add({ start: t, dur: 0, src: SMB_HOST.ip, srcHost: SMB_HOST, srcport: eph(), srcintf: "port2", dst: ip, dstport: 445, dstintf: "port1", proto: 6, action: "deny", pol: POL.smbOut, sent: 0, rcvd: 0, spkt: 0, rpkt: 0 });
      }
    });
  }

  // ── All night: the dispatch PC that calls one address every ten minutes ──
  for (let t = L(23, 21, 14, 3); t < END - 60_000; t += 600_000 + int(0, 25) * 1000) {
    const sent = int(1_180, 1_420), rcvd = int(3_900, 4_600);
    add({ start: t, dur: int(1, 3), src: CALLER.ip, srcHost: CALLER, srcport: eph(), srcintf: "port2", dst: CALLED, dstport: 8443, dstintf: "port1", proto: 6, action: "close", pol: POL.lanOut, sent, rcvd, spkt: int(8, 10), rpkt: int(7, 9), snat: true });
  }
  // 03:1x: small sessions to the upload host, then one long upload.
  [L(24, 3, 11, 2), L(24, 3, 11, 40)].forEach(t => add({ start: t, dur: 1, src: CALLER.ip, srcHost: CALLER, srcport: eph(), srcintf: "port2", dst: UPLOAD_TO, dstport: 443, dstintf: "port1", proto: 6, action: "close", pol: POL.lanOut, sent: int(1_500, 2_600), rcvd: int(5_000, 7_500), spkt: 11, rpkt: 10, snat: true }));
  add({ start: L(24, 3, 12, 18), dur: 1_874, src: CALLER.ip, srcHost: CALLER, srcport: 50_412, srcintf: "port2", dst: UPLOAD_TO, dstport: 443, dstintf: "port1", proto: 6, action: "close", pol: POL.lanOut, sent: 1_486_231_904, rcvd: 2_318_455, spkt: 1_041_877, rpkt: 412_306, snat: true });

  return out;
}

// ─── Render ──────────────────────────────────────────────────────────────────

function render(seed: number): string {
  const sessions = build(seed);
  const rnd = mulberry32(seed ^ 0x51f7);
  // Session ids are handed out when a session starts; lines are written when it ends.
  sessions.sort((a, b) => a.start - b.start || a.seq - b.seq);
  const ids = new Map<number, number>();
  let sid = 71_204_118;
  for (const s of sessions) { sid += 1 + Math.floor(rnd() * 9); ids.set(s.seq, sid); }
  const ends = sessions.map(s => ({ s, end: s.start + s.dur * 1000 + (s.dur === 0 ? 0 : Math.floor(rnd() * 900)) }));
  ends.sort((a, b) => a.end - b.end || a.s.seq - b.s.seq);
  const lines: string[] = [];
  let lastNs = 0n;
  for (const { s, end } of ends) {
    // eventtime in nanoseconds, never running backwards within one millisecond.
    let ns = BigInt(end) * 1_000_000n + BigInt(Math.floor(rnd() * 1_000_000));
    if (ns <= lastNs) ns = lastNs + 1n + BigInt(Math.floor(rnd() * 500));
    lastNs = ns;
    const local = new Date(Number(ns / 1_000_000n) + OFF_MS);
    const date = `${local.getUTCFullYear()}-${p2(local.getUTCMonth() + 1)}-${p2(local.getUTCDate())}`;
    const time = `${p2(local.getUTCHours())}:${p2(local.getUTCMinutes())}:${p2(local.getUTCSeconds())}`;
    const eventtime = String(ns);
    const kv: string[] = [
      `date=${date}`, `time=${time}`, `devname="${DEV.name}"`, `devid="${DEV.id}"`, `eventtime=${eventtime}`, `tz="${TZ}"`,
      `logid="0000000013"`, `type="traffic"`, `subtype="forward"`, `level="notice"`, `vd="root"`,
      `srcip=${s.src}`,
    ];
    if (s.srcHost) kv.push(`srcname="${s.srcHost.name}"`);
    kv.push(`srcport=${s.srcport}`, `srcintf="${s.srcintf}"`, `srcintfrole="${ROLE[s.srcintf]}"`,
      `dstip=${s.dst}`, `dstport=${s.dstport}`, `dstintf="${s.dstintf}"`, `dstintfrole="${ROLE[s.dstintf]}"`,
      `srccountry="${country(s.src)}"`, `dstcountry="${country(s.dst)}"`, `sessionid=${ids.get(s.seq)}`, `proto=${s.proto}`,
      `action="${s.action}"`, `policyid=${s.pol.id}`, `policytype="policy"`, `poluuid="${s.pol.uuid}"`, `policyname="${s.pol.name}"`,
      `service="${service(s.dstport, s.proto)}"`);
    if (s.snat && s.action !== "deny") kv.push(`trandisp="snat"`, `transip=${SNAT}`, `transport=${1024 + Math.floor(rnd() * 64000)}`);
    else kv.push(`trandisp="noop"`);
    kv.push(`duration=${s.dur}`, `sentbyte=${s.sent}`, `rcvdbyte=${s.rcvd}`, `sentpkt=${s.spkt}`, `rcvdpkt=${s.rpkt}`, `appcat="unscanned"`);
    if (s.action === "deny") kv.push(`crscore=30`, `craction=131072`, `crlevel="high"`);
    if (s.srcHost) {
      if (s.srcHost.os) kv.push(`osname="${s.srcHost.os}"`);
      kv.push(`mastersrcmac=${s.srcHost.mac}`, `srcmac=${s.srcHost.mac}`, `srcserver=0`);
    }
    lines.push(kv.join(" "));
  }
  return lines.join("\n") + "\n";
}

const POLICY_CONF = `config firewall policy
    edit 7
        set name "Block-SMB-Outbound"
        set uuid ${POL.smbOut.uuid}
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "SMB" "SAMBA" "DCE-RPC"
        set logtraffic all
    next
    edit 12
        set name "LAN-to-Internet"
        set uuid ${POL.lanOut.uuid}
        set srcintf "port2"
        set dstintf "port1"
        set action accept
        set srcaddr "GL-LAN-10.50.0.0"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
        set nat enable
        set ippool enable
        set poolname "GL-Egress-17"
    next
    edit 21
        set name "WAN-to-Portal"
        set uuid ${POL.portal.uuid}
        set srcintf "port1"
        set dstintf "port3"
        set action accept
        set srcaddr "all"
        set dstaddr "DMZ-Portal-203.0.113.21"
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
    next
    edit 22
        set name "WAN-to-MailRelay"
        set uuid ${POL.mailIn.uuid}
        set srcintf "port1"
        set dstintf "port3"
        set action accept
        set srcaddr "all"
        set dstaddr "DMZ-MailRelay-203.0.113.22"
        set schedule "always"
        set service "SMTP"
        set logtraffic all
    next
    edit 23
        set name "MailRelay-to-Internet"
        set uuid ${POL.mailOut.uuid}
        set srcintf "port3"
        set dstintf "port1"
        set action accept
        set srcaddr "DMZ-MailRelay-203.0.113.22"
        set dstaddr "all"
        set schedule "always"
        set service "SMTP"
        set logtraffic all
    next
    edit 30
        set name "Backup-Offsite"
        set uuid ${POL.backup.uuid}
        set srcintf "port2"
        set dstintf "port1"
        set action accept
        set srcaddr "GL-BKP-01"
        set dstaddr "Offsite-Backup-192.0.2.80"
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set nat enable
        set ippool enable
        set poolname "GL-Egress-17"
    next
    edit 99
        set name "Block-Inbound-Any"
        set uuid ${POL.denyIn.uuid}
        set srcintf "port1"
        set dstintf "port3"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
end
`;

const README = `GlobalLogis Distribution SA - Security Operations
Evidence: forward-traffic log of the edge firewall FGT-GL-EDGE01 (FortiGate 100F, FortiOS 7.4)
Window: Mon 23 Nov 2026 20:00 to Tue 24 Nov 2026 06:30, local time
Exported: 2026-11-24 07:05 by the night shift lead, raw format (one line per session)

Clock: the firewall logs local time (CET). Every line carries tz="+0100".
A line is written when its session ENDS: date/time is the end, duration is in seconds.

Files:
  fgt-gl-edge01/forward-traffic.log     the night's forward traffic (all policies log all sessions)
  fgt-gl-edge01/firewall-policy.conf    the policies the log refers to (show firewall policy)

Interfaces:
  port1  wan   internet uplink
  port2  lan   offices, warehouse and servers (10.50.0.0/16, outbound NAT to 203.0.113.17)
  port3  dmz   routed public addresses 203.0.113.16/28
               203.0.113.21  customer tracking portal (HTTPS)
               203.0.113.22  mail relay (SMTP)

Address plan (port2):
  10.50.1.0/24   IT
  10.50.2.0/24   warehouse floor PCs (night shift)
  10.50.3.0/24   dispatch office PCs (night shift)
  10.50.5.0/24   servers: GL-DC-01 .5, GL-DC-02 .6, GL-BKP-01 .20, GL-WMS-01 .30

Scheduled and expected:
  01:00  GL-BKP-01 (10.50.5.20) sends the nightly offsite backup to 192.0.2.80 over HTTPS
         (policy 30), four parallel streams of several GB each.
  The domain controllers forward DNS to 192.0.2.53/.54 and sync NTP with 192.0.2.123.
`;

const SEED = 0x6e1f7d70;

export function buildEdgeFirewallDrill(): MachineImage {
  const log = render(SEED);
  const P = (p: string) => `${BASE}/${p}`;
  const f = (content: string, o: Partial<MachineFile> = {}): MachineFile => ({ owner: "analyst", mode: "-r--r--r--", ...o, content });
  const files: Record<string, MachineFile> = {
    [P("README.txt")]: f(README, { mtime: "2026-11-24T06:09:40Z" }),
    [P("fgt-gl-edge01/forward-traffic.log")]: f(log, { mtime: "2026-11-24T06:05:12Z" }),
    [P("fgt-gl-edge01/firewall-policy.conf")]: f(POLICY_CONF, { mtime: "2026-11-24T06:06:31Z" }),
    "/home/analyst/README": f("Scratch space for your own notes and output files: /tmp (it lasts while this room is open).\nThe drill evidence is mounted read-only at /cases/edge-firewall-drill.\n", { mode: "-rw-r--r--", mtime: "2026-11-24T06:00:00Z" }),
  };
  const dir = (mtime: string, owner = "analyst:analyst", mode = "dr-xr-xr-x") => ({ mtime, owner, mode });
  return {
    id: "edge-firewall-drill",
    host: "casebench",
    user: "analyst",
    home: "/home/analyst",
    cwd: BASE,
    now: "2026-11-24T06:20:00Z",
    uid: 1000,
    groups: "1000(analyst),4(adm)",
    kernel: "5.15.0-91-generic",
    tools: [],
    banner: [
      "CaseBench analysis workstation (Ubuntu 22.04 base, isolated from the network)",
      "Field drill EDGE FIREWALL: evidence mounted read-only at /cases/edge-firewall-drill",
      "Text tools: grep, awk, sed, cut, sort, uniq, wc, head, tail. Scratch space: /tmp. Type 'help'.",
    ].join("\n"),
    dirs: {
      "/cases": dir("2026-11-24T06:09:40Z", "root:root", "drwxr-xr-x"),
      [BASE]: dir("2026-11-24T06:09:40Z"),
      [P("fgt-gl-edge01")]: dir("2026-11-24T06:06:31Z"),
      "/tmp": dir("2026-11-24T06:15:00Z", "root:root", "drwxrwxrwt"),
      "/home/analyst": dir("2026-11-24T06:00:00Z", "analyst:analyst", "drwxr-xr-x"),
    },
    files,
  };
}

/** For tests: the planted facts, as the generator holds them. */
export const EDGE_FIREWALL_DRILL_INTERNAL = { SCANNER, LOUD, SMB_HOST, CALLER, CALLED, UPLOAD_TO, VENDOR, BACKUP_TO, SWEEP_PORTS: 40, PORTAL, BASE, render: () => render(SEED) };
