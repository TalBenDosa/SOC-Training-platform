/**
 * log-entry-anatomy signature (variety audit P1): One Session, Four Formats. The learner
 * builds the normalized timeline row (time in UTC, source, user, outcome) from four native
 * records of one remote-access session: a BSD syslog line in local time, a FortiGate
 * key=value line with a tz offset, a Windows 4624 in XML, and a Zeek conn.log JSON row.
 * Replaces loganat-m1, loganat-o1, loganat-q3 and loganat-f1.
 */
import type { MissionTask } from "../types";

const OUTCOME = ["Success", "Failure", "Allowed by the firewall", "Denied by the firewall", "Connection completed (no sign-in result)"];
const NONE = ["not in this log", "none", "n/a", "-", "no user", "not in log", "not present"];

const SYSLOG = [
  "# /var/log/openvpn.log on vpn-gw01. BSD syslog: no year, no time zone. vpn-gw01 runs on local time,",
  "# America/New_York, which is UTC-4 on 14 March 2026.",
  "Mar 14 09:12:31 vpn-gw01 openvpn[1123]: 198.51.100.236:52814 [k.tanaka] Peer Connection Initiated with [AF_INET]198.51.100.236:52814",
  "Mar 14 09:12:31 vpn-gw01 openvpn[1123]: k.tanaka/198.51.100.236:52814 MULTI_sva: pool returned IPv4=10.8.0.23, IPv6=(Not enabled)",
].join("\n");

const FGT = 'date=2026-03-14 time=09:12:44 devname="FGT-HQ-CORE01" devid="FG200FTK22000412" eventtime=1773493964118000128 tz="-0400" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.8.0.23 srcport=50122 srcintf="port5" srcintfrole="lan" dstip=10.20.1.5 dstport=3389 dstintf="vlan20" dstintfrole="lan" sessionid=88120411 proto=6 action="start" policyid=21 policyname="VPN-to-JUMP-RDP" service="RDP" trandisp="noop" duration=0 sentbyte=0 rcvdbyte=0';

const XML = [
  "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">",
  "  <System>",
  "    <Provider Name=\"Microsoft-Windows-Security-Auditing\" Guid=\"{54849625-5478-4994-a5ba-3e3b0328c30d}\" />",
  "    <EventID>4624</EventID>",
  "    <TimeCreated SystemTime=\"2026-03-14T13:12:46.5310000Z\" />",
  "    <EventRecordID>1840221</EventRecordID>",
  "    <Channel>Security</Channel>",
  "    <Computer>JMP-01.corp.local</Computer>",
  "  </System>",
  "  <EventData>",
  "    <Data Name=\"TargetUserName\">k.tanaka</Data>",
  "    <Data Name=\"TargetDomainName\">CORP</Data>",
  "    <Data Name=\"TargetLogonId\">0x5a1c3f2</Data>",
  "    <Data Name=\"LogonType\">10</Data>",
  "    <Data Name=\"LogonProcessName\">User32 </Data>",
  "    <Data Name=\"AuthenticationPackageName\">Negotiate</Data>",
  "    <Data Name=\"WorkstationName\">JMP-01</Data>",
  "    <Data Name=\"IpAddress\">10.8.0.23</Data>",
  "    <Data Name=\"IpPort\">0</Data>",
  "  </EventData>",
  "</Event>",
].join("\n");

const ZEEK = '{"ts":"2026-03-14T13:12:44.208113Z","uid":"CHx4tW3nPq8Lr2Ve1a","id.orig_h":"10.8.0.23","id.orig_p":50122,"id.resp_h":"10.20.1.5","id.resp_p":3389,"proto":"tcp","service":"rdp","duration":1834.207,"orig_bytes":2211840,"resp_bytes":48120115,"conn_state":"SF","local_orig":true,"local_resp":true,"missed_bytes":0,"history":"ShADadFf","orig_pkts":9120,"resp_pkts":41003}';

const STORY = "Tomas Berg, the jump host owner, saw k.tanaka on JMP-01 on a Saturday morning and opened a ticket. The incident lead wants one timeline of that remote session from every source that saw it, written as normalized rows: one shape, whatever the product. Four sources saw it, each in its own format.";

const step = (id: string, title: string, art: string, f: {
  t: string; tTrap?: string; src: string; srcCoach: string; user: string[]; userCoach: string; out: string; outCoach: string;
}, extra: { hint: string; where: string; worked: string; debrief: string }) => ({
  kind: "fields" as const, id, xp: 20,
  prompt: `**Row: ${title}.**\n1. Find WHEN and write it in UTC.\n2. Find WHERE it came from (the source address).\n3. Find WHO, or write "not in this log".\n4. Find the OUTCOME.`,
  artifactIds: [art],
  fields: [
    { id: "t", label: "Time (UTC, to the minute)", format: "utc" as const, accept: [f.t], tolerance: 1, coach: f.tTrap ?? "Write the time in UTC." },
    { id: "src", label: "Source address", format: "ip" as const, accept: [f.src], coach: f.srcCoach },
    { id: "user", label: "User", format: "text" as const, accept: f.user, coach: f.userCoach },
    { id: "out", label: "Outcome", format: "choice" as const, options: OUTCOME, accept: [f.out], coach: f.outCoach },
  ],
  ...extra,
});

export const LOGANAT_NORMALIZE: MissionTask = {
  type: "mission",
  id: "loganat-m2",
  heading: "One Session, Four Formats: Fill the Normalized Rows",
  mentor: "Felix Adeyemi, Detection Engineer",
  story: STORY,
  objective: "Build one normalized row (UTC time, source, user, outcome) from each of four native records of the same session.",
  artifacts: [
    { id: "syslog", title: "A. VPN gateway, BSD syslog (vpn-gw01)", format: "mono", body: SYSLOG },
    { id: "fgt", title: "B. FortiGate traffic log, key=value (FGT-HQ-CORE01)", format: "mono", body: FGT },
    { id: "xml", title: "C. Windows Security 4624, XML view (JMP-01)", format: "mono", body: XML },
    { id: "zeek", title: "D. Zeek conn.log, JSON (sensor on the server VLAN)", format: "mono", body: ZEEK },
  ],
  steps: [
    step("a", "A, the VPN gateway's syslog line (the first line)", "syslog", {
      t: "2026-03-14 13:12", src: "198.51.100.236", srcCoach: "The line names the address the VPN client connected from, before the tunnel gave it an inside address.",
      tTrap: "BSD syslog has no zone. The comment above the lines says the host runs on UTC-4: add four hours.",
      user: ["k.tanaka", "corp\\k.tanaka"], userCoach: "The user is in square brackets after the address.",
      out: "Success", outCoach: "\"Peer Connection Initiated\" is OpenVPN's message for a client that finished connecting.",
    }, {
      hint: "Local 09:12 at UTC-4 is 13:12 UTC.",
      where: "The syslog header has no zone: apply the host's UTC-4 offset. The address follows `from`, and OpenVPN puts the user name in square brackets.",
      worked: "**13:12 UTC**, source **198.51.100.236**, user **k.tanaka**, **Success**. The second line shows the tunnel address the VPN gave him: 10.8.0.23.",
      debrief: "Plain syslog puts the identity inside free text and carries no zone at all, so you need to know the host's clock. The second line is the bridge to every other row: from now on, k.tanaka is 10.8.0.23.",
    }),
    step("b", "B, the FortiGate line", "fgt", {
      t: "2026-03-14 13:12", src: "10.8.0.23", srcCoach: "srcip names where the traffic came from.",
      tTrap: "date and time are the device's local time; tz=\"-0400\" says how far behind UTC it is. Add four hours.",
      user: NONE, userCoach: "Look for a user field in the line. If there is none, the row says so.",
      out: "Allowed by the firewall", outCoach: "action=\"start\" is logged when an accepted session begins, under policy 21.",
    }, {
      hint: "Read tz before you trust time.",
      where: "FortiGate splits date, time and tz into three keys: add the offset back. srcip is the client. Look for a user key before you write one. action plus the policy name give the outcome.",
      worked: "**13:12 UTC**, source **10.8.0.23**, user **not in this log**, **Allowed by the firewall** (action=\"start\", policy 21 VPN-to-JUMP-RDP). eventtime, in nanoseconds since 1970, gives the same instant in UTC.",
      debrief: "A firewall sees addresses, not people, unless it is configured to identify users. Writing \"not in this log\" is part of a correct row: it tells the next analyst to join on the address, not to assume the user is unknown.",
    }),
    step("c", "C, the Windows 4624", "xml", {
      t: "2026-03-14 13:12", src: "10.8.0.23", srcCoach: "IpAddress in EventData is the remote address of the logon.",
      user: ["k.tanaka", "corp\\k.tanaka"], userCoach: "TargetUserName is the account that logged on.",
      out: "Success", outCoach: "4624 is a successful logon; LogonType 10 is Remote Desktop.",
    }, {
      hint: "SystemTime ending in Z is already UTC.",
      where: "SystemTime is already UTC. IpAddress is the source, TargetUserName is the account that signed in, and the event ID with LogonType gives the outcome.",
      worked: "**13:12 UTC**, source **10.8.0.23**, user **k.tanaka** (CORP), **Success**: event 4624, LogonType 10, a Remote Desktop logon.",
      debrief: "The XML view shows the native names (TargetUserName, IpAddress) that a SIEM maps to its own (user.name, source.ip). The Z at the end of SystemTime means UTC, which is how Windows stores every event time.",
    }),
    step("d", "D, the Zeek row", "zeek", {
      t: "2026-03-14 13:12", src: "10.8.0.23", srcCoach: "id.orig_h is the side that started the connection.",
      user: NONE, userCoach: "A network sensor sees packets: is there a user field in this row?",
      out: "Connection completed (no sign-in result)", outCoach: "conn_state SF means the connection opened and closed normally. Does the sensor know whether a sign-in worked?",
    }, {
      hint: "Zeek can write ts as epoch seconds or, as here, as ISO 8601 in UTC.",
      where: "ts is ISO 8601 in UTC, id.orig_h is the client, the user question is answered by which keys conn.log has, and conn_state tells you how the connection ended.",
      worked: "**13:12 UTC**, source **10.8.0.23**, user **not in this log**, **Connection completed (no sign-in result)**: SF, about 30 minutes, 48 MB back to the client.",
      debrief: "Four products, four shapes, one row each, and the rows now line up: 13:12:31 VPN up, 13:12:44 firewall allows RDP, 13:12:44 the connection opens, 13:12:46 Windows logs k.tanaka in. That is the timeline the incident lead asked for, and it is exactly what a SIEM's normalization does for you every day.",
    }),
  ],
};
