/**
 * tunneling-c2-channels (room review wave 2).
 *  - TUNNEL_MX1 (signature): measure the jitter yourself. The learner reads a proxy export for one
 *    laptop with four regular-looking destinations and computes, from the timestamps, which one is
 *    a jittered beacon, its base interval and jitter, and when it started.
 *  - TUNNEL_CC1: the exception register check before the ngrok demo verdict (tunnel-ac1).
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

/** Rows as the Zscaler NSS web feed writes them (CSV, the fields Halden's SIEM keeps), sorted by URL then time. */
function proxyExport(): string {
  const rows: string[] = [];
  const row = (time: string, method: string, url: string, req: number, resp: number, cat: string, ua: string) =>
    rows.push(`"Fri Jul 03 ${time} 2026","10.40.8.42","${method}","${url}","200","${req}","${resp}","${cat}","${ua}"`);
  const pad = (n: number) => String(n).padStart(2, "0");
  const fmt = (s: number) => `${pad(Math.floor(s / 3600))}:${pad(Math.floor(s / 60) % 60)}:${pad(s % 60)}`;
  // The beacon: base 90 s, 30% jitter (gaps 63 to 117 s), flat sizes.
  const gaps = [72, 104, 88, 117, 66, 95, 79, 110, 63, 99, 85];
  let t = 9 * 3600 + 2 * 60 + 13;
  row(fmt(t), "POST", "cdn-telemetry-sync.example/api/v2/ping", 612, 284, "Miscellaneous or Unknown", "Chrome/126.0");
  for (const g of gaps) { t += g; row(fmt(t), "POST", "cdn-telemetry-sync.example/api/v2/ping", 612, 284, "Miscellaneous or Unknown", "Chrome/126.0"); }
  // Teams presence: exactly every 60 s, sizes vary with what changed.
  const teamsReq = [1212, 1180, 1196, 1180, 1240, 1212, 1240, 1180, 1212, 1240, 1212, 1240];
  const teamsResp = [1530, 415, 388, 402, 415, 1530, 388, 1530, 402, 1530, 388, 402];
  for (let i = 0; i < 12; i++) row(fmt(9 * 3600 + 30 + i * 60), "PUT", "presence.teams.microsoft.com/v1/me/endpoints", teamsReq[i], teamsResp[i], "Web Conferencing", "Teams/24165.1414");
  // Stock ticker widget: exactly every 15 s while the page is open.
  const tick = [2231, 2231, 2198, 2205, 2205, 2231, 2205, 2205, 2198, 2198];
  for (let i = 0; i < 10; i++) row(fmt(9 * 3600 + 10 * 60 + i * 15), "GET", "quotes.marketstrip.example/v3/ticker?s=HGEO", 410, tick[i], "Finance", "Chrome/126.0");
  // Antivirus definitions: once.
  row("09:04:51", "GET", "update.av-vendor.example/defs/latest.json", 380, 18842, "Computer and Internet Info", "AVUpdater/12.4");
  const key = (r: string) => r.split("\",\"")[3] + r.slice(12, 20);
  rows.sort((a, b) => key(a).localeCompare(key(b)));
  return [
    "$ sort -t, -k4,4 -k1,1 wks-fin12_proxy_0900-0920.csv     # Zscaler NSS web log export, WKS-FIN12 (10.40.8.42), UTC",
    "\"datetime\",\"ClientIP\",\"requestmethod\",\"url\",\"status\",\"requestsize\",\"responsesize\",\"urlcategory\",\"useragent\"",
    ...rows,
  ].join("\n");
}

export const TUNNEL_MX1: MissionTask = {
  type: "mission",
  id: "tunnel-mx1",
  heading: "Measure the Jitter Yourself",
  story: "Halden Geo's NDR scored WKS-FIN12 as \"periodic outbound\" but could not say to where: four destinations on that laptop all look regular. You pulled twenty minutes of the laptop's proxy log. Work the gaps out from the timestamps and decide which destination is the beacon.",
  objective: "Find the jittered beacon among regular traffic, and measure its interval, jitter and start.",
  artifacts: [
    { id: "proxy", title: "Proxy export, WKS-FIN12, 09:00 to 09:20 UTC", format: "mono", body: proxyExport() },
  ],
  steps: [
    {
      kind: "fields",
      id: "measure",
      prompt: [
        "1. For each destination (url), write down the gaps in seconds between consecutive rows.",
        "2. A fixed timer gives the same gap every time; a beacon with jitter gives gaps that wander inside a band around its base interval.",
        "3. Check the sizes too: a check-in that carries nothing new sends and receives the same number of bytes each time.",
        "4. For the beacon: base interval = middle of the band ((shortest gap + longest gap) / 2); jitter = half the band's width as a percentage of the base.",
      ].join("\n"),
      artifactIds: ["proxy"],
      fields: [
        { id: "domain", label: "The beacon's destination domain", format: "domain", accept: ["cdn-telemetry-sync.example"],
          coach: "Two destinations tick like clocks with no variation at all. Which one wanders inside a band, with flat sizes?",
          traps: [
            { value: "presence.teams.microsoft.com", say: "Teams presence fires exactly every 60 s, and its sizes change with what it reports: a fixed client timer to a known service. Regularity alone is not the beacon signal." },
            { value: "quotes.marketstrip.example", say: "The ticker refreshes exactly every 15 s while a page is open, and only for two and a half minutes. No jitter, and it stops." },
          ] },
        { id: "base", label: "Base interval (seconds)", format: "number", accept: ["90"], tolerance: 5, coach: "Find the shortest and the longest gap of that destination; the base is halfway between them." },
        { id: "jitter", label: "Jitter (percent of the base)", format: "number", accept: ["30"], tolerance: 5, coach: "Half the band's width, divided by the base, times 100." },
        { id: "start", label: "First beacon (UTC)", format: "utc", accept: ["2026-07-03T09:02:13Z"], tolerance: 0, coach: "The first row for that destination." },
      ],
      xp: 45,
      hint: "Clock-regular is not the tell; regular-within-a-band with identical sizes is.",
      where: "The rows for the regular destination: their times and their requestsize/responsesize.",
      worked: "cdn-telemetry-sync.example: gaps 72, 104, 88, 117, 66, 95, 79, 110, 63, 99, 85 s. Shortest 63, longest 117: base (63 + 117) / 2 = 90 s, half-width 27 s = 30% jitter. Every POST is 612 bytes out, 284 back. First at 09:02:13. Teams (exactly 60 s, sizes vary) and the ticker (exactly 15 s, for two and a half minutes) are fixed client timers.",
      debrief: "Jitter is there to break detections that look for identical gaps, so a hunter looks for gaps that stay inside one band, plus flat sizes and an unknown destination. You measured what the NDR could only score.",
    },
    {
      kind: "fields",
      id: "next",
      prompt: [
        "1. With your numbers, pick the next hunt that finds other infected machines.",
      ].join("\n"),
      artifactIds: ["proxy"],
      fields: [
        { id: "hunt", label: "Next hunt", format: "choice",
          options: [
            "Every host with requests to cdn-telemetry-sync.example, and every host whose gaps to one destination stay within 63 to 117 s with flat sizes",
            "Every host with gaps of exactly 90 seconds to any destination",
            "Every host that talks to presence.teams.microsoft.com every 60 seconds",
            "Every host with more than 100 requests to one destination in twenty minutes",
          ],
          accept: ["Every host with requests to cdn-telemetry-sync.example, and every host whose gaps to one destination stay within 63 to 117 s with flat sizes"],
          coach: "Search for the indicator you have, and for the behavior in case the domain changes. Jitter means no gap is exactly the base.",
          traps: [
            { value: "Every host with gaps of exactly 90 seconds to any destination", say: "With 30% jitter almost no gap is exactly 90 s. That hunt would miss this very beacon." },
            { value: "Every host with more than 100 requests to one destination in twenty minutes", say: "A 90 s beacon makes about 13 requests in twenty minutes; the ticker makes more. Volume is the wrong signal." },
          ] },
      ],
      xp: 15,
      hint: "Hunt the indicator and the behavior.",
      where: "Your base, jitter and the destination from the step before.",
      worked: "Search the proxy for every client of cdn-telemetry-sync.example, then for any host whose gaps to a single destination stay inside 63 to 117 s with flat request and response sizes, in case the operator rotates domains.",
      debrief: "The measurement turns into a reusable hunt: the band, the flat sizes and the destination, not an exact interval.",
    },
  ],
};

export const TUNNEL_CC1: MissionTask = changeCheck({
  id: "tunnel-cc1",
  heading: "Before the Verdict: Which Exception Covers ngrok on WKS-DEV27?",
  story: "2 July, 14:30 UTC. The ngrok rule fires on WKS-DEV27. The developer says she is presenting a sprint demo. Halden Geo approves dual-use tools through the security exception register, and it has more than one ngrok entry.",
  alert: {
    title: "Zscaler NSS record and the EDR join (URL defanged)",
    body: [
      "datetime=\"Thu Jul 02 14:30:00 2026\" user=\"d.ferreira@haldengeo.example\" ClientIP=\"10.40.6.155\" requestmethod=\"CONNECT\"",
      "url=\"connect.ngrok-agent[.]com:443\" action=\"Allowed\" urlcategory=\"Miscellaneous or Unknown\" location=\"Halden-HQ\"",
      "EDR join: DeviceName=WKS-DEV27 InitiatingProcessFileName=ngrok.exe  session held 2,640 s",
      "Calendar: \"Sprint 31 demo to Survey Ops\" 14:30 to 15:15, organizer d.ferreira",
    ].join("\n"),
  },
  calendar: {
    title: "Security exception register: dual-use tools (extract)",
    body: [
      "Exception | Tool                 | User / host                          | Allowed use                         | Valid               | State",
      "EXC-0098  | ngrok agent          | d.ferreira / WKS-DEV27               | stakeholder demos, business hours   | 2025-07-01 to 2026-06-30 | Expired",
      "EXC-0117  | ngrok agent          | d.ferreira / WKS-DEV27               | stakeholder demos, business hours   | 2026-07-01 to 2026-12-31 | Approved",
      "EXC-0121  | ngrok agent          | t.amundsen / WKS-DEV31               | webhook testing, business hours     | 2026-03-01 to 2026-09-30 | Approved",
      "EXC-0130  | Chisel               | pentest firm / PT-LAPTOP-02          | rules of engagement RoE-2026-07     | 2026-07-06 to 2026-07-17 | Approved",
    ].join("\n"),
  },
  recordNoun: "exception",
  record: ["EXC-0117", "EXC0117", "0117"],
  coachRecord: "Two exceptions name d.ferreira on WKS-DEV27 for demos. Which one was valid on 2 July?",
  nearMiss: {
    id: "EXC-0098",
    reason: "It expired before the alert",
    say: "EXC-0098 has the right user, host and use, but it ended on 30 June. The alert is on 2 July.",
  },
  otherTraps: [
    { value: "EXC-0121", say: "EXC-0121 is ngrok for t.amundsen on WKS-DEV31, not this laptop." },
    { value: "EXC-0130", say: "EXC-0130 is Chisel for the penetration test, starting 6 July." },
  ],
  reasonOptions: ["It expired before the alert", "It names another user or host", "It allows a different use", "Nothing, it covers the alert as well"],
  coachReason: "User, host and use all match on EXC-0098. Look at the Valid column.",
  hint: "An exception covers a tool only for its user, host, use and dates.",
  where: "The alert's user, DeviceName and date; the register's User / host, Allowed use and Valid columns.",
  worked: "EXC-0117 covers it: d.ferreira on WKS-DEV27, stakeholder demos in business hours, valid 1 July to 31 December 2026; the calendar shows her demo at 14:30 to 15:15 and the session lasted 44 minutes. EXC-0098 is the same grant for the year before and expired on 30 June.",
  debrief: "Exceptions are renewed, not eternal: the expired twin is the most common near miss in a register. If only EXC-0098 had existed, this would be an unapproved tunnel and an escalation, demo or not.",
});
