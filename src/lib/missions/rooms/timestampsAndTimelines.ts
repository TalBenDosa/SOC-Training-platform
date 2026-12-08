/**
 * timestamps-and-timelines, production task (room review wave 2, rule 1):
 * "Five Clocks, One Timeline". The learner normalizes five events from five sources (an EDT
 * mail gateway line, a Squid epoch, a Falcon epoch, a firewall in UTC+2 whose clock runs slow
 * per its NTP status, and a millisecond DLP epoch) to UTC, corrects the skewed source, and
 * reports the true order and the click-to-exfiltration time.
 * Replaces time-q2 (alert order vs event order, as a pick), time-o1 (timeline steps from the
 * reading) and time-f1 (digit-count recall). Differs from investigation-methodology's UTC
 * mission (pure zone conversion) by the clock-skew correction and epoch units.
 *
 * Sources: NIST SP 800-92 (time synchronization of log sources); SANS FOR508 timeline practice
 * (normalize to UTC, record source offsets); Squid access.log native format (epoch seconds with
 * milliseconds); CrowdStrike Falcon ContextTimeStamp (epoch seconds); chronyc tracking output.
 */
import type { MissionTask } from "../types";

export const TIME_FIVE_CLOCKS: MissionTask = {
  type: "mission",
  id: "time-tl1",
  heading: "Five Clocks, One Timeline",
  mentor: "Ines Moreau",
  story: "A finance laptop at Varden Shipping, VDS-FIN-LT03, sent data out this evening. The alerts arrived in a jumble: DLP first, then the firewall, then the mail gateway. Ines pastes one line from each source and the firewall's clock status. \"The firewall says the laptop called out before the user even clicked. Either the attacker has a time machine or one of our clocks is wrong. Put everything in UTC, fix what needs fixing, and tell me the real order.\"",
  objective: "Normalize five events to UTC, correct the skewed source, and report the true order and the dwell time from click to exfiltration.",
  artifacts: [
    {
      id: "time-tl1-lines", title: "One line per source (exactly as each tool wrote it), 11 June 2026", format: "mono",
      body: [
        "[mail gateway, local time with offset]",
        "2026-06-11 13:58:40 -0400 msg_id=<8c1e2a@mail.ledgerpost.example> rcpt=a.lindqvist@vardenship.example verdict=delivered subject=\"Q2 freight invoice\"",
        "",
        "[proxy, Squid access.log: epoch seconds.milliseconds first]",
        "1781200931.204    842 10.30.4.63 TCP_MISS/200 18233 GET http://invoice-view.ledgerpost.example/q2/open - HIER_DIRECT/203.0.113.91 text/html",
        "",
        "[EDR, CrowdStrike Falcon ProcessRollup2]",
        "{\"event_simpleName\":\"ProcessRollup2\",\"ComputerName\":\"VDS-FIN-LT03\",\"ContextTimeStamp\":\"1781200959.512\",\"FileName\":\"mshta.exe\",\"CommandLine\":\"mshta.exe http://invoice-view.ledgerpost.example/q2/view.hta\",\"ParentBaseFileName\":\"msedge.exe\"}",
        "",
        "[edge firewall, syslog, local time of the firewall: UTC+2, no year]",
        "Jun 11 20:00:28 vds-fw01 traffic: action=accept src=10.30.4.63 dst=198.51.100.177 dport=443 app=ssl sentbyte=2214 rcvdbyte=5120",
        "",
        "[DLP, alert JSON: epoch milliseconds]",
        "{\"alert\":\"Bulk upload of classified files\",\"device\":\"VDS-FIN-LT03\",\"event_time\":1781203265000,\"files\":214,\"dest\":\"198.51.100.177\"}",
      ].join("\n"),
    },
    {
      id: "time-tl1-ntp", title: "vds-fw01: chronyc tracking (run at the time of the incident)", format: "mono",
      body: [
        "Reference ID    : 00000000 ()",
        "Stratum         : 0",
        "Ref time (UTC)  : Thu Jan 01 00:00:00 1970",
        "System time     : 150.000000000 seconds slow of NTP time",
        "Leap status     : Not synchronised",
        "Note from the network team: NTP to vds-fw01 was blocked by an ACL change on 2 June. The offset has been steady at 150 seconds slow since.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "normalize", xp: 30,
      prompt: "1. Convert each line to UTC: apply the written offset, convert the epochs (watch the unit), and give the firewall's local time its zone.\n2. Correct the firewall: its clock is 150 seconds slow, so add 150 seconds to what it wrote.\n3. Write each time in UTC (hh:mm or hh:mm:ss).",
      artifactIds: ["time-tl1-lines", "time-tl1-ntp"],
      fields: [
        { id: "mail", label: "Mail delivered (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["17:58:40"], coach: "-0400 means the local time is 4 hours behind UTC: add 4 hours.", traps: [{ value: "13:58", say: "That is the gateway's local time (EDT). Add the 4 hours to reach UTC." }, { value: "09:58", say: "The offset went the wrong way: -0400 means local is behind UTC, so add 4 hours." }] },
        { id: "click", label: "Link clicked, from the proxy (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["18:02:11"], coach: "Squid writes epoch seconds with milliseconds after the dot." },
        { id: "proc", label: "mshta.exe started, from the EDR (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["18:02:39"], coach: "ContextTimeStamp is epoch seconds: 10 digits before the dot." },
        { id: "fw", label: "First outbound connection, firewall time corrected (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["18:02:58"], coach: "20:00:28 at UTC+2 is 18:00:28 by the firewall's clock. That clock is 150 seconds slow: add 2 minutes 30 seconds.", traps: [{ value: "18:00", say: "That is the firewall's own clock in UTC, before the correction. It would put the call-out before the click: add the 150 seconds." }, { value: "20:00", say: "That is the firewall's local time (UTC+2). Subtract 2 hours, then add the 150 seconds the clock is slow." }] },
        { id: "dlp", label: "Bulk upload, from the DLP alert (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["18:41:05"], coach: "event_time has 13 digits: milliseconds. Divide by 1,000 first." },
      ],
      hint: "Two of the five need more than a zone change: one is in milliseconds, one comes from a slow clock.",
      where: "Each line's own time field, and the 'System time' line of chronyc tracking.",
      worked: "Mail 17:58:40 (13:58:40 -0400). Click 18:02:11 (1781200931.204). mshta 18:02:39 (1781200959.512). Firewall 20:00:28 UTC+2 = 18:00:28 by its clock, plus 150 s = 18:02:58. DLP 1781203265000 ms = 18:41:05.",
      debrief: "Normalizing is three separate fixes: the zone (EDT, UTC+2), the unit (seconds or milliseconds) and the clock itself (a source that lost NTP drifts, and its offset must be measured and applied). Skip the third and the timeline shows the laptop calling out before the user clicked, which is impossible.",
    },
    {
      kind: "fields", id: "order", xp: 25,
      prompt: "1. Put the five UTC times in order.\n2. Say which event the alert queue showed first, and which really came first on the laptop after the mail.\n3. Measure the dwell time from the click to the bulk upload.",
      artifactIds: ["time-tl1-lines", "time-tl1-ntp"],
      fields: [
        {
          id: "seq", label: "True order of the four laptop events", format: "choice",
          options: [
            "click, mshta start, outbound connection, bulk upload",
            "outbound connection, click, mshta start, bulk upload",
            "bulk upload, outbound connection, click, mshta start",
            "mshta start, click, outbound connection, bulk upload",
          ],
          accept: ["click, mshta start, outbound connection, bulk upload"],
          coach: "Use the corrected firewall time. The uncorrected one is the option that starts with the outbound connection.",
        },
        { id: "dwell", label: "Minutes from the click to the bulk upload", format: "int", placeholder: "minutes", accept: ["39"], tolerance: 1, coach: "18:41:05 minus 18:02:11." },
      ],
      hint: "With the firewall corrected, the story reads like a textbook: click, run, call out, steal.",
      where: "Your five UTC times from the previous step.",
      worked: "Click 18:02:11, mshta 18:02:39, outbound 18:02:58, upload 18:41:05. About 39 minutes from the click to the exfiltration. The queue showed the DLP alert first because DLP alerts fastest, not because it happened first.",
      debrief: "Alert order is the order tools noticed things; event order is what the timeline needs. Write each source's correction next to its events in the case notes (zone, unit, measured skew), so the next reader can check the arithmetic and does not repeat the 'call-out before click' mistake.",
    },
  ],
};
