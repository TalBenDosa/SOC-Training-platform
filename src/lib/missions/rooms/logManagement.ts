/**
 * log-management signature (variety audit P1): Is Day One Still There? A retention check
 * before an investigation. The learner reads a source inventory and decides which sources
 * still hold the attacker's first day, which only in archive, which loses it next and when,
 * and what must happen today. Replaces log-mgmt-q1, log-mgmt-q3 and log-mgmt-q4.
 */
import type { MissionTask } from "../types";

const INVENTORY = [
  "SIEM source inventory, export of 2025-06-24 08:00 UTC (retention counted back from today)",
  "",
  "source       platform                               collection        hot_days  archive_days  oldest_hot_record  daily_GB",
  "DC-SEC       Windows Security log, DC01-CORP/DC02   WEF + agent       90        365           2025-03-26         6.1",
  "FW-EDGE      FortiGate edge firewall                syslog 514/udp    30        0             2025-05-25         22.4",
  "VPN-GW       VPN gateway                            syslog 6514/tcp   110       0             2025-03-06         0.8",
  "M365-AUDIT   Microsoft 365 unified audit log        API (Audit Std)   180       0             2024-12-26         1.3",
  "MDE          Microsoft Defender for Endpoint        API connector     180       0             2024-12-26         9.7",
  "WEB-PROXY    Web proxy                              syslog 514/udp    60        0             2025-04-25         14.2",
  "DNS          Internal DNS resolvers                 agent             14        0             2025-06-10         3.3",
  "LNX-SYSLOG   Linux servers                          rsyslog 6514/tcp  90        0             2025-03-26         2.0",
  "",
  "Records older than oldest_hot_record are in archive (if archive_days > 0) or deleted.",
  "Archive must be restored before it can be searched (about 24 hours).",
].join("\n");

const CASE = "INC-2025-0612, opened 2025-06-24. The account svc-helpdesk02 cleared the Security log on DC01-CORP last night. The identity team found its first sign-in from an unknown address on 2025-03-10 (106 days ago), through the VPN. The incident lead wants every source that can show what happened on 2025-03-10.";

const SOURCES = ["DC-SEC", "FW-EDGE", "VPN-GW", "M365-AUDIT", "MDE", "WEB-PROXY", "DNS", "LNX-SYSLOG"];

export const LOG_MGMT_RETENTION: MissionTask = {
  type: "mission",
  id: "log-mgmt-m1",
  heading: "Is Day One Still There? Check Retention Before You Search",
  mentor: "Grace Liu, SIEM Engineer",
  story: "Before anyone writes a query for an old event, someone has to ask whether the evidence still exists. Grace hands you the SIEM's source inventory: \"The attacker came in 106 days ago. Tell me where day one still lives, where it is only in archive, and which source we are about to lose. Then tell me what we do today.\"",
  objective: "From the source inventory, list the sources that still hold 2025-03-10, the one that holds it only in archive, the one that loses it next and when, and today's action.",
  artifacts: [
    { id: "case", title: "Case note", format: "text", body: CASE },
    { id: "inv", title: "SIEM source inventory", format: "mono", body: INVENTORY },
  ],
  steps: [
    {
      kind: "fields", id: "where", xp: 30,
      prompt: "**Where does day one still live?**\n1. For each source, compare 2025-03-10 with oldest_hot_record.\n2. If the date is older than the hot window, check archive_days.\n3. List every source that still holds 2025-03-10, hot or archive.",
      artifactIds: ["case", "inv"],
      fields: [
        {
          id: "hold", label: "Sources that still hold 2025-03-10 (comma-separated names)", format: "set", item: "text",
          accept: ["DC-SEC", "VPN-GW", "M365-AUDIT", "MDE"],
          coach: "A source holds the day when 2025-03-10 is on or after its oldest_hot_record, or when it is older but still inside archive_days.",
          traps: [
            { value: "LNX-SYSLOG", item: true, say: "LNX-SYSLOG keeps 90 days hot and has no archive: its oldest record is 2025-03-26, so 2025-03-10 is gone." },
            { value: "WEB-PROXY", item: true, say: "WEB-PROXY keeps 60 days and has no archive: 2025-03-10 is gone." },
            { value: "FW-EDGE", item: true, say: "FW-EDGE keeps 30 days and has no archive: 2025-03-10 is gone." },
            { value: "DNS", item: true, say: "DNS keeps 14 days: 2025-03-10 is long gone." },
          ],
        },
        {
          id: "archive", label: "Which of them holds it only in archive?", format: "choice", options: SOURCES, accept: ["DC-SEC"],
          coach: "Which source's hot window starts after 2025-03-10 but still has archive_days that reach back past it?",
        },
      ],
      hint: "106 days ago is the number to hold against each hot_days and archive_days.",
      where: "For each source, compare 106 days with hot_days first, then archive_days. A source passes only if one of the two still covers the date.",
      worked: "**DC-SEC, VPN-GW, M365-AUDIT, MDE** still hold 2025-03-10. **DC-SEC** holds it only in archive (90 days hot, 365 in archive), so it must be restored before it can be searched. The firewall, proxy, DNS and Linux logs have already rolled it off.",
      debrief: "Retention is not a compliance footnote: it decides what an investigation can ever prove. NIST SP 800-92 asks organizations to set retention per source for exactly this reason. Here the firewall and proxy, the sources that would show where the attacker went, kept 30 and 60 days, so that part of day one is gone for good. Say so in the case notes, so nobody spends a day searching for it.",
    },
    {
      kind: "fields", id: "clock", xp: 30,
      prompt: "**What is about to disappear?**\n1. Among the sources that still hold the day in hot storage with no archive, find the one whose oldest record is closest to 2025-03-10.\n2. Work out the date it deletes 2025-03-10 (one day rolls off each day).\n3. Choose today's action.",
      artifactIds: ["inv"],
      fields: [
        { id: "next", label: "Source that loses 2025-03-10 next", format: "choice", options: SOURCES, accept: ["VPN-GW"], coach: "Its oldest record is only a few days older than 2025-03-10, and it has no archive." },
        {
          id: "date", label: "Date it rolls off (YYYY-MM-DD)", format: "text",
          accept: ["2025-06-28", "2025-06-29", "re:^(28|29) jun(e)? 2025$", "re:^jun(e)? (28|29),? 2025$", "re:^0?6/(28|29)/2025$"],
          coach: "The oldest record is 2025-03-06 today. How many days until 2025-03-10 is the oldest, and then gone?",
        },
        {
          id: "act", label: "What do you do today?", format: "choice",
          options: ["Export VPN-GW's records around 2025-03-10 to case storage now", "Ask for a longer hot retention on every source", "Restore the DC-SEC archive and wait for it before anything else", "Nothing: the data is retained"],
          accept: ["Export VPN-GW's records around 2025-03-10 to case storage now"],
          coach: "Which evidence disappears first if nobody acts this week?",
          traps: [{ value: "Restore the DC-SEC archive and wait for it before anything else", say: "Request the restore too, but archive keeps DC-SEC for 365 days. The VPN records disappear in a few days and have no archive: export them first." }],
        },
      ],
      hint: "Find the source whose hot window barely covers the incident and that has no archive: its oldest record is the one about to roll off.",
      where: "Take that source's oldest record today, add the days until the incident's first day reaches it, and the next day is the deletion.",
      worked: "**VPN-GW** loses 2025-03-10 on **28 to 29 June 2025** (its 110 days run out four days from now). Today: **export VPN-GW's records around 2025-03-10 to case storage**, and request the DC-SEC archive restore in parallel.",
      debrief: "This is the evidence clock every investigation starts with. The VPN gateway is the one source that shows the attacker's first session from outside, and it is four days from deleting it. Preserve first, analyze second: an export to case storage (with a hash and a note of who exported it) stops the clock, and a retention change for the future does nothing for records already rolling off.",
    },
  ],
};
