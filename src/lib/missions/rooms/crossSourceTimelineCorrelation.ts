/**
 * cross-source-timeline-correlation (IR track): the room's practical mission.
 *
 *  - irtl-mx1 (SIGNATURE) "Tuesday Night on One Clock": the learner converts each source's own time
 *    to the event's UTC start, labels the joins the way Marrick's case notes do, and writes the master
 *    timeline row for the upload, with its evidence reference and its ATT&CK tactic.
 */
import type { MissionTask } from "../types";

const MENTOR = "Nerissa Corrigan";

export const IRTL_MX1: MissionTask = {
  type: "mission",
  id: "irtl-mx1",
  heading: "Tuesday Night on One Clock",
  mentor: MENTOR,
  story: "25 November, 13:30 UTC. Nerissa has every raw row from Tuesday night: two firewall records written in local time, the Windows logon, two Defender rows. The master timeline goes to the incident lead at 15:00, and every row needs its UTC start, its evidence reference and a label on its join.",
  objective: "Put each row on the UTC clock at the moment its event began, label the joins, and write the master timeline row for the upload.",
  artifacts: [
    {
      id: "rows",
      title: "Tuesday night, raw rows as each source wrote them",
      format: "mono",
      body: [
        "A  FortiGate vpn event, logdesc=\"SSL VPN tunnel up\": date=2026-11-24 time=22:47:03 tz=\"+0100\" user=\"dhaverly\" remip=203.0.113.58 tunnelip=10.212.134.37",
        "B  FortiGate traffic, logid=\"0000000013\": date=2026-11-25 time=00:19:58 tz=\"+0100\" srcip=10.212.134.37 dstip=10.40.2.15 dstport=3389 sessionid=3317702 action=\"close\" duration=5298",
        "C  MRK-FS02 Security 4624: TimeCreated=2026-11-24T21:51:43.0861219Z LogonType=10 TargetUserName=dhaverly TargetUserSid=S-1-5-21-2871530641-1907634412-3359087275-1143 TargetLogonId=0x2a7f31c IpAddress=10.212.134.37",
        "D  MDE DeviceProcessEvents: Timestamp=2026-11-24T21:58:12.4410000Z DeviceName=mrk-fs02.corp.marrickfreight.example FileName=7z.exe AccountName=dhaverly LogonId=44561180 ReportId=18790",
        "E  MDE DeviceNetworkEvents: Timestamp=2026-11-24T22:06:44.5170000Z DeviceName=mrk-fs02.corp.marrickfreight.example LocalIP=10.40.2.15 LocalPort=51877 RemoteIP=198.51.100.23 RemotePort=443 InitiatingProcessFileName=curl.exe ReportId=18833",
        "F  FortiGate traffic, logid=\"0000000013\": date=2026-11-24 time=23:29:51 tz=\"+0100\" srcip=10.40.2.15 srcport=51877 dstip=198.51.100.23 dstport=443 proto=6 sessionid=3318405 action=\"close\" duration=1387 sentbyte=412883961",
        "G  FortiGate vpn event, logdesc=\"SSL VPN tunnel down\": date=2026-11-25 time=00:20:15 tz=\"+0100\" user=\"dhaverly\" tunnelip=10.212.134.37",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "clock", xp: 35,
      prompt: "1. For each FortiGate row, subtract the offset in tz to reach UTC.\n2. For a closed session, the written time is the end: subtract duration to reach the start.\n3. Label two joins as Marrick's notes do: Fact (an exact or translated key), Judgment (a time-bound key inside its window) or Hypothesis (closeness in time only).",
      artifactIds: ["rows"],
      fields: [
        {
          id: "up", label: "Row A: tunnel up, in UTC", format: "utc", tolerance: 1,
          accept: ["2026-11-24 21:47", "21:47"],
          coach: "tz +0100 means the firewall's clock is one hour ahead of UTC.",
          traps: [{ value: "2026-11-24 22:47", say: "22:47 is the firewall's local time (tz +0100). Subtract the hour." }],
        },
        {
          id: "rdp", label: "Row B: the RDP session's start, in UTC", format: "utc", tolerance: 1,
          accept: ["2026-11-24 21:51", "21:51"],
          coach: "Row B is a close record: its time is the end. Convert to UTC, then subtract duration (seconds).",
          traps: [
            { value: "2026-11-24 23:19", say: "23:19:58 UTC is when the session closed. Subtract duration 5298 seconds to reach its start." },
            { value: "2026-11-25 00:19", say: "00:19:58 is the firewall's local time of the session's end. Convert to UTC and subtract the duration." },
          ],
        },
        {
          id: "upload", label: "Row F: the upload session's start, in UTC", format: "utc", tolerance: 1,
          accept: ["2026-11-24 22:06", "22:06"],
          coach: "Same method as row B: local to UTC, then end minus duration. Check it against row E.",
          traps: [{ value: "2026-11-24 22:29", say: "22:29:51 UTC is the end of the upload session. Subtract duration 1387 seconds." }],
        },
        {
          id: "jC", label: "Join of row C to row A (4624 IpAddress equals the tunnel address, inside the tunnel's window)", format: "choice",
          options: ["Fact", "Judgment", "Hypothesis"], accept: ["Judgment"],
          coach: "An address is a time-bound key: it names one tunnel only while that tunnel holds it.",
        },
        {
          id: "jF", label: "Join of row F to row E (same five-tuple)", format: "choice",
          options: ["Fact", "Judgment", "Hypothesis"], accept: ["Fact"],
          coach: "Source address and port, destination address and port, protocol: is that an exact key?",
        },
      ],
      hint: "Two corrections, in this order: the zone, then the duration. Rows C, D and E are already UTC.",
      where: "FortiGate rows: date, time, tz and duration. Rows C to E: TimeCreated or Timestamp, already in UTC.",
      worked: "A: 22:47:03 local is 21:47:03 UTC. B: closed 00:19:58 local = 23:19:58 UTC, minus 5298 s = 21:51:40 UTC, three seconds before the 4624 at 21:51:43 it carried. F: closed 23:29:51 local = 22:29:51 UTC, minus 1387 s = 22:06:44 UTC, the same second as MDE row E. Row C to A: an address inside the tunnel's window, Judgment. Row F to E: the five-tuple, Fact.",
      debrief: "Two firewall rows that look last on the page began first once both corrections were applied. The upload's firewall start lands on the same second as the endpoint row, which is what turns a matching tuple into a confirmed join.",
    },
    {
      kind: "report", id: "row", xp: 30,
      prompt: "Write the master timeline row for the upload in Marrick's format: UTC time, source, host and account, action, evidence reference, joined by, link label, tactic.",
      slots: [
        {
          id: "row", label: "Master timeline row: the upload", maxWords: 90, placeholder: "22:06:44 | MDE DeviceNetworkEvents | MRK-FS02, dhaverly | ...",
          checks: [
            { label: "UTC time", anyOf: ["22:06"] },
            { label: "Host", anyOf: ["MRK-FS02", "mrk-fs02"] },
            { label: "Account, not a person", anyOf: ["dhaverly"] },
            { label: "Evidence reference with ReportId", anyOf: ["18833"] },
            { label: "Firewall session cited", anyOf: ["3318405"] },
            { label: "Link label", anyOf: ["fact"] },
            { label: "Tactic", anyOf: ["Exfiltration", "TA0010"] },
          ],
          forbidden: [{ pattern: "re:\\bdeclan\\b", say: "Rows name accounts, not people: the evidence shows the dhaverly account's session, not who held the password." }],
        },
      ],
      solution: {
        slots: {
          row: "22:06:44 UTC | MDE DeviceNetworkEvents | MRK-FS02, dhaverly | curl.exe uploaded to 198.51.100.23:443 (412883961 bytes sent) | mrk-fs02 DeviceName, Timestamp 2026-11-24T22:06:44.517Z, ReportId 18833; FortiGate sessionid 3318405 | joined by five-tuple 10.40.2.15:51877 to 198.51.100.23:443 | Fact | Exfiltration",
        },
      },
      hint: "One row, every column. The evidence reference must let a reviewer find the record again.",
      where: "Rows E and F, your join label, and the third reading's row format and tactic tags.",
      worked: "22:06:44 UTC | MDE DeviceNetworkEvents | MRK-FS02, dhaverly | curl.exe upload to 198.51.100.23:443, 412,883,961 bytes | DeviceName + Timestamp + ReportId 18833; FortiGate sessionid 3318405 | five-tuple | Fact | Exfiltration (tactic level only).",
      debrief: "The row carries both witnesses, the endpoint and the firewall, and cites each so it can be found again. The tactic stays at tactic level because nothing yet shows which service received the file.",
    },
  ],
};
