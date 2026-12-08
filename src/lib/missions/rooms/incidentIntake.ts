/**
 * Room "incident-intake-first-assessment" (Greystoke College): two practical missions.
 *
 *   irintake-mx1  before the Lisbon verdict: find the travel-register entry that covers the
 *                 sign-in, with near misses on person, city and dates              (fields)
 *   irintake-mx2  translate the NHE-CERT notice into internal devices from the network
 *                 summary, then write the fact sheet's Facts, Entities and Unknowns (fields, report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Tamsin Hale, SOC Analyst, Greystoke College";

export const IRINTAKE_TRAVEL_CHECK: MissionTask = {
  type: "mission",
  id: "irintake-mx1",
  heading: "Before the Verdict: Does the Travel Register Cover Lisbon?",
  mentor: MENTOR,
  story: "14:21 UTC, Tuesday 8 December. Entra ID Protection flags a sign-in for h.vos@greystoke.example (Dr Halima Vos, Marine Biology) with unfamiliar properties: 14:12:05 UTC from 198.51.100.140, Lisbon, Portugal. Before calling her, Tamsin checks whether Greystoke expects her to be there.",
  objective: "Name the travel-register entry that covers this sign-in, or say none does.",
  artifacts: [
    {
      id: "trv", title: "Greystoke travel register export, December (dates are the traveler's local dates)", format: "mono",
      body: [
        "ref       | traveler                      | department       | destination        | from      | to",
        "TRV-0407  | Dr Halima Vos                 | Marine Biology   | Boston, MA, US     | 2 Dec     | 4 Dec",
        "TRV-0412  | Dr Halima Vos                 | Marine Biology   | Lisbon, Portugal   | 7 Dec     | 10 Dec",
        "TRV-0415  | Dr Hans Voss                  | Physics          | Lisbon, Portugal   | 8 Dec     | 9 Dec",
        "TRV-0421  | Prof. Amara Okeke             | Marine Biology   | Lisbon, Portugal   | 7 Dec     | 10 Dec",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Find the entries for the account's owner, not for a similar name or a colleague.\n2. Check the city and the dates against the detection.\n3. Type the covering entry, or none, and say what the register still cannot prove.",
      artifactIds: ["trv"],
      fields: [
        {
          id: "ref", label: "Covering entry", format: "text", placeholder: "TRV number, or none", accept: ["TRV-0412", "TRV0412"],
          coach: "The detection is Lisbon on 8 December for Halima Vos.",
          traps: [
            { value: "TRV-0407", say: "Right person, wrong trip: TRV-0407 is a domestic trip to Boston that ended on 4 December." },
            { value: "TRV-0415", say: "Hans Voss is a different person in Physics. A similar name in the same city covers nothing." },
            { value: "TRV-0421", say: "Prof. Okeke is a colleague on the same trip. Her entry says nothing about who used h.vos." },
            { value: "none", say: "One entry matches the person, the city and the date. Read the Lisbon rows name by name." },
          ],
        },
        {
          id: "gap", label: "What the register cannot prove", format: "choice",
          options: [
            "That the sign-in was Dr Vos herself, so ask her on a channel the account does not control",
            "Nothing: a matching trip closes the detection by itself",
            "That Lisbon is a safe country, so check a list of risky countries",
          ],
          accept: ["That the sign-in was Dr Vos herself, so ask her on a channel the account does not control"],
          coach: "An attacker can sign in from the same city a traveler is in. What does only the owner know?",
        },
      ],
      hint: "Person, city, date: all three, from one row.",
      where: "The detection's UserPrincipalName, Location and ActivityDateTime.",
      worked: "TRV-0412 covers it: Halima Vos, Lisbon, 7 to 10 December, and 8 December is inside. TRV-0407 is an earlier domestic trip to Boston, TRV-0415 is another person with a similar name, TRV-0421 is a colleague. The register makes the sign-in plausible; only Dr Vos, reached on the staff directory number, can confirm it was her.",
      debrief: "A travel record is context, not a verdict. It must match the person, the place and the date, and even then it only says the trip was expected. The owner's confirmation on a channel the account does not control is what settles an identity detection.",
    },
  ],
};

export const IRINTAKE_NOTICE: MissionTask = {
  type: "mission",
  id: "irintake-mx2",
  heading: "Translate the Notice and Write the Fact Sheet",
  mentor: MENTOR,
  story: "16:10 UTC. NHE-CERT's notice NHE-2026-1184 (TLP:AMBER) is verified: Greystoke's public address 203.0.113.60 made repeated HTTPS connections to 198.51.100.23 between 14:28 and 15:31 UTC. The library PCs all share that public address. Tamsin summarizes two hours of Defender for Endpoint network events from the library subnet to see which PCs are behind it.",
  objective: "List the library PCs that talked to the notice's address in its window, then write the Facts, Entities and Unknowns parts of the first-hour fact sheet.",
  artifacts: [
    {
      id: "kql", title: "Advanced hunting, library subnet 10.40.12.0/24, 14:00 to 16:00 UTC", format: "mono",
      body: [
        "DeviceNetworkEvents",
        "| where Timestamp between (datetime(2026-12-08 14:00:00) .. datetime(2026-12-08 16:00:00))",
        "| where LocalIP startswith \"10.40.12.\" and RemoteIPType == \"Public\"",
        "| summarize First = min(Timestamp), Last = max(Timestamp), Connections = count() by DeviceName, LocalIP, RemoteIP, RemotePort",
        "",
        "DeviceName                          LocalIP       RemoteIP        RemotePort  First                 Last                  Connections",
        "lib-pc-03.campus.greystoke.example  10.40.12.103  203.0.113.80    443         2026-12-08 14:51:17   2026-12-08 15:02:40   6",
        "lib-pc-09.campus.greystoke.example  10.40.12.109  198.51.100.23   443         2026-12-08 14:44:52   2026-12-08 15:29:10   12",
        "lib-pc-11.campus.greystoke.example  10.40.12.111  198.51.100.32   443         2026-12-08 14:40:03   2026-12-08 14:41:55   3",
        "lib-pc-14.campus.greystoke.example  10.40.12.114  198.51.100.23   443         2026-12-08 14:28:30   2026-12-08 15:31:02   41",
        "lib-pc-14.campus.greystoke.example  10.40.12.114  192.0.2.18      443         2026-12-08 14:02:11   2026-12-08 15:55:47   88",
        "lib-pc-17.campus.greystoke.example  10.40.12.117  198.51.100.230  443         2026-12-08 15:10:44   2026-12-08 15:12:01   2",
      ].join("\n"),
    },
    {
      id: "alerts", title: "Signals already on the ticket", format: "mono",
      body: [
        "14:28 UTC  Defender for Endpoint alert, lib-pc-14: powershell.exe with an encoded command after a credential prompt",
        "15:05 UTC  Sentinel alert: more than 30 connections to one external address from one library PC (lib-pc-14)",
        "15:47 UTC  NHE-CERT email notice NHE-2026-1184, TLP:AMBER, verified by phone 15:55",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "devices", xp: 25,
      prompt: "1. Compare each RemoteIP with 198.51.100.23, digit by digit.\n2. List every library PC that talked to it, as DeviceName.\n3. Give the earliest contact time and the count from the PC the Sentinel rule did not alert on.",
      artifactIds: ["kql", "alerts"],
      fields: [
        {
          id: "hosts", label: "PCs that talked to 198.51.100.23", format: "set", item: "host",
          accept: ["lib-pc-14.campus.greystoke.example", "lib-pc-09.campus.greystoke.example"],
          coach: "Two PCs have exactly that RemoteIP. Look-alike addresses do not count.",
          traps: [
            { value: "lib-pc-11.campus.greystoke.example", item: true, say: "lib-pc-11 talked to 198.51.100.32: the last two digits are swapped." },
            { value: "lib-pc-17.campus.greystoke.example", item: true, say: "lib-pc-17 talked to 198.51.100.230, which only starts with the same digits." },
            { value: "lib-pc-03.campus.greystoke.example", item: true, say: "lib-pc-03 talked to 203.0.113.80, a different network altogether." },
            { value: "lib-pc-14.campus.greystoke.example", say: "lib-pc-14 is the one the rule caught. One more PC talked to the same address, under the rule's threshold." },
          ],
        },
        {
          id: "first", label: "Earliest contact with 198.51.100.23 (UTC)", format: "utc", placeholder: "hh:mm", accept: ["14:28"], tolerance: 0,
          coach: "Take the earliest First among the rows for that address.",
        },
        {
          id: "n09", label: "Connections from the PC the rule did not alert on", format: "int", accept: ["12"],
          coach: "Read the Connections column on the row for the second PC.",
          traps: [{ value: "41", say: "41 is lib-pc-14, the PC the rule already alerted on." }],
        },
      ],
      hint: "The notice names one address. Look for exact matches only.",
      where: "RemoteIP and Connections in the summary.",
      worked: "lib-pc-14 (41 connections from 14:28:30) and lib-pc-09 (12 connections from 14:44:52) talked to 198.51.100.23. lib-pc-09 stayed under the rule's threshold of 30, which is why only the notice and the hunt found it. lib-pc-11, lib-pc-17 and lib-pc-03 talked to look-alike or unrelated addresses.",
      debrief: "An outside notice names you as others see you: one public address. Translating it into inside devices over the notice's window turns a claim into your own facts, and often finds the device your rule stayed silent on.",
    },
    {
      kind: "report", id: "sheet", xp: 20,
      prompt: "Write three parts of Greystoke's first-hour fact sheet. Facts carry a UTC time and their record; claims stay out of Facts.",
      slots: [
        {
          id: "facts", label: "Facts", maxWords: 70, placeholder: "Each with time in UTC and its record",
          checks: [
            { label: "lib-pc-14 contacting 198.51.100.23 from 14:28", anyOf: ["re:lib-pc-14[^\\n]{0,80}14:28", "re:14:28[^\\n]{0,80}lib-pc-14"] },
            { label: "lib-pc-09 contacting it from 14:44, 12 connections", anyOf: ["re:lib-pc-09[^\\n]{0,80}(14:44|12)"] },
            { label: "Cites the record (Defender network events or the hunt)", anyOf: ["devicenetworkevents", "defender", "advanced hunting", "hunt"] },
          ],
          forbidden: [{ pattern: "re:password (was |has been )?(stolen|compromised|taken)", say: "That a password was stolen is a claim nobody has checked yet. It belongs in Unknowns, not Facts." }],
        },
        {
          id: "entities", label: "Entities", maxWords: 40, placeholder: "Devices, addresses",
          checks: [
            { label: "Both PCs", anyOf: ["re:lib-pc-14[\\s\\S]*lib-pc-09|lib-pc-09[\\s\\S]*lib-pc-14"] },
            { label: "The outside address", anyOf: ["198.51.100.23"] },
            { label: "The public address the notice named", anyOf: ["203.0.113.60"] },
          ],
          forbidden: [{ pattern: "198.51.100.32", say: "198.51.100.32 is a look-alike address that lib-pc-11 talked to. It is not in the notice." }],
        },
        {
          id: "unknowns", label: "Unknowns", maxWords: 40, placeholder: "What nobody can answer yet",
          checks: [{ label: "At least one real unknown (what was sent, whether credentials were taken, how lib-pc-09 was infected)", anyOf: ["what data", "what was sent", "data sent", "credential", "password", "how lib-pc-09", "lib-pc-09", "unknown", "not known"] }],
        },
      ],
      solution: { slots: {
        facts: "14:28:30 to 15:31:02 UTC lib-pc-14 made 41 HTTPS connections to 198.51.100.23 (Defender DeviceNetworkEvents hunt). 14:44:52 to 15:29:10 UTC lib-pc-09 made 12 connections to the same address (same hunt).",
        entities: "lib-pc-14 (10.40.12.114), lib-pc-09 (10.40.12.109), 198.51.100.23, Greystoke public address 203.0.113.60.",
        unknowns: "What data was sent to 198.51.100.23; whether the student's password was taken; how lib-pc-09 was infected.",
      } },
      hint: "Facts: what the hunt and the alerts show. Unknowns: what they do not.",
      where: "The summary rows and the signals on the ticket.",
      worked: "Facts: 14:28:30 to 15:31:02 UTC lib-pc-14, 41 connections to 198.51.100.23; 14:44:52 to 15:29:10 lib-pc-09, 12 connections (Defender network events hunt). Entities: lib-pc-14 (10.40.12.114), lib-pc-09 (10.40.12.109), 198.51.100.23, public address 203.0.113.60. Unknowns: what was sent, whether a password was taken, how lib-pc-09 was infected.",
      debrief: "The fact sheet is what the person who declares reads first. Facts with times and records, entities as values someone can search, and unknowns written down so nobody mistakes them for facts.",
    },
  ],
};

showArtifactsOnReports(IRINTAKE_NOTICE);
