/**
 * Room "investigation-collection-plan" (Redfern Biotech): two practical missions.
 *
 *   ircol-mx1  plan v2 at 09:00: window start, what is already lost, the first pull, the
 *              Entra export deadline, and the missing-information entries   (fields, report)
 *   ircol-mx2  before the second VPN verdict: find the travel record that covers the tunnel,
 *              with near misses on dates and on a similar name               (fields)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Kofi Mensah, Incident Lead, Redfern Biotech";

export const IRCOL_PLAN: MissionTask = {
  type: "mission",
  id: "ircol-mx1",
  heading: "Plan v2: Window, Edges and the First Pull",
  mentor: MENTOR,
  story: "09:00 UTC, Friday 20 November. INC0094417: a VPN session for t.ekwueme from 198.51.100.77. Plan v1 has the key questions; v2 must commit to dates. Every number you write decides which evidence is saved and which is lost.",
  objective: "Set the collection window, find what is already lost, choose the first pull and the Entra export deadline, and write the missing-information entries.",
  artifacts: [
    {
      id: "inputs", title: "Inputs at 09:00", format: "mono",
      body: [
        "CHG0051288  2026-10-30 10:12 UTC  t.ekwueme added to VPN-LabAdmins (first moment a VPN session was possible)",
        "FortiGate   2026-11-14 23:50 UTC  login failure, user t.ekwueme, remip 198.51.100.77 (earliest indicator so far)",
        "FortiGate   2026-11-20 02:14:09 UTC  tunnel-up, t.ekwueme, remip 198.51.100.77",
        "Window rule: start = earliest possible access minus 7 days; end = now, open while active.",
      ].join("\n"),
    },
    {
      id: "src", title: "Redfern source inventory at 09:00 on 20 November", format: "mono",
      body: [
        "id  source                                            loses records                 edge now",
        "S1  Domain controller Security logs (20 MB)           size-bound, circular          2 to 4 days back, moving hourly",
        "S2  RFB-FGT-01 local disk, VPN events (not forwarded)  maximum-log-age 7 days        13 November",
        "S3  Entra ID sign-in logs (P1, not in the SIEM)        30 days                       21 October",
        "S4  Sentinel copy of DC logon events                   90 days                       22 August",
        "S5  Microsoft 365 audit log, Audit (Standard)          180 days                      23 May",
        "S6  ServiceNow change and travel records               kept for years                years back",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "dates", xp: 30,
      prompt: "1. Apply the window rule to the inputs (UTC, yyyy-mm-dd hh:mm).\n2. List the sources whose edge is already later than the window start, as S numbers.\n3. Choose the source to pull first.\n4. Give the last day the Entra sign-ins still hold the window start.",
      artifactIds: ["inputs", "src"],
      fields: [
        {
          id: "start", label: "Window start (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-10-23 10:12"], tolerance: 0,
          coach: "Earliest possible access is the earlier of the first indicator and the moment the entry point existed. Then take off the margin.",
          traps: [
            { value: "2026-11-07 23:50", say: "That starts from the login failure. The entry point existed earlier, on 30 October, so access was possible from then." },
            { value: "2026-10-30 10:12", say: "That is the earliest possible access with no margin. The rule takes seven days off it." },
          ],
        },
        {
          id: "lost", label: "Sources that no longer reach the window start", format: "set", item: "text", accept: ["S1", "S2"],
          coach: "Compare each edge with 23 October. A source whose oldest record is newer than that has already lost the start.",
          traps: [
            { value: "S3", item: true, say: "Entra's edge is 21 October, two days before the start. It still holds it, but not for long." },
            { value: "S4", item: true, say: "The Sentinel copy reaches back to 22 August. It covers the window, but only for the logon events that were forwarded." },
          ],
        },
        {
          id: "first", label: "Pull first", format: "choice",
          options: ["S1 Domain controller Security logs", "S2 FortiGate local disk", "S3 Entra ID sign-in logs", "S4 Sentinel copy of DC logon events", "S5 Microsoft 365 audit log"],
          accept: ["S1 Domain controller Security logs"],
          coach: "Order by headroom: which source overwrites records soonest?",
          traps: [{ value: "S2 FortiGate local disk", say: "The gateway purges once a day. The circular DC logs overwrite every hour, so they go first." }],
        },
        {
          id: "entra", label: "Last day Entra still holds 23 October 10:12 (UTC date)", format: "text", placeholder: "yyyy-mm-dd",
          accept: ["2026-11-22", "re:^(22 nov(ember)?( 2026)?|nov(ember)? 22(,? 2026)?|11/22/2026|22/11/2026)$"],
          coach: "Entra P1 keeps 30 days. Count 30 days on from 23 October.",
          traps: [{ value: "2026-11-23", say: "Thirty days after 23 October is 22 November. On 23 November that record is gone." }],
        },
      ],
      hint: "Convert, compare, then count: inputs to the window rule first.",
      where: "The inventory's edge column against your window start.",
      worked: "Start 2026-10-23 10:12 UTC: the VPN-LabAdmins change (30 October 10:12) is earlier than the first indicator, minus seven days. S1 (2 to 4 days back) and S2 (13 November) have already lost the start. Pull S1 first, then S2. Entra keeps 30 days, so the 23 October records survive until 22 November: export it by then.",
      debrief: "A collection plan is a list of deadlines. The window comes from a formula anyone can recompute, the edges show what is already gone, and headroom decides the order. Writing the dates down is what makes the team pull Entra before Sunday instead of finding the gap next week.",
    },
    {
      kind: "report", id: "missing", xp: 20,
      prompt: "Write the two missing-information entries for plan v2: what is lost, why, and where a partial copy can be found, if anywhere.",
      slots: [
        {
          id: "dc", label: "Domain controller Security logs", maxWords: 45, placeholder: "Lost range, reason, copy",
          checks: [
            { label: "Says why (circular, size-bound, 20 MB)", anyOf: ["circular", "size", "20 mb", "overwrit"] },
            { label: "Names the Sentinel copy", anyOf: ["sentinel", "s4"] },
            { label: "Says the copy holds only the forwarded logon events", anyOf: ["logon", "only", "not the full", "forwarded"] },
          ],
        },
        {
          id: "fgt", label: "FortiGate local VPN events", maxWords: 45, placeholder: "Lost range, reason, copy",
          checks: [
            { label: "Says what is lost (before 13 November)", anyOf: ["13 nov", "11-13", "before 13", "23 oct", "october"] },
            { label: "Says why (7-day age limit, not forwarded)", anyOf: ["7 day", "seven day", "7-day", "age", "not forwarded"] },
            { label: "Says no other copy exists, or names where to look", anyOf: ["no copy", "no other copy", "none", "not forwarded", "nowhere", "no siem", "not in sentinel", "entra"] },
          ],
        },
      ],
      solution: { slots: {
        dc: "Lost: everything older than 2 to 4 days, because the 20 MB log is circular. Partial copy: the Sentinel copy (S4) back to 22 August, but only the forwarded logon events, not the full Security log.",
        fgt: "Lost: 23 October to 13 November, purged by the 7-day maximum log age. Not forwarded, so no other copy; Entra sign-ins only show cloud logons.",
      } },
      hint: "Each entry: range, reason, copy.",
      where: "The second reading's paragraph on gaps and copies.",
      worked: "DC logs: lost beyond 2 to 4 days (circular 20 MB); partial copy in Sentinel back to 22 August, logon events only. FortiGate: 23 October to 13 November lost to the 7-day age limit; not forwarded, so no copy.",
      debrief: "Gaps written into the plan protect the conclusions: nobody later reads silence in a source as proof that nothing happened. Naming a partial copy and its limits keeps the team from over-trusting it.",
    },
  ],
};

export const IRCOL_TRAVEL_CHECK: MissionTask = {
  type: "mission",
  id: "ircol-mx2",
  heading: "Before the Verdict: Does a Travel Record Cover the Tunnel?",
  mentor: MENTOR,
  story: "10:05 UTC. An alert fires: SSL VPN tunnel up at 07:48:31 UTC from 203.0.113.142 (srccountry Germany) for d.quinlan, Dara Quinlan, lab systems administrator in VPN-LabAdmins. Kofi pulls the travel export before anyone calls her.",
  objective: "Name the travel record that covers this tunnel, or say none does.",
  artifacts: [
    {
      id: "trv", title: "ServiceNow travel requests, approved, November (dates in the traveler's local time)", format: "mono",
      body: [
        "number   | traveler        | department      | destination        | from    | to",
        "TR-2280  | Dara Quinlan    | Lab Systems     | Munich, Germany    | 2 Nov   | 4 Nov",
        "TR-2291  | Dara Quinlan    | Lab Systems     | Berlin, Germany    | 17 Nov  | 21 Nov",
        "TR-2295  | Dana Quinlan    | Finance         | Berlin, Germany    | 17 Nov  | 21 Nov",
        "TR-2304  | Dara Quinlan    | Lab Systems     | Boston, US         | 30 Nov  | 3 Dec",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Find the records for the account's owner, not a similar name.\n2. Check the country and the dates against the tunnel.\n3. Type the covering record, or none.",
      artifactIds: ["trv"],
      fields: [
        {
          id: "tr", label: "Covering travel record", format: "text", placeholder: "TR number, or none", accept: ["TR-2291", "TR2291"],
          coach: "Dara Quinlan, Germany, 20 November.",
          traps: [
            { value: "TR-2280", say: "Right person and country, but that trip ended on 4 November." },
            { value: "TR-2295", say: "Dana Quinlan in Finance is another person. A similar name covers nothing." },
            { value: "TR-2304", say: "That trip is to Boston, later this month." },
            { value: "none", say: "One record matches the person, the country and the date. Read Dara's rows again." },
          ],
        },
      ],
      hint: "Person, country, date.",
      where: "user d.quinlan, srccountry Germany, date 2026-11-20.",
      worked: "TR-2291 covers it: Dara Quinlan, Berlin, 17 to 21 November. TR-2280 is an earlier trip, TR-2295 is another person, TR-2304 is next trip. A callback on the HR number then confirms it was her.",
      debrief: "Travel is context: it must match the person, the country and the date, and it still needs the owner's confirmation on a channel the account does not control.",
    },
  ],
};

showArtifactsOnReports(IRCOL_PLAN);
