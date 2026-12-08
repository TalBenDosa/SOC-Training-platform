/**
 * network-containment (room review wave 2).
 *  - IRNCON_CC1: the change-record check before the east-west deny verdict (irncon-ac2).
 *  - IRNCON_MX1 (signature): prove policy 87 and write its register entry. From the BHM-FGT01
 *    records after the change, find the sessions that survived and when the oldest began,
 *    give the session filter, then write the register entry someone can remove safely later.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRNCON_CC1: MissionTask = changeCheck({
  id: "irncon-cc1",
  heading: "Before the Verdict: Which Change Record Covers the 13:02 Deny?",
  story: "13:02 UTC. The alert rule SMB denied by the east-west containment policy fires on BHM-FGT02. The source is the software deployment server, and patch day means two pushes are approved this afternoon. Match the denied session to the change record that covers this source, this target and this time before you choose a verdict.",
  alert: {
    title: "BHM-FGT02: FortiGate forward traffic, logid 0000000013 (trimmed)",
    body: [
      "date=2026-11-26 time=13:02:44 tz=\"+0000\" type=\"traffic\" subtype=\"forward\" action=\"deny\"",
      "srcip=10.30.5.20 srcport=50918 srcintf=\"port2\" dstip=10.30.12.61 dstport=445 dstintf=\"port4\" service=\"SMB\"",
      "policyid=92 policyname=\"IR-DENY-EASTWEST-ADMIN\"",
    ].join("\n"),
  },
  calendar: {
    title: "Approved changes, 26 November (times UTC) and VLAN plan",
    body: [
      "Change     | What                                                         | Source               | Target                 | Start",
      "CHG-24409  | Monthly patch push to finance workstations                    | BHM-DEP01 10.30.5.20 | Finance VLAN           | 13:00",
      "CHG-24417  | Monthly patch push to studio workstations                     | BHM-DEP01 10.30.5.20 | Studio VLAN            | 13:00",
      "CHG-24421  | Render farm license server certificate renewal                | BHM-LIC01 10.30.5.31 | Render VLAN            | 14:30",
      "",
      "VLAN plan: Studio 10.30.12.0/24 | Finance 10.30.40.0/24 | Editing 10.30.16.0/24 | Render 10.30.18.0/24 | Servers 10.30.5.0/24",
      "Nanette Kirrin (IT operations) confirms by phone she started the studio push at 13:00.",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG-24417", "CHG24417"],
  coachRecord: "Two pushes from the same server start at the same minute. Which VLAN holds 10.30.12.61?",
  nearMiss: {
    id: "CHG-24409",
    reason: "It covers a different VLAN",
    say: "CHG-24409 is the same server at the same time, but it pushes to the finance VLAN, 10.30.40.0/24. The target 10.30.12.61 is in the studio VLAN.",
  },
  otherTraps: [{ value: "CHG-24421", say: "CHG-24421 is the license server, 10.30.5.31, from 14:30. The deny is from 10.30.5.20 at 13:02." }],
  reasonOptions: ["It covers a different VLAN", "Its start time is later than 13:02", "It names a different source server", "Nothing, it covers the alert as well"],
  coachReason: "Same source, same start. Where is the target?",
  hint: "Source, target VLAN, time: the change must match all three.",
  where: "srcip, dstip and time in the record; the change list and the VLAN plan.",
  worked: "CHG-24417 covers it: BHM-DEP01 (10.30.5.20) pushing to the studio VLAN from 13:00, and 10.30.12.61 is in 10.30.12.0/24. CHG-24409 is the same server and time, for the finance VLAN.",
  debrief: "Had the target been 10.30.16.40, in editing, neither push would cover it: SMB from the deployment server to a VLAN no change names would need its own explanation, not a narrow accept.",
});

const RECORDS = [
  "BHM-FGT01 forward traffic, dstip=203.0.113.77, 10:05 to 10:42 UTC 26 November (case BHM-IR-117)",
  "Policy 87 IR-BLOCK-C2-OUT (deny, logtraffic all) created 10:05:00 and moved before 31. firewall-session-dirty: check-new.",
  "",
  "F1  time=10:10:03 action=deny  policyid=87 srcip=10.30.12.44 srcport=52390 dstport=443 duration=0",
  "F2  time=10:15:03 action=deny  policyid=87 srcip=10.30.12.44 srcport=52404 dstport=443 duration=0",
  "F3  time=10:31:48 action=close policyid=31 srcip=10.30.12.44 srcport=52211 dstport=443 duration=2953",
  "F4  time=10:36:12 action=close policyid=31 srcip=10.30.12.44 srcport=52188 dstport=443 duration=3810",
  "F5  time=10:40:03 action=deny  policyid=87 srcip=10.30.12.44 srcport=52431 dstport=443 duration=0",
  "",
  "Scope at 10:05: BHM-WS-DSN14 (10.30.12.44). No filter or clear has been run on BHM-FGT01 yet.",
].join("\n");

export const IRNCON_MX1: MissionTask = {
  type: "mission",
  id: "irncon-mx1",
  heading: "Prove Policy 87 and Write Its Register Entry",
  story: "10:42 UTC. Policy 87 has been in place for 37 minutes. Elowen will not mark the C2 block done until the records prove it and the register holds an entry someone can remove safely in two weeks' time. Ruadhan hands you the records.",
  objective: "Find the sessions that survived the change and when the oldest began, give the session filter, then write the register entry for policy 87.",
  artifacts: [{ id: "records", title: "BHM-FGT01 records after the change", format: "mono", body: RECORDS }],
  steps: [
    {
      kind: "fields",
      id: "prove",
      prompt: [
        "1. For each close record, subtract the duration from the time. A session that started before 10:05 under policy 31 survived the change.",
        "2. Type the record IDs of the surviving sessions.",
        "3. Type the start of the oldest surviving session.",
        "4. Type the first command Ruadhan runs before he lists and clears the survivors.",
      ].join("\n"),
      artifactIds: ["records"],
      fields: [
        { id: "survivors", label: "Records of surviving sessions", format: "set", item: "text", accept: ["F3", "F4"],
          coach: "Two close records under policy 31. When did each start?",
          traps: [
            { value: "F1", item: true, say: "F1 is a deny from policy 87: a new connection refused, not a survivor." },
            { value: "F5", item: true, say: "F5 is a deny from policy 87: a new connection refused, not a survivor." },
          ] },
        { id: "oldest", label: "Start of the oldest surviving session (UTC)", format: "utc", accept: ["2026-11-26T09:32:42Z"], tolerance: 1,
          coach: "Time minus duration, for each survivor. Which is earlier?",
          traps: [{ value: "2026-11-26T09:42:35Z", say: "That is F3's start. F4 started earlier: 10:36:12 minus 3,810 seconds." }] },
        { id: "filter", label: "First command", format: "text", accept: ["re:^\\s*diagnose\\s+sys(tem)?\\s+session\\s+filter\\s+dst\\s+203\\.0\\.113\\.77\\s*$"],
          coach: "A clear without a filter removes every session on the FortiGate.",
          traps: [{ value: "diagnose sys session clear", say: "With no filter set, this clears every session on BHM-FGT01, every live video stream included. Set the filter first." }] },
      ],
      xp: 35,
      hint: "Three denies, two closes. 3,810 seconds is 63 minutes 30 seconds.",
      where: "time and duration on F3 and F4; action and policyid on every record.",
      worked: "Survivors: F3 (10:31:48 minus 2,953 s is 09:42:35) and F4 (10:36:12 minus 3,810 s is 09:32:42), both accepted under policy 31 before the change and kept because the firewall runs check-new. The oldest began at 09:32:42. The denies F1, F2 and F5 are new connections refused by policy 87. First command: diagnose sys session filter dst 203.0.113.77, then list, then clear.",
      debrief: "The deny records prove the block works for new sessions; the close records prove it did not end the old ones. Until the survivors are cleared, the beacon still has a working channel on BHM-FGT01, under the old accept policy.",
      solution: { values: {
        survivors: "F3, F4",
        oldest: "2026-11-26T09:32:42Z",
        filter: "diagnose sys session filter dst 203.0.113.77",
      } },
    },
    {
      kind: "report",
      id: "register",
      prompt: "Write the register entry for policy 87. The checklist reads for facts, not length.",
      slots: [
        {
          id: "entry", label: "Register entry, policy 87", maxWords: 120, placeholder: "Rule and device, indicator, case, owner and approver, duration and review date, removal condition, proof.",
          checks: [
            { label: "the rule and device: policy 87 on BHM-FGT01", anyOf: ["policy 87", "87"] },
            { label: "the indicator: 203.0.113.77", anyOf: ["203.0.113.77"] },
            { label: "the case number", anyOf: ["bhm-ir-117", "ir-117"] },
            { label: "a named owner", anyOf: ["ruadhan", "owner"] },
            { label: "duration: temporary, with a review date within two weeks", anyOf: ["temporary", "review", "expir", "10 dec", "2026-12-10", "two weeks", "2 weeks"] },
            { label: "the removal condition: eradication verified", anyOf: ["eradicat", "removal condition", "remove when", "remove once", "removed when", "removed once"] },
            { label: "the proof: deny records from policy 87", anyOf: ["deny record", "denies", "deny", "f1", "f2", "f5"] },
          ],
          forbidden: [{ pattern: "re:\\bpermanent\\b(?! solution is not| is not)", say: "An emergency block is not permanent. A permanent rule nobody reviews is how a forgotten block breaks business flows months later." }],
        },
      ],
      hint: "Write it for the person who finds this rule in ten days and must decide whether it may go.",
      where: "Policy 87 in the second reading; the register fields and duration classes in the third reading; your answers to the step before.",
      worked: "Policy 87 IR-BLOCK-C2-OUT on BHM-FGT01: deny all services to 203.0.113.77, logtraffic all, placed before policy 31. Case BHM-IR-117. Requested and owned by Ruadhan Odhiambo, approved by Elowen Quennell, created 26 November 10:05 UTC. Temporary workaround; review by 10 December. Remove when eradication is verified on every host in scope. Proof: deny records F1, F2, F5 from policy 87; survivors F3 and F4 cleared with a filter on 203.0.113.77.",
      debrief: "Each field answers a question the person removing it will ask: what is it, why is it there, who owns it, and when may it go. An entry without them becomes a rule nobody dares to touch.",
      solution: { slots: {
        entry: "Policy 87 on BHM-FGT01 blocks 203.0.113.77. Case BHM-IR-117. Owner Ruadhan, approved by Elowen. Temporary, review by 10 December. Remove when eradication is verified. Proof: deny records F1, F2 and F5 from policy 87.",
      } },
      xp: 30,
    },
  ],
};
