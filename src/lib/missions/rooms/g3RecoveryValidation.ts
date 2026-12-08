/**
 * recovery-validation-reinfection-watch (room review wave 2).
 *  - IRVAL_CC1: the service desk ticket check before the sign-in method verdict (irval-ac1).
 *  - IRVAL_MX1 (signature): run the reconnection gate for the recovery register: from the gate board,
 *    hold every host that fails a check and say why one host with a working sensor and clean sweeps still fails.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRVAL_CC1: MissionTask = changeCheck({
  id: "irval-cc1",
  heading: "Before the Verdict: Which Ticket Covers Ennor's New Method?",
  story: "26 November. The watch rule for security info registration on reset accounts fires for Ennor Pascoe. His re-enrollment was booked, moved and booked again, so the service desk queue holds more than one ticket for him. Match the event to the ticket that covers this time and this place before you give a verdict.",
  alert: {
    title: "Entra audit: User registered security info (trimmed)",
    body: [
      "activityDateTime: 2026-11-26T09:42:18.3315270Z   activityDisplayName: User registered security info   loggedByService: Authentication Methods",
      "initiatedBy.user.userPrincipalName: e.pascoe@penmarric.example   initiatedBy.user.ipAddress: 198.51.100.20",
      "targetResources[0].userPrincipalName: e.pascoe@penmarric.example   result: success",
    ].join("\n"),
  },
  calendar: {
    title: "Service desk tickets, owner Kensa Trethowan (times UTC)",
    body: [
      "Ticket      | User           | Request                                   | Where                         | Slot                     | State",
      "REQ0071398  | Ennor Pascoe   | Supervised re-enrollment, authenticator   | Truro office (198.51.100.20)  | 25 Nov 09:30 to 10:00    | Rebooked: REQ0071402",
      "REQ0071402  | Ennor Pascoe   | Supervised re-enrollment, authenticator   | Truro office (198.51.100.20)  | 26 Nov 09:30 to 10:00    | Done; identity checked in person",
      "REQ0071405  | Tamsin Rowe    | Supervised re-enrollment, authenticator   | Truro office (198.51.100.20)  | 26 Nov 10:00 to 10:30    | Open",
    ].join("\n"),
  },
  recordNoun: "ticket",
  record: ["REQ0071402"],
  coachRecord: "Two tickets are for Ennor at the same office and the same time of day. Which day is the event?",
  nearMiss: {
    id: "REQ0071398",
    reason: "It is for a different day",
    say: "REQ0071398 is Ennor's original slot on 25 November, rebooked. The event is on 26 November.",
  },
  otherTraps: [{ value: "REQ0071405", say: "REQ0071405 is Tamsin Rowe's slot from 10:00. The event is Ennor's, at 09:42." }],
  reasonOptions: ["It is for a different day", "It is for a different user", "It is at a different office", "Nothing, it covers the event as well"],
  coachReason: "Same user, same office, same time of day. Compare the dates and the state.",
  hint: "User, day, slot, address: the ticket must match all four.",
  where: "The time, the user and the source address in the event; every column of the tickets.",
  worked: "REQ0071402 covers it: Ennor Pascoe, 26 November, 09:42 inside 09:30 to 10:00, from the Truro office address 198.51.100.20, with the identity check recorded. REQ0071398 is the slot he did not use, a day earlier.",
  debrief: "A rebooked ticket is a classic near miss. A registration at 09:42 on 25 November would have matched a slot Ennor never attended, and nobody checked his identity that day: that one goes to the IR lead.",
});

const BOARD = [
  "Reconnection gate board, 25 Nov 07:00 UTC (Jory). Recovery register hosts only.",
  "",
  "Host        | Restored (UTC)          | Newest DeviceInfo (OnboardingStatus, SensorHealthState, MachineGroup, time) | AMRunningMode | Sweeps    | Quarantine traffic to watched addresses",
  "PWF-MFT01   | 22 Nov 15:10 rebuilt    | Onboarded, Active, PWF-IR-Watch, 25 Nov 06:02                                | Normal        | Empty     | None",
  "PWF-ENG07   | 23 Nov 09:40 reimaged   | Onboarded, Active, PWF-IR-Watch, 25 Nov 06:10                                | Normal        | Empty     | Deny to 203.0.113.61:443 at 02:14:51",
  "PWF-HIST02  | 23 Nov 13:05 restored   | Onboarded, Active, PWF-Servers, 25 Nov 06:40                                 | Normal        | Empty     | None",
  "PWF-ENG11   | 23 Nov 10:20 reimaged   | Onboarded, Active, PWF-IR-Watch, 21 Nov 07:02                                | (no data)     | (no data) | None",
  "PWF-FS03    | 24 Nov 08:15 restored   | Onboarded, Active, PWF-IR-Watch, 25 Nov 05:58                                | Passive       | Empty     | None",
  "PWF-ENG14   | 24 Nov 11:00 reimaged   | Can be onboarded, (empty), (none), 25 Nov 04:20                              | (no data)     | (no data) | None",
  "PWF-APP05   | 24 Nov 14:30 restored   | (no record)                                                                  | (no data)     | (no data) | None",
  "",
  "Owner sign-off is pending for every host.",
].join("\n");

export const IRVAL_MX1: MissionTask = {
  type: "mission",
  id: "irval-mx1",
  heading: "Run the Reconnection Gate",
  story: "25 November, 07:00 UTC. Morwenna wants to know which hosts may go to their owners for sign-off today and which stay on the quarantine segment. Jory's board has one row per host in the recovery register. A host goes forward only if every check before sign-off passes.",
  objective: "Hold every host that fails a gate check, and say why the host with a working sensor and clean sweeps still fails.",
  artifacts: [{ id: "board", title: "Reconnection gate board", format: "mono", body: BOARD }],
  steps: [
    {
      kind: "fields",
      id: "gate",
      prompt: [
        "1. Run the checks in the gate's order for each host: sensor, protection mode, sweeps, then quarantine traffic.",
        "2. A sensor check passes only on a record that is Onboarded, Active and newer than the restore.",
        "3. Type the hosts that stay on the quarantine segment.",
        "4. Pick why PWF-FS03 is held.",
      ].join("\n"),
      artifactIds: ["board"],
      fields: [
        { id: "held", label: "Hosts held", format: "set", item: "text", accept: ["PWF-ENG07", "PWF-HIST02", "PWF-ENG11", "PWF-FS03", "PWF-ENG14", "PWF-APP05"],
          coach: "Only one host passes every check. Compare each DeviceInfo time with the restore time, and read the group.",
          traps: [
            { value: "PWF-MFT01", item: true, say: "PWF-MFT01 passes: its newest record, 25 Nov 06:02, is Onboarded, Active and after the 22 Nov rebuild, and every other check is clean." },
          ] },
        { id: "fs", label: "Why PWF-FS03 is held", format: "choice",
          options: [
            "Defender Antivirus runs in passive mode, so it detects but does not block",
            "Its sensor record is older than the restore",
            "It is outside the watch group PWF-IR-Watch",
            "It has no owner sign-off yet",
          ],
          accept: ["Defender Antivirus runs in passive mode, so it detects but does not block"],
          coach: "Its sensor, sweeps and traffic are fine. Which column is not?",
          traps: [{ value: "It has no owner sign-off yet", say: "Sign-off is pending for every host; it comes last, after the technical checks. FS03 fails before that." }] },
      ],
      xp: 40,
      hint: "Sensor first: a record from before the reimage proves nothing about the new build.",
      where: "Restored and DeviceInfo columns for the sensor and group; AMRunningMode; the traffic column.",
      worked: "Held: PWF-ENG11 (newest record 21 Nov, before its 23 Nov reimage, so the new build has never reported), PWF-ENG14 (Can be onboarded: no sensor), PWF-APP05 (no record at all), PWF-HIST02 (reporting, but in PWF-Servers, so the watch rules scoped to PWF-IR-Watch query nothing from it), PWF-FS03 (passive mode: it would see a returning payload but not stop it) and PWF-ENG07 (a deny to 203.0.113.61 in its quarantine window: something on it still calls the intruder). Only PWF-MFT01 goes to its owner for sign-off.",
      debrief: "Three hosts fail on sight of the sensor column alone, which is why the sensor comes first: without it, the clean sweeps on ENG11, ENG14 and APP05 would be clean only because nothing was looking. HIST02, FS03 and ENG07 pass that check and fail later ones, each for a different reason.",
    },
  ],
};
