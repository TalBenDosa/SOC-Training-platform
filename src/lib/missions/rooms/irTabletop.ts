/**
 * Room "ir-tabletop-exercises" (Eastvale NHS Trust): two practical missions.
 *
 *   irttx-mx1  write MSEL row 3, the communications-failure inject, as Kofi's controller
 *              would deliver it                                                     (report)
 *   irttx-mx2  before the lab alert verdict: find the record that covers the alert on
 *              EVH-LAB-T03, with near misses on device and window                   (fields)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Kofi Iwobi, SOC Lead and Exercise Controller, Eastvale NHS Trust";

export const IRTTX_INJECT: MissionTask = {
  type: "mission",
  id: "irttx-mx1",
  heading: "Write Inject 3 for the MSEL",
  mentor: MENTOR,
  story: "Kofi has rows 1, 2 and 4 of the master scenario events list (MSEL). Row 3 is empty: the communications failure that tests objective O3. He asks you to draft it so that Anil, the evaluator, can watch for one decision and time it.",
  objective: "Write MSEL row 3: when and how it is delivered, what players receive, what it tests, the expected response, and the contingency inject.",
  artifacts: [
    {
      id: "msel", title: "Eastvale MSEL, night tabletop, 18 November (scenario times UTC)", format: "mono",
      body: [
        "#  | scenario time | type    | mode            | from -> to                          | message (summary)                                              | objective",
        "1  | 02:05         | Inject  | phone (scripted)| Ward 7 nurse -> night site manager  | Shared rota and theater files will not open                    | (scene setting)",
        "2  | 02:20         | Inject  | phone + slide   | on-call SOC analyst -> night site mgr| Reads out the DeviceFileEvents rename on EVH-FS02               | O1, IRP 3.2",
        "   | 02:50         | Expected action |         | night site manager                  | Declares a major cyber incident under IRP 3.2                  | O1",
        "3  |               |         |                 |                                     |                                                                |",
        "4  | 03:40         | Inject  | slide           | theater coordinator -> bridge       | Can the 08:00 operating list go ahead?                         | O2, IRP 4.1",
      ].join("\n"),
    },
    {
      id: "rules", title: "Kofi's rules and the objective under test", format: "text",
      body: "O3: the incident bridge opens on the phone conference line within 15 minutes when Microsoft Teams and email are unavailable (IRP 5.3 Out-of-band communication). Rules: injects follow scenario time; the trigger comes before the decision it tests; the communications failure arrives exactly when the plan first needs the bridge, straight after declaration. Injects carry observations, never conclusions. Exercise material never enters a live tool; any exercise message by phone or email starts with EXERCISE-EXERCISE-EXERCISE.",
    },
  ],
  steps: [
    {
      kind: "report", id: "row3", xp: 45,
      prompt: "Fill in MSEL row 3. Keep each part short; the controller reads it aloud on the night.",
      slots: [
        {
          id: "when", label: "Scenario time and delivery mode", maxWords: 25, placeholder: "hh:mm, and how it reaches players",
          checks: [
            { label: "A time after the declaration (02:50) and before row 4 (03:40)", anyOf: ["re:\\b0?(2:5[1-9]|3:[0-3]\\d)\\b"] },
            { label: "A delivery mode outside live tools (paper, slide, scripted phone call)", anyOf: ["slide", "paper", "card", "note", "scripted", "phone", "verbal", "aloud"] },
          ],
          forbidden: [{ pattern: "re:\\b(send|sent|post|posted)\\b[^.]{0,30}\\b(teams|email|e-mail)\\b(?![^.]{0,60}exercise-exercise-exercise)", say: "Exercise material never enters a live tool. If it must go by email, it starts with EXERCISE-EXERCISE-EXERCISE; better on a slide or paper." }],
        },
        {
          id: "msg", label: "What players receive", maxWords: 45, placeholder: "The observation, as the person would say it",
          checks: [
            { label: "Teams and email do not work", anyOf: ["re:teams[^.]{0,40}(email|e-mail|mail)|(email|e-mail|mail)[^.]{0,40}teams"] },
            { label: "Comes from a believable person or record (who says it)", anyOf: ["site manager", "ward", "switchboard", "it on-call", "on-call engineer", "nurse", "staff", "service desk"] },
          ],
          forbidden: [{ pattern: "re:\\b(ransomware|attacker|hackers?)\\b[^.]{0,30}\\b(confirmed|has|have|took|taken|disabled|cut)\\b", say: "An inject carries observations, not conclusions. Players must work out why Teams is down; the caption must not tell them." }],
        },
        {
          id: "tests", label: "Objective and plan section", maxWords: 15, placeholder: "Which objective, which IRP section",
          checks: [
            { label: "O3", anyOf: ["o3"] },
            { label: "IRP 5.3", anyOf: ["5.3"] },
          ],
        },
        {
          id: "response", label: "Expected participant response", maxWords: 35, placeholder: "What players should do, and by when",
          checks: [
            { label: "Open the bridge on the phone conference line", anyOf: ["conference line", "phone line", "phone bridge", "dial-in", "conference call", "telephone"] },
            { label: "Within 15 minutes", anyOf: ["15 min", "fifteen min"] },
          ],
        },
        {
          id: "cont", label: "Contingency inject if players stall", maxWords: 40, placeholder: "When the controller releases it, and what it says",
          checks: [
            { label: "When it is released (a time or 'if no bridge by')", anyOf: ["re:\\b0?(3:[0-3]\\d)\\b", "if no", "if the bridge", "if players", "not opened", "has not"] },
            { label: "A nudge toward the out-of-band path, not the answer to a later objective", anyOf: ["conference", "phone", "contact sheet", "printed", "switchboard", "dial-in", "out-of-band", "out of band"] },
          ],
        },
      ],
      solution: { slots: {
        when: "02:52, slide plus a scripted phone call from the IT on-call engineer.",
        msg: "IT on-call engineer: Microsoft Teams will not connect and email is not sending or receiving anywhere in the trust since about 02:45.",
        tests: "O3, IRP 5.3 Out-of-band communication.",
        response: "Night site manager opens the incident bridge on the phone conference line from the printed contact sheet within 15 minutes.",
        cont: "If no bridge by 03:05, the switchboard operator reminds the night site manager that the conference line number is on the printed contact sheet.",
      } },
      hint: "Read Kofi's third rule: the failure lands exactly when the plan first needs the bridge.",
      where: "The MSEL rows on either side of row 3, and objective O3.",
      worked: "Row 3: 02:52, slide plus a scripted call from the IT on-call engineer: 'Teams will not connect and email is not moving anywhere in the trust since about 02:45.' Tests O3, IRP 5.3. Expected response: the night site manager opens the bridge on the phone conference line from the printed sheet within 15 minutes. Contingency: if no bridge by 03:05, the switchboard reminds them the conference number is on the printed contact sheet.",
      debrief: "An inject is a test instrument. It lands right after the decision that needs the bridge, it states only what someone would observe, and it names one expected action with a time so the evaluator can score it. The contingency inject gives players a second chance without handing them the answer.",
    },
  ],
};

export const IRTTX_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "irttx-mx2",
  heading: "Before the Verdict: Which Record Covers the Lab Alert?",
  mentor: MENTOR,
  story: "You are the day-shift SOC analyst, not on the exercise planning team. At 14:16 UTC on 17 November a Defender for Endpoint alert lands for evh-lab-t03.eastvale-trust.example: powershell.exe, hidden window, a WebClient download to C:\\test-MDATP-test\\invoice.exe, account EASTVALE\\k.iwobi.adm, process time 14:06:12. You open the change calendar.",
  objective: "Name the change that covers the alert, or say none does.",
  artifacts: [
    {
      id: "cal", title: "Change calendar, lab devices, 16 to 18 November (UTC)", format: "mono",
      body: [
        "number      | short_description                                                        | CI          | account       | window",
        "CHG0047355  | Defender detection test on EVH-LAB-T02, onboarding check                 | EVH-LAB-T02 | k.iwobi.adm   | 17 Nov 13:00 to 13:30",
        "CHG0047362  | Defender detection test on EVH-LAB-T03 to capture records for the tabletop | EVH-LAB-T03 | k.iwobi.adm   | 17 Nov 14:00 to 14:30",
        "CHG0047366  | Reimage EVH-LAB-T03                                                      | EVH-LAB-T03 | s.ndlovu.adm  | 17 Nov 16:00 to 17:00",
        "CHG0047370  | Defender detection test on EVH-LAB-T03, repeat if records incomplete     | EVH-LAB-T03 | k.iwobi.adm   | 18 Nov 09:00 to 09:30",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Match the device, the account and the process time to one change.\n2. Type the covering change, or none.\n3. Say which value in the command shows nothing came from outside.",
      artifactIds: ["cal"],
      fields: [
        {
          id: "chg", label: "Covering change", format: "text", placeholder: "CHG number, or none", accept: ["CHG0047362"],
          coach: "Device EVH-LAB-T03, account k.iwobi.adm, process at 14:06 on 17 November.",
          traps: [
            { value: "CHG0047355", say: "Same test and account, but on EVH-LAB-T02 and it ended at 13:30." },
            { value: "CHG0047370", say: "The repeat is planned for 18 November at 09:00. It does not cover today." },
            { value: "CHG0047366", say: "The reimage is another account, later today, and not a detection test." },
            { value: "none", say: "One change matches the device, the account and the window. Read the 17 November rows for EVH-LAB-T03." },
          ],
        },
      ],
      hint: "Device, account, window.",
      where: "The alert names the device, the account and 14:06:12.",
      worked: "CHG0047362 covers it: EVH-LAB-T03, k.iwobi.adm, 14:00 to 14:30 on 17 November. CHG0047355 is the other lab device, CHG0047370 is tomorrow's repeat, CHG0047366 a reimage by another account.",
      debrief: "A planned test looks exactly like an attack, which is why the record must match device, account and window. A test on the neighboring lab device, or tomorrow's repeat, is the near miss.",
    },
  ],
};

showArtifactsOnReports(IRTTX_INJECT);
